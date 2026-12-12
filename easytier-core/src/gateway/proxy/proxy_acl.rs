use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use easytier_proto::acl::{Action, ChainType};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    gateway::relay::{RelayPolicy, relay_tcp},
    peers::acl::{filter::AclFilter, processor::PacketInfo},
};

struct AclInspectReader<'a, R> {
    inner: R,
    acl: &'a ProxyAclHandler,
}

impl<R: AsyncRead + Unpin> AsyncRead for AclInspectReader<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let prev_len = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let newly_read = &buf.filled()[prev_len..];
                if !newly_read.is_empty() && self.acl.handle_packet(newly_read).is_err() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "acl denied",
                    )));
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[derive(Clone)]
pub struct ProxyAclHandler {
    pub acl_filter: Arc<AclFilter>,
    pub packet_info: PacketInfo,
    pub chain_type: ChainType,
}

impl ProxyAclHandler {
    pub fn handle_packet(&self, buf: &[u8]) -> anyhow::Result<()> {
        self.handle_packet_size(buf.len())
    }

    pub fn handle_packet_size(&self, packet_size: usize) -> anyhow::Result<()> {
        let mut packet_info = self.packet_info.clone();
        packet_info.packet_size = packet_size;
        let processor = self.acl_filter.get_processor();
        let ret = processor.process_packet(&packet_info, self.chain_type);
        self.acl_filter
            .handle_acl_result(&ret, &packet_info, self.chain_type, &processor);
        if !matches!(ret.action, Action::Allow) {
            anyhow::bail!("acl denied");
        }

        Ok(())
    }

    /// Relays the request and the response between `src` and `dst`. The
    /// request read side is inspected by the ACL; `policy` decides when the
    /// relay ends.
    pub async fn copy_bidirection_with_acl(
        &self,
        src: impl AsyncRead + AsyncWrite + Unpin,
        mut dst: impl AsyncRead + AsyncWrite + Unpin,
        policy: RelayPolicy,
    ) -> anyhow::Result<()> {
        let (src_reader, src_writer) = tokio::io::split(src);
        let src_reader = AclInspectReader {
            inner: src_reader,
            acl: self,
        };
        let mut src = tokio::io::join(src_reader, src_writer);

        relay_tcp(&mut src, &mut dst, policy).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::net::IpAddr;

    use easytier_proto::acl::{Acl, AclV1, Chain, Protocol};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::gateway::relay::{REQUEST_SHUTDOWN_IDLE_TIMEOUT, ResponseWriteFailure};

    #[tokio::test]
    async fn copy_bidirection_with_acl_propagates_permission_denied() {
        let acl_filter = Arc::new(AclFilter::new());
        let deny_acl = Acl {
            acl_v1: Some(AclV1 {
                chains: vec![Chain {
                    name: "outbound-deny".to_string(),
                    chain_type: ChainType::Outbound as i32,
                    default_action: Action::Drop as i32,
                    enabled: true,
                    ..Default::default()
                }],
                ..Default::default()
            }),
        };
        acl_filter.reload_rules(Some(&deny_acl));

        let handler = ProxyAclHandler {
            acl_filter: acl_filter.clone(),
            packet_info: PacketInfo {
                src_ip: "10.0.0.1".parse::<IpAddr>().unwrap(),
                dst_ip: "10.0.0.2".parse::<IpAddr>().unwrap(),
                src_port: Some(12345),
                dst_port: Some(80),
                protocol: Protocol::Tcp,
                packet_size: 0,
                src_groups: vec![],
                dst_groups: vec![],
                tcp_flags: None,
            },
            chain_type: ChainType::Outbound,
        };

        let (mut client_side, src_stream) = tokio::io::duplex(256);
        let (dst_stream, _server_side) = tokio::io::duplex(256);

        let write_task = tokio::spawn(async move {
            let _ = client_side.write_all(b"blocked payload").await;
        });

        let err = handler
            .copy_bidirection_with_acl(src_stream, dst_stream, RelayPolicy::default())
            .await
            .expect_err("denied ACL must abort relay_tcp");
        let io_err = err
            .downcast_ref::<io::Error>()
            .expect("expected io::Error");
        assert_eq!(io_err.kind(), io::ErrorKind::PermissionDenied);

        let _ = write_task.await;
        acl_filter.stop_cleanup_task().await;
    }

    fn handler() -> ProxyAclHandler {
        ProxyAclHandler {
            acl_filter: Arc::new(AclFilter::new()),
            packet_info: PacketInfo {
                src_ip: "10.0.0.1".parse().unwrap(),
                dst_ip: "10.0.0.2".parse().unwrap(),
                src_port: Some(1234),
                dst_port: Some(80),
                protocol: Protocol::Tcp,
                packet_size: 0,
                src_groups: Vec::new(),
                dst_groups: Vec::new(),
                tcp_flags: None,
            },
            chain_type: ChainType::Forward,
        }
    }

    /// The policy of the KCP destination.
    fn kcp_policy() -> RelayPolicy {
        RelayPolicy {
            request_shutdown_idle: Some(REQUEST_SHUTDOWN_IDLE_TIMEOUT),
            response_write_failure: ResponseWriteFailure::FinishRequestIf(|_| true),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn kcp_policy_delivers_the_request_after_a_failed_response_write() {
        let request = vec![0x5c; 64 * 1024];
        let closed_source = tokio::io::duplex(64).0;
        let source = tokio::io::join(Cursor::new(request.clone()), closed_source);
        let (destination, mut server) = tokio::io::duplex(64);

        let relay = tokio::spawn(async move {
            handler()
                .copy_bidirection_with_acl(source, destination, kcp_policy())
                .await
        });
        // The destination answers before it reads the request.
        server.write_all(b"response").await.unwrap();
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        assert!(
            received == request,
            "request truncated: {} bytes",
            received.len()
        );
        server.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn default_policy_ends_the_relay_on_a_failed_response_write() {
        let closed_source = tokio::io::duplex(64).0;
        let source = tokio::io::join(Cursor::new(b"request".to_vec()), closed_source);
        let (destination, mut server) = tokio::io::duplex(64);

        let relay = tokio::spawn(async move {
            handler()
                .copy_bidirection_with_acl(source, destination, RelayPolicy::default())
                .await
        });
        server.write_all(b"response").await.unwrap();
        let err = relay.await.unwrap().unwrap_err();
        assert!(
            err.downcast_ref::<io::Error>()
                .is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe)
        );
    }
}
