use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use uuid::Uuid;

use crate::dialer::{BoxStream, PrefixedStream, ProxyConnector};
use crate::error::{ProxyError, ProxyResult};
use crate::target::ProxyTarget;
use crate::transport::StreamTransport;

const VLESS_VERSION: u8 = 0x00;
const VLESS_CMD_TCP: u8 = 0x01;
const VLESS_ATYP_IPV4: u8 = 0x01;
const VLESS_ATYP_DOMAIN: u8 = 0x02;
const VLESS_ATYP_IPV6: u8 = 0x03;

#[derive(Clone, PartialEq, Message)]
struct Addons {
    #[prost(string, tag = "1")]
    flow: String,
    #[prost(bytes, tag = "2")]
    seed: Vec<u8>,
}

/// Outbound VLESS v0 client connector with optional stream transport wrapper (TLS / WS / WSS).
#[derive(Clone)]
pub struct VlessConnector {
    uuid: Uuid,
    transport: Option<Arc<dyn StreamTransport>>,
}

impl VlessConnector {
    pub fn new(uuid: Uuid) -> Self {
        Self {
            uuid,
            transport: None,
        }
    }

    /// Attach an optional stream transport wrapper (e.g., TLS or WSS).
    pub fn with_transport(mut self, transport: Arc<dyn StreamTransport>) -> Self {
        self.transport = Some(transport);
        self
    }
}

impl fmt::Debug for VlessConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessConnector")
            .field("uuid", &"[REDACTED]")
            .field("has_transport", &self.transport.is_some())
            .finish()
    }
}

#[async_trait]
impl ProxyConnector for VlessConnector {
    async fn connect(&self, mut stream: BoxStream, target: &ProxyTarget) -> ProxyResult<BoxStream> {
        if let Some(transport) = &self.transport {
            stream = transport.wrap(stream).await?;
        }

        // VLESS v0 request header:
        // [version=0x00 | uuid(16B) | addons_len=0x00 | cmd=0x01 | port(u16 BE) | addr_type | addr]
        let mut hdr = BytesMut::with_capacity(64);
        hdr.put_u8(VLESS_VERSION);
        hdr.put_slice(self.uuid.as_bytes());
        hdr.put_u8(0x00); // addons_len = 0
        hdr.put_u8(VLESS_CMD_TCP);
        hdr.put_u16(target.port());
        match target {
            ProxyTarget::SocketAddr(SocketAddr::V4(v4)) => {
                hdr.put_u8(VLESS_ATYP_IPV4);
                hdr.put_slice(&v4.ip().octets());
            }
            ProxyTarget::Domain(host, _) => {
                let bytes = host.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(ProxyError::InvalidTarget(format!(
                        "VLESS domain length out of range: {}",
                        bytes.len()
                    )));
                }
                hdr.put_u8(VLESS_ATYP_DOMAIN);
                hdr.put_u8(bytes.len() as u8);
                hdr.put_slice(bytes);
            }
            ProxyTarget::SocketAddr(SocketAddr::V6(v6)) => {
                hdr.put_u8(VLESS_ATYP_IPV6);
                hdr.put_slice(&v6.ip().octets());
            }
        }

        stream.write_all(&hdr).await?;
        stream.flush().await?;

        Ok(Box::new(VlessClientStream::new(stream)))
    }
}

/// Client-side VLESS stream that lazily consumes the 2-byte (+ addons) VLESS response header
/// `[version=0x00 | addons_len | addons...]` on the first read.
struct VlessClientStream {
    inner: BoxStream,
    resp_state: ClientRespState,
}

enum ClientRespState {
    /// Reading `[version(1B), addons_len(1B)]`.
    ReadingHead {
        buf: [u8; 2],
        filled: usize,
    },
    ReadingAddons {
        buf: Vec<u8>,
        filled: usize,
    },
    /// Response header consumed; pass-through.
    Ready,
}

impl VlessClientStream {
    fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            resp_state: ClientRespState::ReadingHead {
                buf: [0u8; 2],
                filled: 0,
            },
        }
    }
}

impl AsyncRead for VlessClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            match &mut this.resp_state {
                ClientRespState::Ready => {
                    return Pin::new(&mut this.inner).poll_read(cx, out);
                }
                ClientRespState::ReadingHead { buf, filled } => {
                    while *filled < 2 {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF before VLESS response header",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }
                    if buf[0] != VLESS_VERSION {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid VLESS response version: 0x{:02x}", buf[0]),
                        )));
                    }
                    let addons_len = buf[1] as usize;
                    if addons_len == 0 {
                        this.resp_state = ClientRespState::Ready;
                    } else {
                        this.resp_state = ClientRespState::ReadingAddons {
                            buf: vec![0; addons_len],
                            filled: 0,
                        };
                    }
                }
                ClientRespState::ReadingAddons { buf, filled } => {
                    while *filled < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF while reading VLESS response addons",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }
                    Addons::decode(buf.as_slice())
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                    this.resp_state = ClientRespState::Ready;
                }
            }
        }
    }
}

impl AsyncWrite for VlessClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Outcome of accepting an inbound connection on [`VlessServer`].
pub enum VlessAcceptOutcome {
    /// Authenticated VLESS TCP tunnel request.
    Proxy {
        target: ProxyTarget,
        uuid: Uuid,
        stream: BoxStream,
    },
    /// Non-VLESS or unauthorized connection was transparently forwarded to `fallback_addr`
    /// and relayed until completion.
    Fallback { fallback_addr: SocketAddr },
}

/// Inbound VLESS v0 server with xray-style transparent TCP fallback.
#[derive(Clone)]
pub struct VlessServer {
    allowed_uuids: HashSet<Uuid>,
    fallback_addr: Option<SocketAddr>,
}

impl VlessServer {
    pub fn new(allowed_uuids: impl IntoIterator<Item = Uuid>) -> Self {
        Self {
            allowed_uuids: allowed_uuids.into_iter().collect(),
            fallback_addr: None,
        }
    }

    /// Configure an xray-style fallback TCP backend (e.g. a local HTTP/HTTPS web server).
    /// When an invalid UUID or non-VLESS traffic arrives, already-read bytes and the
    /// remaining stream are transparently relayed to `addr`.
    pub fn with_fallback(mut self, addr: SocketAddr) -> Self {
        self.fallback_addr = Some(addr);
        self
    }

    /// Accept an inbound connection, either returning a proxied [`BoxStream`] or
    /// transparently falling back to `fallback_addr`.
    pub async fn accept(&self, mut stream: BoxStream) -> ProxyResult<VlessAcceptOutcome> {
        let mut peeked = Vec::with_capacity(256);

        match self.parse_vless_header(&mut stream, &mut peeked).await {
            Ok((uuid, target, header_len)) => {
                // Send VLESS v0 response header [version=0x00, addons_len=0x00]
                stream.write_all(&[VLESS_VERSION, 0x00]).await?;
                stream.flush().await?;

                let out_stream: BoxStream = if header_len < peeked.len() {
                    let leftover = Bytes::copy_from_slice(&peeked[header_len..]);
                    Box::new(PrefixedStream::new(leftover, stream))
                } else {
                    stream
                };

                Ok(VlessAcceptOutcome::Proxy {
                    target,
                    uuid,
                    stream: out_stream,
                })
            }
            Err(err) => {
                if let Some(fallback_addr) = self.fallback_addr {
                    let mut backend = TcpStream::connect(fallback_addr).await?;
                    if !peeked.is_empty() {
                        backend.write_all(&peeked).await?;
                        backend.flush().await?;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut backend).await;
                    Ok(VlessAcceptOutcome::Fallback { fallback_addr })
                } else {
                    Err(err)
                }
            }
        }
    }

    async fn read_at_least(
        stream: &mut BoxStream,
        peeked: &mut Vec<u8>,
        needed: usize,
    ) -> ProxyResult<()> {
        let mut tmp = [0u8; 512];
        while peeked.len() < needed {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(ProxyError::Protocol(
                    "unexpected EOF while reading VLESS request header".into(),
                ));
            }
            peeked.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    async fn parse_vless_header(
        &self,
        stream: &mut BoxStream,
        peeked: &mut Vec<u8>,
    ) -> ProxyResult<(Uuid, ProxyTarget, usize)> {
        // Read first byte(s) so non-VLESS probes (e.g. HTTP "GET /...") trigger fallback immediately.
        Self::read_at_least(stream, peeked, 1).await?;
        if peeked[0] != VLESS_VERSION {
            return Err(ProxyError::Protocol(format!(
                "unsupported VLESS version: 0x{:02x}",
                peeked[0]
            )));
        }

        // Need version(1) + uuid(16) + addons_len(1) = 18 bytes
        Self::read_at_least(stream, peeked, 18).await?;
        let uuid_bytes: [u8; 16] = peeked[1..17].try_into().unwrap();
        let uuid = Uuid::from_bytes(uuid_bytes);
        if !self.allowed_uuids.contains(&uuid) {
            return Err(ProxyError::AuthFailed("unauthorized VLESS UUID".into()));
        }

        let addons_len = peeked[17] as usize;
        // Need addons + cmd(1) + port(2) + addr_type(1)
        let base_offset = 18 + addons_len;
        Self::read_at_least(stream, peeked, base_offset + 4).await?;
        Addons::decode(&peeked[18..base_offset])
            .map_err(|err| ProxyError::Protocol(format!("invalid VLESS request addons: {err}")))?;

        let cmd = peeked[base_offset];
        if cmd != VLESS_CMD_TCP {
            return Err(ProxyError::Protocol(format!(
                "unsupported VLESS command: 0x{cmd:02x}"
            )));
        }

        let port = u16::from_be_bytes([peeked[base_offset + 1], peeked[base_offset + 2]]);
        let atyp = peeked[base_offset + 3];
        let addr_start = base_offset + 4;

        let (target, header_len) = match atyp {
            VLESS_ATYP_IPV4 => {
                Self::read_at_least(stream, peeked, addr_start + 4).await?;
                let ip = Ipv4Addr::new(
                    peeked[addr_start],
                    peeked[addr_start + 1],
                    peeked[addr_start + 2],
                    peeked[addr_start + 3],
                );
                (
                    ProxyTarget::SocketAddr(SocketAddr::new(IpAddr::V4(ip), port)),
                    addr_start + 4,
                )
            }
            VLESS_ATYP_DOMAIN => {
                Self::read_at_least(stream, peeked, addr_start + 1).await?;
                let domain_len = peeked[addr_start] as usize;
                if domain_len == 0 {
                    return Err(ProxyError::Protocol("empty VLESS domain".into()));
                }
                Self::read_at_least(stream, peeked, addr_start + 1 + domain_len).await?;
                let host =
                    std::str::from_utf8(&peeked[addr_start + 1..addr_start + 1 + domain_len])
                        .map_err(|_| ProxyError::Protocol("non-UTF8 VLESS domain".into()))?
                        .to_string();
                (ProxyTarget::Domain(host, port), addr_start + 1 + domain_len)
            }
            VLESS_ATYP_IPV6 => {
                Self::read_at_least(stream, peeked, addr_start + 16).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&peeked[addr_start..addr_start + 16]);
                let ip = Ipv6Addr::from(octets);
                (
                    ProxyTarget::SocketAddr(SocketAddr::new(IpAddr::V6(ip), port)),
                    addr_start + 16,
                )
            }
            other => {
                return Err(ProxyError::Protocol(format!(
                    "unsupported VLESS address type: 0x{other:02x}"
                )));
            }
        };

        Ok((uuid, target, header_len))
    }
}

impl fmt::Debug for VlessServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessServer")
            .field("allowed_uuid_count", &self.allowed_uuids.len())
            .field("fallback_addr", &self.fallback_addr)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn vless_response_validates_protobuf_addons_before_payload() {
        let target = ProxyTarget::domain("localhost", 80).unwrap();
        let connector = VlessConnector::new(Uuid::nil());

        let (client, mut server) = duplex(128);
        let mut stream = connector.connect(Box::new(client), &target).await.unwrap();
        server.write_all(b"\x00\x03\x12\x01xecho").await.unwrap();
        let mut payload = [0; 4];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"echo");

        let (client, mut server) = duplex(128);
        let mut stream = connector.connect(Box::new(client), &target).await.unwrap();
        server.write_all(b"\x00\x01\x00echo").await.unwrap();
        let err = stream.read_exact(&mut payload).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
