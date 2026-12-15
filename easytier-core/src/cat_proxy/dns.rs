//! Anti-pollution split DNS resolver and UDP/TCP local listener for `cat_proxy`.
//!
//! - Proxy groups (`ai` / `media` / `default`): blocks `AAAA` (28), `HTTPS` (65), and `SVCB` (64)
//!   with empty `NOERROR` (NODATA) to prevent dual-stack and address-hint leaks; resolves IPv4 via
//!   `overseas` DNS and populates `IpDecisionCache` **before** returning the DNS reply.
//! - `DIRECT` / `GEOSITE,cn`: resolves directly via `domestic` DNS, preserving dual-stack A/AAAA
//!   and never installing TUN routes.
//! - `REJECT`: returns `NXDOMAIN`.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, anyhow};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{RData, RecordType},
    serialize::binary::{BinDecodable as _, BinEncodable as _},
};

use super::{
    CatProxySnapshot,
    decision::IpDecisionCache,
    rules::{DnsEvalOutcome, PolicyTarget, RuleEngineHandle, normalize_domain},
};

pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);

/// Returns `true` for query types that must be suppressed with NODATA on proxy groups
/// to prevent IPv6 / HTTPS-SVCB address-hint leaks.
pub fn is_blocked_proxy_record_type(qtype: RecordType) -> bool {
    matches!(
        qtype,
        RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB
    )
}

#[async_trait]
pub trait DnsUpstream: Send + Sync {
    async fn exchange(&self, server: SocketAddr, query_wire: &[u8]) -> anyhow::Result<Vec<u8>>;
}

pub type ProxyIpHook = Arc<dyn Fn(Ipv4Addr) + Send + Sync>;

#[derive(Clone)]
pub struct SplitDnsHandler {
    snapshot: Option<Arc<ArcSwap<CatProxySnapshot>>>,
    rules: RuleEngineHandle,
    cache: Arc<IpDecisionCache>,
    domestic: Vec<SocketAddr>,
    overseas: Vec<SocketAddr>,
    upstream: Arc<dyn DnsUpstream>,
    on_proxy_ip: Option<ProxyIpHook>,
}

impl SplitDnsHandler {
    pub fn new(
        rules: RuleEngineHandle,
        cache: Arc<IpDecisionCache>,
        domestic: Vec<SocketAddr>,
        overseas: Vec<SocketAddr>,
        upstream: Arc<dyn DnsUpstream>,
        on_proxy_ip: Option<ProxyIpHook>,
    ) -> Self {
        Self {
            snapshot: None,
            rules,
            cache,
            domestic,
            overseas,
            upstream,
            on_proxy_ip,
        }
    }

    pub fn with_snapshot(mut self, snapshot: Arc<ArcSwap<CatProxySnapshot>>) -> Self {
        self.snapshot = Some(snapshot);
        self
    }

    /// Process a single raw DNS wire query and return the raw DNS wire response.
    pub async fn handle_query_wire(&self, query_wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        let req = Message::from_bytes(query_wire).context("failed to decode DNS query")?;
        let Some(query) = req.queries().first() else {
            return build_empty_response(&req, ResponseCode::FormErr);
        };

        let qname = normalize_domain(&query.name().to_utf8());
        let qtype = query.query_type();

        let (engine, captured_generation, domestic, overseas) =
            if let Some(snapshot_handle) = &self.snapshot {
                let snap = snapshot_handle.load();
                (
                    snap.compiled.clone(),
                    snap.generation,
                    snap.config.dns.domestic.clone(),
                    snap.config.dns.overseas.clone(),
                )
            } else {
                let generation = self.cache.current_generation();
                let engine = Arc::clone(&self.rules.load());
                (
                    engine,
                    generation,
                    self.domestic.clone(),
                    self.overseas.clone(),
                )
            };
        match engine.eval_domain(&qname) {
            DnsEvalOutcome::Matched(matched) => {
                self.finish_for_target(
                    &req,
                    &qname,
                    qtype,
                    query_wire,
                    &matched.target,
                    captured_generation,
                    &domestic,
                    &overseas,
                )
                .await
            }
            DnsEvalOutcome::NeedIpResolve {
                resume_from,
                skipped_no_resolve,
                ..
            } => {
                let dom_resp = self
                    .exchange_any(&domestic, query_wire)
                    .await
                    .context("domestic pre-resolve DNS query failed")?;
                let ips = extract_all_ips(&dom_resp);
                let final_target = engine
                    .eval_domain_with_ips(&qname, &ips, resume_from, skipped_no_resolve)
                    .map(|m| m.target)
                    .unwrap_or(PolicyTarget::Direct);

                match final_target {
                    PolicyTarget::Direct => Ok(dom_resp),
                    PolicyTarget::Reject => build_empty_response(&req, ResponseCode::NXDomain),
                    PolicyTarget::ExitGroup(_) => {
                        // Discard domestic pre-resolve result to prevent DNS pollution!
                        self.finish_for_target(
                            &req,
                            &qname,
                            qtype,
                            query_wire,
                            &final_target,
                            captured_generation,
                            &domestic,
                            &overseas,
                        )
                        .await
                    }
                }
            }
            DnsEvalOutcome::NoMatch { .. } => self
                .exchange_any(&domestic, query_wire)
                .await
                .context("domestic fallback DNS query failed"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_for_target(
        &self,
        req: &Message,
        qname: &str,
        qtype: RecordType,
        query_wire: &[u8],
        target: &PolicyTarget,
        captured_generation: u64,
        domestic: &[SocketAddr],
        overseas: &[SocketAddr],
    ) -> anyhow::Result<Vec<u8>> {
        match target {
            PolicyTarget::Reject => build_empty_response(req, ResponseCode::NXDomain),
            PolicyTarget::Direct => self
                .exchange_any(domestic, query_wire)
                .await
                .context("domestic DNS query failed"),
            PolicyTarget::ExitGroup(_) => {
                if is_blocked_proxy_record_type(qtype) {
                    return build_empty_response(req, ResponseCode::NoError);
                }

                let resp_wire = self
                    .exchange_any(overseas, query_wire)
                    .await
                    .context("overseas DNS query failed")?;

                // Write IP decisions & install routes BEFORE returning DNS reply to client,
                // dropping stale pre-reload responses whose generation no longer matches.
                let now = Instant::now();
                for (ip, ttl_secs) in extract_ipv4_answers(&resp_wire) {
                    if !is_proxyable_ipv4(ip) {
                        tracing::debug!(
                            %ip,
                            %qname,
                            "cat_proxy ignoring non-global IPv4 DNS answer"
                        );
                        continue;
                    }
                    let ttl = Duration::from_secs(u64::from(ttl_secs));
                    let updated = self.cache.record_if_generation(
                        ip,
                        target.clone(),
                        Some(qname),
                        ttl,
                        now,
                        captured_generation,
                    );
                    if updated && let Some(hook) = &self.on_proxy_ip {
                        hook(ip);
                    }
                }

                Ok(resp_wire)
            }
        }
    }

    async fn exchange_any(
        &self,
        servers: &[SocketAddr],
        query_wire: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        if servers.is_empty() {
            return Err(anyhow!("no upstream DNS servers configured"));
        }
        let mut last_err = None;
        for &server in servers {
            match self.upstream.exchange(server, query_wire).await {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    tracing::debug!(%server, error = %err, "cat_proxy DNS upstream attempt failed");
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("all upstream DNS servers failed")))
    }
}

pub fn build_empty_response(req: &Message, rcode: ResponseCode) -> anyhow::Result<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(req.op_code());
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(rcode);
    for q in req.queries() {
        resp.add_query(q.clone());
    }
    resp.to_bytes().context("failed to encode DNS response")
}

pub(crate) fn is_proxyable_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
    !(o[0] == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || is_cgnat
        || ip.is_multicast()
        || ip.is_broadcast()
        || o[0] >= 240)
}

fn extract_ipv4_answers(resp_wire: &[u8]) -> Vec<(Ipv4Addr, u32)> {
    let Ok(msg) = Message::from_bytes(resp_wire) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ans in msg.answers() {
        if let RData::A(a) = ans.data() {
            out.push((a.0, ans.ttl()));
        }
    }
    out
}

fn extract_all_ips(resp_wire: &[u8]) -> Vec<IpAddr> {
    let Ok(msg) = Message::from_bytes(resp_wire) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ans in msg.answers() {
        match ans.data() {
            RData::A(a) => out.push(IpAddr::V4(a.0)),
            RData::AAAA(aaaa) => out.push(IpAddr::V6(aaaa.0)),
            _ => {}
        }
    }
    out
}

#[cfg(not(target_family = "wasm"))]
mod net_impl {
    use super::*;
    use tokio::{
        io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
        net::{TcpListener, TcpStream, UdpSocket},
        sync::Semaphore,
        task::JoinHandle,
    };
    use tokio_util::sync::CancellationToken;

    const MAX_INFLIGHT_UDP_QUERIES: usize = 256;
    const MAX_CONCURRENT_TCP_CONNS: usize = 64;
    const TCP_DNS_IO_TIMEOUT: Duration = Duration::from_secs(5);

    /// Serve RFC 1035 2-byte length-prefixed DNS messages over any async stream (TCP or in-memory duplex).
    pub async fn serve_tcp_stream<S>(mut stream: S, handler: SplitDnsHandler)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut len_buf = [0u8; 2];
        while matches!(
            tokio::time::timeout(TCP_DNS_IO_TIMEOUT, stream.read_exact(&mut len_buf)).await,
            Ok(Ok(_))
        ) {
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 || len > 16384 {
                break;
            }
            let mut query = vec![0u8; len];
            if !matches!(
                tokio::time::timeout(TCP_DNS_IO_TIMEOUT, stream.read_exact(&mut query)).await,
                Ok(Ok(_))
            ) {
                break;
            }
            let Ok(resp) = handler.handle_query_wire(&query).await else {
                break;
            };
            let Ok(resp_len) = u16::try_from(resp.len()) else {
                break;
            };
            let mut framed = Vec::with_capacity(2 + resp.len());
            framed.extend_from_slice(&resp_len.to_be_bytes());
            framed.extend_from_slice(&resp);
            if !matches!(
                tokio::time::timeout(TCP_DNS_IO_TIMEOUT, stream.write_all(&framed)).await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    }

    #[derive(Debug, Clone)]
    pub struct SocketDnsUpstream {
        timeout: Duration,
    }

    impl Default for SocketDnsUpstream {
        fn default() -> Self {
            Self {
                timeout: DEFAULT_UPSTREAM_TIMEOUT,
            }
        }
    }

    impl SocketDnsUpstream {
        pub fn new(timeout: Duration) -> Self {
            Self { timeout }
        }

        async fn exchange_tcp(&self, server: SocketAddr, query_wire: &[u8]) -> anyhow::Result<Vec<u8>> {
            let mut stream = tokio::time::timeout(self.timeout, TcpStream::connect(server))
                .await
                .context("TCP DNS upstream connect timed out")?
                .context("TCP DNS upstream connect failed")?;

            let len_u16 = u16::try_from(query_wire.len())
                .map_err(|_| anyhow!("DNS query exceeds u16 length"))?;
            let mut framed = Vec::with_capacity(2 + query_wire.len());
            framed.extend_from_slice(&len_u16.to_be_bytes());
            framed.extend_from_slice(query_wire);

            tokio::time::timeout(self.timeout, stream.write_all(&framed))
                .await
                .context("TCP DNS upstream write timed out")?
                .context("TCP DNS upstream write failed")?;

            let mut len_buf = [0u8; 2];
            tokio::time::timeout(self.timeout, stream.read_exact(&mut len_buf))
                .await
                .context("TCP DNS upstream read length timed out")?
                .context("TCP DNS upstream read length failed")?;
            let resp_len = u16::from_be_bytes(len_buf) as usize;
            let mut resp = vec![0u8; resp_len];
            tokio::time::timeout(self.timeout, stream.read_exact(&mut resp))
                .await
                .context("TCP DNS upstream read body timed out")?
                .context("TCP DNS upstream read body failed")?;
            Ok(resp)
        }
    }

    #[async_trait]
    impl DnsUpstream for SocketDnsUpstream {
        async fn exchange(&self, server: SocketAddr, query_wire: &[u8]) -> anyhow::Result<Vec<u8>> {
            let bind_addr: SocketAddr = match server {
                SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
                SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
            };
            let sock = UdpSocket::bind(bind_addr)
                .await
                .context("failed to bind UDP socket for DNS upstream")?;
            sock.connect(server)
                .await
                .context("failed to connect UDP socket to DNS upstream")?;
            sock.send(query_wire)
                .await
                .context("failed to send UDP DNS query")?;

            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout(self.timeout, sock.recv(&mut buf))
                .await
                .context("UDP DNS upstream timed out")?
                .context("UDP DNS upstream recv failed")?;
            buf.truncate(n);

            // If truncated (TC bit set), automatically retry over TCP.
            if let Ok(msg) = Message::from_bytes(&buf)
                && msg.truncated()
            {
                return self.exchange_tcp(server, query_wire).await;
            }
            Ok(buf)
        }
    }

    /// Local UDP + TCP DNS server listening on configured `dns.listen` addresses.
    pub struct SplitDnsServer {
        cancel: CancellationToken,
        bound_udp_addrs: Vec<SocketAddr>,
        bound_tcp_addrs: Vec<SocketAddr>,
        tasks: Vec<JoinHandle<()>>,
    }

    impl SplitDnsServer {
        pub async fn start(
            listen_addrs: &[SocketAddr],
            handler: SplitDnsHandler,
        ) -> anyhow::Result<Self> {
            Self::start_with_cancel(listen_addrs, handler, CancellationToken::new()).await
        }

        pub async fn start_with_cancel(
            listen_addrs: &[SocketAddr],
            handler: SplitDnsHandler,
            cancel: CancellationToken,
        ) -> anyhow::Result<Self> {
            let mut bound_udp_addrs = Vec::with_capacity(listen_addrs.len());
            let mut bound_tcp_addrs = Vec::with_capacity(listen_addrs.len());
            let mut tasks = Vec::with_capacity(listen_addrs.len() * 2);

            for &addr in listen_addrs {
                let udp = Arc::new(
                    UdpSocket::bind(addr)
                        .await
                        .with_context(|| format!("failed to bind cat_proxy UDP DNS on {addr}"))?,
                );
                let udp_local = udp.local_addr()?;
                bound_udp_addrs.push(udp_local);

                let tcp_bind_addr = if addr.port() == 0 { udp_local } else { addr };
                let tcp = TcpListener::bind(tcp_bind_addr).await.with_context(|| {
                    format!("failed to bind cat_proxy TCP DNS on {tcp_bind_addr}")
                })?;
                bound_tcp_addrs.push(tcp.local_addr()?);

                const DNS_IO_ERROR_BACKOFF: Duration = Duration::from_millis(50);

                let udp_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_UDP_QUERIES));
                let h_udp = handler.clone();
                let c_udp = cancel.clone();
                tasks.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        tokio::select! {
                            _ = c_udp.cancelled() => break,
                            res = udp.recv_from(&mut buf) => {
                                let (n, peer) = match res {
                                    Ok(v) => v,
                                    Err(err) => {
                                        tracing::warn!(
                                            ?err,
                                            "cat_proxy UDP DNS recv_from failed; backing off"
                                        );
                                        tokio::select! {
                                            _ = c_udp.cancelled() => break,
                                            _ = tokio::time::sleep(DNS_IO_ERROR_BACKOFF) => continue,
                                        }
                                    }
                                };
                                let Ok(permit) = udp_sem.clone().try_acquire_owned() else {
                                    tracing::debug!("cat_proxy UDP DNS concurrency limit reached; dropping query");
                                    continue;
                                };
                                let query = buf[..n].to_vec();
                                let sock = udp.clone();
                                let handler = h_udp.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Ok(resp) = handler.handle_query_wire(&query).await {
                                        let _ = sock.send_to(&resp, peer).await;
                                    }
                                });
                            }
                        }
                    }
                }));

                let tcp_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_CONNS));
                let h_tcp = handler.clone();
                let c_tcp = cancel.clone();
                tasks.push(tokio::spawn(async move {
                    run_tcp_accept_loop(
                        c_tcp,
                        DNS_IO_ERROR_BACKOFF,
                        || tcp.accept(),
                        move |stream, _peer| {
                            let Ok(permit) = tcp_sem.clone().try_acquire_owned() else {
                                tracing::debug!("cat_proxy TCP DNS concurrency limit reached; dropping connection");
                                drop(stream);
                                return;
                            };
                            let handler = h_tcp.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                serve_tcp_stream(stream, handler).await;
                            });
                        },
                    )
                    .await;
                }));
            }

            Ok(Self {
                cancel,
                bound_udp_addrs,
                bound_tcp_addrs,
                tasks,
            })
        }

        pub fn bound_udp_addrs(&self) -> &[SocketAddr] {
            &self.bound_udp_addrs
        }

        pub fn bound_tcp_addrs(&self) -> &[SocketAddr] {
            &self.bound_tcp_addrs
        }

        pub fn shutdown(&self) {
            self.cancel.cancel();
        }

        pub async fn shutdown_and_wait(mut self) {
            self.cancel.cancel();
            for task in self.tasks.drain(..) {
                let _ = task.await;
            }
        }
    }

    pub(super) async fn run_tcp_accept_loop<S, F, Fut, H>(
        cancel: CancellationToken,
        error_backoff: Duration,
        mut accept_fn: F,
        mut on_accepted: H,
    ) where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = std::io::Result<(S, SocketAddr)>>,
        H: FnMut(S, SocketAddr),
    {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = accept_fn() => {
                    let (stream, peer) = match res {
                        Ok(v) => v,
                        Err(err) => {
                            tracing::warn!(
                                ?err,
                                "cat_proxy TCP DNS accept failed; backing off"
                            );
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                _ = tokio::time::sleep(error_backoff) => continue,
                            }
                        }
                    };
                    on_accepted(stream, peer);
                }
            }
        }
    }

    impl Drop for SplitDnsServer {
        fn drop(&mut self) {
            self.cancel.cancel();
            for task in &self.tasks {
                task.abort();
            }
        }
    }
}

#[cfg(not(target_family = "wasm"))]
pub use net_impl::{SocketDnsUpstream, SplitDnsServer, serve_tcp_stream};

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn non_global_ipv4_addresses_are_rejected_for_proxy_routing() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            let ip: Ipv4Addr = blocked.parse().unwrap();
            assert!(!is_proxyable_ipv4(ip), "expected {blocked} to be rejected");
        }
        for allowed in ["1.1.1.1", "8.8.8.8", "100.128.0.1", "203.0.113.5"] {
            let ip: Ipv4Addr = allowed.parse().unwrap();
            assert!(is_proxyable_ipv4(ip), "expected {allowed} to be allowed");
        }
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn tcp_dns_accept_loop_backs_off_on_transient_errors_without_terminating() {
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_util::sync::CancellationToken;

        let cancel = CancellationToken::new();
        let cancel_on_accept = cancel.clone();
        let peer: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let mut responses: VecDeque<std::io::Result<(u32, SocketAddr)>> = VecDeque::from([
            #[cfg(unix)]
            Err(std::io::Error::from_raw_os_error(24)), // EMFILE
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "ECONNABORTED",
            )),
            Ok((42, peer)),
        ]);
        let attempts = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicUsize::new(0));
        let attempts_ref = attempts.clone();
        let accepted_ref = accepted.clone();

        let started = std::time::Instant::now();
        net_impl::run_tcp_accept_loop(
            cancel,
            Duration::from_millis(20),
            move || {
                attempts_ref.fetch_add(1, Ordering::Relaxed);
                let next = responses
                    .pop_front()
                    .unwrap_or_else(|| Err(std::io::Error::other("unexpected extra poll")));
                async move { next }
            },
            move |conn_id, _| {
                assert_eq!(conn_id, 42);
                accepted_ref.fetch_add(1, Ordering::Relaxed);
                cancel_on_accept.cancel();
            },
        )
        .await;

        assert_eq!(accepted.load(Ordering::Relaxed), 1);
        #[cfg(unix)]
        {
            assert_eq!(attempts.load(Ordering::Relaxed), 3);
            assert!(started.elapsed() >= Duration::from_millis(35));
        }
        #[cfg(not(unix))]
        {
            assert_eq!(attempts.load(Ordering::Relaxed), 2);
            assert!(started.elapsed() >= Duration::from_millis(15));
        }
    }
}
