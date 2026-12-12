use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{LowerName, RData, Record, RecordType, rdata::A},
};

use crate::config::dns::{MagicDnsFusionConfig, parse_origin};

use super::MagicDnsRecordStore;

/// Default timeout for forwarding split-horizon DNS queries to an upstream resolver.
pub const DEFAULT_FORWARD_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum UDP DNS payload size accepted from an upstream resolver (EDNS0).
const MAX_UDP_DNS_RESPONSE_BYTES: usize = 4096;

/// Transport abstraction for sending a single UDP DNS query to an upstream resolver.
///
/// Kept behind a trait so `easytier-core` remains OS-free / WASM-compatible.
#[async_trait]
pub trait DnsUpstreamTransport: Send + Sync + 'static {
    async fn exchange(
        &self,
        upstream: SocketAddr,
        query: &[u8],
        timeout: Duration,
    ) -> anyhow::Result<Vec<u8>>;
}

/// Standard blocking-pool UDP transport for non-WASM targets.
#[cfg(not(target_family = "wasm"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct StdUdpDnsTransport;

#[cfg(not(target_family = "wasm"))]
#[async_trait]
impl DnsUpstreamTransport for StdUdpDnsTransport {
    async fn exchange(
        &self,
        upstream: SocketAddr,
        query: &[u8],
        timeout: Duration,
    ) -> anyhow::Result<Vec<u8>> {
        let query_bytes = query.to_vec();
        let expected_id = Message::from_vec(&query_bytes).ok().map(|m| m.id());
        let bind_addr: SocketAddr = match upstream {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => SocketAddr::from(([127, 0, 0, 1], 0)),
            SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::V6(v6) if v6.ip().is_loopback() => {
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0))
            }
            SocketAddr::V6(_) => SocketAddr::from(([0; 16], 0)),
        };

        let task = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
            let socket = std::net::UdpSocket::bind(bind_addr)?;
            socket.set_read_timeout(Some(timeout))?;
            socket.set_write_timeout(Some(timeout))?;
            socket.send_to(&query_bytes, upstream)?;

            let deadline = std::time::Instant::now() + timeout;
            let mut buf = vec![0u8; MAX_UDP_DNS_RESPONSE_BYTES];
            loop {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    anyhow::bail!("DNS upstream {upstream} timed out");
                }
                socket.set_read_timeout(Some(remaining))?;
                let (len, peer) = socket.recv_from(&mut buf)?;
                if peer != upstream {
                    continue;
                }
                let response = &buf[..len];
                if let Some(txid) = expected_id {
                    let resp_msg = Message::from_vec(response);
                    if resp_msg.ok().map(|m| m.id()) != Some(txid) {
                        continue;
                    }
                }
                return Ok(response.to_vec());
            }
        });

        match tokio::time::timeout(timeout, task).await {
            Ok(Ok(result)) => result,
            Ok(Err(join_err)) => anyhow::bail!("DNS forward task failed: {join_err}"),
            Err(_) => anyhow::bail!("DNS upstream {upstream} timed out after {timeout:?}"),
        }
    }
}

/// One normalized split-horizon forwarding rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneForwardRule {
    pub origin: LowerName,
    pub upstream: SocketAddr,
}

/// Result of inspecting a query against configured split-horizon rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitHorizonMatch {
    /// Forward the query to this upstream resolver.
    Forward { upstream: SocketAddr },
    /// Forwarding was blocked to prevent a DNS loop; return the synthesized SERVFAIL.
    LoopBlocked { servfail: Vec<u8> },
}

/// Split-horizon DNS zone forwarder with suffix matching, timeout, and loop protection.
#[derive(Clone)]
pub struct SplitHorizonForwarder {
    fake_ip: Ipv4Addr,
    rules: Vec<ZoneForwardRule>,
    timeout: Duration,
    transport: Arc<dyn DnsUpstreamTransport>,
}

impl SplitHorizonForwarder {
    #[cfg(not(target_family = "wasm"))]
    pub fn new(fake_ip: Ipv4Addr, zone_forwards: Vec<(LowerName, SocketAddr)>) -> Self {
        Self::with_transport(
            fake_ip,
            zone_forwards,
            DEFAULT_FORWARD_TIMEOUT,
            Arc::new(StdUdpDnsTransport),
        )
    }

    #[cfg(not(target_family = "wasm"))]
    pub fn from_fusion_config(config: &MagicDnsFusionConfig) -> anyhow::Result<Self> {
        let fake_ip = config.effective_fake_ip()?;
        let zone_forwards = config.effective_zone_forwards()?;
        Ok(Self::new(fake_ip, zone_forwards))
    }

    pub fn with_transport(
        fake_ip: Ipv4Addr,
        zone_forwards: Vec<(LowerName, SocketAddr)>,
        timeout: Duration,
        transport: Arc<dyn DnsUpstreamTransport>,
    ) -> Self {
        let mut rules: Vec<ZoneForwardRule> = zone_forwards
            .into_iter()
            .map(|(origin, upstream)| ZoneForwardRule { origin, upstream })
            .collect();
        rules.sort_by(|left, right| {
            right
                .origin
                .num_labels()
                .cmp(&left.origin.num_labels())
                .then_with(|| left.origin.cmp(&right.origin))
        });
        Self {
            fake_ip,
            rules,
            timeout,
            transport,
        }
    }

    pub fn fake_ip(&self) -> Ipv4Addr {
        self.fake_ip
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn rules(&self) -> &[ZoneForwardRule] {
        &self.rules
    }

    /// Finds the most specific configured forwarding upstream whose zone suffix
    /// covers `qname`.
    pub fn match_zone(&self, qname: &LowerName) -> Option<SocketAddr> {
        self.rules
            .iter()
            .find(|rule| rule.origin.zone_of(qname))
            .map(|rule| rule.upstream)
    }

    /// Detects forwarding loops (forwarding back to our own MagicDNS fake IP:53,
    /// receiving a query from our own fake IP, reflecting to the exact source
    /// socket, or targeting an unspecified IP).
    pub fn is_loop(&self, source: SocketAddr, upstream: SocketAddr) -> bool {
        if upstream.ip().is_unspecified() {
            return true;
        }
        if upstream.ip() == IpAddr::V4(self.fake_ip) && upstream.port() == 53 {
            return true;
        }
        if source.ip() == IpAddr::V4(self.fake_ip) {
            return true;
        }
        source == upstream
    }

    /// Inspects a raw DNS query packet and determines whether it should be
    /// forwarded via split-horizon rules. Returns `None` if no rule matches.
    pub fn classify(&self, source: SocketAddr, query_payload: &[u8]) -> Option<SplitHorizonMatch> {
        if self.rules.is_empty() {
            return None;
        }
        let message = Message::from_vec(query_payload).ok()?;
        let question = message.queries().first()?;
        let qname = LowerName::from(question.name());
        let upstream = self.match_zone(&qname)?;
        if self.is_loop(source, upstream) {
            tracing::warn!(
                %source,
                %upstream,
                %qname,
                "blocked split-horizon DNS forwarding loop"
            );
            return Some(SplitHorizonMatch::LoopBlocked {
                servfail: build_error_response(&message, ResponseCode::ServFail),
            });
        }
        Some(SplitHorizonMatch::Forward { upstream })
    }

    /// Attempts to handle a raw DNS query via split-horizon forwarding.
    ///
    /// Returns:
    /// - `None` if no split-horizon zone matches (caller should resolve locally).
    /// - `Some(response_bytes)` if a zone matched (either the upstream answer or
    ///   a synthesized SERVFAIL on loop/timeout/upstream error).
    pub async fn forward_if_matched(
        &self,
        source: SocketAddr,
        query_payload: &[u8],
    ) -> Option<Vec<u8>> {
        match self.classify(source, query_payload)? {
            SplitHorizonMatch::LoopBlocked { servfail } => Some(servfail),
            SplitHorizonMatch::Forward { upstream } => {
                match self
                    .transport
                    .exchange(upstream, query_payload, self.timeout)
                    .await
                {
                    Ok(response) => Some(response),
                    Err(err) => {
                        tracing::warn!(%upstream, ?err, "split-horizon DNS forward failed");
                        Some(servfail_for_raw_query(query_payload))
                    }
                }
            }
        }
    }
}

/// Builds a DNS error response (e.g., SERVFAIL / NXDOMAIN) preserving the
/// original query ID and question section.
pub fn build_error_response(query: &Message, code: ResponseCode) -> Vec<u8> {
    let mut response = Message::new();
    response
        .set_id(query.id())
        .set_message_type(MessageType::Response)
        .set_op_code(query.op_code())
        .set_recursion_desired(query.recursion_desired())
        .set_recursion_available(true)
        .set_response_code(code);
    for q in query.queries() {
        response.add_query(q.clone());
    }
    response.to_vec().unwrap_or_default()
}

pub fn servfail_for_raw_query(query_payload: &[u8]) -> Vec<u8> {
    match Message::from_vec(query_payload) {
        Ok(msg) => build_error_response(&msg, ResponseCode::ServFail),
        Err(_) => Vec::new(),
    }
}

/// Lightweight combined resolver that answers local EasyTier zones from a
/// [`MagicDnsRecordStore`] and forwards matching external zones via
/// [`SplitHorizonForwarder`].
pub struct SplitHorizonLocalResolver {
    store: Arc<MagicDnsRecordStore>,
    forwarder: SplitHorizonForwarder,
}

impl SplitHorizonLocalResolver {
    pub fn new(store: Arc<MagicDnsRecordStore>, forwarder: SplitHorizonForwarder) -> Self {
        Self { store, forwarder }
    }

    pub fn forwarder(&self) -> &SplitHorizonForwarder {
        &self.forwarder
    }

    /// Resolves a raw DNS query packet:
    /// 1. If the query name matches a configured split-horizon forward zone,
    ///    forwards it to the upstream resolver.
    /// 2. Otherwise resolves against the local [`MagicDnsRecordStore`] (route A
    ///    records and configured static zones).
    pub async fn resolve_query(&self, source: SocketAddr, query_payload: &[u8]) -> Option<Vec<u8>> {
        if let Some(forwarded) = self
            .forwarder
            .forward_if_matched(source, query_payload)
            .await
        {
            return Some(forwarded);
        }
        let query = Message::from_vec(query_payload).ok()?;
        let question = query.queries().first()?;
        let qname = LowerName::from(question.name());
        let qtype = question.query_type();

        let snapshot = self.store.snapshot();
        let mut answers = Vec::new();
        let mut matched_local_zone = false;

        // Check dynamic route records (e.g. `<hostname>.<zone>` -> A record).
        for (zone_origin, routes) in &snapshot.zones {
            if zone_origin.zone_of(&qname) {
                matched_local_zone = true;
                for route in routes {
                    let Some(ip) = route.ipv4_addr else {
                        continue;
                    };
                    let Ok(fqdn) = parse_origin(&format!("{}.{}", route.hostname, zone_origin))
                    else {
                        continue;
                    };
                    if fqdn == qname && matches!(qtype, RecordType::A | RecordType::ANY) {
                        answers.push(Record::from_rdata(
                            question.name().clone(),
                            60,
                            RData::A(A(ip)),
                        ));
                    }
                }
            }
        }

        // Check static configured zones.
        for client in snapshot.clients.values() {
            for (origin, zones) in &client.configured {
                if origin.zone_of(&qname) {
                    matched_local_zone = true;
                    for zone in zones {
                        for (rr_key, rr_set) in &zone.records {
                            if rr_key.name == qname
                                && (rr_key.record_type == qtype || qtype == RecordType::ANY)
                            {
                                answers.extend(rr_set.records_without_rrsigs().cloned());
                            }
                        }
                    }
                }
            }
        }

        let mut response = Message::new();
        response
            .set_id(query.id())
            .set_message_type(MessageType::Response)
            .set_op_code(query.op_code())
            .set_authoritative(matched_local_zone)
            .set_recursion_desired(query.recursion_desired())
            .set_recursion_available(true);
        for q in query.queries() {
            response.add_query(q.clone());
        }
        if answers.is_empty() {
            response.set_response_code(ResponseCode::NXDomain);
        } else {
            response.set_response_code(ResponseCode::NoError);
            for record in answers {
                response.add_answer(record);
            }
        }
        response.to_vec().ok()
    }
}

#[cfg(feature = "proxy-packet")]
pub struct SplitHorizonMagicDnsResolver<L> {
    local: L,
    forwarder: SplitHorizonForwarder,
}

#[cfg(feature = "proxy-packet")]
impl<L> SplitHorizonMagicDnsResolver<L> {
    pub fn new(local: L, forwarder: SplitHorizonForwarder) -> Self {
        Self { local, forwarder }
    }
}

#[cfg(feature = "proxy-packet")]
#[async_trait]
impl<L> super::MagicDnsQueryResolver for SplitHorizonMagicDnsResolver<L>
where
    L: super::MagicDnsQueryResolver,
{
    async fn resolve(&self, query: super::MagicDnsQuery) -> super::MagicDnsQueryResult {
        match self.forwarder.classify(query.source, &query.payload) {
            Some(SplitHorizonMatch::LoopBlocked { servfail }) => {
                super::MagicDnsQueryResult::Response(Some(servfail))
            }
            Some(SplitHorizonMatch::Forward { upstream }) => {
                let transport = self.forwarder.transport.clone();
                let timeout = self.forwarder.timeout;
                let payload = query.payload.clone();
                let overload_response = servfail_for_raw_query(&query.payload);
                super::MagicDnsQueryResult::Forward {
                    response: Box::pin(async move {
                        match transport.exchange(upstream, &payload, timeout).await {
                            Ok(bytes) => Some(bytes),
                            Err(err) => {
                                tracing::warn!(
                                    %upstream,
                                    ?err,
                                    "split-horizon MagicDNS forward failed"
                                );
                                Some(servfail_for_raw_query(&payload))
                            }
                        }
                    }),
                    overload_response,
                }
            }
            None => self.local.resolve(query).await,
        }
    }

    fn overload_response(&self, query: &super::MagicDnsQuery) -> Option<Vec<u8>> {
        self.local
            .overload_response(query)
            .or_else(|| Some(servfail_for_raw_query(&query.payload)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::dns::{
            DEFAULT_MAGIC_DNS_FAKE_IP, MAGIC_DNS_FAKE_IP_ENV, MagicDnsFusionConfig,
            parse_magic_dns_fake_ip, parse_zone_forwards, resolve_zone_forwards,
        },
        gateway::magic_dns::MagicDnsRoute,
    };
    use hickory_proto::{
        op::Query,
        rr::{Name, RData, Record, RecordType, rdata::A},
    };
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn make_a_query(name: &str, id: u16) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(id)
            .set_message_type(MessageType::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        msg.to_vec().unwrap()
    }

    #[test]
    fn custom_et_magic_dns_ip_override_works() {
        let _guard = ENV_LOCK.lock().unwrap();
        let previous = std::env::var(MAGIC_DNS_FAKE_IP_ENV).ok();

        // Default when unset
        unsafe { std::env::remove_var(MAGIC_DNS_FAKE_IP_ENV) };
        let cfg = MagicDnsFusionConfig::default();
        assert_eq!(cfg.effective_fake_ip().unwrap(), DEFAULT_MAGIC_DNS_FAKE_IP);

        // Env override via ET_MAGIC_DNS_IP
        unsafe { std::env::set_var(MAGIC_DNS_FAKE_IP_ENV, "10.254.0.53") };
        assert_eq!(
            cfg.effective_fake_ip().unwrap(),
            Ipv4Addr::new(10, 254, 0, 53)
        );

        // Explicit config takes precedence over ET_MAGIC_DNS_IP
        let explicit = MagicDnsFusionConfig {
            fake_ip: Some(Ipv4Addr::new(198, 18, 0, 53)),
            zone_forwards: Vec::new(),
        };
        assert_eq!(
            explicit.effective_fake_ip().unwrap(),
            Ipv4Addr::new(198, 18, 0, 53)
        );

        // Invalid / non-unicast values are rejected cleanly
        assert!(parse_magic_dns_fake_ip(None, Some("not-an-ip")).is_err());
        assert!(parse_magic_dns_fake_ip(Some(Ipv4Addr::UNSPECIFIED), None).is_err());
        assert!(parse_magic_dns_fake_ip(None, Some("224.0.0.1")).is_err());

        // Restore env
        match previous {
            Some(val) => unsafe { std::env::set_var(MAGIC_DNS_FAKE_IP_ENV, val) },
            None => unsafe { std::env::remove_var(MAGIC_DNS_FAKE_IP_ENV) },
        }
    }

    #[test]
    fn zone_forward_parsing_and_specificity_ordering() {
        let parsed =
            parse_zone_forwards("ts.net=100.100.100.100:53, sub.ts.net=10.0.0.53:5353").unwrap();
        assert_eq!(parsed.len(), 2);

        let merged = resolve_zone_forwards(
            &[("ts.net".to_owned(), "100.100.100.100:53".parse().unwrap())],
            Some("ts.net=1.1.1.1:53;corp.ts.net=10.10.0.53:53"),
        )
        .unwrap();
        // Most specific zone (`corp.ts.net.`) comes first, and explicit config overrides env for `ts.net.`.
        assert_eq!(merged[0].0.to_string(), "corp.ts.net.");
        assert_eq!(merged[0].1, "10.10.0.53:53".parse::<SocketAddr>().unwrap());
        assert_eq!(merged[1].0.to_string(), "ts.net.");
        assert_eq!(
            merged[1].1,
            "100.100.100.100:53".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn loop_protection_blocks_self_forwarding() {
        let fake_ip = Ipv4Addr::new(100, 100, 100, 101);
        let forwarder = SplitHorizonForwarder::new(
            fake_ip,
            vec![(
                parse_origin("ts.net").unwrap(),
                SocketAddr::new(IpAddr::V4(fake_ip), 53),
            )],
        );
        let query = make_a_query("foo.ts.net.", 0x1234);
        let decision = forwarder
            .classify("10.0.0.2:53000".parse().unwrap(), &query)
            .unwrap();
        match decision {
            SplitHorizonMatch::LoopBlocked { servfail } => {
                let resp = Message::from_vec(&servfail).unwrap();
                assert_eq!(resp.id(), 0x1234);
                assert_eq!(resp.response_code(), ResponseCode::ServFail);
            }
            SplitHorizonMatch::Forward { .. } => panic!("expected loop to be blocked"),
        }
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn split_horizon_forwards_ts_net_and_resolves_et_net_locally() {
        // Spawn a mock local UDP DNS responder answering `foo.ts.net.` -> 100.64.1.42.
        let mock_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_udp.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let (len, peer) = mock_udp.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..len]).unwrap();
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(req.recursion_desired())
                .set_recursion_available(true)
                .set_response_code(ResponseCode::NoError);
            for q in req.queries() {
                resp.add_query(q.clone());
                if q.name().to_ascii().eq_ignore_ascii_case("foo.ts.net.") {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        120,
                        RData::A(A(Ipv4Addr::new(100, 64, 1, 42))),
                    ));
                }
            }
            let wire = resp.to_vec().unwrap();
            mock_udp.send_to(&wire, peer).await.unwrap();
        });

        // Populate local EasyTier MagicDNS record store with `node-a.et.net.` -> 10.126.126.2.
        let store = Arc::new(MagicDnsRecordStore::default());
        let snapshot = store
            .replacement(
                uuid::Uuid::new_v4().to_string(),
                Some("local-instance".to_owned()),
                parse_origin("et.net").unwrap(),
                vec![MagicDnsRoute {
                    hostname: "node-a".to_owned(),
                    ipv4_addr: Some(Ipv4Addr::new(10, 126, 126, 2)),
                }],
                crate::config::toml::DnsConfig::default(),
            )
            .unwrap();
        store.commit(snapshot);

        let forwarder = SplitHorizonForwarder::new(
            Ipv4Addr::new(10, 254, 0, 53),
            vec![(parse_origin("ts.net").unwrap(), mock_addr)],
        );
        let resolver = SplitHorizonLocalResolver::new(store, forwarder);
        let client_src: SocketAddr = "10.126.126.2:53000".parse().unwrap();

        // 1) External Tailnet query `foo.ts.net.` is forwarded to mock UDP responder.
        let ts_query = make_a_query("foo.ts.net.", 0xBEEF);
        let ts_resp_bytes = resolver
            .resolve_query(client_src, &ts_query)
            .await
            .expect("expected forwarded DNS response");
        let ts_resp = Message::from_vec(&ts_resp_bytes).unwrap();
        assert_eq!(ts_resp.id(), 0xBEEF);
        assert_eq!(ts_resp.response_code(), ResponseCode::NoError);
        assert_eq!(ts_resp.answers().len(), 1);
        assert_eq!(
            ts_resp.answers()[0].data(),
            &RData::A(A(Ipv4Addr::new(100, 64, 1, 42)))
        );

        // 2) Local EasyTier query `node-a.et.net.` resolves natively without forwarding.
        let et_query = make_a_query("node-a.et.net.", 0xCAFE);
        let et_resp_bytes = resolver
            .resolve_query(client_src, &et_query)
            .await
            .expect("expected local DNS response");
        let et_resp = Message::from_vec(&et_resp_bytes).unwrap();
        assert_eq!(et_resp.id(), 0xCAFE);
        assert_eq!(et_resp.response_code(), ResponseCode::NoError);
        assert!(et_resp.authoritative());
        assert_eq!(et_resp.answers().len(), 1);
        assert_eq!(
            et_resp.answers()[0].data(),
            &RData::A(A(Ipv4Addr::new(10, 126, 126, 2)))
        );

        server_task.await.unwrap();
    }
}
