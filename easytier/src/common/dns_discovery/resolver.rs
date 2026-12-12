use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::{Arc, LazyLock},
    time::Duration,
};

use anyhow::{Context as _, anyhow, bail, ensure};
use bytes::Bytes;
use easytier_core::config::dns::{DEFAULT_MAGIC_DNS_FAKE_IP, resolve_magic_dns_fake_ip};
use futures::{StreamExt as _, stream::FuturesUnordered};
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use http::{Method, Request, header};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpStream, UdpSocket},
    time::{Instant, timeout, timeout_at},
};
use url::{Host, Url};

use super::{Kind, NetworkState, Reject, Trust, Verified, now_unix, verify_record};
use crate::common::dns::concat_txt_chunks;

const QUERY_TIMEOUT: Duration = Duration::from_secs(6);
const SELECTION_WINDOW: Duration = Duration::from_secs(2);
const DNS_MESSAGE_LIMIT: usize = u16::MAX as usize;
const DNS_CONTENT_TYPE: &str = "application/dns-message";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolverSpec {
    Doh(Url),
    Udp(SocketAddr),
    Tcp(SocketAddr),
    System,
}

fn checked_addr(addr: SocketAddr) -> anyhow::Result<SocketAddr> {
    let ip = addr.ip().to_canonical();
    ensure!(
        !ip.is_loopback()
            && !ip.is_unspecified()
            && ip != IpAddr::V4(DEFAULT_MAGIC_DNS_FAKE_IP)
            && ip != IpAddr::V4(resolve_magic_dns_fake_ip(None))
            && ip != IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
        "discovery cannot query loopback or MagicDNS resolvers"
    );
    Ok(addr)
}

fn parse_addr(value: &str) -> anyhow::Result<SocketAddr> {
    let addr = match value.parse() {
        Ok(addr) => addr,
        Err(_) => SocketAddr::new(
            value
                .trim_matches(['[', ']'])
                .parse()
                .context("invalid resolver address")?,
            53,
        ),
    };
    checked_addr(addr)
}

fn doh_addr(url: &Url) -> anyhow::Result<SocketAddr> {
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "discovery DoH requires an HTTPS endpoint without credentials or fragment"
    );
    let ip = match url.host() {
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip),
        _ => bail!("discovery DoH endpoint must use an IP literal"),
    };
    checked_addr(SocketAddr::new(ip, url.port().unwrap_or(443)))
}

impl FromStr for ResolverSpec {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> anyhow::Result<Self> {
        let value = value.trim();
        if value.eq_ignore_ascii_case("system") {
            return Ok(Self::System);
        }
        if value.starts_with("https://") {
            let url = Url::parse(value)?;
            doh_addr(&url)?;
            return Ok(Self::Doh(url));
        }
        if let Some(addr) = value.strip_prefix("tcp://") {
            return Ok(Self::Tcp(parse_addr(addr)?));
        }
        Ok(Self::Udp(parse_addr(
            value.strip_prefix("udp://").unwrap_or(value),
        )?))
    }
}

pub fn default_resolvers() -> Vec<ResolverSpec> {
    [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "https://1.1.1.1/dns-query",
        "tcp://223.5.5.5",
        "tcp://1.1.1.1",
        "system",
    ]
    .into_iter()
    .filter_map(|spec| spec.parse().ok())
    .collect()
}

fn system_resolvers() -> anyhow::Result<Vec<ResolverSpec>> {
    let (config, _) = hickory_resolver::system_conf::read_system_conf()?;
    let addrs: std::collections::BTreeSet<_> = config
        .name_servers()
        .iter()
        .filter_map(|server| checked_addr(server.socket_addr).ok())
        .collect();
    ensure!(!addrs.is_empty(), "system DNS has no eligible nameservers");
    Ok(addrs.into_iter().map(ResolverSpec::Udp).collect())
}

fn build_query(qname: &str, doh: bool) -> anyhow::Result<Message> {
    let name = Name::from_ascii(format!("{}.", qname.trim_end_matches('.')))?;
    let mut message = Message::new();
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    message
        .set_id(if doh { 0 } else { rand::random() })
        .set_recursion_desired(true)
        .add_query(Query::query(name, RecordType::TXT))
        .set_edns(edns);
    Ok(message)
}

/// Returns None if the DNS response requests a TCP retry.
fn parse_response(query: &Message, bytes: &[u8]) -> anyhow::Result<Option<Vec<Vec<u8>>>> {
    let message = Message::from_vec(bytes).context("invalid DNS message")?;
    ensure!(
        message.id() == query.id()
            && message.message_type() == MessageType::Response
            && message.op_code() == OpCode::Query
            && message.queries() == query.queries(),
        "DNS response does not match query"
    );
    if message.truncated() {
        return Ok(None);
    }
    match message.response_code() {
        ResponseCode::NoError => {}
        ResponseCode::NXDomain => return Ok(Some(Vec::new())),
        code => bail!("DNS response error {code}"),
    }
    let name = query.queries()[0].name();
    let records = message
        .answers()
        .iter()
        .filter(|answer| answer.name() == name && answer.dns_class() == DNSClass::IN)
        .filter_map(|answer| {
            if let RData::TXT(txt) = answer.data() {
                Some(concat_txt_chunks(txt.txt_data()))
            } else {
                None
            }
        })
        .collect();
    Ok(Some(records))
}

async fn udp_exchange(server: SocketAddr, query: &[u8]) -> anyhow::Result<Vec<u8>> {
    let bind: SocketAddr = if server.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(checked_addr(server)?).await?;
    socket.send(query).await?;
    let mut response = vec![0; 1232];
    let len = socket.recv(&mut response).await?;
    response.truncate(len);
    Ok(response)
}

async fn tcp_exchange(server: SocketAddr, query: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(checked_addr(server)?).await?;
    stream.write_u16(u16::try_from(query.len())?).await?;
    stream.write_all(query).await?;
    let len = stream.read_u16().await?;
    let mut response = vec![0; usize::from(len)];
    stream.read_exact(&mut response).await?;
    Ok(response)
}

async fn doh_exchange(url: &Url, query: Vec<u8>) -> anyhow::Result<Vec<u8>> {
    static TLS: LazyLock<tokio_rustls::TlsConnector> = LazyLock::new(|| {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config))
    });

    let addr = doh_addr(url)?;
    let stream = TcpStream::connect(addr).await?;
    let stream = TLS
        .connect(
            rustls::pki_types::ServerName::IpAddress(addr.ip().into()),
            stream,
        )
        .await?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    let request = Request::builder()
        .method(Method::POST)
        .uri(&url[url::Position::BeforePath..url::Position::AfterQuery])
        .header(
            header::HOST,
            &url[url::Position::BeforeHost..url::Position::AfterPort],
        )
        .header(header::ACCEPT, DNS_CONTENT_TYPE)
        .header(header::CONTENT_TYPE, DNS_CONTENT_TYPE)
        .body(Full::new(Bytes::from(query)))?;
    let response = async move {
        let response = sender.send_request(request).await?;
        ensure!(
            response.status().is_success(),
            "DoH returned HTTP {}",
            response.status()
        );
        ensure!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|value| value == DNS_CONTENT_TYPE),
            "DoH response has an unexpected content type"
        );
        Ok(Limited::new(response.into_body(), DNS_MESSAGE_LIMIT)
            .collect()
            .await
            .map_err(|_| anyhow!("invalid or oversized DoH response body"))?
            .to_bytes()
            .to_vec())
    };
    tokio::pin!(response, connection);
    tokio::select! {
        biased;
        result = &mut response => result,
        result = &mut connection => {
            result?;
            response.await
        }
    }
}

impl ResolverSpec {
    async fn query_txt(&self, qname: &str) -> anyhow::Result<Vec<Vec<u8>>> {
        let query = build_query(qname, matches!(self, Self::Doh(_)))?;
        let bytes = query.to_vec()?;
        let response = match self {
            Self::Doh(url) => doh_exchange(url, bytes).await?,
            Self::Tcp(addr) => tcp_exchange(*addr, &bytes).await?,
            Self::Udp(addr) => {
                let response = udp_exchange(*addr, &bytes).await?;
                if let Some(records) = parse_response(&query, &response)? {
                    return Ok(records);
                }
                tcp_exchange(*addr, &bytes).await?
            }
            Self::System => unreachable!("system resolvers are expanded before querying"),
        };
        parse_response(&query, &response)?.context("truncated DNS response")
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum LookupError {
    #[error("no TXT record found")]
    NoRecord,
    #[error("all DNS resolvers failed")]
    Unavailable,
    #[error("{0}")]
    Rejected(Reject),
}

pub async fn lookup(
    trust: &Trust,
    kind: Kind,
    qnames: &[String],
    resolvers: &[ResolverSpec],
) -> anyhow::Result<Option<Verified>> {
    match lookup_candidates(trust, &NetworkState::default(), kind, qnames, resolvers).await {
        Ok(records) => Ok(records.into_iter().max_by_key(Verified::seq)),
        Err(LookupError::NoRecord) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) async fn lookup_candidates(
    trust: &Trust,
    state: &NetworkState,
    kind: Kind,
    qnames: &[String],
    resolvers: &[ResolverSpec],
) -> Result<Vec<Verified>, LookupError> {
    let mut upstreams = Vec::new();
    for resolver in resolvers {
        match resolver {
            ResolverSpec::System => match system_resolvers() {
                Ok(system) => upstreams.extend(system),
                Err(error) => tracing::debug!(%error, "system DNS discovery resolver unavailable"),
            },
            other => upstreams.push(other.clone()),
        }
    }
    let queries: FuturesUnordered<_> = qnames
        .iter()
        .flat_map(|name| {
            upstreams.iter().map(move |resolver| async move {
                (name, timeout(QUERY_TIMEOUT, resolver.query_txt(name)).await)
            })
        })
        .collect();

    select_candidates(queries, |name, txt| {
        verify_record(trust, state, name, kind, txt, now_unix(), false)
    })
    .await
}

async fn select_candidates<'a, F>(
    mut queries: FuturesUnordered<F>,
    mut verify: impl FnMut(&str, &[u8]) -> Result<Verified, Reject>,
) -> Result<Vec<Verified>, LookupError>
where
    F: Future<
        Output = (
            &'a String,
            Result<anyhow::Result<Vec<Vec<u8>>>, tokio::time::error::Elapsed>,
        ),
    >,
{
    let mut deadline = Instant::now() + QUERY_TIMEOUT;
    let mut answered = false;
    let mut rejection = None;
    let mut candidates = Vec::new();
    while let Ok(Some((name, reply))) = timeout_at(deadline, queries.next()).await {
        let records = match reply {
            Ok(Ok(records)) => records,
            Ok(Err(error)) => {
                tracing::debug!(%error, "DNS discovery lookup failed");
                continue;
            }
            Err(_) => continue,
        };
        answered = true;
        for txt in records {
            match verify(name, &txt) {
                Ok(record) => {
                    if candidates.is_empty() {
                        deadline = deadline.min(Instant::now() + SELECTION_WINDOW);
                    }
                    candidates.push(record);
                }
                Err(error) => {
                    if rejection.is_none() || error == Reject::Decrypt {
                        rejection = Some(error);
                    }
                }
            }
        }
    }
    if candidates.is_empty() {
        return Err(match rejection {
            Some(error) => LookupError::Rejected(error),
            None if answered => LookupError::NoRecord,
            None => LookupError::Unavailable,
        });
    }
    if let Some(error) = rejection {
        tracing::warn!(%error, "DNS discovery record rejected");
    }
    Ok(candidates)
}

#[cfg(test)]
mod tests;
