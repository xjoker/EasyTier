use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt as _};
use easytier_core::{
    config::toml::{
        ConfigLoader as _, ProxyHopConfig as CoreProxyHopConfig,
        ProxyHopProtocolConfig as CoreProxyHopProtocolConfig,
        ProxyPoolStrategy as CoreProxyPoolStrategy,
        ProxyProfileConfig as CoreProxyProfileConfig,
        ProxyTransportConfig as CoreProxyTransportConfig, ZoneProxyConfig as CoreZoneProxyConfig,
    },
    connectivity::protocol::protocol_default_port,
    peers::path::zone::normalize_zone,
    socket::{SocketContext, tcp::TcpBindOptions},
    tunnel::{
        Tunnel,
        framed::{FramedReader, FramedWriter},
        wrapper::TunnelWrapper,
    },
};
use easytier_proxy::{
    BaseDialer, BoxStream, ObfsMode, ProxyChain, ProxyConnector, ProxyError, ProxyHopConfig,
    ProxyHopProtocolConfig, ProxyProfileConfig, ProxyResult, ProxyTarget, StreamTransport,
    TlsClientTransport, TransportConfig, parse_ss_uri,
    protocol::{
        ss_aead::SsAeadCipher,
        ss2022::{Ss2022Cipher, Ss2022Connector},
    },
};
use percent_encoding::percent_decode_str;
use rand::Rng as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;
use uuid::Uuid;

use crate::{
    common::global_ctx::ArcGlobalCtx, proto::common::TunnelInfo, socket::tcp::create_tcp_socket,
};

const PROXY_STREAM_MAX_PACKET_SIZE: usize = 4096;
/// 32 KiB read buffer for high-BDP cross-border proxy streams, amortizing AEAD
/// decryption and syscall overhead across multiple MTU-sized EasyTier packets.
const PROXY_STREAM_READ_BUF_SIZE: usize = 32 * 1024;
const DEFAULT_PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const ZONE_PROXY_PER_PROFILE_TIMEOUT: Duration = Duration::from_secs(4);
const ZONE_PROXY_POOL_TIMEOUT: Duration = Duration::from_secs(12);
const ZONE_PROXY_STAGGER_DELAY: Duration = Duration::from_millis(350);
const ZONE_PROXY_MAX_CONCURRENT_RACERS: usize = 3;
const ZONE_PROXY_MAX_TARGET_PARALLEL: usize = 8;
const DEFAULT_ZONE_PROXY_PROFILE_COOLDOWN: Duration = Duration::from_secs(30);
const ZONE_PROXY_RTT_EWMA_ALPHA: f64 = 0.3;
/// Consecutive failed probe rounds double the delay at most this many times (8x).
const ZONE_PROXY_PROBE_MAX_BACKOFF_DOUBLINGS: u32 = 3;
/// Fast re-probe interval when a profile is degraded or cooling down.
const ZONE_PROXY_DEGRADED_PROBE_INTERVAL: Duration = Duration::from_secs(15);
const ZONE_PROXY_MAX_AUTO_POOL: usize = 3;
const ZONE_PROXY_MAX_DEFAULT_ACTIVE: usize = 4;
const ZONE_PROXY_MAX_URL_TEST_CONNS: usize = 4;

/// [`BaseDialer`] backed by EasyTier's native TCP socket creation path so that
/// first-hop proxy connections inherit `SocketContext` (`socket_mark`, `netns`),
/// optional `bind_device`, and `protect_native_socket` (preventing TUN routing loops).
#[derive(Clone, Debug)]
pub(crate) struct EasyTierBaseDialer {
    socket_context: SocketContext,
    bind_device: Option<String>,
    need_protect: bool,
    connect_timeout: Duration,
}

impl EasyTierBaseDialer {
    pub(crate) fn new(socket_context: SocketContext, bind_device: Option<String>) -> Self {
        Self {
            socket_context,
            bind_device,
            need_protect: true,
            connect_timeout: DEFAULT_PROXY_CONNECT_TIMEOUT,
        }
    }

    async fn connect_addr(&self, addr: SocketAddr) -> ProxyResult<tokio::net::TcpStream> {
        let mut bind_options = TcpBindOptions::default()
            .with_context(self.socket_context.clone())
            .with_need_protect(self.need_protect);
        if let Some(dev) = &self.bind_device {
            bind_options = bind_options.with_bind_device(Some(dev.clone()));
        }

        let socket = create_tcp_socket(addr, &bind_options).await.map_err(|e| {
            ProxyError::Protocol(format!("failed to create protected TCP socket: {e}"))
        })?;

        let stream = tokio::time::timeout(self.connect_timeout, socket.connect(addr))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy TCP connect timed out")
            })??;
        let _ = stream.set_nodelay(true);
        crate::socket::tuning::apply_high_bdp_tcp_opts(&stream);
        Ok(stream)
    }
}

#[async_trait]
impl BaseDialer for EasyTierBaseDialer {
    async fn dial(&self, target: &ProxyTarget) -> ProxyResult<BoxStream> {
        match target {
            ProxyTarget::SocketAddr(addr) => {
                let stream = self.connect_addr(*addr).await?;
                Ok(Box::new(stream))
            }
            ProxyTarget::Domain(host, port) => {
                let mut last_err = None;
                let addrs = tokio::net::lookup_host((host.as_str(), *port)).await?;
                for addr in addrs {
                    match self.connect_addr(addr).await {
                        Ok(stream) => return Ok(Box::new(stream)),
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap_or_else(|| {
                    ProxyError::InvalidTarget(format!(
                        "DNS resolved no addresses for {host}:{port}"
                    ))
                }))
            }
        }
    }
}

/// Wraps a decrypted / proxied [`BoxStream`] in EasyTier's standard 4-byte
/// `TCPTunnelHeader` framing (`FramedReader` + `FramedWriter`) and returns `Box<dyn Tunnel>`.
pub(crate) fn wrap_box_stream_as_tunnel(
    stream: BoxStream,
    tunnel_type: String,
    local_url: Option<Url>,
    remote_url: Url,
) -> Box<dyn Tunnel> {
    let sanitized_local = local_url.map(|u| sanitize_url_for_info(&u));
    let sanitized_remote = sanitize_url_for_info(&remote_url);
    let info = TunnelInfo {
        tunnel_type,
        local_addr: sanitized_local.map(Into::into),
        remote_addr: Some(sanitized_remote.clone().into()),
        resolved_remote_addr: Some(sanitized_remote.into()),
    };
    let (read_half, write_half) = tokio::io::split(stream);
    let buffered_reader = tokio::io::BufReader::with_capacity(PROXY_STREAM_READ_BUF_SIZE, read_half);
    let reader = FramedReader::new(buffered_reader, PROXY_STREAM_MAX_PACKET_SIZE);
    let writer = FramedWriter::new(write_half);
    Box::new(TunnelWrapper::new(reader, writer, Some(info)))
}

/// Strips proxy credentials and REALITY parameters from a URL before storing
/// it in `TunnelInfo` or emitting it in diagnostics.
pub(crate) fn sanitize_url_for_info(url: &Url) -> Url {
    let mut sanitized = url.clone();
    if !sanitized.username().is_empty() {
        let _ = sanitized.set_username("redacted");
    }
    if sanitized.password().is_some() {
        let _ = sanitized.set_password(None);
    }
    let reality_param = |key: &str| {
        matches!(
            key,
            "pbk" | "sid" | "reality_public_key" | "reality_short_id"
        )
    };
    if url.scheme() == "vless" && url.query_pairs().any(|(key, _)| reality_param(&key)) {
        let public_pairs = url.query_pairs().filter(|(key, _)| !reality_param(key));
        sanitized.set_query(None);
        if public_pairs.clone().next().is_some() {
            sanitized.query_pairs_mut().extend_pairs(public_pairs);
        }
    }
    sanitized
}

pub(crate) fn parse_ss2022_cipher(cipher: &str) -> anyhow::Result<Ss2022Cipher> {
    match cipher {
        "2022-blake3-aes-128-gcm" => Ok(Ss2022Cipher::Aes128Gcm),
        "2022-blake3-aes-256-gcm" => Ok(Ss2022Cipher::Aes256Gcm),
        "2022-blake3-chacha20-poly1305" => Ok(Ss2022Cipher::ChaCha20Poly1305),
        other => bail!("unsupported Shadowsocks-2022 cipher: {other}"),
    }
}

pub(crate) fn parse_ss_aead_cipher(cipher: &str) -> anyhow::Result<SsAeadCipher> {
    match cipher {
        "aes-256-gcm" => Ok(SsAeadCipher::Aes256Gcm),
        "aes-128-gcm" => Ok(SsAeadCipher::Aes128Gcm),
        "chacha20-ietf-poly1305" => Ok(SsAeadCipher::ChaCha20Poly1305),
        other => bail!("unsupported Shadowsocks AEAD cipher: {other}"),
    }
}

pub(crate) fn parse_ss2022_url_credentials(url: &Url) -> anyhow::Result<(Ss2022Cipher, String)> {
    let method = percent_decode_str(url.username())
        .decode_utf8()
        .context("invalid UTF-8 in ss2022 cipher method")?;
    let cipher = parse_ss2022_cipher(&method)?;
    let raw_psk = url
        .password()
        .ok_or_else(|| anyhow::anyhow!("ss2022 URL missing base64 PSK in password field"))?;
    let psk = percent_decode_str(raw_psk)
        .decode_utf8()
        .context("invalid UTF-8 in ss2022 PSK")?
        .into_owned();
    Ok((cipher, psk))
}

pub(crate) fn parse_vless_url_uuid(url: &Url) -> anyhow::Result<Uuid> {
    let raw_uuid = percent_decode_str(url.username())
        .decode_utf8()
        .context("invalid UTF-8 in vless UUID")?;
    Uuid::parse_str(raw_uuid.trim()).context("invalid UUID in vless URL")
}

fn query_param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn query_bool(url: &Url, key: &str) -> bool {
    query_param(url, key)
        .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false)
}

fn vless_url_hop(url: &Url) -> anyhow::Result<ProxyHopConfig> {
    let security = query_param(url, "security");
    let public_key = query_param(url, "pbk").or_else(|| query_param(url, "reality_public_key"));
    match security.as_deref() {
        Some("reality") if public_key.is_none() => bail!("VLESS REALITY URL requires pbk"),
        None | Some("" | "none" | "tls" | "reality") => (),
        Some(_) => bail!("unsupported VLESS URL security"),
    }
    let network = query_param(url, "type");
    if public_key.is_some() && !matches!(network.as_deref(), None | Some("" | "tcp" | "raw")) {
        bail!("VLESS REALITY URL requires raw TCP");
    }
    let fingerprint = public_key
        .as_ref()
        .and_then(|_| query_param(url, "fp").or_else(|| query_param(url, "fingerprint")));
    let ws_path = query_param(url, "ws_path");
    Ok(ProxyHopConfig {
        server: url_to_proxy_target(url, 443)?.to_string(),
        protocol: ProxyHopProtocolConfig::Vless {
            uuid: parse_vless_url_uuid(url)?,
            flow: query_param(url, "flow"),
        },
        transport: TransportConfig {
            tls: query_bool(url, "tls") || security.as_deref() == Some("tls"),
            sni: query_param(url, "sni"),
            insecure_skip_verify: query_bool(url, "insecure"),
            ws: query_bool(url, "ws") || ws_path.is_some(),
            ws_path,
            ws_host: query_param(url, "ws_host"),
            reality_public_key: public_key,
            reality_short_id: query_param(url, "sid")
                .or_else(|| query_param(url, "reality_short_id")),
            fingerprint,
            ..Default::default()
        },
        uot: None,
    })
}

/// Converts a URL's host and port into a [`ProxyTarget`] WITHOUT performing local DNS resolution.
/// IP literals become `ProxyTarget::SocketAddr`; domain names stay `ProxyTarget::Domain`.
pub(crate) fn url_to_proxy_target(url: &Url, default_port: u16) -> anyhow::Result<ProxyTarget> {
    let host_str = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("URL missing host: {}", sanitize_url_for_info(url)))?;
    let port = url.port().unwrap_or(default_port);

    // `url::Url::host_str()` returns bracketed IPv6 literals like `[::1]`.
    let trimmed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ProxyTarget::SocketAddr(SocketAddr::new(ip, port)));
    }
    ProxyTarget::domain(trimmed, port).map_err(anyhow::Error::from)
}

fn convert_transport_config(
    cfg: &CoreProxyTransportConfig,
    hop_obfs_mode: Option<&str>,
    hop_obfs_host: Option<&str>,
) -> anyhow::Result<TransportConfig> {
    let raw_obfs_mode = cfg
        .obfs_mode
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| hop_obfs_mode.filter(|s| !s.trim().is_empty()));
    let obfs_mode = raw_obfs_mode.map(ObfsMode::parse).transpose()?;
    let obfs_host = cfg
        .obfs_host
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| hop_obfs_host.filter(|s| !s.trim().is_empty()))
        .map(str::to_owned);
    Ok(TransportConfig {
        tls: cfg.tls,
        sni: cfg.sni.clone(),
        alpn: cfg.alpn.clone(),
        insecure_skip_verify: cfg.insecure_skip_verify,
        ws: cfg.ws,
        ws_path: cfg.ws_path.clone(),
        ws_host: cfg.ws_host.clone(),
        reality_public_key: cfg.reality_public_key.clone(),
        reality_short_id: cfg.reality_short_id.clone(),
        fingerprint: cfg.fingerprint.clone(),
        obfs_mode,
        obfs_host,
    })
}

fn convert_hop_config(hop: &CoreProxyHopConfig) -> anyhow::Result<ProxyHopConfig> {
    let protocol = match &hop.protocol {
        CoreProxyHopProtocolConfig::Socks5 { username, password } => {
            ProxyHopProtocolConfig::Socks5 {
                username: username.clone(),
                password: password.clone(),
            }
        }
        CoreProxyHopProtocolConfig::HttpConnect { username, password } => {
            ProxyHopProtocolConfig::HttpConnect {
                username: username.clone(),
                password: password.clone(),
            }
        }
        CoreProxyHopProtocolConfig::Ss2022 { cipher, psk } => ProxyHopProtocolConfig::Ss2022 {
            cipher: parse_ss2022_cipher(cipher)?,
            psk: psk.clone(),
        },
        CoreProxyHopProtocolConfig::Ss { cipher, password } => ProxyHopProtocolConfig::Ss {
            cipher: parse_ss_aead_cipher(cipher)?,
            password: password.clone(),
        },
        CoreProxyHopProtocolConfig::Vless { uuid, flow } => ProxyHopProtocolConfig::Vless {
            uuid: Uuid::parse_str(uuid.trim())
                .context("invalid UUID in proxy_profile vless hop")?,
            flow: flow.clone(),
        },
    };
    Ok(ProxyHopConfig {
        server: hop.server.clone(),
        protocol,
        transport: convert_transport_config(
            &hop.transport,
            hop.obfs_mode.as_deref(),
            hop.obfs_host.as_deref(),
        )?,
        uot: hop.uot,
    })
}

pub(crate) fn convert_profile_config(
    profile: &CoreProxyProfileConfig,
) -> anyhow::Result<ProxyProfileConfig> {
    let hops = profile
        .hops
        .iter()
        .map(convert_hop_config)
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(ProxyProfileConfig {
        name: profile.name.clone(),
        hops,
    })
}

fn inline_uri_profile_name(normalized_zone: &str, idx: usize) -> String {
    format!("zone:{normalized_zone}#{idx}")
}

fn entry_has_targets(entry: &CoreZoneProxyConfig) -> bool {
    entry.profiles.iter().any(|p| !p.trim().is_empty())
        || entry.uris.iter().any(|u| !u.trim().is_empty())
}

/// Resolves the ordered list of `[[proxy_profile]]` names and generated inline
/// `zone:<target_zone>#<idx>` URI names configured for `target_zone`.
///
/// Lookup precedence:
/// 1. Exact case-insensitive match on `target_zone`
/// 2. Wildcard `"*"`
/// 3. Fallback `"default"`
/// 4. Fallback `"overseas"`
pub(crate) fn resolve_zone_proxy_profiles(
    zone_proxies: &[CoreZoneProxyConfig],
    target_zone: &str,
) -> Vec<String> {
    zone_pool_profiles(&zone_pool_entries(zone_proxies, target_zone))
}

fn zone_pool_entries<'a>(
    zone_proxies: &'a [CoreZoneProxyConfig],
    target_zone: &str,
) -> Vec<&'a CoreZoneProxyConfig> {
    let Some(zone) = normalize_zone(target_zone) else {
        return Vec::new();
    };
    for key in [zone.as_str(), "*", "default", "overseas"] {
        let entries: Vec<_> = zone_proxies
            .iter()
            .filter(|entry| normalize_zone(&entry.target_zone).as_deref() == Some(key))
            .collect();
        if entries.iter().any(|entry| entry_has_targets(entry)) {
            return entries;
        }
    }
    Vec::new()
}

fn zone_pool_profiles(entries: &[&CoreZoneProxyConfig]) -> Vec<String> {
    let mut profiles = Vec::new();
    let mut uri_indices: HashMap<String, usize> = HashMap::new();
    for entry in entries {
        for name in &entry.profiles {
            let name = name.trim();
            if !name.is_empty() && !profiles.iter().any(|p| p == name) {
                profiles.push(name.to_owned());
            }
        }
        let norm_zone = normalize_zone(&entry.target_zone).unwrap_or_else(|| "default".to_owned());
        let counter = uri_indices.entry(norm_zone.clone()).or_insert(0);
        for raw_uri in &entry.uris {
            if !raw_uri.trim().is_empty() {
                let generated = inline_uri_profile_name(&norm_zone, *counter);
                *counter += 1;
                if !profiles.iter().any(|p| p == &generated) {
                    profiles.push(generated);
                }
            }
        }
    }
    profiles
}

fn lookup_inline_uri(zone_proxies: &[CoreZoneProxyConfig], profile_name: &str) -> Option<String> {
    if !profile_name.starts_with("zone:") {
        return None;
    }
    let mut uri_indices: HashMap<String, usize> = HashMap::new();
    for entry in zone_proxies {
        let norm_zone = normalize_zone(&entry.target_zone).unwrap_or_else(|| "default".to_owned());
        let counter = uri_indices.entry(norm_zone.clone()).or_insert(0);
        for raw_uri in &entry.uris {
            let trimmed = raw_uri.trim();
            if trimmed.is_empty() {
                continue;
            }
            let generated = inline_uri_profile_name(&norm_zone, *counter);
            *counter += 1;
            if generated == profile_name {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn parse_inline_proxy_uri(raw: &str) -> anyhow::Result<ProxyHopConfig> {
    let trimmed = raw.trim();
    if trimmed.starts_with("ss://") {
        return Ok(parse_ss_uri(trimmed)?);
    }
    let url = Url::parse(trimmed).context("invalid inline zone_proxy URI")?;
    match url.scheme() {
        "ss2022" => {
            let (cipher, psk) = parse_ss2022_url_credentials(&url)?;
            let ws_path = query_param(&url, "ws_path");
            Ok(ProxyHopConfig {
                server: url_to_proxy_target(&url, 8388)?.to_string(),
                protocol: ProxyHopProtocolConfig::Ss2022 { cipher, psk },
                transport: TransportConfig {
                    tls: query_bool(&url, "tls"),
                    sni: query_param(&url, "sni"),
                    insecure_skip_verify: query_bool(&url, "insecure"),
                    ws: query_bool(&url, "ws") || ws_path.is_some(),
                    ws_path,
                    ws_host: query_param(&url, "ws_host"),
                    ..Default::default()
                },
                uot: None,
            })
        }
        "vless" => vless_url_hop(&url),
        "socks5" | "socks5h" => {
            let username = if url.username().is_empty() {
                None
            } else {
                Some(
                    percent_decode_str(url.username())
                        .decode_utf8()
                        .context("invalid UTF-8 in socks5 username")?
                        .into_owned(),
                )
            };
            let password = match url.password() {
                Some(pw) => Some(
                    percent_decode_str(pw)
                        .decode_utf8()
                        .context("invalid UTF-8 in socks5 password")?
                        .into_owned(),
                ),
                None => None,
            };
            Ok(ProxyHopConfig {
                server: url_to_proxy_target(&url, 1080)?.to_string(),
                protocol: ProxyHopProtocolConfig::Socks5 { username, password },
                transport: TransportConfig::default(),
                uot: None,
            })
        }
        "http" | "https" => {
            let default_port = if url.scheme() == "https" { 443 } else { 80 };
            let username = if url.username().is_empty() {
                None
            } else {
                Some(
                    percent_decode_str(url.username())
                        .decode_utf8()
                        .context("invalid UTF-8 in http proxy username")?
                        .into_owned(),
                )
            };
            let password = match url.password() {
                Some(pw) => Some(
                    percent_decode_str(pw)
                        .decode_utf8()
                        .context("invalid UTF-8 in http proxy password")?
                        .into_owned(),
                ),
                None => None,
            };
            Ok(ProxyHopConfig {
                server: url_to_proxy_target(&url, default_port)?.to_string(),
                protocol: ProxyHopProtocolConfig::HttpConnect { username, password },
                transport: TransportConfig {
                    tls: url.scheme() == "https",
                    sni: query_param(&url, "sni"),
                    insecure_skip_verify: query_bool(&url, "insecure"),
                    ..Default::default()
                },
                uot: None,
            })
        }
        other => bail!("unsupported inline zone_proxy URI scheme: {other}"),
    }
}

fn zone_pool_strategy(entries: &[&CoreZoneProxyConfig]) -> CoreProxyPoolStrategy {
    entries
        .first()
        .map(|entry| entry.strategy)
        .unwrap_or_default()
}

fn zone_pool_tolerance(entries: &[&CoreZoneProxyConfig]) -> Duration {
    Duration::from_millis(
        entries
            .iter()
            .map(|entry| entry.tolerance_ms)
            .max()
            .unwrap_or(15),
    )
}

fn compute_target_parallel(
    entries: &[&CoreZoneProxyConfig],
    total_profiles: usize,
    healthy_count: Option<usize>,
    auto_within_1_5x: Option<usize>,
) -> usize {
    if total_profiles == 0 {
        return 0;
    }
    let strategy = zone_pool_strategy(entries);
    let per_profile = entries
        .iter()
        .map(|entry| entry.parallel_conns_per_profile)
        .max()
        .unwrap_or(1)
        .max(1);
    let configured_max_active = entries
        .iter()
        .map(|entry| entry.max_active_profiles)
        .max()
        .unwrap_or(1)
        .max(1);
    let available = healthy_count.unwrap_or(total_profiles).clamp(1, total_profiles);

    let target = match strategy {
        CoreProxyPoolStrategy::UrlTest => per_profile.clamp(1, ZONE_PROXY_MAX_URL_TEST_CONNS),
        CoreProxyPoolStrategy::RoundRobin => {
            let active = configured_max_active
                .max(available.min(ZONE_PROXY_MAX_DEFAULT_ACTIVE))
                .min(available);
            per_profile.saturating_mul(active)
        }
        CoreProxyPoolStrategy::LoadBalance => {
            let active = if configured_max_active <= 1 {
                available.min(ZONE_PROXY_MAX_DEFAULT_ACTIVE)
            } else {
                configured_max_active.min(available)
            }
            .max(1);
            per_profile.saturating_mul(active)
        }
        CoreProxyPoolStrategy::Auto => {
            if total_profiles == 1 {
                per_profile.clamp(1, ZONE_PROXY_MAX_URL_TEST_CONNS)
            } else if let Some(within) = auto_within_1_5x {
                if within <= 1 {
                    per_profile.clamp(1, ZONE_PROXY_MAX_URL_TEST_CONNS)
                } else {
                    let pool_cap = configured_max_active.max(ZONE_PROXY_MAX_AUTO_POOL);
                    let active = within.min(pool_cap).min(available).max(1);
                    let conns = per_profile.saturating_mul(active);
                    if configured_max_active <= 1 && per_profile <= 1 {
                        conns.clamp(2, ZONE_PROXY_MAX_DEFAULT_ACTIVE)
                    } else {
                        conns
                    }
                }
            } else if configured_max_active > 1 || per_profile > 1 {
                per_profile.saturating_mul(configured_max_active.min(available))
            } else {
                available.min(ZONE_PROXY_MAX_AUTO_POOL).max(1)
            }
        }
    };
    target.clamp(1, ZONE_PROXY_MAX_TARGET_PARALLEL)
}

/// Resolves the target number of concurrent outbound proxy connections for
/// `target_zone` accounting for `strategy`, or `0` if no `[[zone_proxy]]` pool
/// matches `target_zone`.
#[cfg(test)]
pub(crate) fn resolve_zone_proxy_target_parallel(
    zone_proxies: &[CoreZoneProxyConfig],
    target_zone: &str,
) -> usize {
    let entries = zone_pool_entries(zone_proxies, target_zone);
    let profiles = zone_pool_profiles(&entries).len();
    compute_target_parallel(&entries, profiles, None, None)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ProbeHealth {
    Healthy(Duration),
    Unknown,
    Unhealthy,
}

impl ProbeHealth {
    fn label(self) -> &'static str {
        match self {
            Self::Healthy(_) => "healthy",
            Self::Unknown => "unknown",
            Self::Unhealthy => "unhealthy",
        }
    }

    fn rtt_ms(self) -> Option<u64> {
        match self {
            Self::Healthy(d) => Some(d.as_millis() as u64),
            Self::Unknown | Self::Unhealthy => None,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ProfileStats {
    ewma_rtt: Option<Duration>,
    consecutive_failures: u32,
    total_probes: u64,
    successful_probes: u64,
}

impl ProfileStats {
    fn success_rate(&self) -> f64 {
        if self.total_probes == 0 {
            1.0
        } else {
            self.successful_probes as f64 / self.total_probes as f64
        }
    }
}

#[derive(Default)]
struct ZoneProxyPoolState {
    failed_at: HashMap<String, Instant>,
    cursors: HashMap<String, usize>,
    probes: HashMap<String, HashMap<String, ProbeHealth>>,
    connect_rtts: HashMap<String, Duration>,
    stats: HashMap<String, ProfileStats>,
    /// Active incumbent winner per zone for `UrlTest` / `Auto` anti-flap hysteresis.
    url_test_winners: HashMap<String, String>,
    /// Smooth weighted round-robin current weights per zone for `LoadBalance`.
    lb_current_weights: HashMap<String, HashMap<String, i64>>,
    /// Last logged active selection per zone to emit concise `INFO` transitions without spam.
    logged_selection: HashMap<String, Vec<String>>,
}

impl ZoneProxyPoolState {
    fn probe_health(&self, entries: &[&CoreZoneProxyConfig], profile: &str) -> ProbeHealth {
        let active_probe = entries
            .iter()
            .filter(|entry| {
                entry.probe_interval_secs > 0
                    && (entry.profiles.iter().any(|p| p.trim() == profile)
                        || (profile.starts_with("zone:") && !entry.uris.is_empty()))
            })
            .filter_map(|entry| self.probes.get(&entry.probe_url)?.get(profile).copied())
            .min();
        match active_probe {
            Some(health) => health,
            None => self
                .connect_rtts
                .get(profile)
                .copied()
                .map(ProbeHealth::Healthy)
                .unwrap_or(ProbeHealth::Unknown),
        }
    }

    fn apply_url_test_hysteresis(
        &mut self,
        zone_key: &str,
        entries: &[&CoreZoneProxyConfig],
        available: &mut [String],
        tolerance: Duration,
    ) {
        if available.is_empty() {
            return;
        }
        let best_health = self.probe_health(entries, &available[0]);
        if let Some(incumbent) = self.url_test_winners.get(zone_key).cloned()
            && let Some(incumbent_pos) = available.iter().position(|p| p == &incumbent)
            && let ProbeHealth::Healthy(incumbent_rtt) = self.probe_health(entries, &incumbent)
        {
            if incumbent_pos == 0 {
                return;
            }
            if let ProbeHealth::Healthy(best_rtt) = best_health
                && incumbent_rtt.saturating_sub(best_rtt) <= tolerance
            {
                // Keep incumbent to prevent flapping within tolerance_ms.
                available[..=incumbent_pos].rotate_right(1);
                return;
            }
        }
        if matches!(best_health, ProbeHealth::Healthy(_)) {
            self.url_test_winners
                .insert(zone_key.to_owned(), available[0].clone());
        } else {
            self.url_test_winners.remove(zone_key);
        }
    }

    fn pick_load_balance_winner(
        &mut self,
        zone_key: &str,
        entries: &[&CoreZoneProxyConfig],
        pool_slice: &[String],
    ) -> usize {
        if pool_slice.len() <= 1 {
            return 0;
        }
        let mut measured_weights = Vec::new();
        let raw_weights: Vec<Option<i64>> = pool_slice
            .iter()
            .map(|p| match self.probe_health(entries, p) {
                ProbeHealth::Healthy(rtt) => {
                    let rtt_ms = (rtt.as_millis() as u64).max(10);
                    let w = (1000 / rtt_ms).max(1) as i64;
                    measured_weights.push(w);
                    Some(w)
                }
                ProbeHealth::Unknown | ProbeHealth::Unhealthy => None,
            })
            .collect();
        let fallback_weight = if measured_weights.is_empty() {
            10
        } else {
            (measured_weights.iter().sum::<i64>() / measured_weights.len() as i64).max(1)
        };
        let weights: Vec<i64> = raw_weights
            .into_iter()
            .map(|w| w.unwrap_or(fallback_weight))
            .collect();
        let total_weight: i64 = weights.iter().sum::<i64>().max(1);

        let cw_map = self
            .lb_current_weights
            .entry(zone_key.to_owned())
            .or_default();
        cw_map.retain(|k, _| pool_slice.iter().any(|p| p == k));

        let mut best_idx = 0usize;
        let mut best_cw = i64::MIN;
        for (idx, (profile, &w)) in pool_slice.iter().zip(weights.iter()).enumerate() {
            let entry = cw_map.entry(profile.clone()).or_insert(0);
            *entry += w;
            if *entry > best_cw {
                best_cw = *entry;
                best_idx = idx;
            }
        }
        if let Some(winner_cw) = cw_map.get_mut(&pool_slice[best_idx]) {
            *winner_cw -= total_weight;
        }
        best_idx
    }

    fn count_within_1_5x(
        &self,
        entries: &[&CoreZoneProxyConfig],
        sorted_available: &[String],
    ) -> Option<usize> {
        let first = sorted_available.first()?;
        let ProbeHealth::Healthy(best_rtt) = self.probe_health(entries, first) else {
            return None;
        };
        let has_unknown = sorted_available
            .iter()
            .any(|p| matches!(self.probe_health(entries, p), ProbeHealth::Unknown));
        if has_unknown {
            return None;
        }
        let best_ns = best_rtt.as_nanos();
        let count = sorted_available
            .iter()
            .take_while(|p| match self.probe_health(entries, p) {
                ProbeHealth::Healthy(rtt) => {
                    rtt.as_nanos().saturating_mul(2) <= best_ns.saturating_mul(3)
                }
                _ => false,
            })
            .count();
        Some(count.max(1))
    }

    fn log_selection_if_changed(
        &mut self,
        zone_key: &str,
        strategy: CoreProxyPoolStrategy,
        entries: &[&CoreZoneProxyConfig],
        active_set: Vec<String>,
        primary: &str,
    ) {
        if self.logged_selection.get(zone_key) == Some(&active_set) {
            return;
        }
        let health = self.probe_health(entries, primary);
        tracing::info!(
            zone = %zone_key,
            ?strategy,
            profile = %primary,
            rtt_ms = ?health.rtt_ms(),
            state = health.label(),
            active_profiles = ?active_set,
            "zone proxy active selection changed"
        );
        self.logged_selection
            .insert(zone_key.to_owned(), active_set);
    }
}

/// Tracks per-profile probe results, failure cooldowns, EWMA RTT stats, and
/// strategy dispatch (`auto`, `url-test`, `load-balance`, `round-robin`)
/// for `[[zone_proxy]]` pools.
pub(crate) struct ZoneProxyPool {
    cooldown: Duration,
    state: Mutex<ZoneProxyPoolState>,
    racer_semaphore: Arc<tokio::sync::Semaphore>,
}

impl ZoneProxyPool {
    pub(crate) fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            state: Mutex::new(ZoneProxyPoolState::default()),
            racer_semaphore: Arc::new(tokio::sync::Semaphore::new(
                ZONE_PROXY_MAX_CONCURRENT_RACERS,
            )),
        }
    }

    pub(crate) fn default_pool() -> Self {
        Self::new(DEFAULT_ZONE_PROXY_PROFILE_COOLDOWN)
    }

    #[cfg(test)]
    pub(crate) fn racer_semaphore(&self) -> Arc<tokio::sync::Semaphore> {
        self.racer_semaphore.clone()
    }

    /// Computes live strategy-aware target parallel connections for `target_zone`,
    /// factoring in currently healthy profiles and `Auto` 1.5x RTT pooling.
    pub(crate) fn target_parallel(
        &self,
        zone_proxies: &[CoreZoneProxyConfig],
        target_zone: &str,
    ) -> usize {
        let entries = zone_pool_entries(zone_proxies, target_zone);
        let profiles = zone_pool_profiles(&entries);
        if profiles.is_empty() {
            return 0;
        }
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .failed_at
            .retain(|_, ts| now.saturating_duration_since(*ts) < self.cooldown);

        let mut available: Vec<String> = profiles
            .iter()
            .filter(|p| {
                !state.failed_at.contains_key(*p)
                    && !matches!(state.probe_health(&entries, p), ProbeHealth::Unhealthy)
            })
            .cloned()
            .collect();
        available.sort_by_key(|p| state.probe_health(&entries, p));

        let within_1_5x = state.count_within_1_5x(&entries, &available);
        compute_target_parallel(
            &entries,
            profiles.len(),
            Some(available.len().max(1)),
            within_1_5x,
        )
    }

    /// Orders candidates according to the zone's configured [`CoreProxyPoolStrategy`]
    /// (`auto`, `url-test`, `load-balance`, or `round-robin`). Unhealthy and cooling
    /// profiles are placed at the tail as last-resort failover candidates.
    pub(crate) fn ordered_profiles(
        &self,
        zone_proxies: &[CoreZoneProxyConfig],
        target_zone: &str,
    ) -> Vec<String> {
        let entries = zone_pool_entries(zone_proxies, target_zone);
        let profiles = zone_pool_profiles(&entries);
        if profiles.len() <= 1 {
            return profiles;
        }

        let strategy = zone_pool_strategy(&entries);
        let tolerance = zone_pool_tolerance(&entries);
        let configured_max_active = entries
            .iter()
            .map(|e| e.max_active_profiles)
            .max()
            .unwrap_or(1)
            .max(1);
        let zone_key = normalize_zone(target_zone).unwrap_or_default();

        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .failed_at
            .retain(|_, ts| now.saturating_duration_since(*ts) < self.cooldown);

        let mut available = Vec::with_capacity(profiles.len());
        let mut unhealthy = Vec::new();
        let mut cooling: Vec<(Instant, String)> = Vec::new();
        for profile in profiles {
            if let Some(&ts) = state.failed_at.get(&profile) {
                cooling.push((ts, profile));
            } else if matches!(state.probe_health(&entries, &profile), ProbeHealth::Unhealthy) {
                unhealthy.push(profile);
            } else {
                available.push(profile);
            }
        }

        if available.len() > 1 {
            match strategy {
                CoreProxyPoolStrategy::UrlTest => {
                    available.sort_by_key(|profile| state.probe_health(&entries, profile));
                    state.apply_url_test_hysteresis(&zone_key, &entries, &mut available, tolerance);
                    let primary = available[0].clone();
                    state.log_selection_if_changed(
                        &zone_key,
                        strategy,
                        &entries,
                        vec![primary.clone()],
                        &primary,
                    );
                }
                CoreProxyPoolStrategy::RoundRobin => {
                    let len = available.len();
                    let mut active_set = available.clone();
                    active_set.sort();
                    let cursor = state.cursors.entry(zone_key.clone()).or_insert(0);
                    let idx = *cursor % len;
                    available.rotate_left(idx);
                    *cursor = (idx + 1) % len;
                    let primary = available[0].clone();
                    state.log_selection_if_changed(
                        &zone_key,
                        strategy,
                        &entries,
                        active_set,
                        &primary,
                    );
                }
                CoreProxyPoolStrategy::LoadBalance => {
                    available.sort_by_key(|profile| state.probe_health(&entries, profile));
                    let active_cap = if configured_max_active <= 1 {
                        available.len().min(ZONE_PROXY_MAX_DEFAULT_ACTIVE)
                    } else {
                        configured_max_active.min(available.len())
                    }
                    .max(1);
                    let mut active_set = available[..active_cap].to_vec();
                    active_set.sort();
                    let winner_idx =
                        state.pick_load_balance_winner(&zone_key, &entries, &available[..active_cap]);
                    if winner_idx > 0 {
                        available[..=winner_idx].rotate_right(1);
                    }
                    let primary = available[0].clone();
                    state.log_selection_if_changed(
                        &zone_key,
                        strategy,
                        &entries,
                        active_set,
                        &primary,
                    );
                }
                CoreProxyPoolStrategy::Auto => {
                    available.sort_by_key(|profile| state.probe_health(&entries, profile));
                    match state.count_within_1_5x(&entries, &available) {
                        Some(1) => {
                            state.apply_url_test_hysteresis(
                                &zone_key,
                                &entries,
                                &mut available,
                                tolerance,
                            );
                            let primary = available[0].clone();
                            state.log_selection_if_changed(
                                &zone_key,
                                strategy,
                                &entries,
                                vec![primary.clone()],
                                &primary,
                            );
                        }
                        Some(within) => {
                            let pool_cap = configured_max_active.max(ZONE_PROXY_MAX_AUTO_POOL);
                            let window = within.min(pool_cap).min(available.len()).max(1);
                            let mut active_set = available[..window].to_vec();
                            active_set.sort();
                            let cursor = state.cursors.entry(zone_key.clone()).or_insert(0);
                            let idx = *cursor % window;
                            available[..window].rotate_left(idx);
                            *cursor = (idx + 1) % window;
                            let primary = available[0].clone();
                            state.log_selection_if_changed(
                                &zone_key,
                                strategy,
                                &entries,
                                active_set,
                                &primary,
                            );
                        }
                        None => {
                            // Unmeasured or partially measured pool: rotate across all healthy
                            // available profiles (not truncated to the 3-profile measured window)
                            // so every unmeasured profile gets a turn as primary and connect RTTs
                            // are gathered for all candidates.
                            let len = available.len();
                            let cursor = state.cursors.entry(zone_key).or_insert(0);
                            let idx = *cursor % len;
                            available.rotate_left(idx);
                            *cursor = (idx + 1) % len;
                        }
                    }
                }
            }
        } else if let Some(primary) = available.first().cloned() {
            if matches!(
                strategy,
                CoreProxyPoolStrategy::UrlTest | CoreProxyPoolStrategy::Auto
            ) {
                state.apply_url_test_hysteresis(&zone_key, &entries, &mut available, tolerance);
            }
            state.log_selection_if_changed(
                &zone_key,
                strategy,
                &entries,
                vec![primary.clone()],
                &primary,
            );
        }

        available.extend(unhealthy);
        cooling.sort_by_key(|(ts, _)| *ts);
        available.extend(cooling.into_iter().map(|(_, p)| p));
        available
    }

    pub(crate) fn mark_failed(&self, profile_name: &str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let was_cooling = state.failed_at.contains_key(profile_name);
        state
            .failed_at
            .insert(profile_name.to_owned(), Instant::now());
        if !was_cooling {
            tracing::info!(
                profile = %profile_name,
                state = "unhealthy",
                "zone proxy profile entered failure cooldown"
            );
        }
    }

    fn record_probe(&self, url: &str, profile: &str, sample: Option<Duration>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let prev = state
            .probes
            .get(url)
            .and_then(|m| m.get(profile).copied())
            .unwrap_or(ProbeHealth::Unknown);
        let next = match (sample, prev) {
            (Some(rtt), ProbeHealth::Healthy(previous)) => ProbeHealth::Healthy(
                rtt.mul_f64(ZONE_PROXY_RTT_EWMA_ALPHA)
                    + previous.mul_f64(1.0 - ZONE_PROXY_RTT_EWMA_ALPHA),
            ),
            (Some(rtt), _) => ProbeHealth::Healthy(rtt),
            (None, _) => ProbeHealth::Unhealthy,
        };
        state
            .probes
            .entry(url.to_owned())
            .or_default()
            .insert(profile.to_owned(), next);

        let stats = state.stats.entry(profile.to_owned()).or_default();
        stats.total_probes = stats.total_probes.saturating_add(1);
        if let ProbeHealth::Healthy(ewma) = next {
            stats.successful_probes = stats.successful_probes.saturating_add(1);
            stats.consecutive_failures = 0;
            stats.ewma_rtt = Some(ewma);
        } else {
            stats.consecutive_failures = stats.consecutive_failures.saturating_add(1);
        }

        let state_changed = prev.label() != next.label();
        if state_changed {
            tracing::info!(
                profile = %profile,
                state = next.label(),
                rtt_ms = ?next.rtt_ms(),
                consecutive_failures = stats.consecutive_failures,
                success_rate = format_args!("{:.0}%", stats.success_rate() * 100.0),
                "zone proxy profile health transitioned"
            );
        }
    }

    pub(crate) fn mark_healthy(&self, profile_name: &str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.failed_at.remove(profile_name).is_some() {
            tracing::info!(
                profile = %profile_name,
                state = "healthy",
                "zone proxy profile recovered from cooldown"
            );
        }
    }

    pub(crate) fn record_connect_rtt(&self, profile_name: &str, rtt: Duration) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let updated = state
            .connect_rtts
            .entry(profile_name.to_owned())
            .and_modify(|prev| {
                *prev = rtt.mul_f64(ZONE_PROXY_RTT_EWMA_ALPHA)
                    + prev.mul_f64(1.0 - ZONE_PROXY_RTT_EWMA_ALPHA);
            })
            .or_insert(rtt);
        let ewma = *updated;
        state.stats.entry(profile_name.to_owned()).or_default().ewma_rtt = Some(ewma);
    }

    pub(crate) fn is_cooling_down(&self, profile_name: &str) -> bool {
        let now = Instant::now();
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed_at
            .get(profile_name)
            .is_some_and(|ts| now.saturating_duration_since(*ts) < self.cooldown)
    }
}

/// RAII guard that places a zone-proxy profile into cooldown if the dial future
/// is dropped/cancelled (e.g., by an outer `ManualConnector` timeout on a
/// SYN-dropping blackhole) or fails before [`Self::defuse`] is called.
///
/// When `won` is set to `true` by a winning Happy Eyeballs racer, dropping
/// still-pending slower racers does NOT mark them unhealthy.
struct AttemptCooldownGuard<'a> {
    pool: &'a ZoneProxyPool,
    profile_name: String,
    won: &'a AtomicBool,
    armed: bool,
}

impl<'a> AttemptCooldownGuard<'a> {
    fn new(pool: &'a ZoneProxyPool, profile_name: impl Into<String>, won: &'a AtomicBool) -> Self {
        Self {
            pool,
            profile_name: profile_name.into(),
            won,
            armed: true,
        }
    }

    fn defuse(mut self) {
        self.armed = false;
    }
}

impl Drop for AttemptCooldownGuard<'_> {
    fn drop(&mut self) {
        if self.armed && !self.won.load(Ordering::Acquire) {
            self.pool.mark_failed(&self.profile_name);
        }
    }
}

fn all_zone_proxies(global_ctx: &ArcGlobalCtx) -> Vec<CoreZoneProxyConfig> {
    let zones = global_ctx.config.get_zone_proxies();
    #[cfg(feature = "dns-discovery")]
    if let Some(snapshot) = global_ctx.discovered_proxies.load_full()
        && snapshot
            .current(crate::common::dns_discovery::now_unix())
            .is_some()
    {
        let mut zones = zones;
        zones.extend_from_slice(&snapshot.entries.zones);
        return zones;
    }
    zones
}

fn profile_chain(
    global_ctx: &ArcGlobalCtx,
    profile_name: &str,
    dialer: Arc<dyn BaseDialer>,
) -> anyhow::Result<ProxyChain> {
    let profiles = global_ctx.config.get_proxy_profiles();
    let core_profile = profiles.into_iter().find(|p| p.name == profile_name);
    #[cfg(feature = "dns-discovery")]
    let core_profile = core_profile.or_else(|| {
        let snapshot = global_ctx.discovered_proxies.load_full()?;
        snapshot.current(crate::common::dns_discovery::now_unix())?;
        snapshot
            .entries
            .profiles
            .iter()
            .find(|p| p.name == profile_name)
            .cloned()
    });
    if let Some(profile) = core_profile {
        return Ok(ProxyChain::from_config(
            &convert_profile_config(&profile)?,
            dialer,
        )?);
    }
    if let Some(inline_uri) = lookup_inline_uri(&all_zone_proxies(global_ctx), profile_name) {
        let hop = parse_inline_proxy_uri(&inline_uri)?;
        return Ok(ProxyChain::from_config(
            &ProxyProfileConfig {
                name: profile_name.to_owned(),
                hops: vec![hop],
            },
            dialer,
        )?);
    }
    bail!("unknown proxy profile: {profile_name}")
}

struct HttpProbe {
    target: ProxyTarget,
    tls: Option<TlsClientTransport>,
    request: String,
}

impl HttpProbe {
    fn new(url: &str) -> anyhow::Result<Self> {
        let url = Url::parse(url).context("invalid zone proxy probe URL")?;
        let port = match url.scheme() {
            "http" => 80,
            "https" => 443,
            _ => bail!("zone proxy probe URL must use HTTP or HTTPS"),
        };
        let target = url_to_proxy_target(&url, port)?;
        let tls = if url.scheme() == "https" {
            Some(TlsClientTransport::new(
                target.host(),
                vec![],
                vec![],
                false,
            )?)
        } else {
            None
        };
        let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        Ok(Self {
            target,
            tls,
            request,
        })
    }

    async fn measure(&self, chain: ProxyChain) -> anyhow::Result<Duration> {
        let start = Instant::now();
        let mut stream = chain.connect(&self.target).await?;
        if let Some(tls) = &self.tls {
            stream = tls.wrap(stream).await?;
        }
        stream.write_all(self.request.as_bytes()).await?;
        stream.flush().await?;

        let mut status = [0; 13];
        stream.read_exact(&mut status).await?;
        if !matches!(&status[..9], b"HTTP/1.0 " | b"HTTP/1.1 ")
            || status[9] != b'2'
            || !status[10..12].iter().all(u8::is_ascii_digit)
            || status[12] != b' '
        {
            bail!("zone proxy probe received no successful HTTP status");
        }
        Ok(start.elapsed())
    }
}

/// Keyed by profile so that each profile has exactly one probe loop.
type ZoneProbeSchedule = HashMap<String, ProfileProbe>;

#[derive(Clone, PartialEq, Eq)]
struct ProfileProbe {
    urls: BTreeSet<String>,
    interval: Duration,
    timeout: Duration,
}

fn zone_probe_schedule(entries: &[CoreZoneProxyConfig]) -> ZoneProbeSchedule {
    let mut schedule = ZoneProbeSchedule::new();
    let mut uri_indices: HashMap<String, usize> = HashMap::new();
    for entry in entries {
        let norm_zone = normalize_zone(&entry.target_zone).unwrap_or_else(|| "default".to_owned());
        let counter = uri_indices.entry(norm_zone.clone()).or_insert(0);
        let mut entry_profiles = Vec::new();
        for name in &entry.profiles {
            let name = name.trim();
            if !name.is_empty() && !entry_profiles.iter().any(|p| p == name) {
                entry_profiles.push(name.to_owned());
            }
        }
        for raw_uri in &entry.uris {
            if !raw_uri.trim().is_empty() {
                let generated = inline_uri_profile_name(&norm_zone, *counter);
                *counter += 1;
                if !entry_profiles.iter().any(|p| p == &generated) {
                    entry_profiles.push(generated);
                }
            }
        }
        if entry.probe_interval_secs == 0 {
            continue;
        }
        let interval = Duration::from_secs(entry.probe_interval_secs);
        let timeout = Duration::from_millis(entry.probe_timeout_ms);
        for profile in entry_profiles {
            let probe = schedule.entry(profile).or_insert_with(|| ProfileProbe {
                urls: BTreeSet::new(),
                interval,
                timeout,
            });
            probe.urls.insert(entry.probe_url.clone());
            probe.interval = probe.interval.min(interval);
            probe.timeout = probe.timeout.min(timeout);
        }
    }
    schedule
}

/// Delay before the next probe round: exponential backoff on consecutive
/// failures, then +/-20% jitter so that nodes do not probe in lockstep.
fn zone_probe_delay(interval: Duration, failures: u32) -> Duration {
    let doublings = failures.min(ZONE_PROXY_PROBE_MAX_BACKOFF_DOUBLINGS);
    let base = interval.saturating_mul(1 << doublings);
    let spread = base / 5;
    (base - spread)
        .saturating_add(rand::thread_rng().gen_range(Duration::ZERO..=spread.saturating_mul(2)))
}

/// Computes the next probe delay: fast re-probe (15s cap) when degraded or on
/// first failure, normal `interval` when healthy, and exponential backoff on
/// persistent failures (`failures >= 2`).
fn zone_probe_next_delay(interval: Duration, failures: u32, degraded: bool) -> Duration {
    if degraded && failures <= 1 {
        zone_probe_delay(interval.min(ZONE_PROXY_DEGRADED_PROBE_INTERVAL), 0)
    } else {
        zone_probe_delay(interval, failures)
    }
}

struct ZoneProbeTask {
    schedule: ZoneProbeSchedule,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for ZoneProbeTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Outbound connector handling `?proxy=<profile>`, `?proxy=zone:<zone>`,
/// `ss2022://`, and `vless://` URLs before EasyTier's local DNS resolution path.
pub(crate) struct ProxyTunnelConnector {
    global_ctx: ArcGlobalCtx,
    socket_context: SocketContext,
    zone_pool: Arc<ZoneProxyPool>,
    probe_task: Mutex<Option<ZoneProbeTask>>,
}

impl ProxyTunnelConnector {
    pub(crate) fn new(global_ctx: ArcGlobalCtx, socket_context: SocketContext) -> Self {
        let connector = Self {
            global_ctx,
            socket_context,
            zone_pool: Arc::new(ZoneProxyPool::default_pool()),
            probe_task: Mutex::new(None),
        };
        connector.ensure_probe_task(&connector.global_ctx.config.get_zone_proxies());
        connector
    }

    fn ensure_probe_task(&self, zone_proxies: &[CoreZoneProxyConfig]) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let schedule = zone_probe_schedule(zone_proxies);
        let mut task = self.probe_task.lock().unwrap_or_else(|e| e.into_inner());
        if task.as_ref().is_some_and(|task| task.schedule == schedule) {
            return;
        }
        *task = None;
        if schedule.is_empty() {
            return;
        }
        let pool = self.zone_pool.clone();
        let global_ctx = self.global_ctx.clone();
        let dialer = self.base_dialer();
        let running_schedule = schedule.clone();
        let handle = runtime.spawn(async move {
            futures::future::join_all(running_schedule.into_iter().map(|(profile, schedule)| {
                let (pool, global_ctx, dialer) = (&pool, &global_ctx, &dialer);
                async move {
                    let probes: Vec<_> = schedule
                        .urls
                        .iter()
                        .filter_map(|url| match HttpProbe::new(url) {
                            Ok(probe) => Some((url, probe)),
                            Err(err) => {
                                tracing::warn!(?err, "invalid zone proxy probe configuration");
                                None
                            }
                        })
                        .collect();
                    if probes.is_empty() {
                        return;
                    }
                    // Stagger initial probe promptly (within min(interval, 5s)) so RTTs populate quickly.
                    let initial_window = schedule.interval.min(Duration::from_secs(5));
                    let first = if initial_window.is_zero() {
                        Duration::ZERO
                    } else {
                        rand::thread_rng().gen_range(Duration::ZERO..initial_window)
                    };
                    tokio::time::sleep(first).await;
                    let mut failures = 0u32;
                    loop {
                        let mut reachable = false;
                        for (url, probe) in &probes {
                            let result = tokio::time::timeout(schedule.timeout, async {
                                let chain = profile_chain(global_ctx, &profile, dialer.clone())?;
                                probe.measure(chain).await
                            })
                            .await;
                            let sample = match result {
                                Ok(Ok(rtt)) => Some(rtt),
                                Ok(Err(err)) => {
                                    tracing::debug!(%profile, ?err, "zone proxy probe failed");
                                    None
                                }
                                Err(_) => {
                                    tracing::debug!(%profile, "zone proxy probe timed out");
                                    None
                                }
                            };
                            reachable |= sample.is_some();
                            pool.record_probe(url, &profile, sample);
                        }
                        if reachable {
                            pool.mark_healthy(&profile);
                            failures = 0;
                        } else {
                            failures = failures.saturating_add(1);
                        }
                        let degraded = !reachable || pool.is_cooling_down(&profile);
                        tokio::time::sleep(zone_probe_next_delay(
                            schedule.interval,
                            failures,
                            degraded,
                        ))
                        .await;
                    }
                }
            }))
            .await;
        });
        *task = Some(ZoneProbeTask { schedule, handle });
    }

    fn zone_proxies(&self) -> Vec<CoreZoneProxyConfig> {
        all_zone_proxies(&self.global_ctx)
    }

    pub(crate) fn has_zone_proxy_for(&self, target_zone: &str) -> bool {
        let zone_proxies = self.zone_proxies();
        !resolve_zone_proxy_profiles(&zone_proxies, target_zone).is_empty()
    }

    pub(crate) fn zone_proxy_target_parallel(&self, target_zone: &str) -> usize {
        let zone_proxies = self.zone_proxies();
        self.zone_pool
            .target_parallel(&zone_proxies, target_zone)
    }

    pub(crate) fn supports_scheme(scheme: &str) -> bool {
        matches!(scheme, "ss" | "ss2022" | "vless" | "proxy")
    }

    pub(crate) fn supports_url(url: &Url) -> bool {
        matches!(url.scheme(), "ss" | "ss2022" | "vless")
            || query_param(url, "proxy").is_some_and(|p| !p.is_empty())
    }

    fn base_dialer(&self) -> Arc<dyn BaseDialer> {
        Arc::new(EasyTierBaseDialer::new(self.socket_context.clone(), None))
    }

    pub(crate) async fn connect(&self, url: &Url) -> anyhow::Result<Box<dyn Tunnel>> {
        if let Some(proxy_spec) = query_param(url, "proxy").filter(|p| !p.is_empty()) {
            if let Some(target_zone) = proxy_spec.strip_prefix("zone:") {
                return self.connect_via_zone_pool(url, target_zone).await;
            }
            return self.connect_via_profile(url, &proxy_spec).await;
        }
        match url.scheme() {
            "ss" => self.connect_direct_ss(url).await,
            "ss2022" => self.connect_direct_ss2022(url).await,
            "vless" => self.connect_direct_vless(url).await,
            other => bail!("URL scheme {other} is not a proxy/stealth tunnel URL"),
        }
    }

    async fn connect_via_zone_pool(
        &self,
        url: &Url,
        target_zone: &str,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        let zone_proxies = self.zone_proxies();
        self.ensure_probe_task(&zone_proxies);
        let candidates = self.zone_pool.ordered_profiles(&zone_proxies, target_zone);
        if candidates.is_empty() {
            bail!("no [[zone_proxy]] configured for target zone '{target_zone}'");
        }

        let won = AtomicBool::new(false);
        let pool_deadline = tokio::time::Instant::now() + ZONE_PROXY_POOL_TIMEOUT;

        if candidates.len() == 1 {
            let profile_name = &candidates[0];
            let permit_budget =
                pool_deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Ok(_permit)) = tokio::time::timeout(
                permit_budget,
                self.zone_pool.racer_semaphore.clone().acquire_owned(),
            )
            .await
            else {
                bail!(
                    "all zone proxy profiles failed for zone '{target_zone}': {profile_name}: connect timed out after {}ms",
                    ZONE_PROXY_POOL_TIMEOUT.as_millis()
                );
            };
            let remaining = pool_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                bail!(
                    "all zone proxy profiles failed for zone '{target_zone}': {profile_name}: connect timed out after {}ms",
                    ZONE_PROXY_POOL_TIMEOUT.as_millis()
                );
            }
            let guard = AttemptCooldownGuard::new(&self.zone_pool, profile_name, &won);
            let started = Instant::now();
            let attempt =
                tokio::time::timeout(remaining, self.connect_via_profile(url, profile_name)).await;

            return match attempt {
                Ok(Ok(tunnel)) => {
                    won.store(true, Ordering::Release);
                    guard.defuse();
                    self.zone_pool.mark_healthy(profile_name);
                    self.zone_pool
                        .record_connect_rtt(profile_name, started.elapsed());
                    tracing::info!(
                        %target_zone,
                        %profile_name,
                        url = %sanitize_url_for_info(url),
                        "connected outbound tunnel via zone proxy pool"
                    );
                    Ok(tunnel)
                }
                Ok(Err(err)) => {
                    guard.defuse();
                    self.zone_pool.mark_failed(profile_name);
                    tracing::warn!(
                        %target_zone,
                        %profile_name,
                        url = %sanitize_url_for_info(url),
                        ?err,
                        "zone proxy profile failed"
                    );
                    bail!("all zone proxy profiles failed for zone '{target_zone}': {profile_name}: {err}")
                }
                Err(_) => {
                    drop(guard);
                    tracing::warn!(
                        %target_zone,
                        %profile_name,
                        timeout_ms = remaining.as_millis() as u64,
                        url = %sanitize_url_for_info(url),
                        "zone proxy profile timed out"
                    );
                    bail!(
                        "all zone proxy profiles failed for zone '{target_zone}': {profile_name}: connect timed out after {}ms",
                        remaining.as_millis()
                    )
                }
            };
        }

        // Staggered parallel racing (Happy Eyeballs) for multi-profile pools:
        // launch candidates[0] immediately; if it hasn't won within 350ms (or fails
        // immediately), launch the next candidate concurrently, capped at 3 racers
        // pool-wide via `self.zone_pool.racer_semaphore`.
        let mut errors = Vec::with_capacity(candidates.len());
        let mut in_flight = FuturesUnordered::new();
        let mut next_idx = 0usize;

        let make_racer = |profile_name: String| {
            let won_ref = &won;
            let sem = self.zone_pool.racer_semaphore.clone();
            async move {
                let permit_budget =
                    pool_deadline.saturating_duration_since(tokio::time::Instant::now());
                let Ok(Ok(_permit)) =
                    tokio::time::timeout(permit_budget, sem.acquire_owned()).await
                else {
                    let msg = format!("{profile_name}: zone proxy pool racer budget exhausted");
                    return (profile_name, Err(msg));
                };
                let attempt_budget = pool_deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .min(ZONE_PROXY_PER_PROFILE_TIMEOUT);
                if attempt_budget.is_zero() {
                    let msg = format!("{profile_name}: zone proxy pool connect budget exhausted");
                    return (profile_name, Err(msg));
                }
                let guard = AttemptCooldownGuard::new(&self.zone_pool, &profile_name, won_ref);
                let started = Instant::now();
                let attempt = tokio::time::timeout(
                    attempt_budget,
                    self.connect_via_profile(url, &profile_name),
                )
                .await;
                match attempt {
                    Ok(Ok(tunnel)) => {
                        won_ref.store(true, Ordering::Release);
                        guard.defuse();
                        (profile_name, Ok((tunnel, started.elapsed())))
                    }
                    Ok(Err(err)) => {
                        guard.defuse();
                        self.zone_pool.mark_failed(&profile_name);
                        tracing::warn!(
                            %target_zone,
                            %profile_name,
                            url = %sanitize_url_for_info(url),
                            ?err,
                            "zone proxy profile failed; failing over to next profile"
                        );
                        let msg = format!("{profile_name}: {err}");
                        (profile_name, Err(msg))
                    }
                    Err(_) => {
                        drop(guard);
                        tracing::warn!(
                            %target_zone,
                            %profile_name,
                            timeout_ms = attempt_budget.as_millis() as u64,
                            url = %sanitize_url_for_info(url),
                            "zone proxy profile timed out; failing over to next profile"
                        );
                        let msg = format!(
                            "{profile_name}: connect timed out after {}ms",
                            attempt_budget.as_millis()
                        );
                        (profile_name, Err(msg))
                    }
                }
            }
        };

        // Launch primary candidate immediately.
        in_flight.push(make_racer(candidates[next_idx].clone()));
        next_idx += 1;
        let mut stagger_at = tokio::time::Instant::now() + ZONE_PROXY_STAGGER_DELAY;

        loop {
            if in_flight.is_empty() && next_idx >= candidates.len() {
                break;
            }
            let can_stagger_launch =
                next_idx < candidates.len() && in_flight.len() < ZONE_PROXY_MAX_CONCURRENT_RACERS;

            tokio::select! {
                biased;
                Some((profile_name, outcome)) = in_flight.next() => {
                    match outcome {
                        Ok((tunnel, elapsed)) => {
                            won.store(true, Ordering::Release);
                            drop(in_flight);
                            self.zone_pool.mark_healthy(&profile_name);
                            self.zone_pool.record_connect_rtt(&profile_name, elapsed);
                            tracing::info!(
                                %target_zone,
                                %profile_name,
                                elapsed_ms = elapsed.as_millis() as u64,
                                url = %sanitize_url_for_info(url),
                                "connected outbound tunnel via zone proxy pool"
                            );
                            return Ok(tunnel);
                        }
                        Err(err_msg) => {
                            errors.push(err_msg);
                            if next_idx < candidates.len()
                                && in_flight.len() < ZONE_PROXY_MAX_CONCURRENT_RACERS
                            {
                                let remaining = pool_deadline
                                    .saturating_duration_since(tokio::time::Instant::now());
                                if !remaining.is_zero() {
                                    in_flight.push(make_racer(candidates[next_idx].clone()));
                                    next_idx += 1;
                                    stagger_at =
                                        tokio::time::Instant::now() + ZONE_PROXY_STAGGER_DELAY;
                                }
                            }
                        }
                    }
                }
                _ = tokio::time::sleep_until(stagger_at), if can_stagger_launch => {
                    let remaining = pool_deadline
                        .saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        drop(in_flight);
                        errors.push("zone proxy pool connect budget exhausted".to_owned());
                        break;
                    }
                    in_flight.push(make_racer(candidates[next_idx].clone()));
                    next_idx += 1;
                    stagger_at = tokio::time::Instant::now() + ZONE_PROXY_STAGGER_DELAY;
                }
                _ = tokio::time::sleep_until(pool_deadline) => {
                    drop(in_flight);
                    errors.push("zone proxy pool connect budget exhausted".to_owned());
                    break;
                }
            }
        }

        bail!(
            "all zone proxy profiles failed for zone '{target_zone}': {}",
            errors.join("; ")
        )
    }

    async fn connect_via_profile(
        &self,
        url: &Url,
        profile_name: &str,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        let chain = profile_chain(&self.global_ctx, profile_name, self.base_dialer())?;

        let default_port = protocol_default_port(url.scheme()).unwrap_or(11010);
        // Preserve raw domain name so DNS resolves remotely at the proxy exit.
        let final_target = url_to_proxy_target(url, default_port)?;
        let mut stream = chain.connect(&final_target).await?;

        // If the target URL itself uses ws:// or wss://, layer TLS/WebSocket on the proxied stream.
        if matches!(url.scheme(), "ws" | "wss") {
            let transport_cfg = TransportConfig {
                tls: url.scheme() == "wss",
                sni: query_param(url, "sni"),
                alpn: Vec::new(),
                insecure_skip_verify: query_bool(url, "insecure"),
                ws: true,
                ws_path: Some(if url.path().is_empty() {
                    "/".to_owned()
                } else {
                    url.path().to_owned()
                }),
                ws_host: query_param(url, "ws_host"),
                ..Default::default()
            };
            if let Some(transport) = transport_cfg.build(&final_target.host())? {
                stream = transport.wrap(stream).await?;
            }
        }

        let tunnel_type = format!("{}+proxy", url.scheme());
        Ok(wrap_box_stream_as_tunnel(
            stream,
            tunnel_type,
            None,
            url.clone(),
        ))
    }

    async fn connect_direct_ss(&self, url: &Url) -> anyhow::Result<Box<dyn Tunnel>> {
        let inner_target = match query_param(url, "target") {
            Some(raw) if !raw.is_empty() => ProxyTarget::parse_host_port(&raw)?,
            _ => ProxyTarget::SocketAddr(SocketAddr::from(([127, 0, 0, 1], 11010))),
        };
        let hop = parse_ss_uri(url.as_str())?;
        let tunnel_type = match &hop.protocol {
            ProxyHopProtocolConfig::Ss2022 { .. } => "ss2022".to_owned(),
            _ => "ss".to_owned(),
        };
        let chain = ProxyChain::from_config(
            &ProxyProfileConfig {
                name: tunnel_type.clone(),
                hops: vec![hop],
            },
            self.base_dialer(),
        )?;
        let stream = chain.connect(&inner_target).await?;
        Ok(wrap_box_stream_as_tunnel(
            stream,
            tunnel_type,
            None,
            url.clone(),
        ))
    }

    async fn connect_direct_ss2022(&self, url: &Url) -> anyhow::Result<Box<dyn Tunnel>> {
        let (cipher, psk) = parse_ss2022_url_credentials(url)?;
        let connector = Ss2022Connector::from_base64(cipher, &psk)?;
        let server_target = url_to_proxy_target(url, 8388)?;
        let inner_target = match query_param(url, "target") {
            Some(raw) if !raw.is_empty() => ProxyTarget::parse_host_port(&raw)?,
            _ => ProxyTarget::SocketAddr(SocketAddr::from(([127, 0, 0, 1], 11010))),
        };

        let raw_stream = self.base_dialer().dial(&server_target).await?;
        let stream = connector.connect(raw_stream, &inner_target).await?;
        Ok(wrap_box_stream_as_tunnel(
            stream,
            "ss2022".to_owned(),
            None,
            url.clone(),
        ))
    }

    async fn connect_direct_vless(&self, url: &Url) -> anyhow::Result<Box<dyn Tunnel>> {
        let inner_target = match query_param(url, "target") {
            Some(raw) if !raw.is_empty() => ProxyTarget::parse_host_port(&raw)?,
            _ => ProxyTarget::SocketAddr(SocketAddr::from(([127, 0, 0, 1], 11010))),
        };

        let chain = ProxyChain::from_config(
            &ProxyProfileConfig {
                name: "vless".into(),
                hops: vec![vless_url_hop(url)?],
            },
            self.base_dialer(),
        )?;
        let stream = chain.connect(&inner_target).await?;
        Ok(wrap_box_stream_as_tunnel(
            stream,
            "vless".to_owned(),
            None,
            url.clone(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use easytier_core::{
        connectivity::{manual::ManualConnectorHost as _, protocol::ServerProtocolUpgrade},
        listener::{
            ExternalListenerFactory as _, ExternalListenerRequest, transport::AcceptedTransport,
        },
        packet::ZCPacket,
        socket::SocketContext,
    };
    use futures::{SinkExt as _, StreamExt as _};

    use crate::{
        common::{config::TomlConfig, global_ctx::GlobalCtx},
        instance::{host::native_instance_host, listeners::RuntimeExternalListenerFactory},
        tunnel::protocol::runtime_server_protocol_upgrader,
    };

    use super::*;

    #[test]
    fn vless_profile_preserves_vision_flow_and_builds_reality() {
        let profile = r#"
[[proxy_profile]]
name = "vision"
[[proxy_profile.hops]]
server = "example.test:443"
protocol = "vless"
uuid = "00000000-0000-0000-0000-000000000001"
flow = "xtls-rprx-vision"
[proxy_profile.hops.transport]
tls = true
"#;
        let dialer = Arc::new(easytier_proxy::TcpBaseDialer::default());
        let cfg = TomlConfig::new_from_str(profile).unwrap();
        let converted = convert_profile_config(&cfg.get_proxy_profiles()[0]).unwrap();
        assert!(matches!(
            &converted.hops[0].protocol,
            ProxyHopProtocolConfig::Vless { flow: Some(flow), .. } if flow == "xtls-rprx-vision"
        ));
        assert!(ProxyChain::from_config(&converted, dialer.clone()).is_ok());

        let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42; 32]);
        let short_id = "0123456789abcdef";
        let profile =
            format!("{profile}pbk = \"{public_key}\"\nsid = \"{short_id}\"\nfp = \"chrome\"\n");
        let cfg = TomlConfig::new_from_str(&profile).unwrap();
        let profiles = cfg.get_proxy_profiles();
        let debug = format!("{profiles:?}");
        assert!(!debug.contains(&public_key));
        assert!(!debug.contains(short_id));
        #[cfg(feature = "web-client")]
        {
            let redacted = cfg.dump_redacted();
            assert!(!redacted.contains(&public_key));
            assert!(!redacted.contains(short_id));
        }
        let converted = convert_profile_config(&profiles[0]).unwrap();
        assert_eq!(
            converted.hops[0].transport.reality_public_key.as_deref(),
            Some(public_key.as_str())
        );
        assert_eq!(
            converted.hops[0].transport.reality_short_id.as_deref(),
            Some(short_id)
        );
        assert!(ProxyChain::from_config(&converted, dialer).is_ok());
    }

    #[test]
    fn vless_url_builds_reality_and_redacts_credentials() {
        let uuid = Uuid::new_v4();
        let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42; 32]);
        let short_id = "abcd";
        let mut url = Url::parse(&format!("vless://{uuid}@example.test?security=reality")).unwrap();
        assert!(vless_url_hop(&url).is_err());
        url.query_pairs_mut().extend_pairs([
            ("pbk", public_key.as_str()),
            ("sid", short_id),
            ("fp", "chrome"),
            ("sni", "cover.example.test"),
            ("type", "tcp"),
            ("flow", "xtls-rprx-vision"),
        ]);
        let hop = vless_url_hop(&url).unwrap();
        assert!(matches!(
            &hop.protocol,
            ProxyHopProtocolConfig::Vless { uuid: parsed, flow: Some(flow) }
                if *parsed == uuid && flow == "xtls-rprx-vision"
        ));
        assert!(
            ProxyChain::from_config(
                &ProxyProfileConfig {
                    name: "vless".into(),
                    hops: vec![hop]
                },
                Arc::new(easytier_proxy::TcpBaseDialer::default()),
            )
            .is_ok()
        );
        let sanitized = sanitize_url_for_info(&url);
        assert!(!sanitized.as_str().contains(&uuid.to_string()));
        assert!(!sanitized.as_str().contains(&public_key));
        assert!(!sanitized.as_str().contains(short_id));
        assert_eq!(
            query_param(&sanitized, "sni").as_deref(),
            Some("cover.example.test")
        );
    }

    /// Minimal loopback SOCKS5h server that asserts the client sent a DOMAIN target
    /// (ATYP=0x03) rather than resolving locally, then relays to `upstream_addr`.
    async fn run_mock_socks5h_server(
        listener: tokio::net::TcpListener,
        expected_domain: String,
        expected_port: u16,
        upstream_addr: SocketAddr,
    ) {
        let (mut client, _) = listener.accept().await.unwrap();
        // Greeting: [VER=5, NMETHODS, METHODS...]
        let mut hdr = [0u8; 2];
        client.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x05);
        let mut methods = vec![0u8; hdr[1] as usize];
        client.read_exact(&mut methods).await.unwrap();
        // Reply: no auth required
        client.write_all(&[0x05, 0x00]).await.unwrap();

        // Request: [VER=5, CMD=1, RSV=0, ATYP]
        let mut req = [0u8; 4];
        client.read_exact(&mut req).await.unwrap();
        assert_eq!(req[0], 0x05);
        assert_eq!(req[1], 0x01);
        // Must be DOMAIN (0x03) — proves NO local DNS resolution occurred!
        assert_eq!(
            req[3], 0x03,
            "SOCKS5 client must pass unresolved domain (ATYP=0x03)"
        );
        let mut len_buf = [0u8; 1];
        client.read_exact(&mut len_buf).await.unwrap();
        let mut domain_buf = vec![0u8; len_buf[0] as usize];
        client.read_exact(&mut domain_buf).await.unwrap();
        let mut port_buf = [0u8; 2];
        client.read_exact(&mut port_buf).await.unwrap();
        assert_eq!(std::str::from_utf8(&domain_buf).unwrap(), expected_domain);
        assert_eq!(u16::from_be_bytes(port_buf), expected_port);

        let mut upstream = tokio::net::TcpStream::connect(upstream_addr).await.unwrap();
        // Reply: succeeded, bound 0.0.0.0:0
        client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }

    #[tokio::test]
    async fn e2e_connect_external_tunnel_via_socks5h_profile_preserves_remote_dns_and_exchanges_packets()
     {
        // 1. Start an EasyTier framed TCP echo server (the remote EasyTier peer).
        let peer_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        let peer_task = tokio::spawn(async move {
            let (sock, _) = peer_listener.accept().await.unwrap();
            let tunnel = wrap_box_stream_as_tunnel(
                Box::new(sock),
                "tcp".to_owned(),
                None,
                format!("tcp://{peer_addr}").parse().unwrap(),
            );
            crate::tunnel::common::tests::_tunnel_echo_server(tunnel, true).await;
        });

        // 2. Start a loopback SOCKS5h proxy that checks ATYP=DOMAIN and forwards to `peer_addr`.
        let socks_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let socks_task = tokio::spawn(run_mock_socks5h_server(
            socks_listener,
            "remote-peer.example.invalid".to_owned(),
            11010,
            peer_addr,
        ));

        // 3. Configure [[proxy_profile]] via TOML and verify redacted Debug.
        let toml_str = format!(
            r#"
[[proxy_profile]]
name = "socks-edge"

[[proxy_profile.hops]]
server = "{socks_addr}"
protocol = "socks5"
"#
        );
        let cfg = TomlConfig::new_from_str(&toml_str).unwrap();
        let profiles = cfg.get_proxy_profiles();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "socks-edge");

        let global_ctx = Arc::new(GlobalCtx::new(cfg));
        let host = native_instance_host(global_ctx);

        // 4. Dial an unresolvable domain through ?proxy=socks-edge via connect_external_tunnel.
        let url: Url = "tcp://remote-peer.example.invalid:11010?proxy=socks-edge"
            .parse()
            .unwrap();
        let tunnel = host
            .connect_external_tunnel(&url)
            .await
            .unwrap()
            .expect("host must handle ?proxy= URL via connect_external_tunnel");

        let (mut recv, mut send) = tunnel.split();
        send.send(ZCPacket::new_with_payload(b"hello over socks5h proxy"))
            .await
            .unwrap();
        let reply = recv.next().await.unwrap().unwrap();
        assert_eq!(reply.payload(), b"hello over socks5h proxy".as_slice());

        send.close().await.unwrap();
        peer_task.await.unwrap();
        socks_task.await.unwrap();
    }

    #[tokio::test]
    async fn e2e_connect_external_tunnel_to_ss2022_stealth_listener() {
        let psk = BASE64_STANDARD.encode([0x42u8; 32]);
        let listen_url: Url = format!("ss2022://2022-blake3-aes-256-gcm:{psk}@127.0.0.1:0")
            .parse()
            .unwrap();

        let factory = RuntimeExternalListenerFactory;
        let mut listener = factory.create(ExternalListenerRequest {
            url: listen_url,
            socket_context: SocketContext::default(),
        });
        listener.listen().await.unwrap();
        let bound_url = listener.local_url();

        let global_ctx = Arc::new(GlobalCtx::new(TomlConfig::default()));
        let server_upgrader = runtime_server_protocol_upgrader(global_ctx.clone());
        let host = native_instance_host(global_ctx);

        let server_task = tokio::spawn(async move {
            let AcceptedTransport::Tcp {
                socket, local_url, ..
            } = listener.accept().await.unwrap()
            else {
                panic!("ss2022 listener must yield TCP transport");
            };
            let ServerProtocolUpgrade::Tunnel(tunnel) = server_upgrader
                .upgrade_tcp(socket, local_url)
                .await
                .unwrap()
            else {
                panic!("ss2022 server must upgrade directly to a tunnel");
            };
            crate::tunnel::common::tests::_tunnel_echo_server(tunnel, true).await;
        });

        let tunnel = host
            .connect_external_tunnel(&bound_url)
            .await
            .unwrap()
            .expect("host must handle ss2022:// URL");
        // Ensure credentials are redacted in TunnelInfo.
        let info_str = format!("{:?}", tunnel.info());
        assert!(!info_str.contains(&psk));

        let (mut recv, mut send) = tunnel.split();
        send.send(ZCPacket::new_with_payload(b"hello over ss2022"))
            .await
            .unwrap();
        let reply = recv.next().await.unwrap().unwrap();
        assert_eq!(reply.payload(), b"hello over ss2022".as_slice());

        send.close().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn e2e_connect_external_tunnel_to_vless_listener_and_http_fallback() {
        // 1. Start a mock HTTP backend for VLESS fallback probes.
        let web_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let web_addr = web_listener.local_addr().unwrap();
        let web_task = tokio::spawn(async move {
            let (mut sock, _) = web_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 128];
            let n = sock.read(&mut req_buf).await.unwrap();
            assert!(
                std::str::from_utf8(&req_buf[..n])
                    .unwrap()
                    .starts_with("GET / ")
            );
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();
            let _ = sock.shutdown().await;
        });

        // 2. Start VLESS listener with ?fallback=<web_addr>.
        let uuid = Uuid::new_v4();
        let listen_url: Url = format!("vless://{uuid}@127.0.0.1:0?fallback={web_addr}")
            .parse()
            .unwrap();
        let factory = RuntimeExternalListenerFactory;
        let mut listener = factory.create(ExternalListenerRequest {
            url: listen_url,
            socket_context: SocketContext::default(),
        });
        listener.listen().await.unwrap();
        let bound_url = listener.local_url();
        let bound_port = bound_url.port().unwrap();

        let global_ctx = Arc::new(GlobalCtx::new(TomlConfig::default()));
        let server_upgrader = runtime_server_protocol_upgrader(global_ctx.clone());
        let host = native_instance_host(global_ctx);

        let server_task = tokio::spawn(async move {
            // Connection 1: valid VLESS client -> echo tunnel
            let AcceptedTransport::Tcp {
                socket, local_url, ..
            } = listener.accept().await.unwrap()
            else {
                panic!("vless listener must yield TCP transport");
            };
            let ServerProtocolUpgrade::Tunnel(tunnel) = server_upgrader
                .upgrade_tcp(socket, local_url)
                .await
                .unwrap()
            else {
                panic!("vless server must upgrade directly to a tunnel");
            };
            crate::tunnel::common::tests::_tunnel_echo_server(tunnel, true).await;

            // Connection 2: unauthorized HTTP probe -> transparent fallback
            let AcceptedTransport::Tcp {
                socket, local_url, ..
            } = listener.accept().await.unwrap()
            else {
                panic!("vless listener must yield TCP transport");
            };
            assert!(
                server_upgrader
                    .upgrade_tcp(socket, local_url)
                    .await
                    .is_err(),
                "fallback probe must not admit an EasyTier tunnel"
            );
        });

        // 3. Valid VLESS client connects via connect_external_tunnel and exchanges ZCPackets.
        let client_url: Url = format!("vless://{uuid}@127.0.0.1:{bound_port}")
            .parse()
            .unwrap();
        let tunnel = host
            .connect_external_tunnel(&client_url)
            .await
            .unwrap()
            .expect("host must handle vless:// URL");
        let info_str = format!("{:?}", tunnel.info());
        assert!(!info_str.contains(&uuid.to_string()));

        let (mut recv, mut send) = tunnel.split();
        send.send(ZCPacket::new_with_payload(b"hello over vless"))
            .await
            .unwrap();
        let reply = recv.next().await.unwrap().unwrap();
        assert_eq!(reply.payload(), b"hello over vless".as_slice());
        send.close().await.unwrap();

        // 4. Raw HTTP probe hits the same VLESS port and receives the mock web backend's response.
        let mut probe = tokio::net::TcpStream::connect(("127.0.0.1", bound_port))
            .await
            .unwrap();
        probe
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        probe.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        drop(probe);

        web_task.await.unwrap();
        server_task.await.unwrap();
    }

    #[test]
    fn resolve_zone_proxy_profiles_exact_and_wildcard_fallback() {
        let zone_proxies = vec![
            CoreZoneProxyConfig {
                target_zone: "jp".to_owned(),
                profiles: vec!["jp_ss2022_1".to_owned(), "jp_vless_1".to_owned()],
                parallel_conns_per_profile: 2,
                max_active_profiles: 2,
                probe_url: String::new(),
                ..Default::default()
            },
            CoreZoneProxyConfig {
                target_zone: "*".to_owned(),
                profiles: vec!["intl_mixed".to_owned()],
                probe_url: String::new(),
                ..Default::default()
            },
        ];
        assert_eq!(resolve_zone_proxy_target_parallel(&zone_proxies, "jp"), 4);
        assert_eq!(resolve_zone_proxy_target_parallel(&zone_proxies, "us"), 1);

        assert_eq!(
            resolve_zone_proxy_profiles(&zone_proxies, "jp"),
            vec!["jp_ss2022_1".to_owned(), "jp_vless_1".to_owned()]
        );
        assert_eq!(
            resolve_zone_proxy_profiles(&zone_proxies, "JP"),
            vec!["jp_ss2022_1".to_owned(), "jp_vless_1".to_owned()]
        );
        // Unmapped zone falls back to "*"
        assert_eq!(
            resolve_zone_proxy_profiles(&zone_proxies, "us"),
            vec!["intl_mixed".to_owned()]
        );

        // Fallback to "overseas" when "*" is absent
        let overseas_only = vec![CoreZoneProxyConfig {
            target_zone: "overseas".to_owned(),
            profiles: vec!["overseas_vless".to_owned()],
            probe_url: String::new(),
            ..Default::default()
        }];
        assert_eq!(
            resolve_zone_proxy_profiles(&overseas_only, "sg"),
            vec!["overseas_vless".to_owned()]
        );

        // Cooldown moves failed profile to the back of the candidate list
        let pool = ZoneProxyPool::new(Duration::from_secs(30));
        pool.mark_failed("jp_ss2022_1");
        assert!(pool.is_cooling_down("jp_ss2022_1"));
        assert!(!pool.is_cooling_down("jp_vless_1"));
        assert_eq!(
            pool.ordered_profiles(&zone_proxies, "jp"),
            vec!["jp_vless_1".to_owned(), "jp_ss2022_1".to_owned()]
        );
        pool.mark_healthy("jp_ss2022_1");
        assert!(!pool.is_cooling_down("jp_ss2022_1"));
        assert_eq!(
            pool.ordered_profiles(&zone_proxies, "jp"),
            vec!["jp_ss2022_1".to_owned(), "jp_vless_1".to_owned()]
        );
    }

    #[tokio::test]
    async fn e2e_zone_proxy_pool_fails_over_from_dead_ss2022_to_live_vless() {
        use easytier_proxy::protocol::vless::{VlessAcceptOutcome, VlessServer};

        // 1. Start a remote EasyTier framed TCP echo server (simulating a JP peer's tcp://11010 listener).
        let peer_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        let peer_task = tokio::spawn(async move {
            let (sock, _) = peer_listener.accept().await.unwrap();
            let tunnel = wrap_box_stream_as_tunnel(
                Box::new(sock),
                "tcp".to_owned(),
                None,
                format!("tcp://{peer_addr}").parse().unwrap(),
            );
            crate::tunnel::common::tests::_tunnel_echo_server(tunnel, true).await;
        });

        // 2. Reserve and immediately drop a TCP port to simulate a dead SS-2022 proxy server.
        let dead_ss_addr = {
            let tmp = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            tmp.local_addr().unwrap()
        };

        // 3. Start a live VLESS outbound proxy server that forwards to the requested target.
        let vless_uuid = Uuid::new_v4();
        let vless_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let vless_server = VlessServer::new([vless_uuid]);
        let vless_task = tokio::spawn(async move {
            let (sock, _) = vless_listener.accept().await.unwrap();
            let VlessAcceptOutcome::Proxy {
                target, mut stream, ..
            } = vless_server.accept(Box::new(sock)).await.unwrap()
            else {
                panic!("expected authenticated VLESS proxy request");
            };
            assert_eq!(target, ProxyTarget::SocketAddr(peer_addr));
            let mut upstream = tokio::net::TcpStream::connect(peer_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        });

        // 4. Configure [[proxy_profile]] + [[zone_proxy]] with dead_ss2022 first and live_vless second.
        let psk = BASE64_STANDARD.encode([0x11u8; 32]);
        let toml_str = format!(
            r#"
[[proxy_profile]]
name = "dead_ss2022"
[[proxy_profile.hops]]
server = "{dead_ss_addr}"
protocol = "ss2022"
cipher = "2022-blake3-aes-256-gcm"
psk = "{psk}"

[[proxy_profile]]
name = "live_vless"
[[proxy_profile.hops]]
server = "{vless_addr}"
protocol = "vless"
uuid = "{vless_uuid}"

[[zone_proxy]]
target_zone = "jp"
profiles = ["dead_ss2022", "live_vless"]
"#
        );
        let cfg = TomlConfig::new_from_str(&toml_str).unwrap();
        let global_ctx = Arc::new(GlobalCtx::new(cfg));
        let host = native_instance_host(global_ctx);

        // 5. Dial tcp://<peer_addr>?proxy=zone:jp — must fail over from dead_ss2022 to live_vless.
        let url: Url = format!("tcp://{peer_addr}?proxy=zone:jp").parse().unwrap();
        let tunnel = host
            .connect_external_tunnel(&url)
            .await
            .unwrap()
            .expect("host must handle ?proxy=zone:jp via connect_external_tunnel");

        let (mut recv, mut send) = tunnel.split();
        send.send(ZCPacket::new_with_payload(
            b"hello over zone proxy failover",
        ))
        .await
        .unwrap();
        let reply = recv.next().await.unwrap().unwrap();
        assert_eq!(
            reply.payload(),
            b"hello over zone proxy failover".as_slice()
        );

        send.close().await.unwrap();
        peer_task.await.unwrap();
        vless_task.await.unwrap();
    }

    async fn accept_test_socks5(mut stream: BoxStream) -> ProxyResult<(ProxyTarget, BoxStream)> {
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).await?;
        let mut request = [0; 10];
        stream.read_exact(&mut request).await?;
        assert_eq!(request[..4], [5, 1, 0, 1]);
        let (target, _) = ProxyTarget::read_socks_addr_slice(&request[3..])?;
        stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
        Ok((target, stream))
    }

    async fn spawn_zone_test_proxy<A, F>(
        probe_addr: SocketAddr,
        delay_ms: u64,
        peer_paths: tokio::sync::mpsc::UnboundedSender<&'static str>,
        name: &'static str,
        accept: A,
    ) -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicBool>,
        tokio::task::JoinHandle<()>,
    )
    where
        A: Fn(BoxStream) -> F + Send + 'static,
        F: std::future::Future<Output = ProxyResult<(ProxyTarget, BoxStream)>> + Send + 'static,
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let blackhole = Arc::new(AtomicBool::new(false));
        let fail_new_connections = blackhole.clone();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if fail_new_connections.load(Ordering::Relaxed) {
                    tokio::spawn(async move {
                        let mut tcp = tcp;
                        let _ = tokio::io::copy(&mut tcp, &mut tokio::io::sink()).await;
                    });
                    continue;
                }
                let accept = accept(Box::new(tcp));
                let peer_paths = peer_paths.clone();
                tokio::spawn(async move {
                    let (target, mut client) = accept.await.unwrap();
                    let ProxyTarget::SocketAddr(target) = target else {
                        panic!("expected loopback test target");
                    };
                    if target == probe_addr {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    } else {
                        peer_paths.send(name).unwrap();
                    }
                    let mut upstream = tokio::net::TcpStream::connect(target).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        (addr, blackhole, task)
    }

    #[tokio::test]
    async fn zone_proxy_probes_rank_mixed_profiles_and_fail_over() {
        use easytier_proxy::protocol::{
            ss_aead::SsAeadServer,
            ss2022::Ss2022Server,
            vless::{VlessAcceptOutcome, VlessServer},
        };

        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe.local_addr().unwrap();
        let probe_task = tokio::spawn(async move {
            let request = format!(
                "GET /generate_204?test=1 HTTP/1.1\r\nHost: {probe_addr}\r\nConnection: close\r\n\r\n"
            );
            while let Ok((mut tcp, _)) = probe.accept().await {
                let request = request.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0; request.len()];
                    tcp.read_exact(&mut buf).await.unwrap();
                    assert_eq!(buf, request.as_bytes());
                    tcp.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                });
            }
        });

        let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let peer_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = peer.accept().await {
                let tunnel = wrap_box_stream_as_tunnel(
                    Box::new(tcp),
                    "tcp".to_owned(),
                    None,
                    format!("tcp://{peer_addr}").parse().unwrap(),
                );
                tokio::spawn(crate::tunnel::common::tests::_tunnel_echo_server(
                    tunnel, false,
                ));
            }
        });

        let (paths, mut used_path) = tokio::sync::mpsc::unbounded_channel();
        let ss = SsAeadServer::new(SsAeadCipher::Aes128Gcm, "probe-test-password");
        let (ss_addr, blackhole_ss, ss_task) =
            spawn_zone_test_proxy(probe_addr, 0, paths.clone(), "ss", move |stream| {
                let ss = ss.clone();
                async move { ss.accept(stream).await }
            })
            .await;
        let key = [0x11; 32];
        let ss2022 = Ss2022Server::new(Ss2022Cipher::Aes256Gcm, key);
        let (ss2022_addr, _, ss2022_task) =
            spawn_zone_test_proxy(probe_addr, 80, paths.clone(), "ss2022", move |stream| {
                let ss2022 = ss2022.clone();
                async move { ss2022.accept(stream).await }
            })
            .await;
        let (socks_addr, _, socks_task) =
            spawn_zone_test_proxy(probe_addr, 160, paths.clone(), "socks5", accept_test_socks5)
                .await;
        let uuid = Uuid::new_v4();
        let vless = Arc::new(VlessServer::new([uuid]));
        let (vless_addr, _, vless_task) =
            spawn_zone_test_proxy(probe_addr, 240, paths, "vless", move |stream| {
                let vless = vless.clone();
                async move {
                    match vless.accept(stream).await? {
                        VlessAcceptOutcome::Proxy { target, stream, .. } => Ok((target, stream)),
                        _ => panic!("expected authenticated VLESS proxy request"),
                    }
                }
            })
            .await;

        let psk = BASE64_STANDARD.encode(key);
        let cfg = TomlConfig::new_from_str(&format!(
            r#"
[[proxy_profile]]
name = "ss"
[[proxy_profile.hops]]
server = "{ss_addr}"
protocol = "shadowsocks"
cipher = "aes-128-gcm"
password = "probe-test-password"

[[proxy_profile]]
name = "ss2022"
[[proxy_profile.hops]]
server = "{ss2022_addr}"
protocol = "ss2022"
cipher = "2022-blake3-aes-256-gcm"
psk = "{psk}"

[[proxy_profile]]
name = "socks5"
[[proxy_profile.hops]]
server = "{socks_addr}"
protocol = "socks5"

[[proxy_profile]]
name = "vless"
[[proxy_profile.hops]]
server = "{vless_addr}"
protocol = "vless"
uuid = "{uuid}"

[[zone_proxy]]
target_zone = "jp"
profiles = ["vless", "socks5", "ss2022", "ss"]
probe_interval_secs = 1
probe_timeout_ms = 650
probe_url = "http://{probe_addr}/generate_204?test=1"
"#
        ))
        .unwrap();
        let global_ctx = Arc::new(GlobalCtx::new(cfg));
        let zones = global_ctx.config.get_zone_proxies();
        let connector = ProxyTunnelConnector::new(global_ctx, SocketContext::default());
        let pool = &connector.zone_pool;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let all_healthy = pool
                    .state
                    .lock()
                    .unwrap()
                    .probes
                    .get(&zones[0].probe_url)
                    .is_some_and(|profiles| {
                        profiles.len() == 4
                            && profiles
                                .values()
                                .all(|health| matches!(health, ProbeHealth::Healthy(_)))
                    });
                if all_healthy {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all four proxies should complete their probes");
        assert_eq!(
            pool.ordered_profiles(&zones, "jp"),
            ["ss", "ss2022", "socks5", "vless"]
        );

        let url = format!("tcp://{peer_addr}?proxy=zone:jp").parse().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let primary = connector.connect(&url).await.unwrap();
            assert_eq!(used_path.recv().await, Some("ss"));
            blackhole_ss.store(true, std::sync::atomic::Ordering::Relaxed);
            let failed_over = ["ss2022", "socks5", "vless", "ss"];
            while pool.ordered_profiles(&zones, "jp") != failed_over {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let backup = connector.connect(&url).await.unwrap();
            assert_eq!(used_path.recv().await, Some("ss2022"));

            for tunnel in [primary, backup] {
                let (mut recv, mut send) = tunnel.split();
                send.send(ZCPacket::new_with_payload(b"hello after probe failover"))
                    .await
                    .unwrap();
                assert_eq!(
                    recv.next().await.unwrap().unwrap().payload(),
                    b"hello after probe failover"
                );
                send.close().await.unwrap();
            }
        })
        .await
        .expect("probes should fail over while established tunnels remain usable");

        for task in [
            ss_task,
            ss2022_task,
            socks_task,
            vless_task,
            peer_task,
            probe_task,
        ] {
            task.abort();
        }
    }

    fn probed_zone(profiles: &[&str], max_active: usize, url: &str) -> CoreZoneProxyConfig {
        CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            profiles: profiles.iter().map(|p| (*p).to_owned()).collect(),
            max_active_profiles: max_active,
            probe_url: url.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn zone_proxy_pool_spreads_across_the_fastest_active_profiles() {
        let zones = [probed_zone(&["slow", "fast", "mid"], 2, "http://probe/")];
        let pool = ZoneProxyPool::default_pool();
        for (profile, ms) in [("slow", 300), ("fast", 10), ("mid", 14)] {
            pool.record_probe("http://probe/", profile, Some(Duration::from_millis(ms)));
        }
        assert_eq!(pool.ordered_profiles(&zones, "jp"), ["fast", "mid", "slow"]);
        assert_eq!(pool.ordered_profiles(&zones, "jp"), ["mid", "fast", "slow"]);
        assert_eq!(pool.ordered_profiles(&zones, "jp"), ["fast", "mid", "slow"]);
    }

    #[test]
    fn zone_proxy_probe_schedule_is_one_loop_per_profile() {
        let mut fast = probed_zone(&["a"], 1, "http://two/");
        fast.probe_interval_secs = 10;
        let mut disabled = probed_zone(&["off"], 1, "http://one/");
        disabled.probe_interval_secs = 0;
        let schedule =
            zone_probe_schedule(&[probed_zone(&["a", "b"], 1, "http://one/"), fast, disabled]);
        assert_eq!(schedule.len(), 2);
        assert_eq!(schedule["a"].urls.len(), 2);
        assert_eq!(schedule["a"].interval, Duration::from_secs(10));
        assert_eq!(schedule["b"].interval, Duration::from_secs(60));
    }

    #[test]
    fn zone_proxy_probe_delay_is_jittered_and_backs_off_to_a_cap() {
        for (failures, base) in [(0, 60), (1, 120), (2, 240), (3, 480), (u32::MAX, 480)] {
            let samples: Vec<_> = (0..64)
                .map(|_| zone_probe_delay(Duration::from_secs(60), failures))
                .collect();
            let range = Duration::from_secs(base * 4 / 5)..=Duration::from_secs(base * 6 / 5);
            assert!(samples.iter().all(|d| range.contains(d)), "{samples:?}");
            assert!(samples.iter().any(|d| *d != samples[0]));
        }
    }

    #[test]
    fn zone_proxy_pool_round_robins_healthy_profiles() {
        let zone_proxies = vec![CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            profiles: vec![
                "jp_ss2022_1".to_owned(),
                "jp_vless_1".to_owned(),
                "jp_vless_2".to_owned(),
            ],
            max_active_profiles: 3,
            probe_url: String::new(),
            ..Default::default()
        }];
        assert_eq!(resolve_zone_proxy_target_parallel(&zone_proxies, "jp"), 3);
        let pool = ZoneProxyPool::new(Duration::from_secs(30));

        assert_eq!(
            pool.ordered_profiles(&zone_proxies, "jp"),
            vec!["jp_ss2022_1", "jp_vless_1", "jp_vless_2"]
        );
        assert_eq!(
            pool.ordered_profiles(&zone_proxies, "jp"),
            vec!["jp_vless_1", "jp_vless_2", "jp_ss2022_1"]
        );
        assert_eq!(
            pool.ordered_profiles(&zone_proxies, "jp"),
            vec!["jp_vless_2", "jp_ss2022_1", "jp_vless_1"]
        );
    }

    #[tokio::test]
    async fn zone_proxy_pool_blackhole_cancellation_marks_cooldown_and_fails_over_to_vless() {
        use easytier_proxy::protocol::vless::{VlessAcceptOutcome, VlessServer};

        // 1. Remote EasyTier framed TCP echo server.
        let peer_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        let peer_task = tokio::spawn(async move {
            let (sock, _) = peer_listener.accept().await.unwrap();
            let tunnel = wrap_box_stream_as_tunnel(
                Box::new(sock),
                "tcp".to_owned(),
                None,
                format!("tcp://{peer_addr}").parse().unwrap(),
            );
            crate::tunnel::common::tests::_tunnel_echo_server(tunnel, true).await;
        });

        // 2. Simulated blackhole SS-2022 proxy: accepts TCP and never responds to WS upgrade,
        //    so `connect_via_profile` hangs until cancelled by an outer timeout.
        let blackhole_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let blackhole_addr = blackhole_listener.local_addr().unwrap();
        let blackhole_task = tokio::spawn(async move {
            let (_sock, _) = blackhole_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        // 3. Live VLESS backup proxy.
        let vless_uuid = Uuid::new_v4();
        let vless_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let vless_addr = vless_listener.local_addr().unwrap();
        let vless_server = VlessServer::new([vless_uuid]);
        let vless_task = tokio::spawn(async move {
            let (sock, _) = vless_listener.accept().await.unwrap();
            let VlessAcceptOutcome::Proxy {
                target, mut stream, ..
            } = vless_server.accept(Box::new(sock)).await.unwrap()
            else {
                panic!("expected authenticated VLESS proxy request");
            };
            assert_eq!(target, ProxyTarget::SocketAddr(peer_addr));
            let mut upstream = tokio::net::TcpStream::connect(peer_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        });

        // 4. Configure dead_blackhole_ss2022 primary + live_vless backup.
        let psk = BASE64_STANDARD.encode([0x22u8; 32]);
        let toml_str = format!(
            r#"
[[proxy_profile]]
name = "dead_blackhole_ss2022"
[[proxy_profile.hops]]
server = "{blackhole_addr}"
protocol = "ss2022"
cipher = "2022-blake3-aes-256-gcm"
psk = "{psk}"
[proxy_profile.hops.transport]
ws = true

[[proxy_profile]]
name = "live_vless"
[[proxy_profile.hops]]
server = "{vless_addr}"
protocol = "vless"
uuid = "{vless_uuid}"

[[zone_proxy]]
target_zone = "jp"
profiles = ["dead_blackhole_ss2022", "live_vless"]
"#
        );
        let cfg = TomlConfig::new_from_str(&toml_str).unwrap();
        let global_ctx = Arc::new(GlobalCtx::new(cfg));
        let connector = ProxyTunnelConnector::new(global_ctx, SocketContext::default());
        let url: Url = format!("tcp://{peer_addr}?proxy=zone:jp").parse().unwrap();

        // 5. Outer 100ms timeout cancels connect_via_zone_pool mid-dial on dead_blackhole_ss2022.
        let cancelled = tokio::time::timeout(
            Duration::from_millis(100),
            connector.connect_via_zone_pool(&url, "jp"),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "outer timeout must cancel the hanging blackhole dial"
        );
        assert!(
            connector.zone_pool.is_cooling_down("dead_blackhole_ss2022"),
            "AttemptCooldownGuard must mark cancelled blackhole profile unhealthy on Drop"
        );
        assert!(!connector.zone_pool.is_cooling_down("live_vless"));

        // 6. Very next connect_via_zone_pool call must immediately select live_vless and succeed.
        let tunnel = tokio::time::timeout(
            Duration::from_secs(2),
            connector.connect_via_zone_pool(&url, "jp"),
        )
        .await
        .expect("failover to live_vless must not stall on blackholed primary")
        .expect("live_vless backup must succeed");

        let (mut recv, mut send) = tunnel.split();
        send.send(ZCPacket::new_with_payload(b"hello after blackhole cancel"))
            .await
            .unwrap();
        let reply = recv.next().await.unwrap().unwrap();
        assert_eq!(reply.payload(), b"hello after blackhole cancel".as_slice());

        send.close().await.unwrap();
        blackhole_task.abort();
        peer_task.await.unwrap();
        vless_task.await.unwrap();
    }

    #[tokio::test]
    async fn e2e_zone_proxy_blackhole_failover_staggered_happy_eyeballs() {
        use easytier_proxy::protocol::ss2022::Ss2022Server;

        // 1. Remote EasyTier framed TCP echo server.
        let peer_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        let peer_task = tokio::spawn(async move {
            let (sock, _) = peer_listener.accept().await.unwrap();
            let tunnel = wrap_box_stream_as_tunnel(
                Box::new(sock),
                "tcp".to_owned(),
                None,
                format!("tcp://{peer_addr}").parse().unwrap(),
            );
            crate::tunnel::common::tests::_tunnel_echo_server(tunnel, true).await;
        });

        // 2. Blackholed proxy: accepts TCP and never responds to WS upgrade,
        //    simulating a GFW-dropped/blackholed endpoint that hangs indefinitely.
        let blackhole_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let blackhole_addr = blackhole_listener.local_addr().unwrap();
        let blackhole_task = tokio::spawn(async move {
            let (_sock, _) = blackhole_listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        // 3. Live SS-2022 backup proxy.
        let key = [0x33u8; 32];
        let psk = BASE64_STANDARD.encode(key);
        let ss_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let ss_addr = ss_listener.local_addr().unwrap();
        let ss_server = Ss2022Server::new(Ss2022Cipher::Aes256Gcm, key);
        let ss_task = tokio::spawn(async move {
            let (sock, _) = ss_listener.accept().await.unwrap();
            let (target, mut stream) = ss_server.accept(Box::new(sock)).await.unwrap();
            assert_eq!(target, ProxyTarget::SocketAddr(peer_addr));
            let mut upstream = tokio::net::TcpStream::connect(peer_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        });

        // 4. Configure profiles = ["blackhole_ss", "live_ss"].
        let toml_str = format!(
            r#"
[[proxy_profile]]
name = "blackhole_ss"
[[proxy_profile.hops]]
server = "{blackhole_addr}"
protocol = "ss2022"
cipher = "2022-blake3-aes-256-gcm"
psk = "{psk}"
[proxy_profile.hops.transport]
ws = true

[[proxy_profile]]
name = "live_ss"
[[proxy_profile.hops]]
server = "{ss_addr}"
protocol = "ss2022"
cipher = "2022-blake3-aes-256-gcm"
psk = "{psk}"

[[zone_proxy]]
target_zone = "jp"
profiles = ["blackhole_ss", "live_ss"]
"#
        );
        let cfg = TomlConfig::new_from_str(&toml_str).unwrap();
        let global_ctx = Arc::new(GlobalCtx::new(cfg));
        let host = native_instance_host(global_ctx);

        // 5. connect_external_tunnel must stagger to live_ss at ~350ms and succeed well under 1.2s.
        let url: Url = format!("tcp://{peer_addr}?proxy=zone:jp").parse().unwrap();
        let started = Instant::now();
        let tunnel = host
            .connect_external_tunnel(&url)
            .await
            .unwrap()
            .expect("host must handle ?proxy=zone:jp via connect_external_tunnel");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1200),
            "staggered Happy Eyeballs failover took {elapsed:?}, expected < 1.2s"
        );

        let (mut recv, mut send) = tunnel.split();
        send.send(ZCPacket::new_with_payload(b"hello over happy eyeballs"))
            .await
            .unwrap();
        let reply = recv.next().await.unwrap().unwrap();
        assert_eq!(reply.payload(), b"hello over happy eyeballs".as_slice());

        send.close().await.unwrap();
        blackhole_task.abort();
        peer_task.await.unwrap();
        ss_task.await.unwrap();
    }

    #[test]
    fn zone_proxy_pool_spreads_four_slots_across_two_profiles_even_with_partial_rtts() {
        let zones = [CoreZoneProxyConfig {
            target_zone: "hk".to_owned(),
            profiles: vec!["hk_a".to_owned(), "hk_b".to_owned()],
            parallel_conns_per_profile: 2,
            max_active_profiles: 2,
            probe_interval_secs: 0,
            probe_url: String::new(),
            ..Default::default()
        }];
        assert_eq!(resolve_zone_proxy_target_parallel(&zones, "hk"), 4);

        let pool = ZoneProxyPool::default_pool();
        // Simulate first connection recording a connect RTT on hk_a before hk_b is measured.
        pool.record_connect_rtt("hk_a", Duration::from_millis(60));
        let first_four: Vec<String> = (0..4)
            .map(|_| pool.ordered_profiles(&zones, "hk")[0].clone())
            .collect();
        assert_eq!(first_four, vec!["hk_a", "hk_b", "hk_a", "hk_b"]);

        // An explicitly Unhealthy probed profile must NOT be rotated ahead of a Healthy one.
        let probed = [probed_zone(&["hk_a", "hk_b"], 2, "http://probe/")];
        let probed_pool = ZoneProxyPool::default_pool();
        probed_pool.record_probe("http://probe/", "hk_a", Some(Duration::from_millis(40)));
        probed_pool.record_probe("http://probe/", "hk_b", None);
        assert_eq!(probed_pool.ordered_profiles(&probed, "jp"), ["hk_a", "hk_b"]);
        assert_eq!(probed_pool.ordered_profiles(&probed, "jp"), ["hk_a", "hk_b"]);
    }

    #[test]
    fn url_test_hysteresis_keeps_incumbent_within_tolerance_and_switches_above() {
        let zones = [CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            strategy: CoreProxyPoolStrategy::UrlTest,
            profiles: vec!["a".to_owned(), "b".to_owned()],
            tolerance_ms: 15,
            probe_url: "http://probe/".to_owned(),
            ..Default::default()
        }];
        assert_eq!(resolve_zone_proxy_target_parallel(&zones, "jp"), 1);

        let pool = ZoneProxyPool::default_pool();
        // Establish incumbent "a" at 50ms vs "b" at 60ms.
        pool.record_probe("http://probe/", "a", Some(Duration::from_millis(50)));
        pool.record_probe("http://probe/", "b", Some(Duration::from_millis(60)));
        assert_eq!(pool.ordered_profiles(&zones, "jp"), ["a", "b"]);

        // Challenger "b" improves to 40ms (10ms faster <= 15ms tolerance): keep incumbent "a".
        {
            let mut state = pool.state.lock().unwrap();
            state
                .probes
                .get_mut("http://probe/")
                .unwrap()
                .insert("b".to_owned(), ProbeHealth::Healthy(Duration::from_millis(40)));
        }
        assert_eq!(pool.ordered_profiles(&zones, "jp"), ["a", "b"]);

        // Challenger "b" improves to 20ms (30ms faster > 15ms tolerance): switch to "b"!
        {
            let mut state = pool.state.lock().unwrap();
            state
                .probes
                .get_mut("http://probe/")
                .unwrap()
                .insert("b".to_owned(), ProbeHealth::Healthy(Duration::from_millis(20)));
        }
        assert_eq!(pool.ordered_profiles(&zones, "jp"), ["b", "a"]);
    }

    #[test]
    fn round_robin_cycles_evenly_across_healthy_and_skips_unhealthy() {
        let zones = [CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            strategy: CoreProxyPoolStrategy::RoundRobin,
            profiles: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
            probe_url: "http://probe/".to_owned(),
            ..Default::default()
        }];
        // Default max_active_profiles=1 auto-scales in RoundRobin to min(healthy, 4) = 3.
        assert_eq!(resolve_zone_proxy_target_parallel(&zones, "jp"), 3);

        let pool = ZoneProxyPool::default_pool();
        for (p, ms) in [("a", 30), ("b", 80), ("c", 50)] {
            pool.record_probe("http://probe/", p, Some(Duration::from_millis(ms)));
        }
        assert_eq!(pool.target_parallel(&zones, "jp"), 3);

        let six: Vec<String> = (0..6)
            .map(|_| pool.ordered_profiles(&zones, "jp")[0].clone())
            .collect();
        assert_eq!(six, vec!["a", "b", "c", "a", "b", "c"]);

        // Mark "b" unhealthy: must skip "b" completely and scale target_parallel to 2.
        pool.record_probe("http://probe/", "b", None);
        assert_eq!(pool.target_parallel(&zones, "jp"), 2);
        let four: Vec<String> = (0..4)
            .map(|_| pool.ordered_profiles(&zones, "jp")[0].clone())
            .collect();
        assert_eq!(four, vec!["a", "c", "a", "c"]);
    }

    #[test]
    fn load_balance_weights_slots_inversely_by_rtt_and_skips_dead() {
        let zones = [CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            strategy: CoreProxyPoolStrategy::LoadBalance,
            profiles: vec!["fast".to_owned(), "slow".to_owned(), "dead".to_owned()],
            probe_url: "http://probe/".to_owned(),
            ..Default::default()
        }];
        // Static target_parallel auto-scales to min(3, 4) = 3 when max_active_profiles == 1.
        assert_eq!(resolve_zone_proxy_target_parallel(&zones, "jp"), 3);

        let pool = ZoneProxyPool::default_pool();
        pool.record_probe("http://probe/", "fast", Some(Duration::from_millis(40)));
        pool.record_probe("http://probe/", "slow", Some(Duration::from_millis(200)));
        pool.record_probe("http://probe/", "dead", None);
        assert_eq!(pool.target_parallel(&zones, "jp"), 2);

        let mut fast_count = 0usize;
        let mut slow_count = 0usize;
        let mut dead_count = 0usize;
        for _ in 0..12 {
            let winner = pool.ordered_profiles(&zones, "jp")[0].clone();
            match winner.as_str() {
                "fast" => fast_count += 1,
                "slow" => slow_count += 1,
                "dead" => dead_count += 1,
                other => panic!("unexpected profile {other}"),
            }
        }
        assert_eq!(dead_count, 0, "dead profile must receive 0 slots");
        assert!(slow_count > 0, "slow healthy profile must still be utilized");
        assert!(
            fast_count > slow_count,
            "40ms profile ({fast_count}) must receive more slots than 200ms profile ({slow_count})"
        );
        // Exact SWRR weights: 1000/40 = 25 vs 1000/200 = 5 => 5:1 => 10 vs 2 over 12 slots.
        assert_eq!((fast_count, slow_count), (10, 2));
    }

    #[test]
    fn auto_picks_single_when_fastest_beats_second_by_over_1_5x_and_pools_when_close() {
        let zones = [CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            strategy: CoreProxyPoolStrategy::Auto,
            profiles: vec![
                "p1".to_owned(),
                "p2".to_owned(),
                "p3".to_owned(),
                "p4".to_owned(),
            ],
            probe_url: "http://probe/".to_owned(),
            ..Default::default()
        }];
        // Before probes, auto defaults to min(4, 3) = 3 parallel conns.
        assert_eq!(resolve_zone_proxy_target_parallel(&zones, "jp"), 3);

        // Case 1: p1 (20ms) beats p2 (80ms) by 4x (>1.5x) -> single fastest!
        let single_pool = ZoneProxyPool::default_pool();
        for (p, ms) in [("p1", 20), ("p2", 80), ("p3", 120), ("p4", 200)] {
            single_pool.record_probe("http://probe/", p, Some(Duration::from_millis(ms)));
        }
        assert_eq!(single_pool.target_parallel(&zones, "jp"), 1);
        for _ in 0..4 {
            assert_eq!(single_pool.ordered_profiles(&zones, "jp")[0], "p1");
        }

        // Case 2: p1 (40ms), p2 (50ms), p3 (55ms) are all within 1.5x (60ms); p4 (200ms) is outside.
        // Auto pools p1, p2, p3 (3 profiles) and excludes p4!
        let multi_pool = ZoneProxyPool::default_pool();
        for (p, ms) in [("p1", 40), ("p2", 50), ("p3", 55), ("p4", 200)] {
            multi_pool.record_probe("http://probe/", p, Some(Duration::from_millis(ms)));
        }
        assert_eq!(multi_pool.target_parallel(&zones, "jp"), 3);
        let picks: Vec<String> = (0..6)
            .map(|_| multi_pool.ordered_profiles(&zones, "jp")[0].clone())
            .collect();
        assert_eq!(picks, vec!["p1", "p2", "p3", "p1", "p2", "p3"]);
    }

    #[test]
    fn degraded_probe_delay_uses_fast_15s_reprobe_and_backs_off_on_repeated_failures() {
        for _ in 0..32 {
            let fast = zone_probe_next_delay(Duration::from_secs(60), 1, true);
            assert!(
                (Duration::from_secs(12)..=Duration::from_secs(18)).contains(&fast),
                "degraded fast re-probe should be ~15s +/-20%, got {fast:?}"
            );
            let backed_off = zone_probe_next_delay(Duration::from_secs(60), 2, true);
            assert!(
                (Duration::from_secs(192)..=Duration::from_secs(288)).contains(&backed_off),
                "persistent failures should back off to ~240s +/-20%, got {backed_off:?}"
            );
        }
    }

    #[tokio::test]
    async fn inline_uris_merge_with_profiles_and_connect_e2e_via_ss_uri() {
        use easytier_proxy::protocol::ss_aead::SsAeadServer;

        // 1. Start a remote EasyTier framed TCP echo server.
        let peer_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        let peer_task = tokio::spawn(async move {
            let (sock, _) = peer_listener.accept().await.unwrap();
            let tunnel = wrap_box_stream_as_tunnel(
                Box::new(sock),
                "tcp".to_owned(),
                None,
                format!("tcp://{peer_addr}").parse().unwrap(),
            );
            crate::tunnel::common::tests::_tunnel_echo_server(tunnel, true).await;
        });

        // 2. Start a live Shadowsocks AEAD proxy server.
        let ss_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let ss_addr = ss_listener.local_addr().unwrap();
        let ss_server = SsAeadServer::new(SsAeadCipher::Aes128Gcm, "inline-uri-pass");
        let ss_task = tokio::spawn(async move {
            let (sock, _) = ss_listener.accept().await.unwrap();
            let (target, mut stream) = ss_server.accept(Box::new(sock)).await.unwrap();
            assert_eq!(target, ProxyTarget::SocketAddr(peer_addr));
            let mut upstream = tokio::net::TcpStream::connect(peer_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        });

        // 3. Configure [[zone_proxy]] with ONLY inline `uris = ["ss://..."]` (no [[proxy_profile]]!).
        let toml_str = format!(
            r#"
[[zone_proxy]]
target_zone = "jp"
strategy = "auto"
uris = ["ss://aes-128-gcm:inline-uri-pass@{ss_addr}"]
probe_interval_secs = 0
"#
        );
        let cfg = TomlConfig::new_from_str(&toml_str).unwrap();
        let zones = cfg.get_zone_proxies();
        assert_eq!(resolve_zone_proxy_profiles(&zones, "jp"), vec!["zone:jp#0"]);

        // Also verify merging profiles + uris produces deterministic names and probe schedule.
        let merged = [CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            profiles: vec!["named_a".to_owned()],
            uris: vec![
                format!("ss://aes-128-gcm:inline-uri-pass@{ss_addr}"),
                "socks5://127.0.0.1:1080".to_owned(),
            ],
            probe_interval_secs: 30,
            probe_url: "http://probe/".to_owned(),
            ..Default::default()
        }];
        assert_eq!(
            resolve_zone_proxy_profiles(&merged, "jp"),
            vec!["named_a", "zone:jp#0", "zone:jp#1"]
        );
        let sched = zone_probe_schedule(&merged);
        assert!(sched.contains_key("named_a"));
        assert!(sched.contains_key("zone:jp#0"));
        assert!(sched.contains_key("zone:jp#1"));

        let global_ctx = Arc::new(GlobalCtx::new(cfg));
        let host = native_instance_host(global_ctx);
        assert!(host.has_zone_proxy_for("jp"));

        let url: Url = format!("tcp://{peer_addr}?proxy=zone:jp").parse().unwrap();
        let tunnel = host
            .connect_external_tunnel(&url)
            .await
            .unwrap()
            .expect("inline ss:// URI must connect via ?proxy=zone:jp");
        let (mut recv, mut send) = tunnel.split();
        send.send(ZCPacket::new_with_payload(b"hello over inline ss uri"))
            .await
            .unwrap();
        let reply = recv.next().await.unwrap().unwrap();
        assert_eq!(reply.payload(), b"hello over inline ss uri".as_slice());

        send.close().await.unwrap();
        peer_task.await.unwrap();
        ss_task.await.unwrap();
    }

    #[test]
    fn target_parallel_clamps_non_empty_to_eight_and_returns_zero_for_unmatched() {
        let pool = ZoneProxyPool::default_pool();
        let zones = [CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            strategy: CoreProxyPoolStrategy::RoundRobin,
            profiles: (0..10).map(|i| format!("p{i}")).collect(),
            max_active_profiles: 10,
            parallel_conns_per_profile: 4,
            ..Default::default()
        }];
        assert_eq!(pool.target_parallel(&zones, "jp"), 8);
        assert_eq!(pool.target_parallel(&zones, "unmatched"), 0);
    }

    #[test]
    fn round_robin_rotates_across_all_five_healthy_profiles() {
        let pool = ZoneProxyPool::default_pool();
        let zones = [CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            strategy: CoreProxyPoolStrategy::RoundRobin,
            profiles: vec![
                "A".to_owned(),
                "B".to_owned(),
                "C".to_owned(),
                "D".to_owned(),
                "E".to_owned(),
            ],
            ..Default::default()
        }];
        let picks: Vec<String> = (0..10)
            .map(|_| pool.ordered_profiles(&zones, "jp")[0].clone())
            .collect();
        assert_eq!(
            picks,
            vec!["A", "B", "C", "D", "E", "A", "B", "C", "D", "E"]
        );
    }

    #[test]
    fn auto_samples_unmeasured_fourth_profile_before_restricting_window() {
        let pool = ZoneProxyPool::default_pool();
        let zones = [CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            strategy: CoreProxyPoolStrategy::Auto,
            profiles: vec![
                "p1".to_owned(),
                "p2".to_owned(),
                "p3".to_owned(),
                "p4".to_owned(),
            ],
            probe_url: "http://probe/".to_owned(),
            ..Default::default()
        }];
        // Measure p1, p2, p3 while leaving p4 unmeasured (Unknown).
        pool.record_probe("http://probe/", "p1", Some(Duration::from_millis(20)));
        pool.record_probe("http://probe/", "p2", Some(Duration::from_millis(25)));
        pool.record_probe("http://probe/", "p3", Some(Duration::from_millis(30)));

        // Auto must give the unmeasured 4th profile (p4) a turn as primary
        // within one full rotation (not truncated to the 3-profile window).
        let unmeasured_picks: Vec<String> = (0..4)
            .map(|_| pool.ordered_profiles(&zones, "jp")[0].clone())
            .collect();
        assert_eq!(unmeasured_picks, vec!["p1", "p2", "p3", "p4"]);

        // Once p4 is measured and slower than 1.5x, Auto restricts to measured window.
        pool.record_probe("http://probe/", "p4", Some(Duration::from_millis(200)));
        assert_eq!(pool.target_parallel(&zones, "jp"), 3);
        let picks: Vec<String> = (0..3)
            .map(|_| pool.ordered_profiles(&zones, "jp")[0].clone())
            .collect();
        assert!(!picks.contains(&"p4".to_owned()));
    }

    #[test]
    fn url_test_updates_sole_healthy_incumbent() {
        let pool = ZoneProxyPool::default_pool();
        let zones = [CoreZoneProxyConfig {
            target_zone: "jp".to_owned(),
            strategy: CoreProxyPoolStrategy::UrlTest,
            profiles: vec!["p1".to_owned(), "p2".to_owned()],
            probe_url: "http://probe/".to_owned(),
            tolerance_ms: 20,
            ..Default::default()
        }];
        pool.record_probe("http://probe/", "p1", Some(Duration::from_millis(20)));
        pool.record_probe("http://probe/", "p2", Some(Duration::from_millis(30)));
        assert_eq!(pool.ordered_profiles(&zones, "jp")[0], "p1");

        // p1 becomes unhealthy; p2 is the sole healthy candidate and must become incumbent.
        pool.record_probe("http://probe/", "p1", None);
        assert_eq!(pool.ordered_profiles(&zones, "jp")[0], "p2");

        // When p1 recovers slightly faster (within 20ms tolerance), p2 stays incumbent.
        pool.record_probe("http://probe/", "p1", Some(Duration::from_millis(25)));
        assert_eq!(pool.ordered_profiles(&zones, "jp")[0], "p2");
    }

    #[tokio::test]
    async fn zone_pool_enforces_pool_wide_three_racer_semaphore_cap() {
        let pool = ZoneProxyPool::default_pool();
        let sem = pool.racer_semaphore();
        assert_eq!(sem.available_permits(), ZONE_PROXY_MAX_CONCURRENT_RACERS);
        assert_eq!(ZONE_PROXY_MAX_CONCURRENT_RACERS, 3);

        let p1 = sem.clone().try_acquire_owned().unwrap();
        let p2 = sem.clone().try_acquire_owned().unwrap();
        let p3 = sem.clone().try_acquire_owned().unwrap();
        assert!(sem.clone().try_acquire_owned().is_err());

        drop(p1);
        let p4 = sem.clone().try_acquire_owned().unwrap();
        assert!(sem.clone().try_acquire_owned().is_err());
        drop((p2, p3, p4));
        assert_eq!(sem.available_permits(), 3);
    }
}
