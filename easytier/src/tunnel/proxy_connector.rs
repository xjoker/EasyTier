use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use async_trait::async_trait;
use easytier_core::{
    config::toml::{
        ConfigLoader as _, ProxyHopConfig as CoreProxyHopConfig,
        ProxyHopProtocolConfig as CoreProxyHopProtocolConfig,
        ProxyProfileConfig as CoreProxyProfileConfig,
        ProxyTransportConfig as CoreProxyTransportConfig,
        ZoneProxyConfig as CoreZoneProxyConfig,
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
    BaseDialer, BoxStream, ProxyChain, ProxyConnector, ProxyError, ProxyHopConfig,
    ProxyHopProtocolConfig, ProxyProfileConfig, ProxyResult, ProxyTarget, TransportConfig,
    protocol::{
        ss2022::{Ss2022Cipher, Ss2022Connector},
        vless::VlessConnector,
    },
};
use percent_encoding::percent_decode_str;
use url::Url;
use uuid::Uuid;

use crate::{
    common::global_ctx::ArcGlobalCtx, proto::common::TunnelInfo, socket::tcp::create_tcp_socket,
};

const PROXY_STREAM_MAX_PACKET_SIZE: usize = 4096;
const DEFAULT_PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const ZONE_PROXY_PER_PROFILE_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_ZONE_PROXY_PROFILE_COOLDOWN: Duration = Duration::from_secs(30);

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

        let socket = create_tcp_socket(addr, &bind_options)
            .await
            .map_err(|e| ProxyError::Protocol(format!("failed to create protected TCP socket: {e}")))?;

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
                    ProxyError::InvalidTarget(format!("DNS resolved no addresses for {host}:{port}"))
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
    let reader = FramedReader::new(read_half, PROXY_STREAM_MAX_PACKET_SIZE);
    let writer = FramedWriter::new(write_half);
    Box::new(TunnelWrapper::new(reader, writer, Some(info)))
}

/// Strips sensitive userinfo (passwords, PSKs, UUIDs) from a URL before storing
/// it in `TunnelInfo` or emitting it in diagnostics.
pub(crate) fn sanitize_url_for_info(url: &Url) -> Url {
    let mut sanitized = url.clone();
    if !sanitized.username().is_empty() {
        let _ = sanitized.set_username("redacted");
    }
    if sanitized.password().is_some() {
        let _ = sanitized.set_password(None);
    }
    sanitized
}

pub(crate) fn parse_ss2022_cipher(cipher: &str) -> anyhow::Result<Ss2022Cipher> {
    match cipher {
        "2022-blake3-aes-256-gcm" => Ok(Ss2022Cipher::Aes256Gcm),
        "2022-blake3-chacha20-poly1305" => Ok(Ss2022Cipher::ChaCha20Poly1305),
        other => bail!("unsupported Shadowsocks-2022 cipher: {other}"),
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

fn convert_transport_config(cfg: &CoreProxyTransportConfig) -> TransportConfig {
    TransportConfig {
        tls: cfg.tls,
        sni: cfg.sni.clone(),
        alpn: cfg.alpn.clone(),
        insecure_skip_verify: cfg.insecure_skip_verify,
        ws: cfg.ws,
        ws_path: cfg.ws_path.clone(),
        ws_host: cfg.ws_host.clone(),
    }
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
        CoreProxyHopProtocolConfig::Vless { uuid } => ProxyHopProtocolConfig::Vless {
            uuid: Uuid::parse_str(uuid.trim()).context("invalid UUID in proxy_profile vless hop")?,
        },
    };
    Ok(ProxyHopConfig {
        server: hop.server.clone(),
        protocol,
        transport: convert_transport_config(&hop.transport),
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

/// Resolves the ordered list of `[[proxy_profile]]` names configured for `target_zone`.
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
    let Some(norm_target) = normalize_zone(target_zone) else {
        return Vec::new();
    };

    let collect_for = |key: &str| -> Vec<String> {
        let mut out = Vec::new();
        for entry in zone_proxies {
            if normalize_zone(&entry.target_zone).as_deref() == Some(key) {
                for profile in &entry.profiles {
                    let trimmed = profile.trim();
                    if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                        out.push(trimmed.to_owned());
                    }
                }
            }
        }
        out
    };

    for candidate_key in [norm_target.as_str(), "*", "default", "overseas"] {
        let profiles = collect_for(candidate_key);
        if !profiles.is_empty() {
            return profiles;
        }
    }
    Vec::new()
}

/// Resolves the target number of concurrent outbound proxy connections
/// (`parallel_conns_per_profile * max_active_profiles`) for `target_zone`,
/// or `0` if no `[[zone_proxy]]` pool matches `target_zone`.
pub(crate) fn resolve_zone_proxy_target_parallel(
    zone_proxies: &[CoreZoneProxyConfig],
    target_zone: &str,
) -> usize {
    let Some(norm_target) = normalize_zone(target_zone) else {
        return 0;
    };

    for candidate_key in [norm_target.as_str(), "*", "default", "overseas"] {
        let mut profiles = Vec::new();
        let mut max_per_profile = 1usize;
        let mut max_active = 1usize;
        for entry in zone_proxies {
            if normalize_zone(&entry.target_zone).as_deref() == Some(candidate_key) {
                max_per_profile = max_per_profile.max(entry.parallel_conns_per_profile.max(1));
                max_active = max_active.max(entry.max_active_profiles.max(1));
                for profile in &entry.profiles {
                    let trimmed = profile.trim();
                    if !trimmed.is_empty() && !profiles.iter().any(|existing| existing == trimmed) {
                        profiles.push(trimmed.to_owned());
                    }
                }
            }
        }
        if !profiles.is_empty() {
            let active_profiles = max_active.min(profiles.len()).max(1);
            return max_per_profile.saturating_mul(active_profiles).max(1);
        }
    }
    0
}

#[derive(Default)]
struct ZoneProxyPoolState {
    failed_at: HashMap<String, Instant>,
    cursors: HashMap<String, usize>,
}

/// Tracks per-profile failure cooldowns and round-robin cursors for
/// `[[zone_proxy]]` failover pools.
pub(crate) struct ZoneProxyPool {
    cooldown: Duration,
    state: Mutex<ZoneProxyPoolState>,
}

impl ZoneProxyPool {
    pub(crate) fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            state: Mutex::new(ZoneProxyPoolState::default()),
        }
    }

    pub(crate) fn default_pool() -> Self {
        Self::new(DEFAULT_ZONE_PROXY_PROFILE_COOLDOWN)
    }

    /// Returns candidate profiles for `target_zone`, ordered with healthy profiles
    /// first (rotated by a per-zone round-robin cursor so a newly-blackholed
    /// primary cannot starve backups), followed by profiles currently in cooldown
    /// (oldest failure first) as a last-resort fallback.
    pub(crate) fn ordered_profiles(
        &self,
        zone_proxies: &[CoreZoneProxyConfig],
        target_zone: &str,
    ) -> Vec<String> {
        let profiles = resolve_zone_proxy_profiles(zone_proxies, target_zone);
        if profiles.len() <= 1 {
            return profiles;
        }

        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .failed_at
            .retain(|_, ts| now.saturating_duration_since(*ts) < self.cooldown);

        let mut healthy = Vec::with_capacity(profiles.len());
        let mut cooling: Vec<(Instant, String)> = Vec::new();
        for profile in profiles {
            if let Some(&ts) = state.failed_at.get(&profile) {
                cooling.push((ts, profile));
            } else {
                healthy.push(profile);
            }
        }
        if healthy.len() > 1 {
            let zone_key = normalize_zone(target_zone).unwrap_or_default();
            let cursor = state.cursors.entry(zone_key).or_insert(0);
            let start = *cursor % healthy.len();
            healthy.rotate_left(start);
            *cursor = cursor.wrapping_add(1);
        }
        cooling.sort_by_key(|(ts, _)| *ts);
        healthy.extend(cooling.into_iter().map(|(_, p)| p));
        healthy
    }

    pub(crate) fn mark_failed(&self, profile_name: &str) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed_at
            .insert(profile_name.to_owned(), Instant::now());
    }

    pub(crate) fn mark_healthy(&self, profile_name: &str) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed_at
            .remove(profile_name);
    }

    #[cfg(test)]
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
struct AttemptCooldownGuard<'a> {
    pool: &'a ZoneProxyPool,
    profile_name: String,
    armed: bool,
}

impl<'a> AttemptCooldownGuard<'a> {
    fn new(pool: &'a ZoneProxyPool, profile_name: impl Into<String>) -> Self {
        Self {
            pool,
            profile_name: profile_name.into(),
            armed: true,
        }
    }

    fn defuse(mut self) {
        self.armed = false;
    }
}

impl Drop for AttemptCooldownGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.pool.mark_failed(&self.profile_name);
        }
    }
}

/// Outbound connector handling `?proxy=<profile>`, `?proxy=zone:<zone>`,
/// `ss2022://`, and `vless://` URLs before EasyTier's local DNS resolution path.
pub(crate) struct ProxyTunnelConnector {
    global_ctx: ArcGlobalCtx,
    socket_context: SocketContext,
    zone_pool: ZoneProxyPool,
}

impl ProxyTunnelConnector {
    pub(crate) fn new(global_ctx: ArcGlobalCtx, socket_context: SocketContext) -> Self {
        Self {
            global_ctx,
            socket_context,
            zone_pool: ZoneProxyPool::default_pool(),
        }
    }

    fn zone_proxies(&self) -> Vec<CoreZoneProxyConfig> {
        let zones = self.global_ctx.config.get_zone_proxies();
        #[cfg(feature = "dns-discovery")]
        if let Some(snapshot) = self.discovered_proxies() {
            let mut zones = zones;
            zones.extend_from_slice(&snapshot.entries.zones);
            return zones;
        }
        zones
    }

    #[cfg(feature = "dns-discovery")]
    fn discovered_proxies(&self) -> Option<Arc<crate::common::dns_discovery::ActiveProxies>> {
        let snapshot = self.global_ctx.discovered_proxies.load_full()?;
        snapshot.current(crate::common::dns_discovery::now_unix())?;
        Some(snapshot)
    }

    pub(crate) fn has_zone_proxy_for(&self, target_zone: &str) -> bool {
        let zone_proxies = self.zone_proxies();
        !resolve_zone_proxy_profiles(&zone_proxies, target_zone).is_empty()
    }

    pub(crate) fn zone_proxy_target_parallel(&self, target_zone: &str) -> usize {
        let zone_proxies = self.zone_proxies();
        resolve_zone_proxy_target_parallel(&zone_proxies, target_zone)
    }

    pub(crate) fn supports_scheme(scheme: &str) -> bool {
        matches!(scheme, "ss2022" | "vless" | "proxy")
    }

    pub(crate) fn supports_url(url: &Url) -> bool {
        matches!(url.scheme(), "ss2022" | "vless")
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
        let candidates = self.zone_pool.ordered_profiles(&zone_proxies, target_zone);
        if candidates.is_empty() {
            bail!("no [[zone_proxy]] configured for target zone '{target_zone}'");
        }

        let multi_profile = candidates.len() > 1;
        let deadline = Instant::now() + DEFAULT_PROXY_CONNECT_TIMEOUT;
        let mut errors = Vec::with_capacity(candidates.len());

        for profile_name in &candidates {
            let attempt_budget = if multi_profile {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    errors.push(format!(
                        "{profile_name}: zone proxy pool connect budget exhausted"
                    ));
                    break;
                }
                remaining.min(ZONE_PROXY_PER_PROFILE_TIMEOUT)
            } else {
                DEFAULT_PROXY_CONNECT_TIMEOUT
            };

            let guard = AttemptCooldownGuard::new(&self.zone_pool, profile_name);
            let attempt = tokio::time::timeout(
                attempt_budget,
                self.connect_via_profile(url, profile_name),
            )
            .await;

            match attempt {
                Ok(Ok(tunnel)) => {
                    guard.defuse();
                    self.zone_pool.mark_healthy(profile_name);
                    tracing::info!(
                        %target_zone,
                        %profile_name,
                        url = %sanitize_url_for_info(url),
                        "connected outbound tunnel via zone proxy pool"
                    );
                    return Ok(tunnel);
                }
                Ok(Err(err)) => {
                    drop(guard);
                    tracing::warn!(
                        %target_zone,
                        %profile_name,
                        url = %sanitize_url_for_info(url),
                        ?err,
                        "zone proxy profile failed; failing over to next profile"
                    );
                    errors.push(format!("{profile_name}: {err}"));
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
                    errors.push(format!(
                        "{profile_name}: connect timed out after {}ms",
                        attempt_budget.as_millis()
                    ));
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
        let profiles = self.global_ctx.config.get_proxy_profiles();
        let core_profile = profiles.into_iter().find(|p| p.name == profile_name);
        #[cfg(feature = "dns-discovery")]
        let core_profile = core_profile.or_else(|| {
            self.discovered_proxies()?
                .entries
                .profiles
                .iter()
                .find(|p| p.name == profile_name)
                .cloned()
        });
        let core_profile =
            core_profile.ok_or_else(|| anyhow::anyhow!("unknown proxy profile: {profile_name}"))?;
        let proxy_profile = convert_profile_config(&core_profile)?;
        let chain = ProxyChain::from_config(&proxy_profile, self.base_dialer())?;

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
        let uuid = parse_vless_url_uuid(url)?;
        let server_target = url_to_proxy_target(url, 443)?;
        let inner_target = match query_param(url, "target") {
            Some(raw) if !raw.is_empty() => ProxyTarget::parse_host_port(&raw)?,
            _ => ProxyTarget::SocketAddr(SocketAddr::from(([127, 0, 0, 1], 11010))),
        };

        let ws_path = query_param(url, "ws_path");
        let transport_cfg = TransportConfig {
            tls: query_bool(url, "tls"),
            sni: query_param(url, "sni"),
            alpn: Vec::new(),
            insecure_skip_verify: query_bool(url, "insecure"),
            ws: query_bool(url, "ws") || ws_path.is_some(),
            ws_path,
            ws_host: query_param(url, "ws_host"),
        };

        let mut connector = VlessConnector::new(uuid);
        if let Some(transport) = transport_cfg.build(&server_target.host())? {
            connector = connector.with_transport(transport);
        }

        let raw_stream = self.base_dialer().dial(&server_target).await?;
        let stream = connector.connect(raw_stream, &inner_target).await?;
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
        connectivity::{
            manual::ManualConnectorHost as _,
            protocol::ServerProtocolUpgrade,
        },
        listener::{
            ExternalListenerFactory as _, ExternalListenerRequest, transport::AcceptedTransport,
        },
        packet::ZCPacket,
        socket::SocketContext,
    };
    use futures::{SinkExt as _, StreamExt as _};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use crate::{
        common::{config::TomlConfig, global_ctx::GlobalCtx},
        instance::{host::native_instance_host, listeners::RuntimeExternalListenerFactory},
        tunnel::protocol::runtime_server_protocol_upgrader,
    };

    use super::*;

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
        assert_eq!(req[3], 0x03, "SOCKS5 client must pass unresolved domain (ATYP=0x03)");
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
            assert!(std::str::from_utf8(&req_buf[..n]).unwrap().starts_with("GET / "));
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
            },
            CoreZoneProxyConfig {
                target_zone: "*".to_owned(),
                profiles: vec!["intl_mixed".to_owned()],
                parallel_conns_per_profile: 1,
                max_active_profiles: 1,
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
            parallel_conns_per_profile: 1,
            max_active_profiles: 1,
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
                target,
                mut stream,
                ..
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
        send.send(ZCPacket::new_with_payload(b"hello over zone proxy failover"))
            .await
            .unwrap();
        let reply = recv.next().await.unwrap().unwrap();
        assert_eq!(reply.payload(), b"hello over zone proxy failover".as_slice());

        send.close().await.unwrap();
        peer_task.await.unwrap();
        vless_task.await.unwrap();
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
            parallel_conns_per_profile: 1,
            max_active_profiles: 3,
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
                target,
                mut stream,
                ..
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
            connector
                .zone_pool
                .is_cooling_down("dead_blackhole_ss2022"),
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
}
