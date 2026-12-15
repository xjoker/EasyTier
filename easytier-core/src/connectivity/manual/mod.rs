pub mod discovery;

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use async_trait::async_trait;
use dashmap::DashSet;
use percent_encoding::percent_decode_str;
use quanta::Instant;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use url::Url;

use crate::tunnel::ring::RingTunnelRegistry;
use crate::{
    connectivity::{
        protocol::{ClientProtocolUpgrader, ProtocolTransport, protocol_transport},
        transport::{self, ConnectedByteStream, ConnectedTransport, UdpSessionMode},
    },
    events::{CoreEvent, CoreEventSink},
    foundation::time,
    host::dns::{DnsQuery, DnsResolver},
    peers::{
        PeerConnectionOrigin,
        conn::peer_map::{PeerConnBudget, PeerMap},
        peer_manager::PeerManagerCore,
    },
    proto::common::TunnelInfo,
    socket::{
        IpVersion, SocketContext,
        tcp::{TcpBindOptions, TcpSocketPurpose, VirtualTcpSocketFactory},
        udp::{UdpBindOptions, VirtualUdpSocketFactory},
    },
    tunnel::{SplitTunnel, Tunnel, TunnelError},
};

const MANUAL_PREFLIGHT_DEFAULT_PORT: u16 = 1000;
const MAX_MANUAL_ENDPOINT_HOPS: usize = 16;
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(60);
const DEFAULT_PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_MANUAL_ZONE_PROXY_CONNS: usize = 8;

fn parse_proxy_connect_timeout_secs(raw: Option<&str>) -> Duration {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_PROXY_CONNECT_TIMEOUT)
}

fn configured_proxy_connect_timeout() -> Duration {
    parse_proxy_connect_timeout_secs(std::env::var("ET_PROXY_CONNECT_TIMEOUT_SECS").ok().as_deref())
}

fn manual_default_port(url: &Url) -> u16 {
    crate::connectivity::protocol::protocol_default_port(url.scheme()).unwrap_or(11010)
}

fn is_manual_endpoint_scheme(scheme: &str) -> bool {
    matches!(scheme, "http" | "https" | "txt" | "srv")
}

/// Returns `true` when `url` targets an outbound proxy or stealth protocol
/// (`ss://`, `ss2022://`, `vless://`, or any URL carrying `?proxy=<profile>`)
/// that must be dispatched through `ManualConnectorHost::connect_external_tunnel`
/// before local DNS resolution.
pub fn is_external_proxy_url(url: &Url) -> bool {
    matches!(url.scheme(), "ss" | "ss2022" | "vless")
        || url.query_pairs().any(|(k, v)| k == "proxy" && !v.is_empty())
}

fn zone_proxy_target_zone(url: &Url) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == "proxy")
        .and_then(|(_, v)| v.strip_prefix("zone:").map(str::trim).map(str::to_owned))
        .filter(|zone| !zone.is_empty())
}

fn desired_conns_for_url_with_tcp_target<H: ManualConnectorHost + ?Sized>(
    host: &H,
    url: &Url,
    tcp_target: usize,
) -> usize {
    if let Some(target_zone) = zone_proxy_target_zone(url) {
        let zone_target = host.zone_proxy_target_parallel(&target_zone);
        tcp_target
            .max(zone_target)
            .clamp(1, MAX_MANUAL_ZONE_PROXY_CONNS)
    } else if url.scheme() == "tcp" && !is_external_proxy_url(url) {
        tcp_target.max(1)
    } else {
        1
    }
}

fn desired_conns_for_url<H: ManualConnectorHost + ?Sized>(host: &H, url: &Url) -> usize {
    desired_conns_for_url_with_tcp_target(host, url, super::direct::configured_tcp_conns())
}

fn strip_vless_reality_params(url: &mut Url) {
    if url.scheme() != "vless" {
        return;
    }
    let is_reality_param = |key: &str| {
        matches!(
            key,
            "pbk" | "sid" | "reality_public_key" | "reality_short_id"
        )
    };
    if url.query_pairs().any(|(key, _)| is_reality_param(&key)) {
        let public_pairs: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(key, _)| !is_reality_param(key))
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        url.set_query(None);
        if !public_pairs.is_empty() {
            url.query_pairs_mut().extend_pairs(public_pairs);
        }
    }
}

/// Returns candidate lookup URLs for matching a configured manual connector URL
/// against live tunnel `remote_addr` entries, including IDN/lowercase-normalized
/// and credential-sanitized forms stored by connectors.
fn client_url_lookup_candidates(url: &Url) -> Vec<Url> {
    let mut candidates = vec![url.clone()];
    let mut push_unique = |candidate: Url| {
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    };

    let normalized = convert_idn_to_ascii(url.clone()).ok();
    if let Some(ref norm) = normalized {
        push_unique(norm.clone());
    }

    for base in std::iter::once(url).chain(normalized.as_ref()) {
        if !base.username().is_empty() || base.password().is_some() || base.scheme() == "vless" {
            let mut sanitized = base.clone();
            if !sanitized.username().is_empty() {
                let _ = sanitized.set_username("redacted");
            }
            if sanitized.password().is_some() {
                let _ = sanitized.set_password(None);
            }
            strip_vless_reality_params(&mut sanitized);
            push_unique(sanitized);

            let mut redacted_userinfo = crate::config::redact_url_userinfo(base);
            strip_vless_reality_params(&mut redacted_userinfo);
            push_unique(redacted_userinfo);

            let mut stripped = base.clone();
            let _ = stripped.set_username("");
            let _ = stripped.set_password(None);
            strip_vless_reality_params(&mut stripped);
            push_unique(stripped);

            let mut angle_redacted = base.clone();
            if !angle_redacted.username().is_empty() || angle_redacted.password().is_some() {
                let _ = angle_redacted.set_username("<redacted>");
                let _ = angle_redacted.set_password(None);
            }
            strip_vless_reality_params(&mut angle_redacted);
            push_unique(angle_redacted);
        }
    }

    candidates
}

fn live_conn_count_in_peer_map(
    peer_map: &crate::peers::conn::peer_map::PeerMap,
    url: &Url,
    candidates: &[Url],
) -> Option<usize> {
    let peer_id = candidates
        .iter()
        .find_map(|candidate| peer_map.peer_id_for_client_url(candidate))?;
    let peer = peer_map.get_peer_by_id(peer_id)?;
    let count = if zone_proxy_target_zone(url).is_some() {
        peer.direct_conn_count()
    } else if url.scheme() == "tcp" {
        peer.direct_tcp_conn_count()
    } else {
        peer.direct_conn_count()
    };
    Some(count)
}

fn live_conn_count_for_url(peer_manager: &PeerManagerCore, url: &Url) -> usize {
    let candidates = client_url_lookup_candidates(url);
    let local_map = peer_manager.get_peer_map();
    if let Some(count) = live_conn_count_in_peer_map(&local_map, url, &candidates) {
        return count;
    }
    let foreign_map = peer_manager.get_foreign_network_client().get_peer_map();
    if let Some(count) = live_conn_count_in_peer_map(&foreign_map, url, &candidates) {
        return count;
    }
    candidates
        .iter()
        .map(|candidate| {
            local_map
                .client_url_conn_count(candidate)
                .max(foreign_map.client_url_conn_count(candidate))
        })
        .max()
        .unwrap_or(0)
}

fn known_peer_map_and_id_for_url(
    peer_manager: &PeerManagerCore,
    url: &Url,
) -> Option<(Arc<PeerMap>, crate::config::PeerId)> {
    let candidates = client_url_lookup_candidates(url);
    let local_map = peer_manager.get_peer_map();
    if let Some(peer_id) = candidates
        .iter()
        .find_map(|candidate| local_map.peer_id_for_client_url(candidate))
    {
        return Some((local_map, peer_id));
    }
    let foreign_map = peer_manager.get_foreign_network_client().get_peer_map();
    let peer_id = candidates
        .iter()
        .find_map(|candidate| foreign_map.peer_id_for_client_url(candidate))?;
    Some((foreign_map, peer_id))
}

fn manual_pre_admit_budget<H: ManualConnectorHost + ?Sized>(
    host: &H,
    url: &Url,
) -> PeerConnBudget {
    let desired = desired_conns_for_url(host, url);
    if zone_proxy_target_zone(url).is_some() {
        PeerConnBudget::Direct { target: desired }
    } else {
        PeerConnBudget::DirectClientProtocol {
            tunnel_type: url.scheme().to_owned(),
            target: desired,
        }
    }
}

fn manual_post_admit_budget<H: ManualConnectorHost + ?Sized>(
    host: &H,
    url: &Url,
) -> PeerConnBudget {
    let desired = desired_conns_for_url(host, url);
    if zone_proxy_target_zone(url).is_some() {
        PeerConnBudget::Direct { target: desired }
    } else {
        PeerConnBudget::DirectClientSameProtocol { target: desired }
    }
}

struct ManualSlotBudgetState {
    remaining: usize,
    closed: bool,
}

struct ManualSlotBudget {
    state: parking_lot::Mutex<ManualSlotBudgetState>,
}

impl ManualSlotBudget {
    fn new(initial: usize) -> Arc<Self> {
        Arc::new(Self {
            state: parking_lot::Mutex::new(ManualSlotBudgetState {
                remaining: initial,
                closed: initial == 0,
            }),
        })
    }

    fn remaining(&self) -> usize {
        let guard = self.state.lock();
        if guard.closed { 0 } else { guard.remaining }
    }

    fn is_exhausted(&self) -> bool {
        self.remaining() == 0
    }

    fn close(&self) {
        let mut guard = self.state.lock();
        guard.closed = true;
        guard.remaining = 0;
    }

    fn refund(&self) {
        let mut guard = self.state.lock();
        if !guard.closed {
            guard.remaining = guard.remaining.saturating_add(1);
        }
    }
}

struct ManualSlotReservationGuard {
    budget: Arc<ManualSlotBudget>,
    committed: bool,
}

impl ManualSlotReservationGuard {
    fn try_claim(budget: Arc<ManualSlotBudget>) -> Option<Self> {
        let mut guard = budget.state.lock();
        if guard.closed || guard.remaining == 0 {
            return None;
        }
        guard.remaining -= 1;
        drop(guard);
        Some(Self {
            budget,
            committed: false,
        })
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for ManualSlotReservationGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.budget.refund();
        }
    }
}

fn missing_conns_for_url_with_tcp_target<H: ManualConnectorHost + ?Sized>(
    peer_manager: &PeerManagerCore,
    host: &H,
    url: &Url,
    tcp_target: usize,
) -> usize {
    let desired = desired_conns_for_url_with_tcp_target(host, url, tcp_target);
    let current = live_conn_count_for_url(peer_manager, url);
    desired.saturating_sub(current)
}

fn missing_conns_for_url<H: ManualConnectorHost + ?Sized>(
    peer_manager: &PeerManagerCore,
    host: &H,
    url: &Url,
) -> usize {
    missing_conns_for_url_with_tcp_target(
        peer_manager,
        host,
        url,
        super::direct::configured_tcp_conns(),
    )
}

/// Checks supported connector and discovery schemes without resolving the URL.
pub fn validate_manual_url(url: &Url) -> anyhow::Result<()> {
    if ManualTransport::from_url(url).is_ok()
        || is_manual_endpoint_scheme(url.scheme())
        || matches!(url.scheme(), "ss" | "ss2022" | "vless")
    {
        Ok(())
    } else {
        anyhow::bail!("unsupported core manual connector URL: {url}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManualTransport {
    Tcp(TcpSocketPurpose),
    Udp(UdpSessionMode),
    ByteStream,
}

impl ManualTransport {
    pub(crate) fn from_url(url: &Url) -> anyhow::Result<Self> {
        match protocol_transport(url.scheme()) {
            Some(ProtocolTransport::Tcp) => Ok(Self::Tcp(TcpSocketPurpose::ManualConnect)),
            Some(ProtocolTransport::FakeTcp) => Ok(Self::Tcp(TcpSocketPurpose::FakeTcp)),
            Some(ProtocolTransport::Udp(mode)) => Ok(Self::Udp(mode)),
            None if matches!(url.scheme(), "ring" | "unix") => Ok(Self::ByteStream),
            None => anyhow::bail!("unsupported core manual connector URL: {url}"),
        }
    }

    fn is_udp(self) -> bool {
        matches!(self, Self::Udp(_))
    }

    fn supports_interface_bind(self) -> bool {
        !matches!(
            self,
            Self::Tcp(TcpSocketPurpose::FakeTcp) | Self::ByteStream
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualInterfaceAddrs {
    pub interface_ipv4s: Vec<Ipv4Addr>,
    pub interface_ipv6s: Vec<Ipv6Addr>,
    pub public_ipv6: Option<Ipv6Addr>,
}

#[async_trait]
pub trait ManualConnectorHost: VirtualTcpSocketFactory + VirtualUdpSocketFactory {
    fn supports_external_tunnel(&self, _scheme: &str) -> bool {
        false
    }

    async fn connect_external_tunnel(&self, _url: &Url) -> anyhow::Result<Option<Box<dyn Tunnel>>> {
        Ok(None)
    }

    /// Returns `true` when the host has an outbound `[[zone_proxy]]` pool configured
    /// for `remote_zone` (exact match or wildcard fallback).
    fn has_zone_proxy_for(&self, _remote_zone: &str) -> bool {
        false
    }

    /// Returns the strategy-aware target number of concurrent outbound proxy
    /// connections for `remote_zone` (e.g., `url-test` = 1..=4 on the best profile,
    /// `auto`/`load-balance`/`round-robin` auto-scaling across healthy profiles),
    /// or `0` when no `[[zone_proxy]]` pool is configured for `remote_zone`.
    fn zone_proxy_target_parallel(&self, remote_zone: &str) -> usize {
        usize::from(self.has_zone_proxy_for(remote_zone))
    }

    async fn local_addr_for_remote(
        &self,
        remote_addr: SocketAddr,
        context: SocketContext,
    ) -> anyhow::Result<SocketAddr>;

    async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs>;

    async fn connect_byte_stream(
        &self,
        url: &Url,
    ) -> anyhow::Result<ConnectedByteStream<<Self as VirtualTcpSocketFactory>::Socket>> {
        anyhow::bail!("host does not support external byte stream: {url}")
    }
}

#[async_trait]
pub trait ExternalTunnelConnector: Send + Sync + 'static {
    fn supports_scheme(&self, scheme: &str) -> bool;

    async fn connect(&self, url: &Url) -> anyhow::Result<Box<dyn Tunnel>>;
}

#[async_trait]
pub(crate) trait ManualEndpointResolver: Send + Sync + 'static {
    async fn resolve_endpoint(&self, url: &Url) -> anyhow::Result<Url>;
}

/// Connects one endpoint without owning peer-manager retry or admission policy.
///
/// This is intended for application protocols such as standalone RPC and the
/// configuration client. The host creates transports, while core resolves the
/// endpoint chain and upgrades the resulting socket or session into a tunnel.
pub struct ManualTunnelConnector<H>
where
    H: ManualConnectorHost,
{
    host: Arc<H>,
    dns: Arc<dyn DnsResolver>,
    endpoint_resolver: Arc<dyn ManualEndpointResolver>,
    protocol: Arc<dyn ClientProtocolUpgrader<<H as VirtualTcpSocketFactory>::Socket>>,
    options: ManualConnectorOptions,
    ring_registry: Option<Arc<RingTunnelRegistry>>,
}

impl<H> ManualTunnelConnector<H>
where
    H: ManualConnectorHost,
{
    pub(crate) fn new(
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
        endpoint_resolver: Arc<dyn ManualEndpointResolver>,
        protocol: Arc<dyn ClientProtocolUpgrader<<H as VirtualTcpSocketFactory>::Socket>>,
        options: ManualConnectorOptions,
    ) -> Self {
        Self {
            host,
            dns,
            endpoint_resolver,
            protocol,
            options,
            ring_registry: None,
        }
    }

    pub(crate) fn with_ring_registry(mut self, ring_registry: Arc<RingTunnelRegistry>) -> Self {
        self.ring_registry = Some(ring_registry);
        self
    }

    pub async fn connect(
        &self,
        requested_url: Url,
        ip_version: IpVersion,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        validate_manual_url(&requested_url)?;
        let endpoint = resolve_manual_endpoint(
            self.endpoint_resolver.as_ref(),
            convert_idn_to_ascii(requested_url.clone())?,
        )
        .await?;
        if endpoint.url.scheme() == "ring" {
            let registry = self
                .ring_registry
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("ring registry is not configured"))?;
            let tunnel = connect_ring_tunnel(registry, &endpoint.url)?;
            return Ok(apply_resolved_endpoint_info(
                tunnel,
                requested_url,
                endpoint.tunnel_prefixes,
            ));
        }

        if let Some(tunnel) = self.host.connect_external_tunnel(&endpoint.url).await? {
            return Ok(apply_resolved_endpoint_info(
                tunnel,
                requested_url,
                endpoint.tunnel_prefixes,
            ));
        }

        if is_external_proxy_url(&endpoint.url) {
            anyhow::bail!(
                "host did not provide external tunnel for {}",
                crate::config::redact_url_for_log(&endpoint.url)
            );
        }

        if !self.protocol.supports_scheme(endpoint.url.scheme()) {
            anyhow::bail!(
                "unsupported client protocol upgrader: {}",
                endpoint.url.scheme()
            );
        }

        let transport = ManualTransport::from_url(&endpoint.url)?;
        let connected = if transport == ManualTransport::ByteStream {
            ConnectedTransport::ByteStream(self.host.connect_byte_stream(&endpoint.url).await?)
        } else {
            let remote_addr = resolve_url_addrs(
                &endpoint.url,
                manual_default_port(&endpoint.url),
                self.options.socket_context(transport, ip_version),
                self.dns.as_ref(),
            )
            .await?
            .choose(&mut rand::thread_rng())
            .copied()
            .ok_or(TunnelError::NoDnsRecordFound(ip_version))?;
            connect_resolved(
                self.host.clone(),
                transport,
                remote_addr,
                Vec::new(),
                self.options.tcp_bind.clone(),
                self.options.udp_bind.clone(),
            )
            .await?
        };

        let tunnel = self
            .protocol
            .upgrade_client(connected, endpoint.url)
            .await?;
        Ok(apply_resolved_endpoint_info(
            tunnel,
            requested_url,
            endpoint.tunnel_prefixes,
        ))
    }
}

struct ResolvedManualTunnel {
    inner: Box<dyn Tunnel>,
    info: TunnelInfo,
}

impl Tunnel for ResolvedManualTunnel {
    fn split(&self) -> SplitTunnel {
        self.inner.split()
    }

    fn info(&self) -> Option<TunnelInfo> {
        Some(self.info.clone())
    }

    fn transport_stats_probe(&self) -> Option<crate::tunnel::TransportStatsProbe> {
        self.inner.transport_stats_probe()
    }
}

#[derive(Debug)]
struct ResolvedManualEndpoint {
    url: Url,
    tunnel_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManualConnectorStatus {
    Connected,
    Disconnected,
    Connecting,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualConnectorSnapshot {
    pub url: Url,
    pub status: ManualConnectorStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManualConnectorOptions {
    pub reconnect_interval: Duration,
    pub connect_timeout: Duration,
    pub endpoint_discovery_timeout: Duration,
    pub bind_device: bool,
    pub allow_interface_bind: bool,
    pub tcp_bind: TcpBindOptions,
    pub udp_bind: UdpBindOptions,
}

impl Default for ManualConnectorOptions {
    fn default() -> Self {
        Self {
            reconnect_interval: Duration::from_secs(1),
            connect_timeout: Duration::from_secs(2),
            endpoint_discovery_timeout: Duration::from_secs(20),
            bind_device: false,
            allow_interface_bind: true,
            tcp_bind: TcpBindOptions::default(),
            udp_bind: UdpBindOptions::direct_connect(),
        }
    }
}

impl ManualConnectorOptions {
    fn connect_timeout<TcpSocket: 'static>(
        &self,
        url: &Url,
        protocol: &dyn ClientProtocolUpgrader<TcpSocket>,
    ) -> Duration {
        if is_manual_endpoint_scheme(url.scheme()) {
            self.endpoint_discovery_timeout
        } else if is_external_proxy_url(url) {
            configured_proxy_connect_timeout().max(self.connect_timeout)
        } else {
            protocol
                .connect_timeout(url.scheme())
                .unwrap_or(self.connect_timeout)
        }
    }

    pub(crate) fn socket_context(
        &self,
        transport: ManualTransport,
        ip_version: IpVersion,
    ) -> SocketContext {
        let context = match transport {
            ManualTransport::Tcp(_) => self.tcp_bind.context.clone(),
            ManualTransport::Udp(_) => self.udp_bind.context.clone(),
            ManualTransport::ByteStream => SocketContext::default(),
        };
        context.with_ip_version(ip_version)
    }
}

struct RetryBackoff {
    retry_at: time::Instant,
    delay: Duration,
}

impl RetryBackoff {
    fn after_failure(previous: Option<&Self>, interval: Duration) -> Self {
        let delay = previous
            .map_or(interval, |previous| previous.delay.saturating_mul(2))
            .min(MAX_RECONNECT_DELAY);
        Self {
            retry_at: time::Instant::now() + delay,
            delay,
        }
    }
}

#[derive(Default)]
struct ManualConnectorState {
    connectors: DashSet<Url>,
    reconnecting: DashSet<Url>,
    removed: DashSet<Url>,
    /// Remembers the `PeerId` observed for each manual connector URL so redundant sibling
    /// URLs (e.g. IPv4 + IPv6 for the same peer and protocol) stay in hot standby while
    /// that peer already satisfies the protocol connection budget instead of redialing at 1 Hz.
    url_peer_ids: dashmap::DashMap<Url, crate::config::PeerId>,
    // The same lock guards connector ownership, retries, and reconnect transitions.
    state_lock: Mutex<ConnectorControl>,
}

#[derive(Default)]
struct ConnectorControl {
    configured: BTreeSet<Url>,
    discovered: BTreeSet<Url>,
    retries: BTreeMap<Url, RetryBackoff>,
}

impl ManualConnectorState {
    fn activate(&self, url: Url) {
        self.removed.remove(&url);
        if !self.reconnecting.contains(&url) {
            self.connectors.insert(url);
        }
    }

    fn deactivate(&self, url: &Url, control: &mut ConnectorControl) {
        control.retries.remove(url);
        self.connectors.remove(url);
        self.url_peer_ids.remove(url);
        if self.reconnecting.contains(url) {
            self.removed.insert(url.clone());
        }
    }

    fn add_configured(&self, url: Url) {
        let mut control = self.state_lock.lock().unwrap();
        control.configured.insert(url.clone());
        self.activate(url);
    }

    /// Swaps the discovered set. URLs that are also configured stay active; live peer
    /// connections are left to the peer manager either way.
    fn replace_discovered(&self, urls: BTreeSet<Url>) {
        let mut control = self.state_lock.lock().unwrap();
        let previous = std::mem::replace(&mut control.discovered, urls);
        let dropped: Vec<_> = previous
            .difference(&control.discovered)
            .filter(|url| !control.configured.contains(*url))
            .cloned()
            .collect();
        for url in dropped {
            self.deactivate(&url, &mut control);
        }
        for url in control.discovered.difference(&previous) {
            self.activate(url.clone());
        }
    }

    /// Returns false if the URL was not configured. A URL that discovery still
    /// publishes stays active.
    fn remove_configured(&self, url: &Url) -> bool {
        let mut control = self.state_lock.lock().unwrap();
        if !control.configured.remove(url) {
            return false;
        }
        if !control.discovered.contains(url) {
            self.deactivate(url, &mut control);
            let safe_url = crate::config::redact_url_for_log(url);
            tracing::warn!(url = %safe_url, "manual connector removed");
        }
        true
    }
}

struct ManualConnectorData<H>
where
    H: ManualConnectorHost,
{
    state: Arc<ManualConnectorState>,
    peer_manager: Weak<PeerManagerCore>,
    host: Arc<H>,
    dns: Arc<dyn DnsResolver>,
    endpoint_resolver: Arc<dyn ManualEndpointResolver>,
    protocol: Arc<dyn ClientProtocolUpgrader<<H as VirtualTcpSocketFactory>::Socket>>,
    ring_registry: Arc<RingTunnelRegistry>,
    events: Arc<dyn CoreEventSink>,
    options: ManualConnectorOptions,
}

pub(crate) struct ManualConnectorManager<H>
where
    H: ManualConnectorHost,
{
    data: Arc<ManualConnectorData<H>>,
    task: Mutex<Option<ManualConnectorTask>>,
}

struct ManualConnectorTask {
    cancel: CancellationToken,
    handle: AbortOnDropHandle<()>,
}

struct ReconnectReservation {
    state: Arc<ManualConnectorState>,
    url: Url,
}

impl ReconnectReservation {
    fn new(state: Arc<ManualConnectorState>, url: Url) -> Self {
        Self { state, url }
    }

    fn record_result(&self, result: anyhow::Result<()>, interval: Duration) {
        let mut control = self.state.state_lock.lock().unwrap();
        let retries = &mut control.retries;
        if self.state.removed.contains(&self.url) {
            return;
        }
        match result {
            Ok(()) => {
                retries.remove(&self.url);
            }
            Err(error) => {
                let previous = retries.get(&self.url);
                if previous.is_none() {
                    let safe_url = crate::config::redact_url_for_log(&self.url);
                    tracing::warn!(target: "CORE::INSTANCE::CONNECTION", url = %safe_url, error = %format_args!("{error:#}"), "manual connection failed; retrying");
                }
                let next = RetryBackoff::after_failure(previous, interval);
                retries.insert(self.url.clone(), next);
            }
        }
    }
}

impl Drop for ReconnectReservation {
    fn drop(&mut self) {
        let _state_guard = self
            .state
            .state_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if finish_reconnect_attempt(&self.state, &self.url) {
            let safe_url = crate::config::redact_url_for_log(&self.url);
            tracing::warn!(url = %safe_url, "manual connector removed after reconnect");
        }
    }
}

impl<H> ManualConnectorManager<H>
where
    H: ManualConnectorHost,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        peer_manager: Arc<PeerManagerCore>,
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
        endpoint_resolver: Arc<dyn ManualEndpointResolver>,
        protocol: Arc<dyn ClientProtocolUpgrader<<H as VirtualTcpSocketFactory>::Socket>>,
        ring_registry: Arc<RingTunnelRegistry>,
        options: ManualConnectorOptions,
        events: Arc<dyn CoreEventSink>,
    ) -> Self {
        let data = Arc::new(ManualConnectorData {
            state: Arc::new(ManualConnectorState::default()),
            peer_manager: Arc::downgrade(&peer_manager),
            host,
            dns,
            endpoint_resolver,
            protocol,
            ring_registry,
            events,
            options,
        });
        Self {
            data,
            task: Mutex::new(None),
        }
    }

    pub fn start(&self) {
        let mut task_slot = self.task.lock().unwrap();
        if task_slot
            .as_ref()
            .is_some_and(|task| !task.handle.is_finished())
        {
            return;
        }
        let cancel = CancellationToken::new();
        task_slot.replace(ManualConnectorTask {
            handle: AbortOnDropHandle::new(tokio::spawn(Self::run(
                self.data.clone(),
                cancel.clone(),
            ))),
            cancel,
        });
    }

    pub async fn stop(&self) {
        let task = self.task.lock().unwrap().take();
        if let Some(task) = task {
            task.cancel.cancel();
            let _ = task.handle.await;
        }
        let _state_guard = self.data.state.state_lock.lock().unwrap();
        restore_interrupted_connectors(&self.data.state);
    }

    pub fn add_connector(&self, url: Url) -> anyhow::Result<()> {
        validate_manual_url(&url)?;
        let normalized = convert_idn_to_ascii(url)?;
        self.data.state.add_configured(normalized);
        Ok(())
    }

    pub fn replace_discovered_connectors(&self, urls: Vec<Url>) -> anyhow::Result<()> {
        let mut normalized_urls = BTreeSet::new();
        for url in urls {
            validate_manual_url(&url)?;
            normalized_urls.insert(convert_idn_to_ascii(url)?);
        }
        self.data.state.replace_discovered(normalized_urls);
        Ok(())
    }

    pub fn remove_connector(&self, url: &Url) -> bool {
        let mut removed = self.data.state.remove_configured(url);
        if let Ok(normalized) = convert_idn_to_ascii(url.clone())
            && normalized != *url
        {
            removed |= self.data.state.remove_configured(&normalized);
        }
        removed
    }

    pub fn clear_connectors(&self) {
        let mut control = self.data.state.state_lock.lock().unwrap();
        control.retries.clear();
        control.configured.clear();
        control.discovered.clear();
        self.data.state.connectors.clear();
        for url in self.data.state.reconnecting.iter() {
            self.data.state.removed.insert(url.key().clone());
        }
    }

    pub fn list_connectors(&self) -> Vec<ManualConnectorSnapshot> {
        let _state_guard = self.data.state.state_lock.lock().unwrap();
        let peer_manager = self.data.peer_manager.upgrade();
        let mut snapshots = self
            .data
            .state
            .connectors
            .iter()
            .map(|entry| {
                let url = entry.key().clone();
                let connected = peer_manager.as_ref().is_some_and(|peer_manager| {
                    client_url_is_alive(peer_manager, self.data.host.as_ref(), &url)
                });
                ManualConnectorSnapshot {
                    url,
                    status: if connected {
                        ManualConnectorStatus::Connected
                    } else {
                        ManualConnectorStatus::Disconnected
                    },
                }
            })
            .collect::<Vec<_>>();
        snapshots.extend(self.data.state.reconnecting.iter().map(|entry| {
            ManualConnectorSnapshot {
                url: entry.key().clone(),
                status: ManualConnectorStatus::Connecting,
            }
        }));
        snapshots
    }

    async fn run(data: Arc<ManualConnectorData<H>>, cancel: CancellationToken) {
        let mut interval = crate::foundation::time::interval(data.options.reconnect_interval);
        let mut reconnect_tasks = JoinSet::new();

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    let Some(peer_manager) = data.peer_manager.upgrade() else {
                        break;
                    };
                    for url in take_dead_connectors_for_reconnect(&data.state, |url| {
                        client_url_is_alive(&peer_manager, data.host.as_ref(), url)
                            || sibling_peer_budget_satisfied(
                                &data.state,
                                &peer_manager,
                                data.host.as_ref(),
                                url,
                            )
                    }) {
                        let task_data = data.clone();
                        let reservation =
                            ReconnectReservation::new(data.state.clone(), url.clone());
                        reconnect_tasks.spawn(async move {
                            let interval = task_data.options.reconnect_interval;
                            reservation.record_result(reconnect(task_data, url).await, interval);
                        });
                    }
                }
                result = reconnect_tasks.join_next(), if !reconnect_tasks.is_empty() => {
                    if let Some(Err(error)) = result {
                        tracing::error!(?error, "manual reconnect task failed");
                    }
                }
            }
        }

        reconnect_tasks.abort_all();
        while reconnect_tasks.join_next().await.is_some() {}

        let _state_guard = data.state.state_lock.lock().unwrap();
        restore_interrupted_connectors(&data.state);
    }
}

fn finish_reconnect_attempt(state: &ManualConnectorState, url: &Url) -> bool {
    if state.reconnecting.remove(url).is_none() {
        return false;
    }
    if state.removed.remove(url).is_some() {
        return true;
    }
    state.connectors.insert(url.clone());
    false
}

fn restore_interrupted_connectors(state: &ManualConnectorState) {
    let interrupted = state
        .reconnecting
        .iter()
        .map(|entry| entry.key().clone())
        .collect::<Vec<_>>();
    for url in interrupted {
        finish_reconnect_attempt(state, &url);
    }
}

fn take_dead_connectors_for_reconnect(
    state: &ManualConnectorState,
    is_alive: impl Fn(&Url) -> bool,
) -> BTreeSet<Url> {
    let mut control = state.state_lock.lock().unwrap();
    let retries = &mut control.retries;
    let now = time::Instant::now();
    let dead_connectors = state
        .connectors
        .iter()
        .filter_map(|entry| {
            let url = entry.key();
            if is_alive(url) {
                retries.remove(url);
                None
            } else {
                retries
                    .get(url)
                    .is_none_or(|retry| now >= retry.retry_at)
                    .then(|| url.clone())
            }
        })
        .collect::<BTreeSet<_>>();
    for url in &dead_connectors {
        let removed = state.connectors.remove(url);
        debug_assert!(removed.is_some());
        let inserted = state.reconnecting.insert(url.clone());
        debug_assert!(inserted);
    }
    dead_connectors
}

fn client_url_is_alive<H: ManualConnectorHost + ?Sized>(
    peer_manager: &PeerManagerCore,
    host: &H,
    url: &Url,
) -> bool {
    let candidates = client_url_lookup_candidates(url);
    let local_map = peer_manager.get_peer_map();
    let foreign_client = peer_manager.get_foreign_network_client();
    let alive = candidates.iter().any(|candidate| {
        local_map.is_client_url_alive(candidate) || foreign_client.is_client_url_alive(candidate)
    });
    if !alive {
        return false;
    }
    let desired = desired_conns_for_url(host, url);
    if desired > 1 {
        return live_conn_count_for_url(peer_manager, url) >= desired;
    }
    true
}

/// Returns `true` if `url` previously connected to (or was budget-saturated by) a `PeerId`
/// whose live connections already satisfy this URL's protocol budget (e.g., an IPv4 + IPv6
/// dual-stack peer configured with two manual URLs of the same protocol). Keeping the
/// redundant sibling URL in hot standby avoids 1 Hz handshake / zombie-UDP storms while
/// resuming within 1 tick as soon as the active connection to that peer drops.
fn sibling_peer_budget_satisfied<H: ManualConnectorHost + ?Sized>(
    state: &ManualConnectorState,
    peer_manager: &PeerManagerCore,
    host: &H,
    url: &Url,
) -> bool {
    let Some(peer_id) = state.url_peer_ids.get(url).map(|entry| *entry.value()) else {
        return false;
    };
    let pre_budget = manual_pre_admit_budget(host, url);
    let local_map = peer_manager.get_peer_map();
    if local_map.is_budget_satisfied(peer_id, &pre_budget) {
        return true;
    }
    let foreign_map = peer_manager.get_foreign_network_client().get_peer_map();
    foreign_map.is_budget_satisfied(peer_id, &pre_budget)
}

async fn resolve_manual_endpoint(
    resolver: &dyn ManualEndpointResolver,
    requested_url: Url,
) -> anyhow::Result<ResolvedManualEndpoint> {
    let mut url = requested_url;
    let mut tunnel_prefixes = Vec::new();
    let mut visited = BTreeSet::new();
    loop {
        if !visited.insert(url.clone()) {
            anyhow::bail!("manual endpoint resolution cycle detected at {url}");
        }
        if ManualTransport::from_url(&url).is_ok() || is_external_proxy_url(&url) {
            return Ok(ResolvedManualEndpoint {
                url,
                tunnel_prefixes,
            });
        }
        if !is_manual_endpoint_scheme(url.scheme()) {
            anyhow::bail!(
                "unsupported resolved manual connector URL: {}",
                crate::config::redact_url_for_log(&url)
            );
        }
        if tunnel_prefixes.len() >= MAX_MANUAL_ENDPOINT_HOPS {
            anyhow::bail!("manual endpoint resolution exceeded {MAX_MANUAL_ENDPOINT_HOPS} hops");
        }
        tunnel_prefixes.push(url.scheme().to_owned());
        url = convert_idn_to_ascii(resolver.resolve_endpoint(&url).await?)?;
    }
}

fn apply_resolved_endpoint_info(
    tunnel: Box<dyn Tunnel>,
    requested_url: Url,
    tunnel_prefixes: Vec<String>,
) -> Box<dyn Tunnel> {
    if tunnel_prefixes.is_empty() {
        return tunnel;
    }
    let inner_info = tunnel.info().unwrap_or_default();
    let tunnel_type = format!("{}-{}", tunnel_prefixes.join("-"), inner_info.tunnel_type);
    Box::new(ResolvedManualTunnel {
        inner: tunnel,
        info: TunnelInfo {
            local_addr: inner_info.local_addr,
            remote_addr: Some(requested_url.into()),
            resolved_remote_addr: inner_info.resolved_remote_addr.or(inner_info.remote_addr),
            tunnel_type,
        },
    })
}

fn connect_ring_tunnel(
    registry: &RingTunnelRegistry,
    endpoint: &Url,
) -> anyhow::Result<Box<dyn Tunnel>> {
    let remote_id = endpoint
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("ring URL has no peer id: {endpoint}"))?
        .parse()?;
    Ok(registry.connect(remote_id)?.into_tunnel())
}

async fn resolve_reconnect_ip_versions(
    url: &Url,
    connect_timeout: Duration,
    context: SocketContext,
    dns: &dyn DnsResolver,
) -> anyhow::Result<Vec<IpVersion>> {
    if is_external_proxy_url(url)
        || matches!(
            ManualTransport::from_url(url),
            Ok(ManualTransport::ByteStream)
        )
    {
        return Ok(vec![IpVersion::Both]);
    }
    if matches!(url.scheme(), "txt" | "srv") {
        return Ok(vec![IpVersion::Both]);
    }

    let addrs = with_timeout_budget(
        "resolve",
        Instant::now(),
        connect_timeout,
        resolve_url_addrs(
            url,
            MANUAL_PREFLIGHT_DEFAULT_PORT,
            context.with_ip_version(IpVersion::Both),
            dns,
        ),
    )
    .await?;
    tracing::debug!(?addrs, %url, "manual preflight resolve done");

    let mut ip_versions = Vec::new();
    if addrs.iter().any(SocketAddr::is_ipv4) {
        ip_versions.push(IpVersion::V4);
    }
    if addrs.iter().any(SocketAddr::is_ipv6) {
        ip_versions.push(IpVersion::V6);
    }
    Ok(ip_versions)
}

async fn reconnect<H>(data: Arc<ManualConnectorData<H>>, url: Url) -> anyhow::Result<()>
where
    H: ManualConnectorHost,
{
    validate_manual_url(&url)?;
    let connect_timeout = data.options.connect_timeout(&url, data.protocol.as_ref());
    tracing::debug!(url = %crate::config::redact_url_for_log(&url), "manual reconnect start");
    let normalized_url = match convert_idn_to_ascii(url.clone()) {
        Ok(url) => url,
        Err(error) => {
            emit_connect_error(&data, &url, IpVersion::Both, &error);
            return Err(error);
        }
    };
    let ip_versions = match if data.host.supports_external_tunnel(normalized_url.scheme())
        || is_external_proxy_url(&normalized_url)
    {
        Ok(vec![IpVersion::Both])
    } else {
        resolve_reconnect_ip_versions(
            &normalized_url,
            connect_timeout,
            ManualTransport::from_url(&normalized_url)
                .ok()
                .map(|transport| data.options.socket_context(transport, IpVersion::Both))
                .unwrap_or_default(),
            data.dns.as_ref(),
        )
        .await
    } {
        Ok(ip_versions) => ip_versions,
        Err(error) => {
            emit_connect_error(&data, &url, IpVersion::Both, &error);
            return Err(error);
        }
    };

    let slots = data
        .peer_manager
        .upgrade()
        .map(|pm| missing_conns_for_url(&pm, data.host.as_ref(), &normalized_url))
        .unwrap_or(0);

    if slots == 0 {
        return Ok(());
    }

    let remaining_slots = ManualSlotBudget::new(slots);
    if slots == 1 {
        return reconnect_once(
            data,
            url,
            &normalized_url,
            &ip_versions,
            connect_timeout,
            remaining_slots,
        )
        .await;
    }

    let mut tasks = JoinSet::new();
    for _ in 0..slots {
        let task_data = data.clone();
        let task_url = url.clone();
        let task_normalized_url = normalized_url.clone();
        let task_versions = ip_versions.clone();
        let task_remaining = remaining_slots.clone();
        tasks.spawn(async move {
            reconnect_once(
                task_data,
                task_url,
                &task_normalized_url,
                &task_versions,
                connect_timeout,
                task_remaining,
            )
            .await
        });
    }

    let mut any_ok = false;
    let mut last_error = anyhow::anyhow!("cannot get IP from URL");
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(())) => any_ok = true,
            Ok(Err(error)) => last_error = error,
            Err(error) => last_error = anyhow::anyhow!("manual reconnect slot failed: {error}"),
        }
    }
    if any_ok { Ok(()) } else { Err(last_error) }
}

async fn reconnect_once<H>(
    data: Arc<ManualConnectorData<H>>,
    url: Url,
    normalized_url: &Url,
    ip_versions: &[IpVersion],
    connect_timeout: Duration,
    remaining_slots: Arc<ManualSlotBudget>,
) -> anyhow::Result<()>
where
    H: ManualConnectorHost,
{
    let mut last_error = anyhow::anyhow!("cannot get IP from URL");
    for &ip_version in ip_versions {
        if remaining_slots.is_exhausted()
            || data
                .peer_manager
                .upgrade()
                .is_some_and(|pm| missing_conns_for_url(&pm, data.host.as_ref(), normalized_url) == 0)
        {
            return Ok(());
        }
        let started_at = Instant::now();
        match reconnect_with_ip_version(
            data.clone(),
            url.clone(),
            normalized_url,
            ip_version,
            started_at,
            connect_timeout,
            remaining_slots.clone(),
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(error) => {
                emit_connect_error(&data, &url, ip_version, &error);
                last_error = error;
            }
        }
    }
    Err(last_error)
}

async fn reconnect_with_ip_version<H>(
    data: Arc<ManualConnectorData<H>>,
    requested_url: Url,
    normalized_url: &Url,
    ip_version: IpVersion,
    started_at: Instant,
    connect_timeout: Duration,
    remaining_slots: Arc<ManualSlotBudget>,
) -> anyhow::Result<()>
where
    H: ManualConnectorHost,
{
    if remaining_slots.is_exhausted()
        || data
            .peer_manager
            .upgrade()
            .is_some_and(|pm| missing_conns_for_url(&pm, data.host.as_ref(), normalized_url) == 0)
    {
        return Ok(());
    }
    let endpoint = with_timeout_budget(
        "discover",
        started_at,
        connect_timeout,
        resolve_manual_endpoint(
            data.endpoint_resolver.as_ref(),
            convert_idn_to_ascii(requested_url.clone())?,
        ),
    )
    .await?;
    let uses_external_tunnel = data.host.supports_external_tunnel(endpoint.url.scheme())
        || is_external_proxy_url(&endpoint.url);
    if endpoint.url.scheme() != "ring"
        && !uses_external_tunnel
        && !data.protocol.supports_scheme(endpoint.url.scheme())
    {
        anyhow::bail!(
            "unsupported client protocol upgrader: {}",
            endpoint.url.scheme()
        );
    }
    let transport = (endpoint.url.scheme() != "ring" && !uses_external_tunnel)
        .then(|| ManualTransport::from_url(&endpoint.url))
        .transpose()?;
    let resolved = match transport {
        None | Some(ManualTransport::ByteStream) => None,
        Some(transport) => Some(
            with_timeout_budget("resolve", started_at, connect_timeout, async {
                let peer_manager = data.peer_manager.upgrade().ok_or_else(|| {
                    anyhow::anyhow!("peer manager is gone, cannot resolve connector")
                })?;
                let remote_addr = resolve_remote_addr(
                    peer_manager.as_ref(),
                    data.host.as_ref(),
                    data.dns.as_ref(),
                    &endpoint.url,
                    manual_default_port(&endpoint.url),
                    data.options.socket_context(transport, ip_version),
                )
                .await?;
                let bind_addrs = if data.options.bind_device
                    && data.options.allow_interface_bind
                    && transport.supports_interface_bind()
                {
                    collect_bind_addrs(
                        peer_manager.as_ref(),
                        data.host.as_ref(),
                        transport.is_udp(),
                        remote_addr,
                    )
                    .await?
                } else {
                    Vec::new()
                };
                Ok((remote_addr, bind_addrs))
            })
            .await?,
        ),
    };
    data.events.emit(CoreEvent::ManualConnecting {
        url: requested_url.clone(),
    });

    let mut interface_connect_pending = false;
    let tunnel = with_timeout_budget("connect", started_at, connect_timeout, async {
        if endpoint.url.scheme() == "ring" {
            return connect_ring_tunnel(&data.ring_registry, &endpoint.url);
        }
        if uses_external_tunnel {
            return data
                .host
                .connect_external_tunnel(&endpoint.url)
                .await?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "host did not provide external tunnel for {}",
                        crate::config::redact_url_for_log(&endpoint.url)
                    )
                });
        }
        let transport = transport.expect("non-Ring endpoint should have a transport");
        let connected = match resolved {
            Some((remote_addr, bind_addrs)) => {
                interface_connect_pending = !bind_addrs.is_empty();
                let result = connect_resolved(
                    data.host.clone(),
                    transport,
                    remote_addr,
                    bind_addrs,
                    data.options.tcp_bind.clone(),
                    data.options.udp_bind.clone(),
                )
                .await;
                interface_connect_pending = false;
                result?
            }
            None => {
                ConnectedTransport::ByteStream(data.host.connect_byte_stream(&endpoint.url).await?)
            }
        };
        data.protocol.upgrade_client(connected, endpoint.url).await
    })
    .await
    .map_err(|error| {
        if interface_connect_pending {
            anyhow::anyhow!("{error}; if the peer is otherwise reachable, try --bind-device false")
        } else {
            error
        }
    })?;
    let tunnel =
        apply_resolved_endpoint_info(tunnel, requested_url.clone(), endpoint.tunnel_prefixes);
    let peer_manager = data
        .peer_manager
        .upgrade()
        .ok_or_else(|| anyhow::anyhow!("peer manager is gone, cannot reconnect"))?;
    admit_manual_tunnel(
        &peer_manager,
        data.host.as_ref(),
        &requested_url,
        normalized_url,
        tunnel,
        started_at,
        connect_timeout,
        &remaining_slots,
        Some(&data.state.url_peer_ids),
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn admit_manual_tunnel<H: ManualConnectorHost + ?Sized>(
    peer_manager: &Arc<PeerManagerCore>,
    host: &H,
    requested_url: &Url,
    normalized_url: &Url,
    tunnel: Box<dyn Tunnel>,
    started_at: Instant,
    connect_timeout: Duration,
    remaining_slots: &Arc<ManualSlotBudget>,
    url_peer_ids: Option<&dashmap::DashMap<Url, crate::config::PeerId>>,
) -> anyhow::Result<Option<(crate::config::PeerId, crate::peers::conn::peer_conn::PeerConnId)>> {
    if missing_conns_for_url(peer_manager, host, normalized_url) == 0 {
        remaining_slots.close();
        drop(tunnel);
        return Ok(None);
    }
    let (peer_slot_guard, reserved_peer_id) = if let Some((known_map, known_peer_id)) =
        known_peer_map_and_id_for_url(peer_manager, normalized_url)
    {
        let pre_budget = manual_pre_admit_budget(host, normalized_url);
        match known_map.try_reserve_conn_slot(known_peer_id, &pre_budget) {
            Some(guard) => (Some(guard), Some(known_peer_id)),
            None => {
                if let Some(cache) = url_peer_ids {
                    cache.insert(normalized_url.clone(), known_peer_id);
                }
                remaining_slots.close();
                drop(tunnel);
                return Ok(None);
            }
        }
    } else {
        (None, None)
    };
    let Some(mut slot_guard) = ManualSlotReservationGuard::try_claim(Arc::clone(remaining_slots))
    else {
        drop(peer_slot_guard);
        drop(tunnel);
        return Ok(None);
    };
    let post_budget = manual_post_admit_budget(host, normalized_url);
    let post_budget_for_admit = post_budget.clone();
    let peer_manager_for_handshake = peer_manager.clone();
    let outcome = with_timeout_budget("handshake", started_at, connect_timeout, async move {
        peer_manager_for_handshake
            .add_client_tunnel_with_budget_outcome(
                tunnel,
                PeerConnectionOrigin::Manual,
                None,
                Some(post_budget_for_admit),
                reserved_peer_id,
            )
            .await
            .map_err(anyhow::Error::from)
    })
    .await?;
    let (peer_id, conn_id) = match outcome {
        crate::peers::peer_manager::ClientTunnelAdmitOutcome::Admitted(peer_id, conn_id) => {
            if let Some(cache) = url_peer_ids {
                cache.insert(normalized_url.clone(), peer_id);
            }
            (peer_id, conn_id)
        }
        crate::peers::peer_manager::ClientTunnelAdmitOutcome::BudgetSaturated(peer_id) => {
            if let Some(cache) = url_peer_ids {
                cache.insert(normalized_url.clone(), peer_id);
            }
            drop(peer_slot_guard);
            remaining_slots.close();
            slot_guard.commit();
            tracing::debug!(
                peer_id,
                url = %crate::config::redact_url_for_log(requested_url),
                "manual connector sibling url entered standby because peer protocol budget is satisfied"
            );
            return Ok(None);
        }
    };
    drop(peer_slot_guard);
    let target_map = {
        let local_map = peer_manager.get_peer_map();
        if local_map.has_peer(peer_id) {
            local_map
        } else {
            peer_manager.get_foreign_network_client().get_peer_map()
        }
    };
    if target_map.try_drop_excess_conn(peer_id, &conn_id, &post_budget) {
        remaining_slots.close();
        slot_guard.commit();
        return Ok(None);
    }
    slot_guard.commit();
    tracing::info!(peer_id, %conn_id, url = %crate::config::redact_url_for_log(requested_url), "manual reconnect succeeded");
    Ok(Some((peer_id, conn_id)))
}

pub(crate) async fn connect_resolved<H>(
    host: Arc<H>,
    transport: ManualTransport,
    remote_addr: SocketAddr,
    bind_addrs: Vec<SocketAddr>,
    tcp_bind: TcpBindOptions,
    udp_bind: UdpBindOptions,
) -> anyhow::Result<ConnectedTransport<<H as VirtualTcpSocketFactory>::Socket>>
where
    H: ManualConnectorHost,
{
    match transport {
        ManualTransport::Tcp(purpose) => {
            transport::connect_tcp(host, remote_addr, bind_addrs, tcp_bind, purpose)
                .await
                .map(ConnectedTransport::Tcp)
        }
        ManualTransport::Udp(mode) => {
            transport::connect_udp(host, remote_addr, bind_addrs, udp_bind, mode)
                .await
                .map(ConnectedTransport::Udp)
        }
        ManualTransport::ByteStream => {
            anyhow::bail!("external byte streams do not use an IP transport address")
        }
    }
}

pub(crate) async fn resolve_remote_addr<H>(
    peer_manager: &PeerManagerCore,
    host: &H,
    dns: &dyn DnsResolver,
    url: &Url,
    default_port: u16,
    context: SocketContext,
) -> anyhow::Result<SocketAddr>
where
    H: ManualConnectorHost,
{
    let ip_version = context.ip_version;
    let addrs = resolve_url_addrs(url, default_port, context.clone(), dns).await?;
    let mut usable = Vec::new();
    let mut rejected_reason = None;
    for addr in addrs {
        let SocketAddr::V6(v6_addr) = addr else {
            usable.push(addr);
            continue;
        };
        if peer_manager.is_easytier_managed_ipv6(v6_addr.ip()).await {
            rejected_reason = Some(format!(
                "{url} resolves to EasyTier-managed IPv6 {}",
                v6_addr.ip()
            ));
            continue;
        }
        match host.local_addr_for_remote(addr, context.clone()).await {
            Ok(SocketAddr::V6(local_addr))
                if peer_manager.is_easytier_managed_ipv6(local_addr.ip()).await =>
            {
                rejected_reason = Some(format!(
                    "{url} would use EasyTier-managed IPv6 {} as local source for {v6_addr}",
                    local_addr.ip()
                ));
            }
            Ok(_) => usable.push(addr),
            Err(error) => return Err(error),
        }
    }

    if usable.is_empty() {
        if let Some(reason) = rejected_reason {
            anyhow::bail!("{reason}, refusing overlay-backed underlay connection");
        }
        return Err(TunnelError::NoDnsRecordFound(ip_version).into());
    }
    usable
        .choose(&mut rand::thread_rng())
        .copied()
        .ok_or_else(|| TunnelError::NoDnsRecordFound(ip_version).into())
}

pub(crate) async fn collect_bind_addrs<H>(
    peer_manager: &PeerManagerCore,
    host: &H,
    is_udp: bool,
    remote_addr: SocketAddr,
) -> anyhow::Result<Vec<SocketAddr>>
where
    H: ManualConnectorHost,
{
    if is_udp && remote_addr.is_ipv6() {
        return Ok(Vec::new());
    }

    let addrs = host.interface_addrs().await?;
    if remote_addr.is_ipv4() {
        return Ok(addrs
            .interface_ipv4s
            .into_iter()
            .map(|addr| SocketAddr::new(IpAddr::V4(addr), 0))
            .collect());
    }

    let mut ipv6s = addrs.interface_ipv6s;
    ipv6s.extend(addrs.public_ipv6);
    let mut ret = Vec::new();
    for addr in ipv6s {
        if !peer_manager.is_easytier_managed_ipv6(&addr).await {
            ret.push(SocketAddr::new(IpAddr::V6(addr), 0));
        }
    }
    Ok(ret)
}

pub(crate) async fn resolve_url_addrs(
    url: &Url,
    default_port: u16,
    context: SocketContext,
    dns: &dyn DnsResolver,
) -> anyhow::Result<Vec<SocketAddr>> {
    let ip_version = context.ip_version;
    let host = url
        .host()
        .ok_or_else(|| anyhow::anyhow!("URL has no host: {url}"))?;
    let port = url.port().unwrap_or(default_port);
    let addrs = match host {
        url::Host::Ipv4(addr) => vec![SocketAddr::new(IpAddr::V4(addr), port)],
        url::Host::Ipv6(addr) => vec![SocketAddr::new(IpAddr::V6(addr), port)],
        url::Host::Domain(host) => {
            let ips = if let Ok(ip) = host.parse::<IpAddr>() {
                vec![ip]
            } else {
                dns.resolve(DnsQuery::new(host, context)).await?
            };
            ips.into_iter()
                .map(|addr| SocketAddr::new(addr, port))
                .collect()
        }
    };
    let addrs = addrs
        .into_iter()
        .filter(|addr| match ip_version {
            IpVersion::V4 => addr.is_ipv4(),
            IpVersion::V6 => addr.is_ipv6(),
            IpVersion::Both => true,
        })
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(TunnelError::NoDnsRecordFound(ip_version).into());
    }
    Ok(addrs)
}

pub(crate) fn convert_idn_to_ascii(mut url: Url) -> anyhow::Result<Url> {
    if url.is_special() {
        return Ok(url);
    }
    if let Some(domain) = url.domain() {
        let domain = percent_decode_str(domain).decode_utf8()?;
        let domain = idna::domain_to_ascii(&domain)?;
        url.set_host(Some(&domain))?;
    }
    Ok(url)
}

fn emit_connect_error<H>(
    data: &ManualConnectorData<H>,
    url: &Url,
    ip_version: IpVersion,
    error: &anyhow::Error,
) where
    H: ManualConnectorHost,
{
    data.events.emit(CoreEvent::ManualConnectError {
        url: url.clone(),
        ip_version,
        error: format!("{error:#?}"),
    });
}

async fn with_timeout_budget<T, F>(
    stage: &'static str,
    started_at: Instant,
    total_timeout: Duration,
    future: F,
) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>>,
{
    let remaining = total_timeout
        .checked_sub(started_at.elapsed())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| anyhow::anyhow!("{stage} timeout after {:?}", started_at.elapsed()))?;
    crate::foundation::time::timeout(remaining, future)
        .await
        .map_err(|_| anyhow::anyhow!("{stage} timeout after {remaining:?}"))?
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use crate::socket::udp::UdpSessionProtocol;

    use super::*;

    fn reserve_pending_connector(
        state: &Arc<ManualConnectorState>,
        url: &Url,
    ) -> ReconnectReservation {
        let _state_guard = state.state_lock.lock().unwrap();
        assert!(state.connectors.remove(url).is_some());
        assert!(state.reconnecting.insert(url.clone()));
        ReconnectReservation::new(state.clone(), url.clone())
    }

    fn assert_connector_is_pending(state: &ManualConnectorState, url: &Url) {
        assert!(state.connectors.contains(url));
        assert!(!state.reconnecting.contains(url));
        assert!(!state.removed.contains(url));
    }

    #[tokio::test(start_paused = true)]
    async fn offline_connector_backs_off_independently_until_recovery() {
        let state = Arc::new(ManualConnectorState::default());
        let peer: Url = "tcp://127.0.0.1:11010".parse().unwrap();
        let other: Url = "tcp://127.0.0.1:11011".parse().unwrap();
        let tick = Duration::from_secs(1);
        let due = || take_dead_connectors_for_reconnect(&state, |_| false);
        let finish = |url: &Url, result| {
            ReconnectReservation::new(state.clone(), url.clone()).record_result(result, tick);
        };
        state.connectors.insert(peer.clone());
        assert_eq!(due(), BTreeSet::from([peer.clone()]));
        for seconds in [1, 2, 4, 8, 16, 32, 60, 60] {
            finish(&peer, Err(anyhow::anyhow!("offline")));
            if seconds == 8 {
                state.connectors.insert(other.clone());
                assert_eq!(due(), BTreeSet::from([other.clone()]));
                finish(&other, Ok(()));
            }
            let due_peer = || take_dead_connectors_for_reconnect(&state, |url| url == &other);
            tokio::time::advance(Duration::from_secs(seconds) - tick).await;
            assert!(due_peer().is_empty());
            tokio::time::advance(tick).await;
            assert_eq!(due_peer(), BTreeSet::from([peer.clone()]));
        }
        finish(&peer, Ok(()));
        let due_peer = || take_dead_connectors_for_reconnect(&state, |url| url == &other);
        assert_eq!(due_peer(), BTreeSet::from([peer.clone()]));
        finish(&peer, Err(anyhow::anyhow!("offline again")));
        tokio::time::advance(tick).await;
        assert_eq!(due_peer(), BTreeSet::from([peer]));
    }

    #[test]
    fn idn_normalization_covers_connector_schemes_and_url_round_trips() {
        let cases = [
            ("example.com", "example.com"),
            ("test.org:8080/path", "test.org:8080/path"),
            ("räksmörgås.nu", "xn--rksmrgs-5wao1o.nu"),
            ("中文.测试", "xn--fiq228c.xn--0zwm56d"),
            ("räksmörgås.nu:8080", "xn--rksmrgs-5wao1o.nu:8080"),
            ("例子.测试/path", "xn--fsqu00a.xn--0zwm56d/path"),
            ("中文.测试:9000/api", "xn--fiq228c.xn--0zwm56d:9000/api"),
            ("räksmörgås.nu:8080/path", "xn--rksmrgs-5wao1o.nu:8080/path"),
            (
                "中文.测试:8000/用户/管理",
                "xn--fiq228c.xn--0zwm56d:8000/%E7%94%A8%E6%88%B7/%E7%AE%A1%E7%90%86",
            ),
            ("[2001:db8::1]:8080", "[2001:db8::1]:8080"),
            ("[2001:db8::1]/path", "[2001:db8::1]/path"),
            (
                "[2001:db8::1]/路径/资源",
                "[2001:db8::1]/%E8%B7%AF%E5%BE%84/%E8%B5%84%E6%BA%90",
            ),
        ];
        let schemes = ["tcp", "udp", "ws", "wss", "wg", "quic", "http", "https"];

        for (host_part, expected_host_part) in cases {
            for scheme in schemes {
                for round_trip in [false, true] {
                    let input = Url::parse(&format!("{scheme}://{host_part}")).unwrap();
                    let input = if round_trip {
                        input.to_string().parse().unwrap()
                    } else {
                        input
                    };
                    let actual = convert_idn_to_ascii(input.clone()).unwrap().to_string();
                    let mut expected = format!("{scheme}://{expected_host_part}");
                    if input.is_special()
                        && actual.ends_with('/')
                        && !expected_host_part.ends_with('/')
                    {
                        expected.push('/');
                    }
                    assert_eq!(actual, expected, "scheme={scheme}, input={host_part}");
                }
            }
        }
    }

    struct StaticDnsResolver {
        ips: Vec<IpAddr>,
        queries: Mutex<Vec<DnsQuery>>,
    }

    struct ChainedEndpointResolver;

    struct CyclingEndpointResolver;

    struct PlainRedirectChainResolver;

    #[async_trait]
    impl ManualEndpointResolver for ChainedEndpointResolver {
        async fn resolve_endpoint(&self, url: &Url) -> anyhow::Result<Url> {
            match url.scheme() {
                "http" => Ok("txt://discovery.example".parse().unwrap()),
                "txt" => Ok("tcp://peer.example:12000".parse().unwrap()),
                scheme => anyhow::bail!("unexpected endpoint scheme: {scheme}"),
            }
        }
    }

    #[async_trait]
    impl ManualEndpointResolver for PlainRedirectChainResolver {
        async fn resolve_endpoint(&self, url: &Url) -> anyhow::Result<Url> {
            match url.as_str() {
                "https://alias.example/" => Ok("https://discovery.example/".parse().unwrap()),
                "https://discovery.example/" => Ok("txt://discovery.example".parse().unwrap()),
                "txt://discovery.example" => Ok("tcp://peer.example:12000".parse().unwrap()),
                url => anyhow::bail!("unexpected endpoint URL: {url}"),
            }
        }
    }

    #[async_trait]
    impl ManualEndpointResolver for CyclingEndpointResolver {
        async fn resolve_endpoint(&self, url: &Url) -> anyhow::Result<Url> {
            Ok(url.clone())
        }
    }

    #[async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
            self.queries.lock().unwrap().push(query);
            Ok(self.ips.clone())
        }
    }

    #[test]
    fn manual_transport_maps_ip_protocols_to_their_socket_boundary() {
        let cases = [
            (
                "tcp://127.0.0.1:1",
                ManualTransport::Tcp(TcpSocketPurpose::ManualConnect),
            ),
            (
                "ws://127.0.0.1:1",
                ManualTransport::Tcp(TcpSocketPurpose::ManualConnect),
            ),
            (
                "wss://127.0.0.1:1",
                ManualTransport::Tcp(TcpSocketPurpose::ManualConnect),
            ),
            (
                "faketcp://127.0.0.1:1",
                ManualTransport::Tcp(TcpSocketPurpose::FakeTcp),
            ),
            (
                "udp://127.0.0.1:1",
                ManualTransport::Udp(UdpSessionMode::EasyTierMux),
            ),
            (
                "wg://127.0.0.1:1",
                ManualTransport::Udp(UdpSessionMode::Classified(UdpSessionProtocol::WireGuard)),
            ),
            (
                "quic://127.0.0.1:1",
                ManualTransport::Udp(UdpSessionMode::Classified(UdpSessionProtocol::Quic)),
            ),
            ("ring://local", ManualTransport::ByteStream),
            ("unix:///tmp/easytier.sock", ManualTransport::ByteStream),
        ];

        for (url, expected) in cases {
            assert_eq!(
                ManualTransport::from_url(&url.parse().unwrap()).unwrap(),
                expected
            );
        }
        assert!(ManualTransport::from_url(&"http://127.0.0.1:1".parse().unwrap()).is_err());
        assert!(validate_manual_url(&"http://127.0.0.1:1".parse().unwrap()).is_ok());

        for proxy_url in [
            "tcp://peer.internal:11010?proxy=corp",
            "ws://peer.internal:11011?proxy=corp",
            "wss://peer.internal:443?proxy=corp",
            "ss2022://2022-blake3-aes-256-gcm:key@edge.example:8388",
            "vless://550e8400-e29b-41d4-a716-446655440000@edge.example:443?tls=1&sni=cdn.example",
        ] {
            let parsed: Url = proxy_url.parse().unwrap();
            assert!(
                validate_manual_url(&parsed).is_ok(),
                "expected {proxy_url} to be valid"
            );
            assert!(
                is_external_proxy_url(&parsed),
                "expected {proxy_url} to dispatch as external proxy"
            );
        }
        assert!(!is_external_proxy_url(
            &"tcp://127.0.0.1:11010".parse().unwrap()
        ));
    }

    #[tokio::test]
    async fn manual_endpoint_resolution_preserves_the_discovery_chain() {
        let endpoint = resolve_manual_endpoint(
            &ChainedEndpointResolver,
            "http://discovery.example".parse().unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(endpoint.url.as_str(), "tcp://peer.example:12000");
        assert_eq!(endpoint.tunnel_prefixes, ["http", "txt"]);
    }

    #[tokio::test]
    async fn manual_endpoint_resolution_follows_plain_http_redirects() {
        // Mirrors a CDN domain alias: https://alias.example answers with a 308
        // whose Location is another plain https URL, e.g. during a domain
        // migration. The resolution loop must follow it to the final peer URL.
        let endpoint = resolve_manual_endpoint(
            &PlainRedirectChainResolver,
            "https://alias.example/".parse().unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(endpoint.url.as_str(), "tcp://peer.example:12000");
        assert_eq!(endpoint.tunnel_prefixes, ["https", "https", "txt"]);
    }

    #[tokio::test]
    async fn manual_endpoint_resolution_rejects_cycles() {
        let error = resolve_manual_endpoint(
            &CyclingEndpointResolver,
            "http://discovery.example".parse().unwrap(),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("cycle detected"));
    }

    #[tokio::test]
    async fn txt_discovery_does_not_require_address_records() {
        let resolver = StaticDnsResolver {
            ips: Vec::new(),
            queries: Mutex::new(Vec::new()),
        };
        let versions = resolve_reconnect_ip_versions(
            &"txt://discovery.example".parse().unwrap(),
            Duration::from_secs(1),
            SocketContext::default(),
            &resolver,
        )
        .await
        .unwrap();

        assert_eq!(versions, [IpVersion::Both]);
        assert!(resolver.queries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn external_byte_stream_does_not_require_address_records() {
        let resolver = StaticDnsResolver {
            ips: Vec::new(),
            queries: Mutex::new(Vec::new()),
        };
        let versions = resolve_reconnect_ip_versions(
            &"ring://local".parse().unwrap(),
            Duration::from_secs(1),
            SocketContext::default(),
            &resolver,
        )
        .await
        .unwrap();

        assert_eq!(versions, [IpVersion::Both]);
        assert!(resolver.queries.lock().unwrap().is_empty());
    }

    #[test]
    fn external_protocol_and_discovery_timeouts_are_explicit() {
        struct Protocol;

        #[async_trait]
        impl ClientProtocolUpgrader<()> for Protocol {
            fn supports_scheme(&self, scheme: &str) -> bool {
                scheme == "external"
            }

            fn connect_timeout(&self, scheme: &str) -> Option<Duration> {
                (scheme == "external").then_some(Duration::from_secs(20))
            }

            async fn upgrade_client(
                &self,
                _connected: ConnectedTransport<()>,
                _requested_url: Url,
            ) -> anyhow::Result<Box<dyn Tunnel>> {
                unreachable!()
            }
        }

        let options = ManualConnectorOptions::default();
        assert_eq!(
            options.connect_timeout(&"external://127.0.0.1".parse().unwrap(), &Protocol),
            Duration::from_secs(20)
        );
        assert_eq!(
            options.connect_timeout(&"txt://example.com".parse().unwrap(), &Protocol),
            Duration::from_secs(20)
        );
        assert_eq!(
            options.connect_timeout(&"tcp://127.0.0.1".parse().unwrap(), &Protocol),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn proxy_urls_use_extended_connect_timeout_while_direct_urls_keep_default() {
        struct NoopProtocol;

        #[async_trait]
        impl ClientProtocolUpgrader<()> for NoopProtocol {
            fn supports_scheme(&self, _scheme: &str) -> bool {
                false
            }

            async fn upgrade_client(
                &self,
                _connected: ConnectedTransport<()>,
                _requested_url: Url,
            ) -> anyhow::Result<Box<dyn Tunnel>> {
                unreachable!()
            }
        }

        let options = ManualConnectorOptions::default();
        assert_eq!(
            options.connect_timeout(&"tcp://198.51.100.1:11010".parse().unwrap(), &NoopProtocol),
            Duration::from_secs(2)
        );
        assert_eq!(
            options.connect_timeout(&"udp://198.51.100.1:11010".parse().unwrap(), &NoopProtocol),
            Duration::from_secs(2)
        );

        let expected_proxy_timeout = configured_proxy_connect_timeout();
        assert!(
            expected_proxy_timeout >= Duration::from_secs(10),
            "default proxy connect timeout must allow cross-border handshake and failover"
        );
        for proxy_url in [
            "tcp://198.51.100.1:11010?proxy=zone:hk",
            "tcp://198.51.100.1:11010?proxy=my_ss",
            "ss2022://2022-blake3-aes-256-gcm:key@198.51.100.1:8388",
            "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.1:443",
        ] {
            let parsed: Url = proxy_url.parse().unwrap();
            assert_eq!(
                options.connect_timeout(&parsed, &NoopProtocol),
                expected_proxy_timeout,
                "proxy URL {proxy_url} must use extended proxy connect timeout"
            );
        }

        assert_eq!(
            parse_proxy_connect_timeout_secs(None),
            DEFAULT_PROXY_CONNECT_TIMEOUT
        );
        assert_eq!(
            parse_proxy_connect_timeout_secs(Some("15")),
            Duration::from_secs(15)
        );
        assert_eq!(
            parse_proxy_connect_timeout_secs(Some(" 25 ")),
            Duration::from_secs(25)
        );
        assert_eq!(
            parse_proxy_connect_timeout_secs(Some("0")),
            DEFAULT_PROXY_CONNECT_TIMEOUT
        );
        assert_eq!(
            parse_proxy_connect_timeout_secs(Some("invalid")),
            DEFAULT_PROXY_CONNECT_TIMEOUT
        );
    }

    #[tokio::test]
    async fn literal_urls_bypass_dns_and_keep_port_and_family_filters() {
        let resolver = StaticDnsResolver {
            ips: Vec::new(),
            queries: Mutex::new(Vec::new()),
        };
        for (url, expected) in [
            ("tcp://192.168.10.2", "192.168.10.2:11010"),
            ("udp://0.0.0.0:12000", "0.0.0.0:12000"),
            ("ws://198.51.100.2:12000", "198.51.100.2:12000"),
            ("tcp://[2001:db8::1]", "[2001:db8::1]:11010"),
        ] {
            let url: Url = url.parse().unwrap();
            let expected: SocketAddr = expected.parse().unwrap();
            for ip_version in [IpVersion::Both, IpVersion::V4, IpVersion::V6] {
                let result = resolve_url_addrs(
                    &url,
                    11010,
                    SocketContext::default().with_ip_version(ip_version),
                    &resolver,
                )
                .await;
                if matches!(ip_version, IpVersion::Both)
                    || matches!(ip_version, IpVersion::V4) == expected.is_ipv4()
                {
                    assert_eq!(result.unwrap(), [expected]);
                } else {
                    assert!(matches!(
                        result.unwrap_err().downcast_ref::<TunnelError>(),
                        Some(TunnelError::NoDnsRecordFound(version)) if *version == ip_version
                    ));
                }
            }
        }
        assert!(resolver.queries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn resolver_receives_instance_socket_context_and_filters_family() {
        let resolver = StaticDnsResolver {
            ips: vec![IpAddr::from([127, 0, 0, 1]), Ipv6Addr::LOCALHOST.into()],
            queries: Mutex::new(Vec::new()),
        };
        let url: Url = "udp://example.com:12000".parse().unwrap();

        let addrs = resolve_url_addrs(
            &url,
            crate::connectivity::protocol::protocol_default_port("tcp").unwrap(),
            SocketContext::default()
                .with_ip_version(IpVersion::V6)
                .with_socket_mark(Some(7)),
            &resolver,
        )
        .await
        .unwrap();

        assert_eq!(addrs, vec!["[::1]:12000".parse().unwrap()]);
        assert_eq!(
            resolver.queries.lock().unwrap().as_slice(),
            &[DnsQuery::new(
                "example.com",
                SocketContext {
                    ip_version: IpVersion::V6,
                    socket_mark: Some(7),
                    netns: None,
                }
            )]
        );
    }

    #[tokio::test]
    async fn timeout_budget_reports_the_active_stage() {
        let error = with_timeout_budget(
            "connect",
            Instant::now(),
            Duration::from_millis(1),
            std::future::pending::<anyhow::Result<()>>(),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("connect timeout after"));
    }

    #[test]
    fn discovered_connectors_merge_without_removing_configured_ones() {
        let state = ManualConnectorState::default();
        let configured: Url = "tcp://10.0.0.1:11010".parse().unwrap();
        let shared: Url = "tcp://10.0.0.2:11010".parse().unwrap();
        let discovered: Url = "tcp://10.0.0.3:11010".parse().unwrap();
        let active = || {
            state
                .connectors
                .iter()
                .map(|url| url.key().clone())
                .collect::<BTreeSet<_>>()
        };
        state.add_configured(configured.clone());
        state.add_configured(shared.clone());
        state.replace_discovered(BTreeSet::from([shared.clone(), discovered.clone()]));
        assert_eq!(
            active(),
            BTreeSet::from([configured.clone(), shared.clone(), discovered.clone()])
        );

        // A configured URL survives being dropped by discovery, and vice versa.
        state.replace_discovered(BTreeSet::from([discovered.clone()]));
        assert_eq!(
            active(),
            BTreeSet::from([configured.clone(), shared.clone(), discovered.clone()])
        );
        state.replace_discovered(BTreeSet::from([shared.clone()]));
        assert!(state.remove_configured(&shared));
        assert!(!state.remove_configured(&discovered));
        assert_eq!(active(), BTreeSet::from([configured.clone(), shared.clone()]));

        // A discovered URL mid-reconnect is marked removed instead of yanked.
        state.connectors.remove(&shared);
        state.reconnecting.insert(shared.clone());
        state.replace_discovered(BTreeSet::new());
        assert!(state.removed.contains(&shared));
        assert_eq!(active(), BTreeSet::from([configured]));
    }

    #[test]
    fn interrupted_reconnects_return_to_the_pending_set_unless_removed() {
        let state = ManualConnectorState::default();
        let retained: Url = "tcp://127.0.0.1:11010".parse().unwrap();
        let deleted: Url = "udp://127.0.0.1:11010".parse().unwrap();
        state.reconnecting.insert(retained.clone());
        state.reconnecting.insert(deleted.clone());
        state.removed.insert(deleted.clone());

        restore_interrupted_connectors(&state);
        restore_interrupted_connectors(&state);

        assert!(state.connectors.contains(&retained));
        assert!(!state.connectors.contains(&deleted));
        assert!(state.reconnecting.is_empty());
        assert!(state.removed.is_empty());
    }

    #[test]
    fn reconnect_reservation_restores_connector_on_normal_drop() {
        let state = Arc::new(ManualConnectorState::default());
        let url: Url = "tcp://127.0.0.1:11010".parse().unwrap();
        state.connectors.insert(url.clone());

        let reservation = reserve_pending_connector(&state, &url);
        assert!(!state.connectors.contains(&url));
        assert!(state.reconnecting.contains(&url));

        drop(reservation);

        assert_connector_is_pending(&state, &url);
    }

    #[tokio::test]
    async fn reconnect_reservation_restores_connector_after_attempt_panic() {
        let state = Arc::new(ManualConnectorState::default());
        let url: Url = "tcp://127.0.0.1:11010".parse().unwrap();
        state.connectors.insert(url.clone());
        let reservation = reserve_pending_connector(&state, &url);

        let task = tokio::spawn(async move {
            let _reservation = reservation;
            panic!("reconnect attempt panic");
        });
        assert!(task.await.unwrap_err().is_panic());
        assert_connector_is_pending(&state, &url);

        let retry_reservation = reserve_pending_connector(&state, &url);
        drop(retry_reservation);
        assert_connector_is_pending(&state, &url);
    }

    #[tokio::test]
    async fn reconnect_reservation_restores_connector_after_attempt_abort() {
        let state = Arc::new(ManualConnectorState::default());
        let url: Url = "tcp://127.0.0.1:11010".parse().unwrap();
        state.connectors.insert(url.clone());
        let reservation = reserve_pending_connector(&state, &url);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();

        let task = tokio::spawn(async move {
            let _reservation = reservation;
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        started_rx.await.unwrap();
        task.abort();

        assert!(task.await.unwrap_err().is_cancelled());
        assert_connector_is_pending(&state, &url);

        let retry_reservation = reserve_pending_connector(&state, &url);
        drop(retry_reservation);
        assert_connector_is_pending(&state, &url);
    }

    #[test]
    fn reconnect_reservation_does_not_restore_removed_connector() {
        let state = Arc::new(ManualConnectorState::default());
        let url: Url = "tcp://127.0.0.1:11010".parse().unwrap();
        state.connectors.insert(url.clone());
        let reservation = reserve_pending_connector(&state, &url);
        state.removed.insert(url.clone());

        drop(reservation);

        assert!(!state.connectors.contains(&url));
        assert!(!state.reconnecting.contains(&url));
        assert!(!state.removed.contains(&url));
    }

    #[tokio::test]
    async fn proxy_and_stealth_urls_bypass_local_dns_and_reach_external_tunnel() {
        struct RecordingProxyHost {
            received_urls: Mutex<Vec<Url>>,
        }

        #[async_trait]
        impl VirtualTcpSocketFactory for RecordingProxyHost {
            type Socket = crate::host::testkit::TestTcpSocket;

            async fn connect_tcp(
                &self,
                _options: crate::socket::tcp::TcpConnectOptions,
            ) -> anyhow::Result<Self::Socket> {
                panic!("local TCP connect must not be called for external proxy/stealth URL");
            }
        }

        #[async_trait]
        impl VirtualUdpSocketFactory for RecordingProxyHost {
            type Socket = crate::host::testkit::TestUdpSocket;

            async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
                panic!("local UDP bind must not be called for external proxy/stealth URL");
            }
        }

        #[async_trait]
        impl ManualConnectorHost for RecordingProxyHost {
            fn supports_external_tunnel(&self, scheme: &str) -> bool {
                matches!(scheme, "ss2022" | "vless" | "proxy")
            }

            async fn connect_external_tunnel(
                &self,
                url: &Url,
            ) -> anyhow::Result<Option<Box<dyn Tunnel>>> {
                self.received_urls.lock().unwrap().push(url.clone());
                let (client_tunnel, _server_tunnel) =
                    crate::tunnel::ring::create_ring_tunnel_pair();
                Ok(Some(client_tunnel))
            }

            async fn local_addr_for_remote(
                &self,
                _remote_addr: SocketAddr,
                _context: SocketContext,
            ) -> anyhow::Result<SocketAddr> {
                unreachable!()
            }

            async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
                unreachable!()
            }
        }

        struct PanicDnsResolver;

        #[async_trait]
        impl DnsResolver for PanicDnsResolver {
            async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
                panic!("local DNS lookup must NOT be invoked for proxy/stealth URL: {query:?}");
            }
        }

        struct UnusedProtocol;

        #[async_trait]
        impl ClientProtocolUpgrader<crate::host::testkit::TestTcpSocket> for UnusedProtocol {
            fn supports_scheme(&self, _scheme: &str) -> bool {
                false
            }

            async fn upgrade_client(
                &self,
                _connected: ConnectedTransport<crate::host::testkit::TestTcpSocket>,
                _requested_url: Url,
            ) -> anyhow::Result<Box<dyn Tunnel>> {
                unreachable!()
            }
        }

        let host = Arc::new(RecordingProxyHost {
            received_urls: Mutex::new(Vec::new()),
        });
        let dns: Arc<dyn DnsResolver> = Arc::new(PanicDnsResolver);
        let connector = ManualTunnelConnector::new(
            host.clone(),
            dns.clone(),
            Arc::new(CyclingEndpointResolver),
            Arc::new(UnusedProtocol),
            ManualConnectorOptions::default(),
        );

        let urls = [
            "tcp://nonexistent.invalid:11010?proxy=hk_socks",
            "ss2022://2022-blake3-aes-256-gcm:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY%3D@nonexistent.invalid:8388",
            "vless://550e8400-e29b-41d4-a716-446655440000@nonexistent.invalid:8443",
        ];

        for raw in urls {
            let url: Url = raw.parse().unwrap();
            // 1. Preflight IP version resolution must bypass local DNS completely.
            let versions = resolve_reconnect_ip_versions(
                &url,
                Duration::from_secs(1),
                SocketContext::default(),
                dns.as_ref(),
            )
            .await
            .unwrap();
            assert_eq!(versions, [IpVersion::Both]);

            // 2. ManualTunnelConnector::connect must reach connect_external_tunnel
            // with the raw unresolved URL and zero DNS lookups.
            connector
                .connect(url.clone(), IpVersion::Both)
                .await
                .unwrap_or_else(|e| panic!("failed to connect {raw}: {e:#}"));
        }

        let received = host.received_urls.lock().unwrap();
        assert_eq!(received.len(), 3);
        assert_eq!(
            received[0].as_str(),
            "tcp://nonexistent.invalid:11010?proxy=hk_socks"
        );
        assert_eq!(received[1].scheme(), "ss2022");
        assert_eq!(received[2].scheme(), "vless");
    }

    #[test]
    fn desired_conns_honors_zone_proxy_parallel_and_preserves_tcp_default() {
        struct ZoneProxyTestHost {
            hk_parallel: usize,
            huge_parallel: usize,
        }

        #[async_trait]
        impl VirtualTcpSocketFactory for ZoneProxyTestHost {
            type Socket = crate::host::testkit::TestTcpSocket;

            async fn connect_tcp(
                &self,
                _options: crate::socket::tcp::TcpConnectOptions,
            ) -> anyhow::Result<Self::Socket> {
                unreachable!()
            }
        }

        #[async_trait]
        impl VirtualUdpSocketFactory for ZoneProxyTestHost {
            type Socket = crate::host::testkit::TestUdpSocket;

            async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
                unreachable!()
            }
        }

        #[async_trait]
        impl ManualConnectorHost for ZoneProxyTestHost {
            fn has_zone_proxy_for(&self, remote_zone: &str) -> bool {
                matches!(remote_zone, "hk" | "huge")
            }

            fn zone_proxy_target_parallel(&self, remote_zone: &str) -> usize {
                match remote_zone {
                    "hk" => self.hk_parallel,
                    "huge" => self.huge_parallel,
                    _ => 0,
                }
            }

            async fn local_addr_for_remote(
                &self,
                _remote_addr: SocketAddr,
                _context: SocketContext,
            ) -> anyhow::Result<SocketAddr> {
                unreachable!()
            }

            async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
                unreachable!()
            }
        }

        // max_active_profiles = 2, parallel_conns_per_profile = 2 -> target parallel = 4.
        let host = ZoneProxyTestHost {
            hk_parallel: 2 * 2,
            huge_parallel: 16,
        };

        let zone_hk_url: Url = "tcp://198.51.100.10:11010?proxy=zone:hk".parse().unwrap();
        let zone_huge_url: Url = "tcp://198.51.100.10:11010?proxy=zone:huge".parse().unwrap();
        let zone_unknown_url: Url = "tcp://198.51.100.10:11010?proxy=zone:unknown"
            .parse()
            .unwrap();
        let plain_tcp_url: Url = "tcp://198.51.100.10:11010".parse().unwrap();
        let named_proxy_url: Url = "tcp://198.51.100.10:11010?proxy=hk_ss".parse().unwrap();
        let udp_url: Url = "udp://198.51.100.10:11010".parse().unwrap();

        // With ET_TCP_CONNS unset (tcp_target == 1):
        assert_eq!(desired_conns_for_url_with_tcp_target(&host, &zone_hk_url, 1), 4);
        assert_eq!(
            desired_conns_for_url_with_tcp_target(&host, &zone_huge_url, 1),
            MAX_MANUAL_ZONE_PROXY_CONNS
        );
        assert_eq!(
            desired_conns_for_url_with_tcp_target(&host, &zone_unknown_url, 1),
            1
        );
        assert_eq!(desired_conns_for_url_with_tcp_target(&host, &plain_tcp_url, 1), 1);
        assert_eq!(
            desired_conns_for_url_with_tcp_target(&host, &named_proxy_url, 1),
            1
        );
        assert_eq!(desired_conns_for_url_with_tcp_target(&host, &udp_url, 1), 1);

        // With ET_TCP_CONNS > 1, plain tcp:// honors it and ?proxy=zone: takes max(...).clamp(1, 8):
        assert_eq!(desired_conns_for_url_with_tcp_target(&host, &plain_tcp_url, 3), 3);
        assert_eq!(desired_conns_for_url_with_tcp_target(&host, &zone_hk_url, 3), 4);
        assert_eq!(desired_conns_for_url_with_tcp_target(&host, &zone_hk_url, 6), 6);
        assert_eq!(desired_conns_for_url_with_tcp_target(&host, &zone_hk_url, 12), 8);
    }

    #[test]
    fn direct_ss_manual_url_is_validated_and_classified_as_external_proxy() {
        let ss_url: Url = "ss://aes-256-gcm:test-pass@198.51.100.20:8388".parse().unwrap();
        assert!(validate_manual_url(&ss_url).is_ok());
        assert!(is_external_proxy_url(&ss_url));
        assert_eq!(
            ManualTransport::from_url(&ss_url).unwrap(),
            ManualTransport::Tcp(TcpSocketPurpose::ManualConnect)
        );
        assert_eq!(DEFAULT_PROXY_CONNECT_TIMEOUT, Duration::from_secs(15));
    }

    #[tokio::test]
    async fn live_conn_count_and_liveness_match_sanitized_ss_tunnel_url() {
        use crate::config::peers::PeerRuntimeSnapshot;
        use crate::host::packet::host_packet_channel;
        use crate::peers::peer_manager::PortablePeerManagerConfig;
        use crate::tunnel::ring::create_ring_tunnel_pair;

        struct NoopManualHost;

        #[async_trait]
        impl VirtualTcpSocketFactory for NoopManualHost {
            type Socket = crate::host::testkit::TestTcpSocket;

            async fn connect_tcp(
                &self,
                _options: crate::socket::tcp::TcpConnectOptions,
            ) -> anyhow::Result<Self::Socket> {
                unreachable!()
            }
        }

        #[async_trait]
        impl VirtualUdpSocketFactory for NoopManualHost {
            type Socket = crate::host::testkit::TestUdpSocket;

            async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
                unreachable!()
            }
        }

        #[async_trait]
        impl ManualConnectorHost for NoopManualHost {
            async fn local_addr_for_remote(
                &self,
                _remote_addr: SocketAddr,
                _context: SocketContext,
            ) -> anyhow::Result<SocketAddr> {
                unreachable!()
            }

            async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
                unreachable!()
            }
        }

        let (client_tx, _client_rx) = host_packet_channel();
        let (server_tx, _server_rx) = host_packet_channel();
        let mut client_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        client_cfg.snapshot.security.require_pqc_over_proxy = false;
        let mut server_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        server_cfg.snapshot.security.require_pqc_over_proxy = false;
        let client_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(client_cfg, client_tx).unwrap());
        let server_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(server_cfg, server_tx).unwrap());

        let sanitized_remote: Url = "ss://redacted@198.51.100.20:8388".parse().unwrap();
        let (client_ring, server_ring) = create_ring_tunnel_pair();
        let client_tunnel: Box<dyn Tunnel> = Box::new(ResolvedManualTunnel {
            inner: client_ring,
            info: TunnelInfo {
                tunnel_type: "ss".to_owned(),
                local_addr: None,
                remote_addr: Some(sanitized_remote.into()),
                resolved_remote_addr: None,
            },
        });

        let (client_res, server_res) = tokio::join!(
            client_pm.add_client_tunnel(client_tunnel),
            server_pm.add_tunnel_as_server(server_ring),
        );
        client_res.unwrap();
        server_res.unwrap();

        let original_plain_ss: Url = "ss://aes-256-gcm:test-pass@198.51.100.20:8388"
            .parse()
            .unwrap();
        let original_sip002_ss: Url =
            "ss://YWVzLTI1Ni1nY206dGVzdC1wYXNz@198.51.100.20:8388"
                .parse()
                .unwrap();
        let unrelated_ss: Url = "ss://aes-256-gcm:test-pass@198.51.100.99:8388"
            .parse()
            .unwrap();

        let host = NoopManualHost;
        assert_eq!(live_conn_count_for_url(&client_pm, &original_plain_ss), 1);
        assert_eq!(live_conn_count_for_url(&client_pm, &original_sip002_ss), 1);
        assert!(client_url_is_alive(&client_pm, &host, &original_plain_ss));
        assert!(client_url_is_alive(&client_pm, &host, &original_sip002_ss));
        assert_eq!(live_conn_count_for_url(&client_pm, &unrelated_ss), 0);
        assert!(!client_url_is_alive(&client_pm, &host, &unrelated_ss));
    }

    #[tokio::test]
    async fn missing_conns_for_url_avoids_overshoot_without_breaking_single_reconnect() {
        use crate::config::peers::PeerRuntimeSnapshot;
        use crate::host::packet::host_packet_channel;
        use crate::peers::peer_manager::PortablePeerManagerConfig;
        use crate::tunnel::ring::create_ring_tunnel_pair;

        struct MultiTargetHost {
            zone_parallel: usize,
        }

        #[async_trait]
        impl VirtualTcpSocketFactory for MultiTargetHost {
            type Socket = crate::host::testkit::TestTcpSocket;

            async fn connect_tcp(
                &self,
                _options: crate::socket::tcp::TcpConnectOptions,
            ) -> anyhow::Result<Self::Socket> {
                unreachable!()
            }
        }

        #[async_trait]
        impl VirtualUdpSocketFactory for MultiTargetHost {
            type Socket = crate::host::testkit::TestUdpSocket;

            async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
                unreachable!()
            }
        }

        #[async_trait]
        impl ManualConnectorHost for MultiTargetHost {
            fn zone_proxy_target_parallel(&self, remote_zone: &str) -> usize {
                if remote_zone == "hk" {
                    self.zone_parallel
                } else {
                    0
                }
            }

            async fn local_addr_for_remote(
                &self,
                _remote_addr: SocketAddr,
                _context: SocketContext,
            ) -> anyhow::Result<SocketAddr> {
                unreachable!()
            }

            async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
                unreachable!()
            }
        }

        let (client_tx, _client_rx) = host_packet_channel();
        let (server_tx, _server_rx) = host_packet_channel();
        let mut client_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        client_cfg.snapshot.security.require_pqc_over_proxy = false;
        let mut server_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        server_cfg.snapshot.security.require_pqc_over_proxy = false;
        let client_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(client_cfg, client_tx).unwrap());
        let server_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(server_cfg, server_tx).unwrap());

        let host = MultiTargetHost { zone_parallel: 2 };
        let zone_url: Url = "tcp://198.51.100.30:11010?proxy=zone:hk".parse().unwrap();
        let single_url: Url = "tcp://198.51.100.30:11010".parse().unwrap();

        // Disconnected: single-connection reconnect must request 1, multi-connection requests full target.
        assert_eq!(missing_conns_for_url_with_tcp_target(&client_pm, &host, &single_url, 1), 1);
        assert_eq!(missing_conns_for_url_with_tcp_target(&client_pm, &host, &zone_url, 1), 2);

        // Admit 1 manual connection for zone_url.
        let (c1, s1) = create_ring_tunnel_pair();
        let t1: Box<dyn Tunnel> = Box::new(ResolvedManualTunnel {
            inner: c1,
            info: TunnelInfo {
                tunnel_type: "tcp".to_owned(),
                local_addr: None,
                remote_addr: Some(zone_url.clone().into()),
                resolved_remote_addr: None,
            },
        });
        let (res_c1, res_s1) = tokio::join!(
            client_pm.add_client_tunnel_with_peer_id_hint(t1, PeerConnectionOrigin::Manual, None),
            server_pm.add_tunnel_as_server(s1),
        );
        let (server_peer_id, _) = res_c1.unwrap();
        res_s1.unwrap();
        assert_eq!(missing_conns_for_url_with_tcp_target(&client_pm, &host, &zone_url, 1), 1);

        // Admit a 2nd connection via Direct origin to the same peer (cross-connector completion).
        let (c2, s2) = create_ring_tunnel_pair();
        let (res_c2, res_s2) = tokio::join!(
            client_pm.add_client_tunnel_with_peer_id_hint(
                c2,
                PeerConnectionOrigin::Direct,
                Some(server_peer_id),
            ),
            server_pm.add_tunnel_as_server(s2),
        );
        res_c2.unwrap();
        res_s2.unwrap();

        // Aggregate direct_conn_count is now 2 == desired(2): missing MUST be 0 (no .max(1) overshoot!).
        assert_eq!(
            missing_conns_for_url_with_tcp_target(&client_pm, &host, &zone_url, 1),
            0
        );

        // Also verify RAII manual slot reservation claims exactly up to budget, refunds on drop,
        // and never resurrects slots after close().
        let slots = ManualSlotBudget::new(2);
        let mut g1 = ManualSlotReservationGuard::try_claim(slots.clone()).unwrap();
        let g2 = ManualSlotReservationGuard::try_claim(slots.clone()).unwrap();
        assert!(ManualSlotReservationGuard::try_claim(slots.clone()).is_none());
        g1.commit();
        drop(g1);
        assert_eq!(slots.remaining(), 0);
        drop(g2);
        assert_eq!(slots.remaining(), 1);
        let g3 = ManualSlotReservationGuard::try_claim(slots.clone()).unwrap();
        slots.close();
        drop(g3);
        assert_eq!(slots.remaining(), 0);
        assert!(ManualSlotReservationGuard::try_claim(slots).is_none());
    }

    #[tokio::test]
    async fn manual_reconnect_single_tcp_url_does_not_self_kill_when_udp_or_incoming_conn_exists() {
        use crate::config::peers::PeerRuntimeSnapshot;
        use crate::host::packet::host_packet_channel;
        use crate::peers::peer_manager::PortablePeerManagerConfig;
        use crate::tunnel::ring::create_ring_tunnel_pair;

        struct SingleTargetHost;

        #[async_trait]
        impl VirtualTcpSocketFactory for SingleTargetHost {
            type Socket = crate::host::testkit::TestTcpSocket;

            async fn connect_tcp(
                &self,
                _options: crate::socket::tcp::TcpConnectOptions,
            ) -> anyhow::Result<Self::Socket> {
                unreachable!()
            }
        }

        #[async_trait]
        impl VirtualUdpSocketFactory for SingleTargetHost {
            type Socket = crate::host::testkit::TestUdpSocket;

            async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
                unreachable!()
            }
        }

        #[async_trait]
        impl ManualConnectorHost for SingleTargetHost {
            async fn local_addr_for_remote(
                &self,
                _remote_addr: SocketAddr,
                _context: SocketContext,
            ) -> anyhow::Result<SocketAddr> {
                unreachable!()
            }

            async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
                unreachable!()
            }
        }

        let (client_tx, _client_rx) = host_packet_channel();
        let (server_tx, _server_rx) = host_packet_channel();
        let mut client_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        client_cfg.snapshot.security.require_pqc_over_proxy = false;
        let mut server_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        server_cfg.snapshot.security.require_pqc_over_proxy = false;
        let client_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(client_cfg, client_tx).unwrap());
        let server_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(server_cfg, server_tx).unwrap());
        let server_peer_id = server_pm.my_peer_id();
        let host = SingleTargetHost;

        // 1. Peer already has a live udp:// manual connection.
        let udp_url: Url = "udp://198.51.100.40:11010".parse().unwrap();
        let (c_udp, s_udp) = create_ring_tunnel_pair();
        let udp_tunnel: Box<dyn Tunnel> = Box::new(ResolvedManualTunnel {
            inner: c_udp,
            info: TunnelInfo {
                tunnel_type: "udp".to_owned(),
                local_addr: None,
                remote_addr: Some(udp_url.clone().into()),
                resolved_remote_addr: None,
            },
        });
        let udp_slots = ManualSlotBudget::new(1);
        let server_pm_udp = server_pm.clone();
        let server_udp_task = tokio::spawn(async move {
            server_pm_udp.add_tunnel_as_server(s_udp).await
        });
        let res_c = admit_manual_tunnel(
            &client_pm,
            &host,
            &udp_url,
            &udp_url,
            udp_tunnel,
            Instant::now(),
            Duration::from_secs(2),
            &udp_slots,
            None,
        )
        .await;
        assert!(res_c.unwrap().is_some());
        server_udp_task.await.unwrap().unwrap();
        assert_eq!(client_pm.direct_conn_count(server_peer_id), 1);

        // 2. Peer also receives an incoming (!is_client) TCP connection from the same peer.
        let (s_in_client_side, c_in_server_side) = create_ring_tunnel_pair();
        let incoming_tcp_tunnel: Box<dyn Tunnel> = Box::new(ResolvedManualTunnel {
            inner: s_in_client_side,
            info: TunnelInfo {
                tunnel_type: "tcp".to_owned(),
                local_addr: None,
                remote_addr: None,
                resolved_remote_addr: None,
            },
        });
        let server_pm_in = server_pm.clone();
        let server_in_task = tokio::spawn(async move {
            server_pm_in.add_client_tunnel(c_in_server_side).await
        });
        client_pm
            .add_tunnel_as_server(incoming_tcp_tunnel)
            .await
            .unwrap();
        server_in_task.await.unwrap().unwrap();
        assert_eq!(client_pm.direct_conn_count(server_peer_id), 2);
        assert_eq!(client_pm.direct_tcp_conn_count(server_peer_id), 1);

        // 3. Manual reconnects tcp://198.51.100.40:11010 (desired=1): MUST NOT self-kill
        // because neither the existing udp:// conn nor the incoming !is_client TCP conn
        // is a duplicate outbound tcp:// manual connection.
        let tcp_url: Url = "tcp://198.51.100.40:11010".parse().unwrap();
        let (c_tcp, s_tcp) = create_ring_tunnel_pair();
        let tcp_tunnel: Box<dyn Tunnel> = Box::new(ResolvedManualTunnel {
            inner: c_tcp,
            info: TunnelInfo {
                tunnel_type: "tcp".to_owned(),
                local_addr: None,
                remote_addr: Some(tcp_url.clone().into()),
                resolved_remote_addr: None,
            },
        });
        let tcp_slots = ManualSlotBudget::new(1);
        let server_pm_tcp = server_pm.clone();
        let server_tcp_task = tokio::spawn(async move {
            server_pm_tcp.add_tunnel_as_server(s_tcp).await
        });
        let res_c = admit_manual_tunnel(
            &client_pm,
            &host,
            &tcp_url,
            &tcp_url,
            tcp_tunnel,
            Instant::now(),
            Duration::from_secs(2),
            &tcp_slots,
            None,
        )
        .await;
        assert!(
            res_c.unwrap().is_some(),
            "manual reconnect of tcp:// with desired=1 must not self-kill when udp:// or incoming conn exists"
        );
        server_tcp_task.await.unwrap().unwrap();
        assert_eq!(client_pm.direct_conn_count(server_peer_id), 3);
        assert_eq!(client_pm.direct_tcp_conn_count(server_peer_id), 2);
        assert!(client_url_is_alive(&client_pm, &host, &udp_url));
        assert!(client_url_is_alive(&client_pm, &host, &tcp_url));
    }

    #[tokio::test]
    async fn uppercase_manual_url_matches_normalized_peer_map_without_reconnect_storm() {
        use crate::config::peers::PeerRuntimeSnapshot;
        use crate::host::packet::host_packet_channel;
        use crate::peers::peer_manager::{PeerManagerCore, PortablePeerManagerConfig};
        use crate::tunnel::ring::create_ring_tunnel_pair;

        struct SingleTargetHost;

        #[async_trait]
        impl VirtualTcpSocketFactory for SingleTargetHost {
            type Socket = crate::host::testkit::TestTcpSocket;

            async fn connect_tcp(
                &self,
                _options: crate::socket::tcp::TcpConnectOptions,
            ) -> anyhow::Result<Self::Socket> {
                unreachable!()
            }
        }

        #[async_trait]
        impl VirtualUdpSocketFactory for SingleTargetHost {
            type Socket = crate::host::testkit::TestUdpSocket;

            async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
                unreachable!()
            }
        }

        #[async_trait]
        impl ManualConnectorHost for SingleTargetHost {
            async fn local_addr_for_remote(
                &self,
                _remote_addr: SocketAddr,
                _context: SocketContext,
            ) -> anyhow::Result<SocketAddr> {
                unreachable!()
            }

            async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
                unreachable!()
            }
        }

        let uppercase_url: Url = "udp://MyHost.Example.com:14010".parse().unwrap();
        let normalized_url: Url = "udp://myhost.example.com:14010".parse().unwrap();
        assert_ne!(uppercase_url, normalized_url);

        let candidates = client_url_lookup_candidates(&uppercase_url);
        assert!(
            candidates.contains(&normalized_url),
            "lookup candidates must include lowercase normalized URL: {candidates:?}"
        );

        let (client_tx, _client_rx) = host_packet_channel();
        let (server_tx, _server_rx) = host_packet_channel();
        let mut client_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        client_cfg.snapshot.security.require_pqc_over_proxy = false;
        let mut server_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        server_cfg.snapshot.security.require_pqc_over_proxy = false;
        let client_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(client_cfg, client_tx).unwrap());
        let server_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(server_cfg, server_tx).unwrap());
        let host = SingleTargetHost;

        let (c_udp, s_udp) = create_ring_tunnel_pair();
        // Simulate protocol upgrader storing the IDN/lowercase-normalized remote_addr.
        let udp_tunnel: Box<dyn Tunnel> = Box::new(ResolvedManualTunnel {
            inner: c_udp,
            info: TunnelInfo {
                tunnel_type: "udp".to_owned(),
                local_addr: None,
                remote_addr: Some(normalized_url.clone().into()),
                resolved_remote_addr: None,
            },
        });
        let slots = ManualSlotBudget::new(1);
        let server_pm_task = server_pm.clone();
        let server_handle = tokio::spawn(async move {
            server_pm_task.add_tunnel_as_server(s_udp).await
        });
        let admitted = admit_manual_tunnel(
            &client_pm,
            &host,
            &uppercase_url,
            &normalized_url,
            udp_tunnel,
            Instant::now(),
            Duration::from_secs(2),
            &slots,
            None,
        )
        .await
        .unwrap();
        assert!(admitted.is_some());
        server_handle.await.unwrap().unwrap();

        // Lookup with the original uppercase URL must see the live normalized connection.
        assert!(client_url_is_alive(&client_pm, &host, &uppercase_url));
        assert_eq!(missing_conns_for_url(&client_pm, &host, &uppercase_url), 0);

        // Even if an uppercase URL sits in ManualConnectorState, reconnect polling must NOT
        // treat it as dead and trigger a 1s reconnect/FD leak storm.
        let state = ManualConnectorState::default();
        state.add_configured(uppercase_url.clone());
        let dead = take_dead_connectors_for_reconnect(&state, |url| {
            client_url_is_alive(&client_pm, &host, url)
        });
        assert!(
            dead.is_empty(),
            "live uppercase manual connector must not be re-queued for reconnect: {dead:?}"
        );
    }

    #[tokio::test]
    async fn dual_stack_sibling_manual_url_enters_standby_without_reconnect_storm() {
        use crate::config::peers::PeerRuntimeSnapshot;
        use crate::host::packet::host_packet_channel;
        use crate::peers::peer_manager::{PeerManagerCore, PortablePeerManagerConfig};
        use crate::tunnel::ring::create_ring_tunnel_pair;

        struct DualStackHost;

        #[async_trait]
        impl VirtualTcpSocketFactory for DualStackHost {
            type Socket = crate::host::testkit::TestTcpSocket;
            async fn connect_tcp(
                &self,
                _options: crate::socket::tcp::TcpConnectOptions,
            ) -> anyhow::Result<Self::Socket> {
                unreachable!()
            }
        }

        #[async_trait]
        impl VirtualUdpSocketFactory for DualStackHost {
            type Socket = crate::host::testkit::TestUdpSocket;
            async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
                unreachable!()
            }
        }

        #[async_trait]
        impl ManualConnectorHost for DualStackHost {
            async fn local_addr_for_remote(
                &self,
                _remote_addr: SocketAddr,
                _context: SocketContext,
            ) -> anyhow::Result<SocketAddr> {
                unreachable!()
            }
            async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
                unreachable!()
            }
        }

        let v4_url: Url = "udp://203.0.113.1:14010".parse().unwrap();
        let v6_url: Url = "udp://[2001:db8::1]:14010".parse().unwrap();

        let (client_tx, _client_rx) = host_packet_channel();
        let (server_tx, _server_rx) = host_packet_channel();
        let mut client_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        client_cfg.snapshot.security.require_pqc_over_proxy = false;
        let mut server_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        server_cfg.snapshot.security.require_pqc_over_proxy = false;
        let client_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(client_cfg, client_tx).unwrap());
        let server_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(server_cfg, server_tx).unwrap());
        let host = DualStackHost;
        let state = ManualConnectorState::default();
        state.add_configured(v4_url.clone());
        state.add_configured(v6_url.clone());

        // 1. IPv4 UDP connects and is admitted.
        let (c1, s1) = create_ring_tunnel_pair();
        let t1: Box<dyn Tunnel> = Box::new(ResolvedManualTunnel {
            inner: c1,
            info: TunnelInfo {
                tunnel_type: "udp".to_owned(),
                local_addr: None,
                remote_addr: Some(v4_url.clone().into()),
                resolved_remote_addr: None,
            },
        });
        let spm1 = server_pm.clone();
        let sh1 = tokio::spawn(async move { spm1.add_tunnel_as_server(s1).await });
        let admitted1 = admit_manual_tunnel(
            &client_pm,
            &host,
            &v4_url,
            &v4_url,
            t1,
            Instant::now(),
            Duration::from_secs(2),
            &ManualSlotBudget::new(1),
            Some(&state.url_peer_ids),
        )
        .await
        .unwrap();
        let (peer_id, conn_id1) = admitted1.expect("v4 udp must be admitted");
        assert_eq!(state.url_peer_ids.get(&v4_url).map(|e| *e), Some(peer_id));
        sh1.await.unwrap().unwrap();

        // 2. Sibling IPv6 UDP hits protocol budget saturation for the same peer_id and learns peer_id.
        let (c2, s2) = create_ring_tunnel_pair();
        let t2: Box<dyn Tunnel> = Box::new(ResolvedManualTunnel {
            inner: c2,
            info: TunnelInfo {
                tunnel_type: "udp".to_owned(),
                local_addr: None,
                remote_addr: Some(v6_url.clone().into()),
                resolved_remote_addr: None,
            },
        });
        let spm2 = server_pm.clone();
        let sh2 = tokio::spawn(async move { spm2.add_tunnel_as_server(s2).await });
        let admitted2 = admit_manual_tunnel(
            &client_pm,
            &host,
            &v6_url,
            &v6_url,
            t2,
            Instant::now(),
            Duration::from_secs(2),
            &ManualSlotBudget::new(1),
            Some(&state.url_peer_ids),
        )
        .await
        .unwrap();
        assert!(admitted2.is_none(), "sibling v6 udp must not exceed protocol budget");
        assert_eq!(state.url_peer_ids.get(&v6_url).map(|e| *e), Some(peer_id));
        let _ = sh2.await;

        // 3. Reconnect polling must keep v6 in hot standby (0 reconnect storm!).
        let dead = take_dead_connectors_for_reconnect(&state, |url| {
            client_url_is_alive(&client_pm, &host, url)
                || sibling_peer_budget_satisfied(&state, &client_pm, &host, url)
        });
        assert!(
            dead.is_empty(),
            "sibling dual-stack manual URL must stay in standby while primary is live: {dead:?}"
        );

        // 4. When primary IPv4 drops, sibling IPv6 immediately wakes up for reconnect!
        client_pm
            .get_peer_map()
            .close_peer_conn(peer_id, &conn_id1)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while client_pm
                .get_peer_map()
                .get_peer_by_id(peer_id)
                .is_some_and(|p| p.has_live_conns())
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let dead_after_drop = take_dead_connectors_for_reconnect(&state, |url| {
            client_url_is_alive(&client_pm, &host, url)
                || sibling_peer_budget_satisfied(&state, &client_pm, &host, url)
        });
        assert!(
            dead_after_drop.contains(&v6_url),
            "sibling v6 url must wake up immediately when primary v4 drops: {dead_after_drop:?}"
        );
    }
}
