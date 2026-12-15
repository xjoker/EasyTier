use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Weak},
    time::Duration,
};

use anyhow::Context;
use async_trait::async_trait;
use quanta::Instant;
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use url::{Host, Url};

use crate::{
    config::PeerId,
    connectivity::hole_punch::policy::{
        should_background_p2p_with_peer, should_background_p2p_with_peer_in_zone_and_groups,
        should_try_p2p_with_peer, should_try_p2p_with_peer_in_zone_and_groups,
    },
    connectivity::stun::{StunInfoProvider, StunSocketMapper},
    connectivity::{
        LocalListenerUrls,
        protocol::{
            ClientProtocolUpgrader, ProtocolTransport, protocol_transport, protocol_uses_udp,
        },
        transport::{self, ConnectedTransport, UdpSessionMode},
    },
    foundation::expiring_set::ExpiringSet,
    foundation::task::{PeerTaskLauncher, PeerTaskManager},
    host::dns::DnsResolver,
    peers::{
        PeerConnectionOrigin,
        conn::{peer_conn::PeerConnId, peer_map::PeerConnBudget},
        foreign_network::ForeignNetworkRpcRegistrar,
        peer_manager::PeerManagerCore,
        peer_rpc::PeerRpcManager,
    },
    process_runtime::ProtectedTcpPortRegistry,
    proto::{
        common::Void,
        peer_rpc::{
            DirectConnectorRpc, DirectConnectorRpcClientFactory,
            DirectConnectorRpcServer as GeneratedDirectConnectorRpcServer, GetIpListRequest,
            GetIpListResponse, SendUdpHolePunchPacketRequest,
        },
        rpc_types::{self, controller::BaseController},
    },
    socket::{
        IpVersion, SocketContext,
        tcp::{TcpBindOptions, TcpSocketPurpose},
        udp::{
            PreferredIpv6Source, UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory,
            send_v4_hole_punch_control_packet, send_v6_hole_punch_control_packet,
        },
    },
    tunnel::Tunnel,
};

use super::manual::{
    ManualConnectorHost, collect_bind_addrs, convert_idn_to_ascii, resolve_remote_addr,
    resolve_url_addrs,
};

mod udp;

const MAX_MULTI_TCP_CONNS: usize = 4;

fn parse_tcp_conns_value(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_MULTI_TCP_CONNS))
        .unwrap_or(1)
}

/// Optional opt-in multi-TCP connection count per direct peer (`ET_TCP_CONNS=1..=4`, default 1).
pub fn configured_tcp_conns() -> usize {
    static CACHED: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| parse_tcp_conns_value(std::env::var("ET_TCP_CONNS").ok().as_deref()))
}

async fn race_direct_connect_tasks<F>(
    tasks: &mut JoinSet<anyhow::Result<()>>,
    mut target_reached: F,
) -> (bool, Option<anyhow::Error>)
where
    F: FnMut() -> bool,
{
    let mut last_error: Option<anyhow::Error> = None;
    if target_reached() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        return (true, last_error);
    }
    while let Some(join_result) = tasks.join_next().await {
        match join_result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                last_error = Some(err);
            }
            Err(err) if err.is_cancelled() => {}
            Err(err) => {
                last_error = Some(err.into());
            }
        }
        if target_reached() {
            // Cancel remaining competing dials ONLY after post-Noise/PQC admission
            // has satisfied the peer's direct connection target. Draining ensures
            // aborted futures drop their RAII SlotReservationGuard / PeerConnSlotGuard.
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            return (true, last_error);
        }
    }
    (target_reached(), last_error)
}

fn peer_needs_direct_conns(
    peer_manager: &PeerManagerCore,
    peer_id: PeerId,
    target_conns: usize,
    tcp_target: usize,
    is_zone_proxied: bool,
) -> bool {
    if is_zone_proxied {
        peer_manager.direct_conn_count(peer_id) < target_conns
    } else {
        peer_manager.direct_conn_count(peer_id) < target_conns
            || (tcp_target > 1 && peer_manager.direct_tcp_conn_count(peer_id) < tcp_target)
            || (peer_manager.direct_tcp_conn_count(peer_id) > 0
                && peer_manager.direct_udp_conn_count(peer_id) == 0)
    }
}

struct SlotBudgetState {
    remaining: usize,
    closed: bool,
}

struct SlotBudget {
    state: parking_lot::Mutex<SlotBudgetState>,
}

impl SlotBudget {
    fn new(initial: usize) -> Arc<Self> {
        Arc::new(Self {
            state: parking_lot::Mutex::new(SlotBudgetState {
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

struct SlotReservationGuard {
    budget: Arc<SlotBudget>,
    committed: bool,
}

impl SlotReservationGuard {
    fn try_claim(budget: Arc<SlotBudget>) -> Option<Self> {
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

impl Drop for SlotReservationGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.budget.refund();
        }
    }
}

const DIRECT_CONNECTOR_BLACKLIST_TIMEOUT: Duration = Duration::from_secs(300);
const INVALID_SERVICE_BLACKLIST_TIMEOUT: Duration = Duration::from_secs(3600);
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const ZONE_PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DIRECT_CONNECT_FALLBACK_DELAY: Duration = Duration::from_millis(200);
const DIRECT_TASK_LOOP_INTERVAL_MS: u64 = 5000;
const MAX_IPV6_HOLE_PUNCH_CONNECTOR_ADDRS: usize = 16;
const MAX_UDP_HOLE_PUNCH_CONNECTOR_ADDRS: usize = 16;

#[async_trait]
pub trait DirectConnectorHost: ManualConnectorHost {
    async fn collect_ip_addrs(&self, context: &SocketContext) -> GetIpListResponse;

    async fn collect_foreign_ip_addrs(&self, context: &SocketContext) -> GetIpListResponse {
        self.collect_ip_addrs(context).await
    }

    fn mapped_listeners(&self) -> Vec<Url>;

    fn is_local_ip(&self, ip: &IpAddr) -> bool;

    async fn preferred_ipv6_source(
        &self,
        ip: Ipv6Addr,
        context: SocketContext,
    ) -> Option<PreferredIpv6Source>;

    async fn preferred_foreign_ipv6_source(
        &self,
        ip: Ipv6Addr,
        context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        self.preferred_ipv6_source(ip, context).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectTransport {
    Tcp(TcpSocketPurpose),
    Udp(UdpSessionMode),
}

impl DirectTransport {
    fn from_url(url: &Url) -> anyhow::Result<Self> {
        match protocol_transport(url.scheme()) {
            Some(ProtocolTransport::Tcp) => Ok(Self::Tcp(TcpSocketPurpose::DirectConnect)),
            Some(ProtocolTransport::FakeTcp) => Ok(Self::Tcp(TcpSocketPurpose::FakeTcp)),
            Some(ProtocolTransport::Udp(mode)) => Ok(Self::Udp(mode)),
            None => anyhow::bail!("unsupported direct transport scheme: {}", url.scheme()),
        }
    }

    fn is_udp(self) -> bool {
        matches!(self, Self::Udp(_))
    }

    fn supports_interface_bind(self) -> bool {
        !matches!(self, Self::Tcp(TcpSocketPurpose::FakeTcp))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectConnectorOptions {
    pub default_protocol: String,
    pub enable_ipv6: bool,
    pub allow_public_server: bool,
    pub bind_device: bool,
    pub allow_interface_bind: bool,
    pub tcp_bind: TcpBindOptions,
    pub udp_bind: UdpBindOptions,
    #[serde(skip)]
    pub testing: bool,
}

impl Default for DirectConnectorOptions {
    fn default() -> Self {
        Self {
            default_protocol: "tcp".to_owned(),
            enable_ipv6: true,
            allow_public_server: false,
            bind_device: false,
            allow_interface_bind: true,
            tcp_bind: TcpBindOptions::default(),
            udp_bind: UdpBindOptions::direct_connect(),
            testing: false,
        }
    }
}

impl DirectConnectorOptions {
    fn socket_context(&self, transport: DirectTransport, ip_version: IpVersion) -> SocketContext {
        let context = match transport {
            DirectTransport::Tcp(_) => self.tcp_bind.context.clone(),
            DirectTransport::Udp(_) => self.udp_bind.context.clone(),
        };
        context.with_ip_version(ip_version)
    }
}

#[derive(Debug, Hash, Eq, PartialEq, Clone)]
struct ListenerBlacklistKey(PeerId, String);

struct DirectConnectorData<H>
where
    H: DirectConnectorHost,
{
    peer_manager: Arc<PeerManagerCore>,
    host: Arc<H>,
    protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
    stun: Arc<dyn StunSocketMapper<<H as VirtualUdpSocketFactory>::Socket>>,
    running_listeners: Arc<dyn LocalListenerUrls>,
    dns: Arc<dyn DnsResolver>,
    protocol:
        Arc<dyn ClientProtocolUpgrader<<H as crate::socket::tcp::VirtualTcpSocketFactory>::Socket>>,
    options: DirectConnectorOptions,
    listener_blacklist: ExpiringSet<ListenerBlacklistKey>,
    peer_blacklist: ExpiringSet<PeerId>,
}

impl<H> std::fmt::Debug for DirectConnectorData<H>
where
    H: DirectConnectorHost,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectConnectorData")
            .field("peer_id", &self.peer_manager.my_peer_id())
            .field("network_name", &self.peer_manager.network_name())
            .finish()
    }
}

pub(crate) struct DirectConnectorManager<H>
where
    H: DirectConnectorHost,
{
    data: Arc<DirectConnectorData<H>>,
    client: PeerTaskManager<DirectConnectorLauncher<H>>,
}

impl<H> DirectConnectorManager<H>
where
    H: DirectConnectorHost,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_running_listeners(
        peer_manager: Arc<PeerManagerCore>,
        host: Arc<H>,
        protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
        stun: Arc<dyn StunSocketMapper<<H as VirtualUdpSocketFactory>::Socket>>,
        running_listeners: Arc<dyn LocalListenerUrls>,
        dns: Arc<dyn DnsResolver>,
        protocol: Arc<
            dyn ClientProtocolUpgrader<<H as crate::socket::tcp::VirtualTcpSocketFactory>::Socket>,
        >,
        options: DirectConnectorOptions,
    ) -> Self {
        let data = Arc::new(DirectConnectorData {
            peer_manager: peer_manager.clone(),
            host,
            protected_tcp_ports,
            stun,
            running_listeners,
            dns,
            protocol,
            options,
            listener_blacklist: ExpiringSet::default(),
            peer_blacklist: ExpiringSet::default(),
        });
        let client = PeerTaskManager::new_with_external_signal(
            DirectConnectorLauncher(data.clone()),
            Some(peer_manager.p2p_demand_notify()),
        );
        Self { data, client }
    }

    pub fn run(&self) {
        self.run_as_server();
        self.run_as_client();
    }

    pub fn run_as_server(&self) {
        self.data
            .peer_manager
            .get_peer_rpc_mgr()
            .rpc_server()
            .registry()
            .register(
                GeneratedDirectConnectorRpcServer::new(
                    DirectConnectorRpcHandler::new_with_running_listeners_and_stun(
                        self.data.host.clone(),
                        Some(Arc::downgrade(&self.data.peer_manager)),
                        self.data.running_listeners.clone(),
                        self.data.options.udp_bind.context.clone(),
                        Some(self.data.stun.clone()),
                    ),
                ),
                self.data.peer_manager.network_name(),
            );
    }

    pub fn run_as_client(&self) {
        self.client.start();
    }

    pub async fn stop(&self) {
        self.client.stop().await;
        self.data
            .peer_manager
            .get_peer_rpc_mgr()
            .rpc_server()
            .registry()
            .unregister(
                GeneratedDirectConnectorRpcServer::new(
                    DirectConnectorRpcHandler::new_with_running_listeners_and_stun(
                        self.data.host.clone(),
                        Some(Arc::downgrade(&self.data.peer_manager)),
                        self.data.running_listeners.clone(),
                        self.data.options.udp_bind.context.clone(),
                        Some(self.data.stun.clone()),
                    ),
                ),
                self.data.peer_manager.network_name(),
            );
    }

    pub(crate) async fn local_address_observations_with_stun(
        &self,
        stun_info: &crate::proto::common::StunInfo,
    ) -> GetIpListResponse {
        collect_address_observations(
            self.data.host.as_ref(),
            Some(self.data.peer_manager.as_ref()),
            &self.data.options.udp_bind.context,
            false,
            Some(stun_info),
        )
        .await
    }
}

struct DirectConnectorLauncher<H>(Arc<DirectConnectorData<H>>)
where
    H: DirectConnectorHost;

impl<H> Clone for DirectConnectorLauncher<H>
where
    H: DirectConnectorHost,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[async_trait]
impl<H> PeerTaskLauncher for DirectConnectorLauncher<H>
where
    H: DirectConnectorHost,
{
    type CollectPeerItem = PeerId;
    type TaskRet = ();

    async fn collect_peers_need_task(&self) -> Vec<PeerId> {
        let data = &self.0;
        data.peer_blacklist.cleanup();
        let my_peer_id = data.peer_manager.my_peer_id();
        let policy = data.peer_manager.p2p_policy_flags();
        let zone_policy = data.peer_manager.zone_policy();
        let now = Instant::now();
        data.peer_manager
            .get_route()
            .list_routes()
            .await
            .into_iter()
            .filter(|route| {
                let remote_zone = data
                    .peer_manager
                    .peer_zone(route.peer_id, Some(&route.hostname));
                let remote_p2p_groups = data.peer_manager.peer_p2p_groups(route.peer_id);
                let static_allowed = should_background_p2p_with_peer_in_zone_and_groups(
                    route.feature_flag.as_ref(),
                    data.options.allow_public_server,
                    policy.lazy_p2p,
                    policy.disable_p2p,
                    policy.need_p2p,
                    &zone_policy,
                    Some(route.peer_id),
                    remote_zone.as_deref(),
                    &remote_p2p_groups,
                );
                let dynamic_allowed = should_try_p2p_with_peer_in_zone_and_groups(
                    route.feature_flag.as_ref(),
                    data.options.allow_public_server,
                    policy.disable_p2p,
                    policy.need_p2p,
                    &zone_policy,
                    Some(route.peer_id),
                    remote_zone.as_deref(),
                    &remote_p2p_groups,
                ) && data.peer_manager.has_recent_traffic(route.peer_id, now);
                let zone_proxy_allowed = !zone_policy
                    .can_auto_p2p(Some(route.peer_id), remote_zone.as_deref())
                    && zone_policy.p2p_groups_allow(&remote_p2p_groups)
                    && remote_zone
                        .as_deref()
                        .is_some_and(|z| data.host.has_zone_proxy_for(z))
                    && (should_background_p2p_with_peer(
                        route.feature_flag.as_ref(),
                        data.options.allow_public_server,
                        policy.lazy_p2p,
                        policy.disable_p2p,
                        policy.need_p2p,
                    ) || (should_try_p2p_with_peer(
                        route.feature_flag.as_ref(),
                        data.options.allow_public_server,
                        policy.disable_p2p,
                        policy.need_p2p,
                    ) && data.peer_manager.has_recent_traffic(route.peer_id, now)));
                let tcp_target = configured_tcp_conns();
                let target_conns = if zone_proxy_allowed {
                    direct_zone_proxy_target_conns_with_tcp_target(
                        data.host.as_ref(),
                        remote_zone.as_deref(),
                        tcp_target,
                    )
                } else {
                    1
                };
                route.peer_id != my_peer_id
                    && !data.peer_manager.is_auto_p2p_refused_by_peer(route.peer_id)
                    && (static_allowed || dynamic_allowed || zone_proxy_allowed)
                    && peer_needs_direct_conns(
                        &data.peer_manager,
                        route.peer_id,
                        target_conns,
                        tcp_target,
                        zone_proxy_allowed,
                    )
                    && !data.peer_blacklist.contains(&route.peer_id)
            })
            .map(|route| route.peer_id)
            .collect()
    }

    async fn launch_task(&self, peer_id: PeerId) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let data = self.0.clone();
        tokio::spawn(async move { data.try_direct_connect(peer_id).await })
    }

    fn loop_interval_ms(&self) -> u64 {
        DIRECT_TASK_LOOP_INTERVAL_MS
    }
}

impl<H> DirectConnectorData<H>
where
    H: DirectConnectorHost,
{
    async fn try_direct_connect(self: Arc<Self>, dst_peer_id: PeerId) -> anyhow::Result<()> {
        let backoffs_ms = [1000, 2000, 2000, 5000, 5000, 10000, 30000, 60000];
        let mut backoff_index = 0usize;
        let mut attempt = 0usize;

        loop {
            let proxy_zone = if self.peer_manager.can_auto_p2p_with_peer(dst_peer_id, None) {
                None
            } else if !self.peer_manager.p2p_groups_allow_peer(dst_peer_id) {
                anyhow::bail!("peer {dst_peer_id} is blocked by p2p_groups affinity gate");
            } else if let Some(remote_zone) = self.peer_manager.peer_zone(dst_peer_id, None)
                && self.host.has_zone_proxy_for(&remote_zone)
            {
                Some(remote_zone)
            } else {
                anyhow::bail!("peer {dst_peer_id} is blocked by cross-zone hard gate");
            };
            if self.peer_blacklist.contains(&dst_peer_id) {
                anyhow::bail!("peer {dst_peer_id} is blacklisted");
            }
            if attempt > 0 {
                crate::foundation::time::sleep(Duration::from_millis(backoffs_ms[backoff_index]))
                    .await;
                backoff_index = (backoff_index + 1).min(backoffs_ms.len() - 1);
            }
            attempt += 1;

            let rpc_stub = self
                .peer_manager
                .get_peer_rpc_mgr()
                .rpc_client()
                .scoped_client::<DirectConnectorRpcClientFactory<BaseController>>(
                self.peer_manager.my_peer_id(),
                dst_peer_id,
                self.peer_manager.network_name().to_owned(),
            );
            let ip_list = match rpc_stub
                .get_ip_list(BaseController::default(), GetIpListRequest {})
                .await
            {
                Ok(ip_list) => ip_list,
                Err(error @ rpc_types::error::Error::InvalidServiceKey(_, _)) => {
                    self.peer_blacklist
                        .insert(dst_peer_id, INVALID_SERVICE_BLACKLIST_TIMEOUT);
                    return Err(error.into());
                }
                Err(error) => return Err(error.into()),
            };

            let is_zone_proxied = proxy_zone.is_some();
            let tcp_target = configured_tcp_conns();
            let target_conns = direct_zone_proxy_target_conns_with_tcp_target(
                self.host.as_ref(),
                proxy_zone.as_deref(),
                tcp_target,
            );
            tracing::info!(?ip_list, dst_peer_id, ?proxy_zone, target_conns, "got direct-connect IP list");
            let result = self
                .try_direct_connect_with_ip_list_for_zone(dst_peer_id, ip_list, proxy_zone.as_deref())
                .await;
            tracing::info!(?result, dst_peer_id, "direct-connect attempt returned");
            if !peer_needs_direct_conns(
                &self.peer_manager,
                dst_peer_id,
                target_conns,
                tcp_target,
                is_zone_proxied,
            ) {
                return Ok(());
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    async fn try_direct_connect_with_ip_list(
        self: &Arc<Self>,
        dst_peer_id: PeerId,
        ip_list: GetIpListResponse,
    ) -> anyhow::Result<()> {
        self.try_direct_connect_with_ip_list_for_zone(dst_peer_id, ip_list, None)
            .await
    }

    async fn try_direct_connect_with_ip_list_for_zone(
        self: &Arc<Self>,
        dst_peer_id: PeerId,
        ip_list: GetIpListResponse,
        proxy_zone: Option<&str>,
    ) -> anyhow::Result<()> {
        let mut available_listeners = ip_list
            .listeners
            .clone()
            .into_iter()
            .map(Into::<Url>::into)
            .filter(|listener| listener.scheme() != "ring")
            .filter(|listener| {
                proxy_zone.is_none() || matches!(listener.scheme(), "tcp" | "ws" | "wss")
            })
            .filter(|listener| {
                mapped_listener_port(listener).is_some() && listener.host().is_some()
            })
            .filter(|listener| {
                self.options.enable_ipv6 || !matches!(listener.host(), Some(Host::Ipv6(_)))
            })
            .collect::<Vec<_>>();

        if available_listeners.is_empty() {
            anyhow::bail!("peer {dst_peer_id} has no valid listener");
        }

        available_listeners.sort_by_key(|listener| {
            let scheme_priority = if listener.scheme() == self.options.default_protocol {
                3
            } else if listener.scheme() == "udp" {
                2
            } else {
                1
            };
            let cost_hint_ms =
                crate::peers::path::cost::parse_listener_relay_cost_hint_ms(listener);
            (scheme_priority, std::cmp::Reverse(cost_hint_ms))
        });

        let interface_ipv4s: HashSet<Ipv4Addr> = ip_list
            .interface_ipv4s
            .iter()
            .copied()
            .map(Ipv4Addr::from)
            .collect();

        let is_zone_proxied = proxy_zone.is_some();
        let tcp_target = configured_tcp_conns();
        let target_conns = direct_zone_proxy_target_conns_with_tcp_target(
            self.host.as_ref(),
            proxy_zone,
            tcp_target,
        );
        let has_udp_listener = available_listeners.iter().any(|l| l.scheme() == "udp");
        let mut last_error: Option<anyhow::Error> = None;

        while !available_listeners.is_empty() {
            let need_any = self.peer_manager.direct_conn_count(dst_peer_id) < target_conns;
            let need_tcp = !is_zone_proxied
                && tcp_target > 1
                && self.peer_manager.direct_tcp_conn_count(dst_peer_id) < tcp_target;
            let need_udp = !is_zone_proxied
                && has_udp_listener
                && self.peer_manager.direct_udp_conn_count(dst_peer_id) == 0;
            if !need_any && !need_tcp && !need_udp {
                return Ok(());
            }

            let listener = available_listeners.last().expect("non-empty listener list");
            let current_scheme = listener.scheme().to_owned();
            if !need_any
                && !(need_tcp && current_scheme == "tcp")
                && !(need_udp && current_scheme == "udp")
            {
                while available_listeners
                    .last()
                    .is_some_and(|listener| listener.scheme() == current_scheme)
                {
                    available_listeners.pop();
                }
                continue;
            }
            let is_multi_tcp_scheme = !is_zone_proxied && tcp_target > 1 && current_scheme == "tcp";
            let is_udp_upgrade_scheme =
                !is_zone_proxied && has_udp_listener && current_scheme == "udp";
            let missing_slots = if is_multi_tcp_scheme {
                tcp_target
                    .saturating_sub(self.peer_manager.direct_tcp_conn_count(dst_peer_id))
                    .max(
                        target_conns
                            .saturating_sub(self.peer_manager.direct_conn_count(dst_peer_id)),
                    )
            } else if is_udp_upgrade_scheme {
                1usize
                    .saturating_sub(self.peer_manager.direct_udp_conn_count(dst_peer_id))
                    .max(
                        target_conns
                            .saturating_sub(self.peer_manager.direct_conn_count(dst_peer_id)),
                    )
            } else {
                target_conns.saturating_sub(self.peer_manager.direct_conn_count(dst_peer_id))
            };
            if missing_slots == 0 {
                while available_listeners
                    .last()
                    .is_some_and(|listener| listener.scheme() == current_scheme)
                {
                    available_listeners.pop();
                }
                continue;
            }
            let remaining_slots = SlotBudget::new(missing_slots);

            let mut candidates = Vec::new();
            let mut tasks = JoinSet::new();
            let mut domain_listeners = Vec::new();
            while available_listeners
                .last()
                .is_some_and(|listener| listener.scheme() == current_scheme)
            {
                let listener = available_listeners.pop().expect("listener should exist");
                if matches!(listener.host(), Some(Host::Domain(host)) if host.parse::<IpAddr>().is_err())
                {
                    domain_listeners.push(listener);
                    continue;
                }
                self.collect_direct_connect_candidates(&ip_list, &listener, &mut candidates)
                    .await;
            }
            if let Some(zone) = proxy_zone {
                for url in &mut candidates {
                    *url = rewrite_url_for_zone_proxy(url, zone);
                }
            }
            self.listener_blacklist.cleanup();
            let prefer_interface = candidates.iter().any(|url| {
                is_interface_candidate(url, &interface_ipv4s)
                    && !self
                        .listener_blacklist
                        .contains(&ListenerBlacklistKey(dst_peer_id, url.to_string()))
            });
            let fallback_at = prefer_interface
                .then(|| crate::foundation::time::Instant::now() + DIRECT_CONNECT_FALLBACK_DELAY);
            self.spawn_direct_connect_tasks(
                dst_peer_id,
                candidates,
                &interface_ipv4s,
                fallback_at,
                target_conns,
                is_zone_proxied,
                remaining_slots.clone(),
                &mut tasks,
            );
            // Slow DNS must not hold numeric candidates outside the window.
            // Domains are fallback candidates because their eventual dial can
            // resolve to a different address than this observation.
            for listener in domain_listeners {
                if remaining_slots.is_exhausted()
                    || !peer_needs_direct_conns(
                        &self.peer_manager,
                        dst_peer_id,
                        target_conns,
                        tcp_target,
                        is_zone_proxied,
                    )
                {
                    break;
                }
                let mut candidates = Vec::new();
                if let Some(zone) = proxy_zone {
                    // Preserve domain name for remote DNS resolution at the proxy exit.
                    candidates.push(rewrite_url_for_zone_proxy(&listener, zone));
                } else {
                    self.collect_direct_connect_candidates(&ip_list, &listener, &mut candidates)
                        .await;
                }
                self.spawn_direct_connect_tasks(
                    dst_peer_id,
                    candidates,
                    &interface_ipv4s,
                    fallback_at,
                    target_conns,
                    is_zone_proxied,
                    remaining_slots.clone(),
                    &mut tasks,
                );
            }
            let (reached, batch_error) = race_direct_connect_tasks(&mut tasks, || {
                if is_udp_upgrade_scheme {
                    self.peer_manager.direct_udp_conn_count(dst_peer_id) >= 1
                } else if is_multi_tcp_scheme {
                    self.peer_manager.direct_tcp_conn_count(dst_peer_id) >= tcp_target
                        && self.peer_manager.direct_conn_count(dst_peer_id) >= target_conns
                } else {
                    self.peer_manager.direct_conn_count(dst_peer_id) >= target_conns
                }
            })
            .await;
            if let Some(err) = batch_error {
                last_error = Some(err);
            }
            if reached
                && !peer_needs_direct_conns(
                    &self.peer_manager,
                    dst_peer_id,
                    target_conns,
                    tcp_target,
                    is_zone_proxied,
                )
            {
                return Ok(());
            }
        }
        if !peer_needs_direct_conns(
            &self.peer_manager,
            dst_peer_id,
            target_conns,
            tcp_target,
            is_zone_proxied,
        ) {
            return Ok(());
        }
        // If we already have a working TCP direct connection and only the opportunistic UDP
        // upgrade was unavailable (e.g. peer has no UDP listener or UDP is blocked), blacklist
        // the peer for the normal cooldown instead of retrying every loop interval.
        if !is_zone_proxied && self.peer_manager.direct_conn_count(dst_peer_id) >= target_conns {
            self.peer_blacklist
                .insert(dst_peer_id, DIRECT_CONNECTOR_BLACKLIST_TIMEOUT);
            return Ok(());
        }
        Err(last_error.unwrap_or_else(|| {
            anyhow::anyhow!("direct connect did not reach target for peer {dst_peer_id}")
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_direct_connect_tasks(
        self: &Arc<Self>,
        dst_peer_id: PeerId,
        candidates: Vec<Url>,
        interface_ipv4s: &HashSet<Ipv4Addr>,
        fallback_at: Option<crate::foundation::time::Instant>,
        target_conns: usize,
        is_zone_proxied: bool,
        remaining_slots: Arc<SlotBudget>,
        tasks: &mut JoinSet<anyhow::Result<()>>,
    ) {
        let tcp_target = configured_tcp_conns();
        let missing = remaining_slots.remaining();
        if missing == 0 {
            return;
        }
        for url in candidates {
            let delay_until =
                fallback_at.filter(|_| !is_interface_candidate(&url, interface_ipv4s));
            // When maintaining a multi-connection zone-proxy pool (`target_conns > 1`)
            // or opt-in multi-TCP (`ET_TCP_CONNS > 1`), spawn parallel dial slots.
            let slots = if is_zone_proxied {
                if target_conns > 1 { missing } else { 1 }
            } else if tcp_target > 1 && url.scheme() == "tcp" {
                missing
            } else {
                1
            };
            for _ in 0..slots {
                let data = self.clone();
                let url_str = url.to_string();
                let remaining_slots = remaining_slots.clone();
                tasks.spawn(async move {
                    if let Some(deadline) = delay_until {
                        crate::foundation::time::sleep_until(deadline).await;
                    }
                    // The existing URL guard skips dialing if another candidate
                    // authenticated during the interface candidate's head start.
                    data.try_connect_to_url_with_target(
                        dst_peer_id,
                        url_str,
                        target_conns,
                        remaining_slots,
                    )
                    .await
                });
            }
        }
    }

    async fn collect_direct_connect_candidates(
        self: &Arc<Self>,
        ip_list: &GetIpListResponse,
        listener: &Url,
        candidates: &mut Vec<Url>,
    ) {
        let Ok(mut addrs) = resolve_mapped_listener_addrs(
            listener,
            self.options.tcp_bind.context.clone(),
            self.dns.as_ref(),
        )
        .await
        else {
            tracing::error!(?listener, "failed to resolve direct listener");
            return;
        };
        let listener_host = addrs.pop();
        let is_udp = protocol_uses_udp(listener.scheme());
        let local_listeners = self.running_listeners.local_listener_urls();
        let port_has_local_listener = |port: u16| {
            local_listeners.iter().any(|local| {
                local.port() == Some(port) && protocol_uses_udp(local.scheme()) == is_udp
            })
        };
        let should_deny_target = |target: &SocketAddr| {
            let port_is_protected = port_has_local_listener(target.port())
                || (!is_udp && self.protected_tcp_ports.contains(target.port()));
            port_is_protected && self.host.is_local_ip(&target.ip())
        };

        match listener_host {
            Some(SocketAddr::V4(socket_addr)) if socket_addr.ip().is_unspecified() => {
                for ip in ip_list
                    .interface_ipv4s
                    .iter()
                    .chain(ip_list.public_ipv4.iter())
                {
                    let target = SocketAddr::new(IpAddr::V4(ip.addr.into()), socket_addr.port());
                    if should_deny_target(&target) {
                        continue;
                    }
                    let mut url = listener.clone();
                    if url.set_ip_host(target.ip()).is_ok() {
                        candidates.push(url);
                    }
                }
            }
            Some(SocketAddr::V4(socket_addr))
                if (!socket_addr.ip().is_loopback() || self.options.testing)
                    && !should_deny_target(&SocketAddr::V4(socket_addr)) =>
            {
                candidates.push(listener.clone());
            }
            Some(SocketAddr::V6(socket_addr)) if socket_addr.ip().is_unspecified() => {
                let mut ipv6_candidates = HashSet::new();
                for ip in ip_list
                    .interface_ipv6s
                    .iter()
                    .chain(ip_list.public_ipv6.iter())
                    .map(|ip| Ipv6Addr::from(*ip))
                {
                    if self.is_usable_public_ipv6(&ip).await {
                        ipv6_candidates.insert(ip);
                    }
                }
                for ip in ipv6_candidates {
                    let target = SocketAddr::new(IpAddr::V6(ip), socket_addr.port());
                    if should_deny_target(&target) {
                        continue;
                    }
                    let mut url = listener.clone();
                    if url.set_ip_host(target.ip()).is_ok() {
                        candidates.push(url);
                    }
                }
            }
            Some(SocketAddr::V6(socket_addr))
                if self
                    .peer_manager
                    .is_easytier_managed_ipv6(socket_addr.ip())
                    .await =>
            {
                tracing::debug!(?listener, "skip managed IPv6 direct target");
            }
            Some(SocketAddr::V6(socket_addr))
                if (!socket_addr.ip().is_loopback() || self.options.testing)
                    && !should_deny_target(&SocketAddr::V6(socket_addr)) =>
            {
                candidates.push(listener.clone());
            }
            _ => {}
        }
    }

    async fn try_connect_to_url_with_target(
        self: Arc<Self>,
        dst_peer_id: PeerId,
        url: String,
        target_conns: usize,
        remaining_slots: Arc<SlotBudget>,
    ) -> anyhow::Result<()> {
        self.listener_blacklist.cleanup();
        let key = ListenerBlacklistKey(dst_peer_id, url.clone());
        if self.listener_blacklist.contains(&key) {
            anyhow::bail!("direct listener URL is blacklisted");
        }

        let has_proxy_param = Url::parse(&url)
            .ok()
            .is_some_and(|u| u.query_pairs().any(|(k, v)| k == "proxy" && !v.is_empty()));
        let tcp_target = configured_tcp_conns();
        let is_multi_tcp = !has_proxy_param && tcp_target > 1 && url.starts_with("tcp://");
        let is_udp_upgrade = !has_proxy_param && url.starts_with("udp://");
        let reached_target = || {
            remaining_slots.is_exhausted()
                || if is_multi_tcp {
                    self.peer_manager.direct_tcp_conn_count(dst_peer_id) >= tcp_target
                } else if is_udp_upgrade {
                    self.peer_manager.direct_udp_conn_count(dst_peer_id) >= 1
                } else {
                    self.peer_manager.direct_conn_count(dst_peer_id) >= target_conns
                }
        };
        let backoffs_ms = [1000i64, 2000, 4000];
        for attempt in 0..=backoffs_ms.len() {
            if reached_target() {
                return Ok(());
            }
            let result = self
                .connect_to_url_once(
                    dst_peer_id,
                    &url,
                    &remaining_slots,
                    target_conns,
                    tcp_target,
                    is_multi_tcp,
                )
                .await;
            if result.is_ok() || reached_target() {
                return Ok(());
            }
            if attempt == backoffs_ms.len() {
                self.listener_blacklist
                    .insert(key, DIRECT_CONNECTOR_BLACKLIST_TIMEOUT);
                return result;
            }

            let base = backoffs_ms[attempt];
            let delta = base >> 1;
            let delay_ms = {
                let mut rng = rand::thread_rng();
                base + rng.gen_range(-delta..delta)
            };
            crate::foundation::time::sleep(Duration::from_millis(delay_ms as u64)).await;
        }
        unreachable!("direct URL retry loop must return")
    }

    async fn connect_to_url_once(
        &self,
        dst_peer_id: PeerId,
        raw_url: &str,
        remaining_slots: &Arc<SlotBudget>,
        target_conns: usize,
        tcp_target: usize,
        is_multi_tcp: bool,
    ) -> anyhow::Result<()> {
        let url = Url::parse(raw_url)?;
        let has_proxy_param = url
            .query_pairs()
            .any(|(k, v)| k == "proxy" && !v.is_empty());
        let admitted = if has_proxy_param {
            self.connect_via_external_tunnel(
                dst_peer_id,
                url.clone(),
                remaining_slots,
                target_conns,
                tcp_target,
                is_multi_tcp,
            )
            .await?
        } else if url.scheme() == "udp" {
            match url.host() {
                Some(Host::Ipv6(_)) => {
                    self.connect_public_ipv6(
                        dst_peer_id,
                        &url,
                        remaining_slots,
                        target_conns,
                        tcp_target,
                        is_multi_tcp,
                    )
                    .await?
                }
                Some(Host::Ipv4(ip)) if is_public_ipv4(ip) => {
                    match self
                        .connect_public_ipv4(
                            dst_peer_id,
                            &url,
                            remaining_slots,
                            target_conns,
                            tcp_target,
                            is_multi_tcp,
                        )
                        .await
                    {
                        Ok(result) => result,
                        Err(error) => {
                            tracing::debug!(?error, %url, "public IPv4 UDP punch failed; fallback");
                            self.connect_ordinary(
                                dst_peer_id,
                                url.clone(),
                                remaining_slots,
                                target_conns,
                                tcp_target,
                                is_multi_tcp,
                            )
                            .await?
                        }
                    }
                }
                _ => {
                    self.connect_ordinary(
                        dst_peer_id,
                        url.clone(),
                        remaining_slots,
                        target_conns,
                        tcp_target,
                        is_multi_tcp,
                    )
                    .await?
                }
            }
        } else {
            self.connect_ordinary(
                dst_peer_id,
                url.clone(),
                remaining_slots,
                target_conns,
                tcp_target,
                is_multi_tcp,
            )
            .await?
        };

        let Some((peer_id, conn_id)) = admitted else {
            return Ok(());
        };
        if peer_id != dst_peer_id && !self.options.testing {
            remaining_slots.refund();
            self.peer_manager.close_peer_conn(peer_id, &conn_id).await?;
            anyhow::bail!("direct peer mismatch for {url}: expected {dst_peer_id}, got {peer_id}");
        }
        Ok(())
    }

    async fn connect_via_external_tunnel(
        &self,
        dst_peer_id: PeerId,
        url: Url,
        remaining_slots: &Arc<SlotBudget>,
        target_conns: usize,
        tcp_target: usize,
        is_multi_tcp: bool,
    ) -> anyhow::Result<Option<(PeerId, PeerConnId)>> {
        let tunnel = crate::foundation::time::timeout(
            ZONE_PROXY_CONNECT_TIMEOUT,
            self.host.connect_external_tunnel(&url),
        )
        .await??
        .ok_or_else(|| {
            anyhow::anyhow!(
                "host did not handle zone-proxy external tunnel URL: {}",
                crate::config::redact_url_for_log(&url)
            )
        })?;
        self.admit(
            tunnel,
            dst_peer_id,
            remaining_slots,
            target_conns,
            tcp_target,
            is_multi_tcp,
        )
        .await
    }

    async fn connect_ordinary(
        &self,
        dst_peer_id: PeerId,
        url: Url,
        remaining_slots: &Arc<SlotBudget>,
        target_conns: usize,
        tcp_target: usize,
        is_multi_tcp: bool,
    ) -> anyhow::Result<Option<(PeerId, PeerConnId)>> {
        let transport = DirectTransport::from_url(&url)?;
        let normalized = convert_idn_to_ascii(url.clone())?;
        let default_port = mapped_listener_port(&normalized)
            .ok_or_else(|| anyhow::anyhow!("listener has no port: {url}"))?;
        let remote_addr = resolve_remote_addr(
            self.peer_manager.as_ref(),
            self.host.as_ref(),
            self.dns.as_ref(),
            &normalized,
            default_port,
            self.options.socket_context(transport, IpVersion::Both),
        )
        .await?;
        let bind_addrs = if self.options.bind_device
            && self.options.allow_interface_bind
            && transport.supports_interface_bind()
        {
            collect_bind_addrs(
                self.peer_manager.as_ref(),
                self.host.as_ref(),
                transport.is_udp(),
                remote_addr,
            )
            .await?
        } else {
            Vec::new()
        };
        crate::foundation::time::timeout(DIRECT_CONNECT_TIMEOUT, async {
            let connected = match transport {
                DirectTransport::Tcp(purpose) => ConnectedTransport::Tcp(
                    transport::connect_tcp(
                        self.host.clone(),
                        remote_addr,
                        bind_addrs,
                        self.options.tcp_bind.clone(),
                        purpose,
                    )
                    .await?,
                ),
                DirectTransport::Udp(mode) => ConnectedTransport::Udp(
                    transport::connect_udp(
                        self.host.clone(),
                        remote_addr,
                        bind_addrs,
                        self.options.udp_bind.clone(),
                        mode,
                    )
                    .await?,
                ),
            };
            let tunnel = self.protocol.upgrade_client(connected, url).await?;
            self.admit(
                tunnel,
                dst_peer_id,
                remaining_slots,
                target_conns,
                tcp_target,
                is_multi_tcp,
            )
            .await
        })
        .await?
    }

    async fn connect_public_ipv4(
        &self,
        dst_peer_id: PeerId,
        url: &Url,
        remaining_slots: &Arc<SlotBudget>,
        target_conns: usize,
        tcp_target: usize,
        is_multi_tcp: bool,
    ) -> anyhow::Result<Option<(PeerId, PeerConnId)>> {
        let socket = self
            .host
            .bind_udp(
                UdpBindOptions::direct_connect()
                    .with_context(
                        self.options
                            .udp_bind
                            .context
                            .clone()
                            .with_ip_version(IpVersion::V4),
                    )
                    .with_local_addr(Some("0.0.0.0:0".parse().unwrap())),
            )
            .await?;
        let connector_addr = self
            .stun
            .get_udp_port_mapping_with_socket(socket.clone())
            .await?;
        let _ = self
            .remote_send_udp_hole_punch_packet(dst_peer_id, vec![connector_addr], None, url)
            .await;
        let remote_addr = resolve_literal_url(url, IpVersion::V4)?;
        let connected = udp::connect_with_socket(self.host.clone(), socket, remote_addr).await?;
        let tunnel = self
            .protocol
            .upgrade_client(ConnectedTransport::Udp(connected), url.clone())
            .await?;
        self.admit(
            tunnel,
            dst_peer_id,
            remaining_slots,
            target_conns,
            tcp_target,
            is_multi_tcp,
        )
        .await
    }

    async fn connect_public_ipv6(
        &self,
        dst_peer_id: PeerId,
        url: &Url,
        remaining_slots: &Arc<SlotBudget>,
        target_conns: usize,
        tcp_target: usize,
        is_multi_tcp: bool,
    ) -> anyhow::Result<Option<(PeerId, PeerConnId)>> {
        let default_port = mapped_listener_port(url)
            .ok_or_else(|| anyhow::anyhow!("listener has no port: {url}"))?;
        let remote_addr = resolve_remote_addr(
            self.peer_manager.as_ref(),
            self.host.as_ref(),
            self.dns.as_ref(),
            url,
            default_port,
            self.options
                .udp_bind
                .context
                .clone()
                .with_ip_version(IpVersion::V6),
        )
        .await?;
        let socket = self
            .host
            .bind_udp(
                UdpBindOptions::direct_connect()
                    .with_context(
                        self.options
                            .udp_bind
                            .context
                            .clone()
                            .with_ip_version(IpVersion::V6),
                    )
                    .with_local_addr(Some("[::]:0".parse().unwrap())),
            )
            .await?;
        let connector_ips = self.collect_ipv6_hole_punch_candidates().await?;
        if !connector_ips.is_empty() {
            let port = socket.local_addr()?.port();
            let connector_addrs = connector_ips
                .into_iter()
                .map(|ip| SocketAddr::new(IpAddr::V6(ip), port))
                .collect();
            let preferred_src = match url.host() {
                Some(Host::Ipv6(ip)) => Some(ip),
                _ => None,
            };
            let _ = self
                .remote_send_udp_hole_punch_packet(dst_peer_id, connector_addrs, preferred_src, url)
                .await;
        }
        let connected = udp::connect_with_socket(self.host.clone(), socket, remote_addr).await?;
        let tunnel = self
            .protocol
            .upgrade_client(ConnectedTransport::Udp(connected), url.clone())
            .await?;
        self.admit(
            tunnel,
            dst_peer_id,
            remaining_slots,
            target_conns,
            tcp_target,
            is_multi_tcp,
        )
        .await
    }

    async fn collect_ipv6_hole_punch_candidates(&self) -> anyhow::Result<Vec<Ipv6Addr>> {
        let mut candidates = Vec::new();
        for ip in self
            .stun
            .get_stun_info()
            .public_ip
            .into_iter()
            .filter_map(|ip| ip.parse().ok())
        {
            if let IpAddr::V6(ip) = ip {
                self.push_ipv6_candidate(&mut candidates, ip).await;
            }
        }
        let interface_addrs = self.host.interface_addrs().await?;
        for ip in interface_addrs
            .interface_ipv6s
            .into_iter()
            .chain(interface_addrs.public_ipv6)
        {
            self.push_ipv6_candidate(&mut candidates, ip).await;
        }
        Ok(candidates)
    }

    async fn push_ipv6_candidate(&self, candidates: &mut Vec<Ipv6Addr>, ip: Ipv6Addr) {
        if candidates.len() < MAX_IPV6_HOLE_PUNCH_CONNECTOR_ADDRS
            && self.is_usable_public_ipv6(&ip).await
            && !candidates.contains(&ip)
        {
            candidates.push(ip);
        }
    }

    async fn is_usable_public_ipv6(&self, ip: &Ipv6Addr) -> bool {
        !self.peer_manager.is_easytier_managed_ipv6(ip).await
            && (self.options.testing
                || (!ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_unique_local()
                    && !ip.is_unicast_link_local()
                    && !ip.is_multicast()))
    }

    async fn remote_send_udp_hole_punch_packet(
        &self,
        dst_peer_id: PeerId,
        connector_addrs: Vec<SocketAddr>,
        preferred_src_ipv6: Option<Ipv6Addr>,
        remote_url: &Url,
    ) -> anyhow::Result<()> {
        if remote_url.scheme() != "udp" {
            anyhow::bail!("UDP punch request requires a UDP listener: {remote_url}");
        }
        let listener_port = mapped_listener_port(remote_url)
            .ok_or_else(|| anyhow::anyhow!("listener has no port: {remote_url}"))?;
        let rpc_stub = self
            .peer_manager
            .get_peer_rpc_mgr()
            .rpc_client()
            .scoped_client::<DirectConnectorRpcClientFactory<BaseController>>(
            self.peer_manager.my_peer_id(),
            dst_peer_id,
            self.peer_manager.network_name().to_owned(),
        );
        rpc_stub
            .send_udp_hole_punch_packet(
                BaseController::default(),
                SendUdpHolePunchPacketRequest {
                    connector_addr: connector_addrs.first().copied().map(Into::into),
                    listener_port: listener_port as u32,
                    preferred_src_ipv6: preferred_src_ipv6.map(Into::into),
                    connector_addrs: connector_addrs.into_iter().map(Into::into).collect(),
                },
            )
            .await
            .with_context(|| format!("send UDP punch request to peer {dst_peer_id}"))?;
        Ok(())
    }

    async fn admit(
        &self,
        tunnel: Box<dyn Tunnel>,
        dst_peer_id: PeerId,
        remaining_slots: &Arc<SlotBudget>,
        target_conns: usize,
        tcp_target: usize,
        is_multi_tcp: bool,
    ) -> anyhow::Result<Option<(PeerId, PeerConnId)>> {
        let budget = if is_multi_tcp {
            PeerConnBudget::DirectTcp {
                target: tcp_target,
                min_total: target_conns,
            }
        } else if tunnel
            .info()
            .as_ref()
            .is_some_and(|i| i.tunnel_type == "udp")
        {
            PeerConnBudget::DirectUdp {
                target: 1,
                min_total: target_conns,
            }
        } else {
            PeerConnBudget::Direct {
                target: target_conns,
            }
        };
        let peer_map = self.peer_manager.get_peer_map();
        let Some(peer_slot_guard) = peer_map.try_reserve_conn_slot(dst_peer_id, &budget) else {
            remaining_slots.close();
            drop(tunnel);
            return Ok(None);
        };
        let Some(mut slot_guard) = SlotReservationGuard::try_claim(Arc::clone(remaining_slots))
        else {
            drop(peer_slot_guard);
            drop(tunnel);
            return Ok(None);
        };
        let Some((peer_id, conn_id)) = self
            .peer_manager
            .add_client_tunnel_with_budget(
                tunnel,
                PeerConnectionOrigin::Direct,
                Some(dst_peer_id),
                Some(budget.clone()),
                Some(dst_peer_id),
            )
            .await?
        else {
            peer_slot_guard.release();
            remaining_slots.close();
            slot_guard.commit();
            return Ok(None);
        };
        peer_slot_guard.release();
        if (peer_id == dst_peer_id || self.options.testing)
            && peer_map.try_drop_excess_conn(peer_id, &conn_id, &budget)
        {
            remaining_slots.close();
            slot_guard.commit();
            return Ok(None);
        }
        slot_guard.commit();
        Ok(Some((peer_id, conn_id)))
    }
}

pub(crate) struct DirectConnectorRpcHandler<H>
where
    H: DirectConnectorHost,
{
    host: Arc<H>,
    peer_manager: Option<Weak<PeerManagerCore>>,
    running_listeners: Arc<dyn LocalListenerUrls>,
    socket_context: SocketContext,
    foreign_network: bool,
    stun: Option<Arc<dyn StunInfoProvider>>,
}

impl<H> Clone for DirectConnectorRpcHandler<H>
where
    H: DirectConnectorHost,
{
    fn clone(&self) -> Self {
        Self {
            host: self.host.clone(),
            peer_manager: self.peer_manager.clone(),
            running_listeners: self.running_listeners.clone(),
            socket_context: self.socket_context.clone(),
            foreign_network: self.foreign_network,
            stun: self.stun.clone(),
        }
    }
}

impl<H> DirectConnectorRpcHandler<H>
where
    H: DirectConnectorHost,
{
    pub fn new_for_foreign_network_with_stun(
        host: Arc<H>,
        running_listeners: Arc<dyn LocalListenerUrls>,
        socket_context: SocketContext,
        stun: Option<Arc<dyn StunInfoProvider>>,
    ) -> Self {
        Self {
            host,
            peer_manager: None,
            running_listeners,
            socket_context,
            foreign_network: true,
            stun,
        }
    }

    fn new_with_running_listeners_and_stun(
        host: Arc<H>,
        peer_manager: Option<Weak<PeerManagerCore>>,
        running_listeners: Arc<dyn LocalListenerUrls>,
        socket_context: SocketContext,
        stun: Option<Arc<dyn StunInfoProvider>>,
    ) -> Self {
        Self {
            host,
            peer_manager,
            running_listeners,
            socket_context,
            foreign_network: false,
            stun,
        }
    }
}

async fn collect_address_observations<H>(
    host: &H,
    peer_manager: Option<&PeerManagerCore>,
    socket_context: &SocketContext,
    foreign_network: bool,
    stun_info: Option<&crate::proto::common::StunInfo>,
) -> GetIpListResponse
where
    H: DirectConnectorHost,
{
    let mut response = if foreign_network {
        host.collect_foreign_ip_addrs(socket_context).await
    } else {
        host.collect_ip_addrs(socket_context).await
    };
    if let Some(stun_info) = stun_info {
        for public_ip in &stun_info.public_ip {
            match public_ip.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => response.public_ipv4 = Some(ip.into()),
                Ok(IpAddr::V6(ip)) => response.public_ipv6 = Some(ip.into()),
                Err(_) => {}
            }
        }
    }
    if let Some(peer_manager) = peer_manager.filter(|_| !foreign_network) {
        let mut interface_ipv6s = Vec::with_capacity(response.interface_ipv6s.len());
        for ip in response.interface_ipv6s {
            if !peer_manager
                .is_easytier_managed_ipv6(&Ipv6Addr::from(ip))
                .await
            {
                interface_ipv6s.push(ip);
            }
        }
        response.interface_ipv6s = interface_ipv6s;
        if let Some(ip) = response.public_ipv6.map(Ipv6Addr::from)
            && peer_manager.is_easytier_managed_ipv6(&ip).await
        {
            response.public_ipv6 = None;
        }
    }
    response
}

pub(crate) struct ForeignDirectConnectorRpcRegistrar<H>
where
    H: DirectConnectorHost,
{
    host: Arc<H>,
    stun: Arc<dyn StunInfoProvider>,
    running_listeners: Arc<dyn LocalListenerUrls>,
}

impl<H> ForeignDirectConnectorRpcRegistrar<H>
where
    H: DirectConnectorHost,
{
    pub fn new(
        host: Arc<H>,
        stun: Arc<dyn StunInfoProvider>,
        running_listeners: Arc<dyn LocalListenerUrls>,
    ) -> Self {
        Self {
            host,
            stun,
            running_listeners,
        }
    }
}

impl<H> ForeignNetworkRpcRegistrar for ForeignDirectConnectorRpcRegistrar<H>
where
    H: DirectConnectorHost,
{
    fn register_peer_rpc_services(
        &self,
        peer_rpc: &Arc<PeerRpcManager>,
        network_name: &str,
        socket_context: SocketContext,
    ) {
        peer_rpc.rpc_server().registry().register(
            GeneratedDirectConnectorRpcServer::new(
                DirectConnectorRpcHandler::new_for_foreign_network_with_stun(
                    self.host.clone(),
                    self.running_listeners.clone(),
                    socket_context,
                    Some(self.stun.clone()),
                ),
            ),
            network_name,
        );
    }
}

#[async_trait]
impl<H> DirectConnectorRpc for DirectConnectorRpcHandler<H>
where
    H: DirectConnectorHost,
{
    type Controller = BaseController;

    async fn get_ip_list(
        &self,
        _: BaseController,
        _: GetIpListRequest,
    ) -> rpc_types::error::Result<GetIpListResponse> {
        let peer_manager = self.peer_manager.as_ref().and_then(Weak::upgrade);
        let mut response = collect_address_observations(
            self.host.as_ref(),
            peer_manager.as_deref(),
            &self.socket_context,
            self.foreign_network,
            self.stun
                .as_deref()
                .map(StunInfoProvider::get_stun_info)
                .as_ref(),
        )
        .await;
        response.listeners = self
            .host
            .mapped_listeners()
            .into_iter()
            .chain(self.running_listeners.local_listener_urls())
            .map(Into::into)
            .collect();
        Ok(response)
    }

    async fn send_udp_hole_punch_packet(
        &self,
        _: BaseController,
        request: SendUdpHolePunchPacketRequest,
    ) -> rpc_types::error::Result<Void> {
        let (listener_port, connector_addrs, preferred_src_ipv6) =
            connector_addrs_from_request(request)?;
        let peer_manager = self.peer_manager.as_ref().and_then(Weak::upgrade);
        let preferred_source = match preferred_src_ipv6.map(Ipv6Addr::from) {
            Some(ip) => {
                if self.foreign_network {
                    self.host
                        .preferred_foreign_ipv6_source(ip, self.socket_context.clone())
                        .await
                } else if let Some(peer_manager) = peer_manager.as_deref()
                    && peer_manager.is_easytier_managed_ipv6(&ip).await
                {
                    None
                } else {
                    self.host
                        .preferred_ipv6_source(ip, self.socket_context.clone())
                        .await
                }
            }
            None => None,
        };

        for _ in 0..3 {
            for connector_addr in &connector_addrs {
                let result = match connector_addr {
                    SocketAddr::V4(addr) => {
                        send_v4_hole_punch_control_packet(
                            self.host.as_ref(),
                            self.socket_context.clone(),
                            listener_port,
                            *addr,
                        )
                        .await
                    }
                    SocketAddr::V6(addr) => {
                        send_v6_hole_punch_control_packet(
                            self.host.as_ref(),
                            self.socket_context.clone(),
                            listener_port,
                            *addr,
                            preferred_source,
                        )
                        .await
                    }
                };
                if let Err(error) = result {
                    tracing::debug!(?error, ?connector_addr, "send UDP punch packet failed");
                }
            }
            crate::foundation::time::sleep(Duration::from_millis(30)).await;
        }
        Ok(Void::default())
    }
}

fn connector_addrs_from_request(
    request: SendUdpHolePunchPacketRequest,
) -> rpc_types::error::Result<(u16, Vec<SocketAddr>, Option<crate::proto::common::Ipv6Addr>)> {
    let listener_port = u16::try_from(request.listener_port)
        .map_err(|_| anyhow::anyhow!("listener_port out of range: {}", request.listener_port))?;
    let mut connector_addrs = request
        .connector_addrs
        .into_iter()
        .map(SocketAddr::from)
        .collect::<Vec<_>>();
    if connector_addrs.is_empty() {
        connector_addrs.push(
            request
                .connector_addr
                .ok_or_else(|| anyhow::anyhow!("connector_addr is required"))?
                .into(),
        );
    }
    let mut deduped = Vec::with_capacity(connector_addrs.len());
    for addr in connector_addrs {
        if !deduped.contains(&addr) {
            deduped.push(addr);
        }
        if deduped.len() >= MAX_UDP_HOLE_PUNCH_CONNECTOR_ADDRS {
            break;
        }
    }
    Ok((listener_port, deduped, request.preferred_src_ipv6))
}

const MAX_DIRECT_ZONE_PROXY_CONNS: usize = 8;

fn direct_zone_proxy_target_conns_with_tcp_target<H: ManualConnectorHost + ?Sized>(
    host: &H,
    proxy_zone: Option<&str>,
    tcp_target: usize,
) -> usize {
    match proxy_zone {
        Some(z) => host
            .zone_proxy_target_parallel(z)
            .max(tcp_target)
            .clamp(1, MAX_DIRECT_ZONE_PROXY_CONNS),
        None => 1,
    }
}

#[cfg(test)]
fn direct_zone_proxy_target_conns<H: ManualConnectorHost + ?Sized>(
    host: &H,
    proxy_zone: Option<&str>,
) -> usize {
    direct_zone_proxy_target_conns_with_tcp_target(host, proxy_zone, configured_tcp_conns())
}

fn mapped_listener_port(url: &Url) -> Option<u16> {
    url.port()
        .or_else(|| crate::connectivity::protocol::protocol_default_port(url.scheme()))
}

fn rewrite_url_for_zone_proxy(url: &Url, target_zone: &str) -> Url {
    let mut rewritten = url.clone();
    let existing: Vec<(String, String)> = rewritten
        .query_pairs()
        .filter(|(k, _)| k != "proxy")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    {
        let mut pairs = rewritten.query_pairs_mut();
        pairs.clear();
        for (k, v) in existing {
            pairs.append_pair(&k, &v);
        }
        pairs.append_pair("proxy", &format!("zone:{target_zone}"));
    }
    rewritten
}

async fn resolve_mapped_listener_addrs(
    listener: &Url,
    context: SocketContext,
    dns: &dyn DnsResolver,
) -> anyhow::Result<Vec<SocketAddr>> {
    let port = mapped_listener_port(listener)
        .ok_or_else(|| anyhow::anyhow!("listener has no default port: {listener}"))?;
    resolve_url_addrs(
        listener,
        port,
        context.with_ip_version(IpVersion::Both),
        dns,
    )
    .await
}

fn resolve_literal_url(url: &Url, ip_version: IpVersion) -> anyhow::Result<SocketAddr> {
    let port =
        mapped_listener_port(url).ok_or_else(|| anyhow::anyhow!("listener has no port: {url}"))?;
    match (url.host(), ip_version) {
        (Some(Host::Ipv4(ip)), IpVersion::V4 | IpVersion::Both) => {
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        (Some(Host::Ipv6(ip)), IpVersion::V6 | IpVersion::Both) => {
            Ok(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => anyhow::bail!("URL host does not match {ip_version:?}: {url}"),
    }
}

fn is_interface_candidate(url: &Url, interface_ipv4s: &HashSet<Ipv4Addr>) -> bool {
    // Non-special schemes such as tcp can expose an IPv4 literal as a domain.
    url.host_str()
        .and_then(|host| host.parse::<Ipv4Addr>().ok())
        .is_some_and(|ip| interface_ipv4s.contains(&ip))
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    mod scheduling;

    use std::sync::atomic::Ordering;

    use super::*;
    use crate::{
        config::{IpPrefix, peers::PeerRuntimeSnapshot},
        connectivity::NoLocalListeners,
        host::{
            packet::host_packet_channel,
            testkit::{TestDns, TestHost, TestTcpSocket, TestUdpSocket},
        },
        peers::peer_manager::PortablePeerManagerConfig,
        proto::common::StunInfo,
    };

    struct UnusedStunAndProtocol;

    #[async_trait]
    impl StunInfoProvider for UnusedStunAndProtocol {
        fn get_stun_info(&self) -> StunInfo {
            StunInfo::default()
        }

        async fn get_udp_port_mapping(&self, _local_port: u16) -> anyhow::Result<SocketAddr> {
            anyhow::bail!("unused")
        }

        async fn get_tcp_port_mapping(&self, _local_port: u16) -> anyhow::Result<SocketAddr> {
            anyhow::bail!("unused")
        }

        fn update_stun_info(&self) {}
    }

    #[async_trait]
    impl StunSocketMapper<TestUdpSocket> for UnusedStunAndProtocol {
        async fn get_udp_port_mapping_with_socket(
            &self,
            _socket: Arc<TestUdpSocket>,
        ) -> anyhow::Result<SocketAddr> {
            anyhow::bail!("unused")
        }
    }

    #[async_trait]
    impl ClientProtocolUpgrader<TestTcpSocket> for UnusedStunAndProtocol {
        fn supports_scheme(&self, _scheme: &str) -> bool {
            true
        }

        async fn upgrade_client(
            &self,
            _connected: ConnectedTransport<TestTcpSocket>,
            _requested_url: Url,
        ) -> anyhow::Result<Box<dyn Tunnel>> {
            anyhow::bail!("unused")
        }
    }

    impl<H> DirectConnectorRpcHandler<H>
    where
        H: DirectConnectorHost,
    {
        pub(crate) fn new_with_stun(
            host: Arc<H>,
            socket_context: SocketContext,
            stun: Option<Arc<dyn StunInfoProvider>>,
        ) -> Self {
            let running_listeners = Arc::new(NoLocalListeners);
            Self {
                host,
                peer_manager: None,
                running_listeners,
                socket_context,
                foreign_network: false,
                stun,
            }
        }
    }

    #[test]
    fn faketcp_uses_specialized_tcp_socket_without_interface_binding() {
        let transport =
            DirectTransport::from_url(&"faketcp://127.0.0.1:11013".parse().unwrap()).unwrap();

        assert_eq!(transport, DirectTransport::Tcp(TcpSocketPurpose::FakeTcp));
        assert!(!transport.supports_interface_bind());
        assert!(!transport.is_udp());
    }

    #[test]
    fn connector_address_request_deduplicates_and_caps() {
        let mut request = SendUdpHolePunchPacketRequest {
            listener_port: 11010,
            ..Default::default()
        };
        for port in 1..=20 {
            request
                .connector_addrs
                .push(SocketAddr::from(([127, 0, 0, 1], port)).into());
        }
        request
            .connector_addrs
            .push(SocketAddr::from(([127, 0, 0, 1], 1)).into());

        let (_, addrs, _) = connector_addrs_from_request(request).unwrap();
        assert_eq!(addrs.len(), MAX_UDP_HOLE_PUNCH_CONNECTOR_ADDRS);
        assert_eq!(addrs[0], SocketAddr::from(([127, 0, 0, 1], 1)));
    }

    #[tokio::test]
    async fn public_ipv6_udp_refuses_easytier_managed_local_source() {
        // TestHost reports [::1] as the local source for every IPv6 remote.
        let mut runtime = PeerRuntimeSnapshot::default().runtime;
        runtime.core.routes.ipv6 = Some(IpPrefix::new("::1".parse().unwrap(), 128).unwrap());
        let (packet_tx, _packet_rx) = host_packet_channel();
        let peer_manager = Arc::new(
            PeerManagerCore::new_portable_for_test(
                PortablePeerManagerConfig::new(runtime),
                packet_tx,
            )
            .unwrap(),
        );
        let host = Arc::new(TestHost::default());
        let unused = Arc::new(UnusedStunAndProtocol);
        let data = DirectConnectorData {
            peer_manager,
            host: host.clone(),
            protected_tcp_ports: Arc::default(),
            stun: unused.clone(),
            running_listeners: Arc::new(NoLocalListeners),
            dns: Arc::new(TestDns),
            protocol: unused,
            options: DirectConnectorOptions::default(),
            listener_blacklist: ExpiringSet::default(),
            peer_blacklist: ExpiringSet::default(),
        };

        let remaining_slots = SlotBudget::new(1);
        let error = data
            .connect_public_ipv6(
                2,
                &"udp://[2001:db8::2]:11010".parse().unwrap(),
                &remaining_slots,
                1,
                1,
                false,
            )
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("refusing overlay-backed underlay connection"),
            "{error:#}"
        );
        assert_eq!(host.udp_binds.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn expiring_set_removes_expired_entries() {
        let set = ExpiringSet::default();
        set.insert(7u32, Duration::ZERO);
        assert!(!set.contains(&7));
    }

    #[test]
    fn rewrite_url_for_zone_proxy_sets_zone_query_param() {
        let url: Url = "tcp://203.0.113.10:11010".parse().unwrap();
        let rewritten = rewrite_url_for_zone_proxy(&url, "jp");
        assert_eq!(rewritten.as_str(), "tcp://203.0.113.10:11010?proxy=zone%3Ajp");
        assert_eq!(
            rewritten
                .query_pairs()
                .find(|(k, _)| k == "proxy")
                .map(|(_, v)| v.into_owned()),
            Some("zone:jp".to_owned())
        );

        let with_query: Url = "wss://jp.example.com:443/ws?sni=cdn.example.com&proxy=old"
            .parse()
            .unwrap();
        let rewritten2 = rewrite_url_for_zone_proxy(&with_query, "jp");
        let pairs: Vec<(String, String)> = rewritten2
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("sni".to_owned(), "cdn.example.com".to_owned()),
                ("proxy".to_owned(), "zone:jp".to_owned()),
            ]
        );
    }

    #[test]
    fn direct_zone_proxy_target_conns_scales_and_clamps() {
        struct StrategyTargetHost;

        #[async_trait]
        impl crate::socket::tcp::VirtualTcpSocketFactory for StrategyTargetHost {
            type Socket = crate::host::testkit::TestTcpSocket;

            async fn connect_tcp(
                &self,
                _options: crate::socket::tcp::TcpConnectOptions,
            ) -> anyhow::Result<Self::Socket> {
                unreachable!()
            }
        }

        #[async_trait]
        impl VirtualUdpSocketFactory for StrategyTargetHost {
            type Socket = crate::host::testkit::TestUdpSocket;

            async fn bind_udp(
                &self,
                _options: crate::socket::udp::UdpBindOptions,
            ) -> anyhow::Result<Arc<Self::Socket>> {
                unreachable!()
            }
        }

        #[async_trait]
        impl ManualConnectorHost for StrategyTargetHost {
            fn has_zone_proxy_for(&self, remote_zone: &str) -> bool {
                matches!(remote_zone, "auto" | "huge" | "empty")
            }

            fn zone_proxy_target_parallel(&self, remote_zone: &str) -> usize {
                match remote_zone {
                    "auto" => 3,
                    "huge" => 99,
                    "empty" => 0,
                    _ => 0,
                }
            }

            async fn local_addr_for_remote(
                &self,
                _remote_addr: SocketAddr,
                _context: crate::socket::SocketContext,
            ) -> anyhow::Result<SocketAddr> {
                unreachable!()
            }

            async fn interface_addrs(
                &self,
            ) -> anyhow::Result<crate::connectivity::manual::ManualInterfaceAddrs> {
                unreachable!()
            }
        }

        let host = StrategyTargetHost;
        assert_eq!(direct_zone_proxy_target_conns(&host, None), 1);
        assert_eq!(direct_zone_proxy_target_conns(&host, Some("empty")), 1);
        assert_eq!(direct_zone_proxy_target_conns(&host, Some("auto")), 3);
        assert_eq!(
            direct_zone_proxy_target_conns(&host, Some("huge")),
            MAX_DIRECT_ZONE_PROXY_CONNS
        );
        assert_eq!(
            direct_zone_proxy_target_conns_with_tcp_target(&host, Some("auto"), 4),
            4
        );
        assert_eq!(
            direct_zone_proxy_target_conns_with_tcp_target(&host, Some("auto"), 2),
            3
        );
        assert_eq!(
            direct_zone_proxy_target_conns_with_tcp_target(&host, Some("huge"), 12),
            MAX_DIRECT_ZONE_PROXY_CONNS
        );
    }

    #[test]
    fn atomic_slot_reservation_never_over_admits_or_resurrects_after_close() {
        let slots = SlotBudget::new(2);
        let guards: Vec<_> = (0..8)
            .filter_map(|_| SlotReservationGuard::try_claim(slots.clone()))
            .collect();
        assert_eq!(guards.len(), 2);
        assert_eq!(slots.remaining(), 0);
        // Closing the budget prevents later RAII drop refunds from resurrecting slots.
        slots.close();
        drop(guards);
        assert_eq!(slots.remaining(), 0);
        assert!(SlotReservationGuard::try_claim(slots).is_none());
    }

    #[tokio::test]
    async fn timed_out_admit_refunds_slot_and_keeps_reached_target_false() {
        use crate::tunnel::ring::create_ring_tunnel_pair;

        let runtime = PeerRuntimeSnapshot::default().runtime;
        let (packet_tx, _packet_rx) = host_packet_channel();
        let peer_manager = Arc::new(
            PeerManagerCore::new_portable_for_test(
                PortablePeerManagerConfig::new(runtime),
                packet_tx,
            )
            .unwrap(),
        );
        let host = Arc::new(TestHost::default());
        let unused = Arc::new(UnusedStunAndProtocol);
        let data = DirectConnectorData {
            peer_manager: peer_manager.clone(),
            host,
            protected_tcp_ports: Arc::default(),
            stun: unused.clone(),
            running_listeners: Arc::new(NoLocalListeners),
            dns: Arc::new(TestDns),
            protocol: unused,
            options: DirectConnectorOptions::default(),
            listener_blacklist: ExpiringSet::default(),
            peer_blacklist: ExpiringSet::default(),
        };

        let dst_peer_id = 42;
        let target_conns = 1;
        let remaining_slots = SlotBudget::new(target_conns);
        let reached_target = || {
            remaining_slots.is_exhausted()
                || peer_manager.direct_conn_count(dst_peer_id) >= target_conns
        };

        // Keep the server half alive without answering handshake so `admit` blocks in-flight.
        let (client_tunnel, _stalled_server_tunnel) = create_ring_tunnel_pair();
        let timeout_res = tokio::time::timeout(
            Duration::from_millis(50),
            data.admit(client_tunnel, dst_peer_id, &remaining_slots, target_conns, 1, false),
        )
        .await;
        assert!(
            timeout_res.is_err(),
            "in-flight admission against unresponsive peer should time out"
        );
        assert_eq!(
            remaining_slots.remaining(),
            target_conns,
            "dropping timed-out admission future must refund remaining_slots via RAII guard"
        );
        assert_eq!(
            peer_manager.get_peer_map().inflight_conn_reservations(dst_peer_id),
            0,
            "dropping timed-out admission future must release PeerMap inflight reservation"
        );
        assert!(
            !reached_target(),
            "reached_target must remain false after timed-out admission"
        );
    }

    #[tokio::test]
    async fn direct_admit_respects_aggregate_target_when_manual_already_filled_slots() {
        use crate::tunnel::ring::create_ring_tunnel_pair;

        let (client_tx, _client_rx) = host_packet_channel();
        let (server_tx, _server_rx) = host_packet_channel();
        let mut client_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        client_cfg.snapshot.security.require_pqc_over_proxy = false;
        let mut server_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        server_cfg.snapshot.security.require_pqc_over_proxy = false;
        let peer_manager =
            Arc::new(PeerManagerCore::new_portable_for_test(client_cfg, client_tx).unwrap());
        let server_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(server_cfg, server_tx).unwrap());
        let server_peer_id = server_pm.my_peer_id();

        let host = Arc::new(TestHost::default());
        let unused = Arc::new(UnusedStunAndProtocol);
        let data = DirectConnectorData {
            peer_manager: peer_manager.clone(),
            host,
            protected_tcp_ports: Arc::default(),
            stun: unused.clone(),
            running_listeners: Arc::new(NoLocalListeners),
            dns: Arc::new(TestDns),
            protocol: unused,
            options: DirectConnectorOptions::default(),
            listener_blacklist: ExpiringSet::default(),
            peer_blacklist: ExpiringSet::default(),
        };

        let target_conns = 2;
        // Direct started dialing with stale remaining_slots = 2 while Manual filled both slots.
        let remaining_slots = SlotBudget::new(target_conns);
        for _ in 0..target_conns {
            let (c, s) = create_ring_tunnel_pair();
            let (res_c, res_s) = tokio::join!(
                peer_manager.add_client_tunnel_with_peer_id_hint(
                    c,
                    PeerConnectionOrigin::Manual,
                    Some(server_peer_id),
                ),
                server_pm.add_tunnel_as_server(s),
            );
            res_c.unwrap();
            res_s.unwrap();
        }
        assert_eq!(peer_manager.direct_conn_count(server_peer_id), target_conns);

        // Direct's late tunnel reaches admit(): must drop without admitting and zero remaining_slots.
        let (extra_client, _extra_server) = create_ring_tunnel_pair();
        let admitted = data
            .admit(
                extra_client,
                server_peer_id,
                &remaining_slots,
                target_conns,
                1,
                false,
            )
            .await
            .unwrap();
        assert!(
            admitted.is_none(),
            "direct admit must skip when aggregate direct_conn_count already reached target"
        );
        assert_eq!(remaining_slots.remaining(), 0);
        assert_eq!(peer_manager.direct_conn_count(server_peer_id), target_conns);
    }

    #[tokio::test]
    async fn manual_and_direct_concurrent_race_with_target_one_keeps_exactly_one_conn() {
        use crate::tunnel::ring::create_ring_tunnel_pair;

        let (client_tx, _client_rx) = host_packet_channel();
        let (server_tx, _server_rx) = host_packet_channel();
        let mut client_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        client_cfg.snapshot.security.require_pqc_over_proxy = false;
        let mut server_cfg = PortablePeerManagerConfig::new(PeerRuntimeSnapshot::default().runtime);
        server_cfg.snapshot.security.require_pqc_over_proxy = false;
        let peer_manager =
            Arc::new(PeerManagerCore::new_portable_for_test(client_cfg, client_tx).unwrap());
        let server_pm =
            Arc::new(PeerManagerCore::new_portable_for_test(server_cfg, server_tx).unwrap());
        let server_peer_id = server_pm.my_peer_id();

        let host = Arc::new(TestHost::default());
        let unused = Arc::new(UnusedStunAndProtocol);
        let data = Arc::new(DirectConnectorData {
            peer_manager: peer_manager.clone(),
            host,
            protected_tcp_ports: Arc::default(),
            stun: unused.clone(),
            running_listeners: Arc::new(NoLocalListeners),
            dns: Arc::new(TestDns),
            protocol: unused,
            options: DirectConnectorOptions::default(),
            listener_blacklist: ExpiringSet::default(),
            peer_blacklist: ExpiringSet::default(),
        });

        let target_conns = 1;
        let peer_map = peer_manager.get_peer_map();

        // Part 1: Deterministic simultaneous post-admit race where BOTH Manual and Direct
        // already inserted connections (live = 2) with target = 1, then concurrently run
        // atomic excess eviction. Exactly one must be dropped -> final live == 1 (never 2 or 0).
        let (c_manual, s_manual) = create_ring_tunnel_pair();
        let (c_direct, s_direct) = create_ring_tunnel_pair();
        let (res_m_c, res_m_s, res_d_c, res_d_s) = tokio::join!(
            peer_manager.add_client_tunnel_with_peer_id_hint(
                c_manual,
                PeerConnectionOrigin::Manual,
                None,
            ),
            server_pm.add_tunnel_as_server(s_manual),
            peer_manager.add_client_tunnel_with_peer_id_hint(
                c_direct,
                PeerConnectionOrigin::Direct,
                Some(server_peer_id),
            ),
            server_pm.add_tunnel_as_server(s_direct),
        );
        let (m_peer_id, m_conn_id) = res_m_c.unwrap();
        res_m_s.unwrap();
        let (d_peer_id, d_conn_id) = res_d_c.unwrap();
        res_d_s.unwrap();
        assert_eq!(m_peer_id, server_peer_id);
        assert_eq!(d_peer_id, server_peer_id);
        assert_eq!(peer_manager.direct_conn_count(server_peer_id), 2);

        let pm_manual = peer_map.clone();
        let pm_direct = peer_map.clone();
        let (manual_dropped, direct_dropped) = tokio::join!(
            tokio::task::spawn_blocking(move || {
                pm_manual.try_drop_excess_conn(
                    m_peer_id,
                    &m_conn_id,
                    &PeerConnBudget::DirectClientSameProtocol {
                        target: target_conns,
                    },
                )
            }),
            tokio::task::spawn_blocking(move || {
                pm_direct.try_drop_excess_conn(
                    d_peer_id,
                    &d_conn_id,
                    &PeerConnBudget::Direct {
                        target: target_conns,
                    },
                )
            }),
        );
        let manual_dropped = manual_dropped.unwrap();
        let direct_dropped = direct_dropped.unwrap();
        assert_ne!(
            manual_dropped, direct_dropped,
            "exactly one of Manual or Direct must drop excess conn (no mutual self-kill, no double-keep)"
        );
        assert_eq!(
            peer_manager.direct_conn_count(server_peer_id),
            1,
            "final live connections must be exactly 1"
        );

        // Part 2: Reset peer and run real concurrent unknown-peer Manual + Direct admission
        // races with target = 1, continuously observing live_conns so transient overshoot (> 1)
        // is impossible at EVERY instant.
        for round in 0..8 {
            peer_map.force_evict_peer(server_peer_id).await.unwrap();
            assert_eq!(peer_manager.direct_conn_count(server_peer_id), 0);

            let (c_manual2, s_manual2) = create_ring_tunnel_pair();
            let (c_direct2, s_direct2) = create_ring_tunnel_pair();
            let direct_slots = SlotBudget::new(target_conns);

            let stop_observer = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let max_observed_live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let observer_pm = peer_manager.clone();
            let observer_stop = stop_observer.clone();
            let observer_max = max_observed_live.clone();
            let observer = tokio::spawn(async move {
                while !observer_stop.load(Ordering::Relaxed) {
                    let live = observer_pm.direct_conn_count(server_peer_id);
                    observer_max.fetch_max(live, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                }
                let live = observer_pm.direct_conn_count(server_peer_id);
                observer_max.fetch_max(live, Ordering::SeqCst);
            });

            let pm_for_manual = peer_manager.clone();
            let manual_race = async move {
                let post_budget = PeerConnBudget::DirectClientSameProtocol {
                    target: target_conns,
                };
                if let Some((peer_id, conn_id)) = pm_for_manual
                    .add_client_tunnel_with_budget(
                        c_manual2,
                        PeerConnectionOrigin::Manual,
                        None,
                        Some(post_budget.clone()),
                        None,
                    )
                    .await
                    .unwrap()
                {
                    pm_for_manual.get_peer_map().try_drop_excess_conn(
                        peer_id,
                        &conn_id,
                        &post_budget,
                    );
                }
            };
            let direct_race = async {
                let _ = data
                    .admit(
                        c_direct2,
                        server_peer_id,
                        &direct_slots,
                        target_conns,
                        1,
                        false,
                    )
                    .await
                    .unwrap();
            };
            let ((), (), _res_s_m2, _res_s_d2) = tokio::join!(
                manual_race,
                direct_race,
                server_pm.add_tunnel_as_server(s_manual2),
                server_pm.add_tunnel_as_server(s_direct2),
            );
            stop_observer.store(true, Ordering::SeqCst);
            observer.await.unwrap();

            let max_live = max_observed_live.load(Ordering::SeqCst);
            assert!(
                max_live <= 1,
                "round {round}: max_observed_live must never exceed target=1 (got {max_live})"
            );
            assert_eq!(
                peer_manager.direct_conn_count(server_peer_id),
                1,
                "round {round}: concurrent Manual + Direct race with target=1 must settle at exactly 1 live connection"
            );
            assert_eq!(peer_map.inflight_conn_reservations(server_peer_id), 0);
        }
    }

    #[tokio::test]
    async fn competing_dial_cancellation_after_target_reached_refunds_unadmitted_slots() {
        let initial_slots = 2;
        let remaining_slots = SlotBudget::new(initial_slots);
        let target_reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let slow_claimed = Arc::new(tokio::sync::Notify::new());
        let allow_winner = Arc::new(tokio::sync::Notify::new());

        let mut tasks: JoinSet<anyhow::Result<()>> = JoinSet::new();

        // Task 1: slow competing dial that has claimed an uncommitted RAII slot guard
        // and is stuck waiting on a slow/unresponsive handshake.
        {
            let slots = remaining_slots.clone();
            let claimed = slow_claimed.clone();
            tasks.spawn(async move {
                let _uncommitted_guard =
                    SlotReservationGuard::try_claim(slots).expect("slow dial claims slot");
                claimed.notify_one();
                std::future::pending::<()>().await;
                Ok(())
            });
        }

        // Task 2: another stalled competing dial (e.g. unreachable candidate).
        tasks.spawn(async move {
            std::future::pending::<()>().await;
            Ok(())
        });

        // Task 3: winning dial that completes post-auth admission and commits 1 slot.
        {
            let slots = remaining_slots.clone();
            let reached = target_reached.clone();
            let go = allow_winner.clone();
            tasks.spawn(async move {
                go.notified().await;
                let mut guard =
                    SlotReservationGuard::try_claim(slots).expect("winner claims slot");
                guard.commit();
                reached.store(true, Ordering::SeqCst);
                Ok(())
            });
        }

        // Wait until the slow dial definitely holds its uncommitted RAII guard.
        slow_claimed.notified().await;
        assert_eq!(remaining_slots.remaining(), 1);
        allow_winner.notify_one();

        let (reached, err) = tokio::time::timeout(
            Duration::from_secs(1),
            race_direct_connect_tasks(&mut tasks, || target_reached.load(Ordering::SeqCst)),
        )
        .await
        .expect("race must cancel competing slow dials promptly once target is reached");

        assert!(reached);
        assert!(err.is_none());
        assert!(tasks.is_empty());
        // SlotsHead conservation: initial(2) - committed(1) == 1 (slow dial's guard refunded).
        assert_eq!(remaining_slots.remaining(), 1);
    }

    #[tokio::test]
    async fn competing_dial_race_does_not_cancel_before_target_reached() {
        let admitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks: JoinSet<anyhow::Result<()>> = JoinSet::new();

        // First task fails immediately; must NOT cancel the second task.
        tasks.spawn(async move { anyhow::bail!("first candidate failed") });

        // Second task admits after a brief yield, satisfying target=1.
        let admitted_clone = admitted.clone();
        tasks.spawn(async move {
            tokio::task::yield_now().await;
            admitted_clone.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });

        // Third task stalls forever; must be cancelled once target=1 is reached.
        tasks.spawn(async move {
            std::future::pending::<()>().await;
            Ok(())
        });

        let (reached, err) = tokio::time::timeout(
            Duration::from_secs(1),
            race_direct_connect_tasks(&mut tasks, || admitted.load(Ordering::SeqCst) >= 1),
        )
        .await
        .expect("race should finish after second task admits and cancel third task");

        assert!(reached);
        assert!(err.is_some());
        assert!(tasks.is_empty());
        assert_eq!(admitted.load(Ordering::SeqCst), 1);
    }
}
