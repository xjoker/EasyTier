use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use cidr::Ipv4Inet;
use tokio::sync::Mutex;

use crate::{
    config::IpPrefix,
    config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfigStore},
    connectivity::{
        direct::DirectConnectorHost, hole_punch::tcp::TcpHolePunchHost, protocol::protocol_uses_udp,
    },
    foundation::stats::{LabelSet, LabelType, MetricName, StatsManager},
    listener::RunningListenerRegistry,
    peers::peer_manager::PeerManagerCore,
    process_runtime::ProtectedTcpPortRegistry,
    socket::{IpVersion, SocketContext, udp::UdpBindOptions},
};

use super::{
    cidr_table::ProxyCidrTable,
    icmp_proxy_service::IcmpProxyService,
    tcp_proxy_engine::TcpNatEntrySnapshot,
    tcp_proxy_service::TcpProxyService,
    tcp_socket_connector::TcpSocketProxyConnector,
    traits::{
        IcmpProxyHost, IcmpProxyRuntime, IcmpProxySocket, ProxyRuntimeError, ProxyRuntimeInfo,
        ProxyRuntimeSnapshot, TcpProxyConnectContext, TcpProxyRuntime, UdpProxyPolicy,
        WrappedTcpDestinationRuntime,
    },
    udp_proxy_service::UdpProxyService,
    udp_socket_runtime::UdpSocketProxyRuntime,
};

const UDP_PROXY_SOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const PROXY_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(10);

fn udp_proxy_bind_options(context: SocketContext) -> UdpBindOptions {
    UdpBindOptions::proxy_nat().with_context(context.with_ip_version(IpVersion::V4))
}

fn ipv4_inet(prefix: &IpPrefix) -> Option<Ipv4Inet> {
    let IpAddr::V4(address) = prefix.address else {
        return None;
    };
    Ipv4Inet::new(address, prefix.prefix_len).ok()
}

fn smoltcp_proxy_inet() -> Ipv4Inet {
    Ipv4Inet::new(Ipv4Addr::new(192, 88, 99, 254), 24)
        .expect("smoltcp proxy address must be a valid IPv4 interface")
}

/// Resolves whether user-space smoltcp should be used for proxy TCP termination.
///
/// Honors `config.services.proxy.force_smoltcp`, which is computed from
/// `host.smoltcp_available && (flags.use_smoltcp || flags.no_tun || host.requires_smoltcp)`.
/// Explicit `use_smoltcp = false` is always preserved even when KCP or QUIC
/// proxy is enabled; API-level auto-enabling for unset `use_smoltcp` happens
/// in `config::api_input`.
pub(crate) fn effective_smoltcp_enabled(config: &CoreInstanceRuntimeConfig) -> bool {
    config.services.proxy.force_smoltcp
}

fn runtime_snapshot(
    config: &CoreInstanceRuntimeConfig,
    smoltcp_enabled: bool,
) -> ProxyRuntimeSnapshot {
    let virtual_inet = config
        .peer
        .runtime
        .core
        .routes
        .ipv4
        .as_ref()
        .and_then(ipv4_inet);
    ProxyRuntimeSnapshot {
        local_inet: smoltcp_enabled.then(smoltcp_proxy_inet).or(virtual_inet),
        virtual_ipv4: virtual_inet.map(|inet| inet.address()),
        no_tun: config.services.proxy.no_tun,
        enable_exit_node: config.services.proxy.enable_exit_node,
        smoltcp_enabled,
        latency_first: config.peer.flags.latency_first && !config.peer.flags.p2p_only,
    }
}

pub(crate) struct CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    peer_manager: Arc<PeerManagerCore>,
    host: Arc<H>,
    protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
    running_listeners: Arc<RunningListenerRegistry>,
    config: CoreRuntimeConfigStore,
    stats: Arc<StatsManager>,
    protocol_label: &'static str,
    smoltcp_enabled: AtomicBool,
}

impl<H> CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        peer_manager: Arc<PeerManagerCore>,
        host: Arc<H>,
        protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
        running_listeners: Arc<RunningListenerRegistry>,
        config: CoreRuntimeConfigStore,
        protocol_label: &'static str,
    ) -> Arc<Self> {
        Arc::new(Self {
            stats: peer_manager.stats_manager(),
            peer_manager,
            host,
            protected_tcp_ports,
            running_listeners,
            config,
            protocol_label,
            smoltcp_enabled: AtomicBool::new(false),
        })
    }

    pub(crate) fn latch_smoltcp(&self) {
        let snapshot = self.config.snapshot();
        self.smoltcp_enabled.store(
            effective_smoltcp_enabled(snapshot.as_ref()),
            Ordering::Release,
        );
    }

    fn should_deny_proxy(&self, destination: SocketAddr, is_udp: bool) -> bool {
        let destination_is_local = self.host.is_local_ip(&destination.ip())
            || self.peer_manager.is_local_virtual_ip(&destination.ip());
        if !destination_is_local {
            return false;
        }

        self.running_listeners
            .running_listeners()
            .iter()
            .any(|listener| {
                listener.port() == Some(destination.port())
                    && protocol_uses_udp(listener.scheme()) == is_udp
            })
            || (!is_udp && self.protected_tcp_ports.contains(destination.port()))
    }
}

impl<H> ProxyRuntimeInfo for CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
        runtime_snapshot(
            self.config.snapshot().as_ref(),
            self.smoltcp_enabled.load(Ordering::Acquire),
        )
    }

    fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        self.peer_manager.is_local_virtual_ip(ip)
    }
}

impl<H> TcpProxyRuntime for CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    fn should_deny_tcp_proxy(&self, destination: SocketAddr) -> bool {
        self.should_deny_proxy(destination, false)
    }

    fn record_tcp_proxy_connect(&self, context: TcpProxyConnectContext, socket_dst: SocketAddr) {
        self.stats
            .get_counter(
                MetricName::TcpProxyConnect,
                LabelSet::new()
                    .with_label_type(LabelType::Protocol(self.protocol_label.to_owned()))
                    .with_label_type(LabelType::DstIp(socket_dst.ip().to_string()))
                    .with_label_type(LabelType::MappedDstIp(context.mapped_dst.ip().to_string())),
            )
            .inc();
    }
}

impl<H> WrappedTcpDestinationRuntime for CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        ProxyRuntimeInfo::is_ip_local_virtual_ip(self, ip)
    }

    fn no_tun(&self) -> bool {
        self.proxy_runtime_snapshot().no_tun
    }

    fn should_deny_tcp_proxy(&self, dst: SocketAddr) -> bool {
        TcpProxyRuntime::should_deny_tcp_proxy(self, dst)
    }
}

#[async_trait::async_trait]
impl<H> UdpProxyPolicy for CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    fn should_deny_udp_proxy(&self, destination: SocketAddr) -> bool {
        self.should_deny_proxy(destination, true)
    }

    fn udp_response_ipv4_mtu(&self) -> usize {
        self.config.snapshot().services.proxy.udp_response_ipv4_mtu
    }
}

struct CoreIcmpProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    policy: Arc<CoreProxyRuntime<H>>,
    host: Arc<dyn IcmpProxyHost>,
    socket: std::sync::Mutex<Option<Arc<dyn IcmpProxySocket>>>,
    context: SocketContext,
}

impl<H> ProxyRuntimeInfo for CoreIcmpProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
        self.policy.proxy_runtime_snapshot()
    }

    fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        ProxyRuntimeInfo::is_ip_local_virtual_ip(self.policy.as_ref(), ip)
    }
}

#[async_trait::async_trait]
impl<H> IcmpProxyRuntime for CoreIcmpProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    type Socket = dyn IcmpProxySocket;

    async fn start_icmp(&self) -> Result<Arc<Self::Socket>, ProxyRuntimeError> {
        let socket = self.host.open_icmp_v4(self.context.clone()).await?;
        self.socket.lock().unwrap().replace(socket.clone());
        Ok(socket)
    }

    fn stop_icmp(&self) {
        if let Some(socket) = self.socket.lock().unwrap().take() {
            socket.close();
        }
    }
}

type CoreTcpProxy<H> = TcpProxyService<CoreProxyRuntime<H>, H, TcpSocketProxyConnector<H>>;
type CoreUdpProxyRuntime<H> = UdpSocketProxyRuntime<H, CoreProxyRuntime<H>>;
type CoreUdpProxy<H> = UdpProxyService<CoreUdpProxyRuntime<H>>;
type CoreIcmpProxy<H> = IcmpProxyService<CoreIcmpProxyRuntime<H>>;

/// Deep portable proxy Module owned by one `CoreInstance`.
///
/// The Host supplies socket creation and an optional raw-ICMP capability. Core
/// owns policy, CIDR authority, packet pipelines, NAT entries, and lifecycle.
pub(crate) struct CoreProxyModule<H>
where
    H: DirectConnectorHost + TcpHolePunchHost,
{
    operation: Mutex<()>,
    runtime: Arc<CoreProxyRuntime<H>>,
    tcp: Arc<CoreTcpProxy<H>>,
    icmp: Option<Arc<CoreIcmpProxy<H>>>,
    udp_runtime: Arc<CoreUdpProxyRuntime<H>>,
    udp: Arc<CoreUdpProxy<H>>,
    tcp_started: AtomicBool,
    icmp_started: AtomicBool,
    udp_started: AtomicBool,
}

impl<H> CoreProxyModule<H>
where
    H: DirectConnectorHost + TcpHolePunchHost,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        peer_manager: Arc<PeerManagerCore>,
        host: Arc<H>,
        protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
        running_listeners: Arc<RunningListenerRegistry>,
        config: CoreRuntimeConfigStore,
        cidr_table: Arc<ProxyCidrTable>,
        tcp_socket_context: SocketContext,
        udp_socket_context: SocketContext,
        icmp_socket_context: SocketContext,
        icmp_host: Option<Arc<dyn IcmpProxyHost>>,
    ) -> Arc<Self> {
        let runtime = CoreProxyRuntime::new(
            peer_manager.clone(),
            host.clone(),
            protected_tcp_ports,
            running_listeners,
            config.clone(),
            "TCP",
        );
        let tcp_connector = Arc::new(
            TcpSocketProxyConnector::new(host.clone())
                .with_socket_context(tcp_socket_context.clone()),
        );
        let tcp = TcpProxyService::new_with_socket_context(
            peer_manager.clone(),
            runtime.clone(),
            host.clone(),
            tcp_connector,
            cidr_table.clone(),
            tcp_socket_context,
        );
        let icmp = icmp_host.map(|host| {
            IcmpProxyService::new(
                peer_manager.clone(),
                Arc::new(CoreIcmpProxyRuntime {
                    policy: runtime.clone(),
                    host,
                    socket: std::sync::Mutex::new(None),
                    context: icmp_socket_context.with_ip_version(IpVersion::V4),
                }),
                cidr_table.clone(),
                PROXY_FRAGMENT_TIMEOUT,
            )
        });
        let udp_runtime = Arc::new(UdpSocketProxyRuntime::new(
            host,
            runtime.clone(),
            udp_proxy_bind_options(udp_socket_context),
            UDP_PROXY_SOCKET_IDLE_TIMEOUT,
        ));
        let udp = UdpProxyService::new(
            peer_manager,
            udp_runtime.clone(),
            cidr_table.clone(),
            PROXY_FRAGMENT_TIMEOUT,
        );

        Arc::new(Self {
            operation: Mutex::new(()),
            runtime,
            tcp,
            icmp,
            udp_runtime,
            udp,
            tcp_started: AtomicBool::new(false),
            icmp_started: AtomicBool::new(false),
            udp_started: AtomicBool::new(false),
        })
    }

    pub(crate) fn tcp_entry_snapshots(&self) -> Vec<TcpNatEntrySnapshot> {
        self.tcp.engine().list_entries()
    }

    fn stop_started(&self) {
        if self.udp_started.swap(false, Ordering::AcqRel) {
            self.udp.stop();
            self.udp_runtime.close_all();
        }
        if self.icmp_started.swap(false, Ordering::AcqRel)
            && let Some(icmp) = &self.icmp
        {
            icmp.stop();
        }
        if self.tcp_started.swap(false, Ordering::AcqRel) {
            self.tcp.stop();
        }
    }

    pub(crate) async fn start(&self) -> Result<(), ProxyRuntimeError> {
        let _operation = self.operation.lock().await;
        if self.tcp_started.load(Ordering::Acquire) {
            return Ok(());
        }

        // Runtime updates can be cancelled while a host operation is pending.
        // Roll back the startup flags and resources so a later update can retry.
        let rollback = guarden::guard! { self.stop_started(); };
        self.runtime.latch_smoltcp();
        self.tcp_started.store(true, Ordering::Release);
        self.tcp.start(true).await?;

        if let Some(icmp) = &self.icmp {
            self.icmp_started.store(true, Ordering::Release);
            if let Err(error) = icmp.start().await {
                self.icmp_started.store(false, Ordering::Release);
                if self
                    .runtime
                    .config
                    .snapshot()
                    .services
                    .proxy
                    .icmp_failure_is_fatal
                {
                    return Err(error);
                }
                tracing::warn!(?error, "optional ICMP proxy runtime failed to start");
            }
        }

        self.udp_started.store(true, Ordering::Release);
        self.udp.start().await;
        rollback.defuse();
        Ok(())
    }

    pub(crate) async fn stop(&self) {
        let _operation = self.operation.lock().await;
        self.stop_started();
        // Rollback only requests cancellation; normal shutdown must also wait
        // for TCP tasks to release their listeners and streams.
        self.tcp.stop_and_wait().await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::{
        config::gateway::ProxyRuntimeConfig,
        config::peers::{PeerRuntimeConfig, PeerRuntimeSnapshot},
        config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfig},
        config::{CoreConfig, IpPrefix, PeerPolicyConfig, ProxyNetworkConfig, RouteConfig},
    };

    use super::*;

    fn test_config() -> CoreInstanceRuntimeConfig {
        let mut peer = PeerRuntimeSnapshot::new(
            PeerRuntimeConfig {
                core: CoreConfig {
                    routes: RouteConfig {
                        ipv4: Some(IpPrefix {
                            address: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                            prefix_len: 24,
                        }),
                        proxy_networks: vec![ProxyNetworkConfig {
                            real: IpPrefix {
                                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
                                prefix_len: 24,
                            },
                            mapped: Some(IpPrefix {
                                address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                                prefix_len: 24,
                            }),
                        }],
                        ..Default::default()
                    },
                    peer_policy: PeerPolicyConfig {
                        latency_first: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                network_identity: Default::default(),
                stun_info: Default::default(),
                feature_flags: Default::default(),
                secure_mode: None,
                host_routing: Default::default(),
            },
            Default::default(),
        );
        peer.flags.latency_first = true;
        CoreInstanceRuntimeConfig {
            services: CoreRuntimeConfig {
                proxy: ProxyRuntimeConfig {
                    enable_exit_node: true,
                    no_tun: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            peer: Arc::new(peer),
        }
    }

    #[test]
    fn runtime_snapshot_uses_submitted_policy_and_latched_smoltcp() {
        let config = test_config();

        let kernel = runtime_snapshot(&config, false);
        assert_eq!(kernel.local_inet.unwrap().to_string(), "10.1.2.3/24");
        assert_eq!(kernel.virtual_ipv4, Some(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(kernel.enable_exit_node);
        assert!(kernel.no_tun);
        assert!(kernel.latency_first);

        let smoltcp = runtime_snapshot(&config, true);
        assert_eq!(smoltcp.local_inet, Some(smoltcp_proxy_inet()));
        assert_eq!(smoltcp.virtual_ipv4, kernel.virtual_ipv4);
    }

    #[test]
    fn listener_protocol_classification_matches_native_proxy_guard() {
        for scheme in ["udp", "wg", "quic"] {
            assert!(protocol_uses_udp(scheme));
        }
        for scheme in ["tcp", "ws", "wss", "faketcp"] {
            assert!(!protocol_uses_udp(scheme));
        }
    }

    #[test]
    fn udp_proxy_bind_options_preserve_the_datagram_context() {
        let context = SocketContext::default()
            .with_socket_mark(Some(73))
            .with_netns(Some(crate::socket::NetNamespace::new("udp-proxy")));

        let options = udp_proxy_bind_options(context);

        assert_eq!(options.context.ip_version, IpVersion::V4);
        assert_eq!(options.context.socket_mark, Some(73));
        assert_eq!(
            options.context.netns.as_ref().map(|netns| netns.token()),
            Some("udp-proxy")
        );
        assert_eq!(
            options.purpose,
            crate::socket::udp::UdpSocketPurpose::ProxyNat
        );
    }

    #[test]
    fn effective_smoltcp_respects_force_smoltcp_and_explicit_disable() {
        let base = test_config();
        assert!(!effective_smoltcp_enabled(&base));

        // Explicit use_smoltcp = false (or host.smoltcp_available = false)
        // yields force_smoltcp = false and must NOT be overridden by KCP/QUIC.
        let mut kcp_disabled = test_config();
        Arc::make_mut(&mut kcp_disabled.peer).flags.enable_kcp_proxy = true;
        Arc::make_mut(&mut kcp_disabled.peer).flags.use_smoltcp = false;
        kcp_disabled.services.proxy.force_smoltcp = false;
        assert!(!effective_smoltcp_enabled(&kcp_disabled));

        let mut quic_disabled = test_config();
        Arc::make_mut(&mut quic_disabled.peer)
            .flags
            .enable_quic_proxy = true;
        Arc::make_mut(&mut quic_disabled.peer).flags.use_smoltcp = false;
        quic_disabled.services.proxy.force_smoltcp = false;
        assert!(!effective_smoltcp_enabled(&quic_disabled));

        let mut forced = test_config();
        forced.services.proxy.force_smoltcp = true;
        assert!(effective_smoltcp_enabled(&forced));
    }
}
