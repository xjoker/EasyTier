use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use dashmap::DashMap;
use guarden::defer;
use tokio::{
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

/// Maximum concurrent destination sessions handled by [`WrappedTransportDestinationModule`].
pub(crate) const MAX_WRAPPED_DST_SESSIONS: usize = 2048;

fn try_acquire_wrapped_dst_session(
    semaphore: &Arc<Semaphore>,
) -> Option<OwnedSemaphorePermit> {
    semaphore.clone().try_acquire_owned().ok()
}

fn check_bridge_acl_for_destination(
    bridge: &crate::bridge::InProcessBridge,
    src_network: &str,
    src: SocketAddr,
    dst: SocketAddr,
) -> anyhow::Result<()> {
    let IpAddr::V4(dst_v4) = dst.ip() else {
        return Ok(());
    };
    let Some(dst_network) = bridge.find_target_network(src_network, dst_v4) else {
        return Ok(());
    };
    let src_v4 = match src.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    let meta = crate::bridge::BridgePacketMeta {
        src_ip: src_v4,
        dst_ip: dst_v4,
        ttl: 64,
        proto: crate::bridge::IP_PROTO_TCP,
        src_port: src.port(),
        dst_port: dst.port(),
        tcp_flags: crate::bridge::TCP_FLAG_SYN,
    };
    if !bridge.acl().check(src_network, &dst_network, &meta) {
        anyhow::bail!(
            "wrapped transport destination denied by bridge ACL: {} -> {} ({}:{} -> {}:{})",
            src_network,
            dst_network,
            src_v4,
            src.port(),
            dst_v4,
            dst.port()
        );
    }
    Ok(())
}

use crate::{
    config::runtime::CoreRuntimeConfigStore,
    connectivity::direct::DirectConnectorHost,
    connectivity::hole_punch::tcp::TcpHolePunchHost,
    gateway::relay::{
        HALF_CLOSE_IDLE_TIMEOUT, REQUEST_SHUTDOWN_IDLE_TIMEOUT, RelayPolicy, ResponseWriteFailure,
    },
    listener::RunningListenerRegistry,
    peers::peer_manager::PeerManagerCore,
    process_runtime::ProtectedTcpPortRegistry,
    socket::SocketContext,
};

use super::{
    cidr_table::ProxyCidrTable,
    service::CoreProxyRuntime,
    tcp_proxy_engine::{TcpNatEntrySnapshot, TcpNatEntryState},
    tcp_socket_connector::TcpSocketProxyConnector,
    traits::TcpProxyDestinationConnector,
    wrapped_tcp_proxy::{WrappedTcpDestinationRequest, plan_wrapped_tcp_destination},
    wrapped_transport::{WrappedTransportAcceptedStream, WrappedTransportKind},
};

struct DestinationEntry {
    transport: WrappedTransportKind,
    src: SocketAddr,
    dst: SocketAddr,
    mapped_dst: std::sync::RwLock<SocketAddr>,
    start_time: u64,
    state: AtomicU8,
}

impl DestinationEntry {
    fn new(transport: WrappedTransportKind, src: SocketAddr, dst: SocketAddr) -> Self {
        Self {
            transport,
            src,
            dst,
            mapped_dst: std::sync::RwLock::new(dst),
            start_time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or_default(),
            state: AtomicU8::new(TcpNatEntryState::ConnectingDst as u8),
        }
    }

    fn set_mapped_dst(&self, mapped_dst: SocketAddr) {
        *self
            .mapped_dst
            .write()
            .expect("wrapped destination entry mutex poisoned") = mapped_dst;
    }

    fn set_state(&self, state: TcpNatEntryState) {
        self.state.store(state as u8, Ordering::Release);
    }

    fn snapshot(&self) -> TcpNatEntrySnapshot {
        let state = match self.state.load(Ordering::Acquire) {
            value if value == TcpNatEntryState::Connected as u8 => TcpNatEntryState::Connected,
            _ => TcpNatEntryState::ConnectingDst,
        };
        TcpNatEntrySnapshot {
            src: self.src,
            dst: self.dst,
            mapped_dst: *self
                .mapped_dst
                .read()
                .expect("wrapped destination entry mutex poisoned"),
            start_time: self.start_time,
            state,
        }
    }
}

struct AcceptedDestination {
    transport: WrappedTransportKind,
    stream: WrappedTransportAcceptedStream,
}

#[derive(Clone)]
pub struct WrappedTransportDestinationIngress {
    transport: WrappedTransportKind,
    accepted: tokio::sync::mpsc::Sender<AcceptedDestination>,
}

impl WrappedTransportDestinationIngress {
    pub async fn submit(&self, stream: WrappedTransportAcceptedStream) -> anyhow::Result<()> {
        self.accepted
            .send(AcceptedDestination {
                transport: self.transport,
                stream,
            })
            .await
            .map_err(|_| anyhow::anyhow!("wrapped destination ingress is stopped"))
    }
}

#[derive(Default)]
pub(crate) struct WrappedTransportDestinationIngresses {
    pub(crate) kcp: Option<WrappedTransportDestinationIngress>,
    pub(crate) quic: Option<WrappedTransportDestinationIngress>,
}

struct DestinationRun {
    cancel: CancellationToken,
    supervisor: tokio::task::JoinHandle<()>,
}

async fn stop_destination_run(run: &Mutex<Option<DestinationRun>>) {
    let mut run = run.lock().await;
    if let Some(current) = run.as_mut() {
        current.cancel.cancel();
        let _ = (&mut current.supervisor).await;
        run.take();
    }
}

pub(crate) struct WrappedTransportDestinationModule<H>
where
    H: DirectConnectorHost + TcpHolePunchHost,
{
    runtime: Arc<CoreProxyRuntime<H>>,
    connector: TcpSocketProxyConnector<H>,
    cidr_table: Arc<ProxyCidrTable>,
    peer_manager: Arc<PeerManagerCore>,
    entries: DashMap<uuid::Uuid, Arc<DestinationEntry>>,
    session_semaphore: Arc<Semaphore>,
    run: Mutex<Option<DestinationRun>>,
    active: AtomicBool,
    enabled: AtomicU8,
}

#[async_trait::async_trait]
pub(crate) trait WrappedTransportDestinationLifecycle: Send + Sync {
    async fn start(
        self: Arc<Self>,
        kcp: bool,
        quic: bool,
    ) -> anyhow::Result<WrappedTransportDestinationIngresses>;
    async fn stop(&self);
    fn entry_snapshots(&self, transport: WrappedTransportKind) -> Vec<TcpNatEntrySnapshot>;
    fn is_started(&self, transport: WrappedTransportKind) -> bool;
}

impl<H> WrappedTransportDestinationModule<H>
where
    H: DirectConnectorHost + TcpHolePunchHost,
{
    const INGRESS_CAPACITY: usize = 128;

    pub(crate) fn new(
        peer_manager: Arc<PeerManagerCore>,
        host: Arc<H>,
        protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
        running_listeners: Arc<RunningListenerRegistry>,
        runtime_config: CoreRuntimeConfigStore,
        cidr_table: Arc<ProxyCidrTable>,
        socket_context: SocketContext,
    ) -> Arc<Self> {
        Arc::new(Self {
            runtime: CoreProxyRuntime::new(
                peer_manager.clone(),
                host.clone(),
                protected_tcp_ports,
                running_listeners,
                runtime_config,
                "TCP",
            ),
            connector: TcpSocketProxyConnector::new(host).with_socket_context(socket_context),
            cidr_table,
            peer_manager,
            entries: DashMap::new(),
            session_semaphore: Arc::new(Semaphore::new(MAX_WRAPPED_DST_SESSIONS)),
            run: Mutex::new(None),
            active: AtomicBool::new(false),
            enabled: AtomicU8::new(0),
        })
    }

    pub(crate) async fn start(
        self: &Arc<Self>,
        kcp: bool,
        quic: bool,
    ) -> anyhow::Result<WrappedTransportDestinationIngresses> {
        let mut run = self.run.lock().await;
        if run.is_some() {
            anyhow::bail!("wrapped transport destination is already started");
        }

        let (accepted, mut receiver) =
            tokio::sync::mpsc::channel::<AcceptedDestination>(Self::INGRESS_CAPACITY);
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let owner = Arc::downgrade(self);
        let supervisor = tokio::spawn(async move {
            let mut sessions = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    accepted = receiver.recv() => {
                        let Some(accepted) = accepted else { break };
                        let Some(owner) = owner.upgrade() else { break };
                        let Some(permit) = try_acquire_wrapped_dst_session(&owner.session_semaphore) else {
                            tracing::warn!(
                                max_sessions = MAX_WRAPPED_DST_SESSIONS,
                                src = ?accepted.stream.src,
                                dst = ?accepted.stream.dst,
                                "wrapped destination session limit reached; dropping connection"
                            );
                            continue;
                        };
                        sessions.spawn(async move {
                            let _permit = permit;
                            if let Err(error) = owner.handle_destination(accepted).await {
                                tracing::debug!(?error, "wrapped destination session failed");
                            }
                        });
                    }
                    _ = sessions.join_next(), if !sessions.is_empty() => {}
                }
            }
            sessions.shutdown().await;
        });
        self.active.store(true, Ordering::Release);
        self.enabled
            .store((kcp as u8) | ((quic as u8) << 1), Ordering::Release);
        *run = Some(DestinationRun { cancel, supervisor });

        let ingress = |transport| WrappedTransportDestinationIngress {
            transport,
            accepted: accepted.clone(),
        };
        Ok(WrappedTransportDestinationIngresses {
            kcp: kcp.then(|| ingress(WrappedTransportKind::Kcp)),
            quic: quic.then(|| ingress(WrappedTransportKind::Quic)),
        })
    }

    pub(crate) async fn stop(&self) {
        self.active.store(false, Ordering::Release);
        self.enabled.store(0, Ordering::Release);
        stop_destination_run(&self.run).await;
        self.entries.clear();
    }

    pub(crate) fn entry_snapshots(
        &self,
        transport: WrappedTransportKind,
    ) -> Vec<TcpNatEntrySnapshot> {
        self.entries
            .iter()
            .filter(|entry| entry.value().transport == transport)
            .map(|entry| entry.value().snapshot())
            .collect()
    }

    pub(crate) fn is_started(&self, transport: WrappedTransportKind) -> bool {
        let mask = match transport {
            WrappedTransportKind::Kcp => 1,
            WrappedTransportKind::Quic => 2,
        };
        self.active.load(Ordering::Acquire) && self.enabled.load(Ordering::Acquire) & mask != 0
    }

    async fn handle_destination(&self, accepted: AcceptedDestination) -> anyhow::Result<()> {
        if !self.active.load(Ordering::Acquire) {
            anyhow::bail!("wrapped transport destination is not active");
        }

        let entry_id = uuid::Uuid::new_v4();
        let entry = Arc::new(DestinationEntry::new(
            accepted.transport,
            accepted.stream.src,
            accepted.stream.dst,
        ));
        self.entries.insert(entry_id, entry.clone());
        defer! {
            self.remove_entry(entry_id);
        }

        let route = self.peer_manager.get_route();
        let plan = plan_wrapped_tcp_destination(
            WrappedTcpDestinationRequest {
                src: accepted.stream.src,
                dst: accepted.stream.dst,
                initial_packet_size: accepted.stream.initial_acl_packet_size,
            },
            self.cidr_table.as_ref(),
            self.runtime.as_ref(),
            route.as_ref(),
            self.peer_manager.acl_filter(),
        )
        .await?;
        entry.set_mapped_dst(plan.socket_dst);

        if let Some(bridge) = crate::bridge::global_bridge() {
            check_bridge_acl_for_destination(
                bridge.as_ref(),
                self.peer_manager.network_name(),
                accepted.stream.src,
                plan.socket_dst,
            )?;
        }

        tracing::debug!(dst = ?plan.socket_dst, "wrapped transport connect to destination");
        let destination = self
            .connector
            .connect("0.0.0.0:0".parse().unwrap(), plan.socket_dst)
            .await?;
        entry.set_state(TcpNatEntryState::Connected);

        let source = accepted.stream.stream;
        let policy = match accepted.transport {
            // A KCP source resets an abandoned response only after the peer has
            // acknowledged its whole request; deliver it before closing. A
            // destination that answered and then stays silent is released by
            // the response idle limit.
            // During rolling upgrades we accept that a v2.7.1 destination
            // may discard acknowledged request bytes still queued for TCP
            // on RST. Both versions negotiate v1, so the source cannot tell
            // whether the destination drains those bytes after FIN.
            WrappedTransportKind::Kcp => RelayPolicy {
                half_close_idle: Some(HALF_CLOSE_IDLE_TIMEOUT),
                request_shutdown_idle: Some(REQUEST_SHUTDOWN_IDLE_TIMEOUT),
                response_write_failure: ResponseWriteFailure::FinishRequestIf(|_| true),
            },
            WrappedTransportKind::Quic => RelayPolicy {
                half_close_idle: Some(HALF_CLOSE_IDLE_TIMEOUT),
                ..Default::default()
            },
        };
        plan.acl_handler
            .copy_bidirection_with_acl(source, destination, policy)
            .await
    }

    fn remove_entry(&self, id: uuid::Uuid) {
        self.entries.remove(&id);
        if self.entries.capacity() - self.entries.len() > 16 {
            self.entries.shrink_to_fit();
        }
    }
}

#[async_trait::async_trait]
impl<H> WrappedTransportDestinationLifecycle for WrappedTransportDestinationModule<H>
where
    H: DirectConnectorHost + TcpHolePunchHost,
{
    async fn start(
        self: Arc<Self>,
        kcp: bool,
        quic: bool,
    ) -> anyhow::Result<WrappedTransportDestinationIngresses> {
        WrappedTransportDestinationModule::start(&self, kcp, quic).await
    }

    async fn stop(&self) {
        WrappedTransportDestinationModule::stop(self).await;
    }

    fn entry_snapshots(&self, transport: WrappedTransportKind) -> Vec<TcpNatEntrySnapshot> {
        WrappedTransportDestinationModule::entry_snapshots(self, transport)
    }

    fn is_started(&self, transport: WrappedTransportKind) -> bool {
        WrappedTransportDestinationModule::is_started(self, transport)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Notify;

    #[tokio::test]
    async fn cancelled_stop_retains_supervisor_for_retry() {
        let cancel = CancellationToken::new();
        let stop_entered = Arc::new(Notify::new());
        let release_stop = Arc::new(Notify::new());
        let supervisor = tokio::spawn({
            let cancel = cancel.clone();
            let stop_entered = stop_entered.clone();
            let release_stop = release_stop.clone();
            async move {
                cancel.cancelled().await;
                stop_entered.notify_one();
                release_stop.notified().await;
            }
        });
        let run = Arc::new(Mutex::new(Some(DestinationRun { cancel, supervisor })));

        let first_stop = tokio::spawn({
            let run = run.clone();
            async move { stop_destination_run(run.as_ref()).await }
        });
        stop_entered.notified().await;
        first_stop.abort();
        assert!(first_stop.await.unwrap_err().is_cancelled());
        assert!(run.lock().await.is_some());

        release_stop.notify_one();
        stop_destination_run(run.as_ref()).await;
        assert!(run.lock().await.is_none());
    }

    #[test]
    fn wrapped_destination_session_semaphore_caps_concurrent_sessions() {
        assert_eq!(MAX_WRAPPED_DST_SESSIONS, 2048);

        let sem = Arc::new(Semaphore::new(2));
        let p1 = try_acquire_wrapped_dst_session(&sem).expect("first permit should succeed");
        let p2 = try_acquire_wrapped_dst_session(&sem).expect("second permit should succeed");
        assert!(
            try_acquire_wrapped_dst_session(&sem).is_none(),
            "third permit must be rejected when session cap is reached"
        );

        drop(p1);
        let p3 =
            try_acquire_wrapped_dst_session(&sem).expect("permit should succeed after release");
        drop(p2);
        drop(p3);
        assert_eq!(sem.available_permits(), 2);
    }

    #[test]
    fn wrapped_destination_enforces_bridge_acl_for_bridged_targets() {
        use crate::bridge::{
            BridgeAcl, BridgeAclRuleConfig, BridgeAction, BridgeEndpoint, BridgeProto,
            InProcessBridge, PortRange,
        };
        use cidr::Ipv4Cidr;

        let acl = BridgeAcl::new(vec![BridgeAclRuleConfig {
            src_network: Some("cn".to_owned()),
            dst_network: Some("overseas".to_owned()),
            src_cidr: Some("10.0.5.0/24".parse().unwrap()),
            dst_cidr: Some("10.0.4.0/24".parse().unwrap()),
            proto: BridgeProto::Tcp,
            dst_ports: vec![PortRange::single(443)],
            action: BridgeAction::Allow,
            stateful: true,
        }]);
        let bridge = InProcessBridge::with_acl(acl);
        let (cn_tx, _cn_rx) = tokio::sync::mpsc::channel(8);
        let (overseas_tx, _overseas_rx) = tokio::sync::mpsc::channel(8);
        bridge.register_endpoint(BridgeEndpoint {
            network_name: "cn".to_owned(),
            instance_id: uuid::Uuid::new_v4(),
            local_cidr: Some("10.0.5.0/24".parse::<Ipv4Cidr>().unwrap()),
            exposed_proxy_cidrs: vec!["10.0.4.0/24".parse::<Ipv4Cidr>().unwrap()],
            inject_tx: cn_tx,
            kcp_enabled: true,
            quic_enabled: true,
        });
        bridge.register_endpoint(BridgeEndpoint {
            network_name: "overseas".to_owned(),
            instance_id: uuid::Uuid::new_v4(),
            local_cidr: Some("10.0.4.0/24".parse::<Ipv4Cidr>().unwrap()),
            exposed_proxy_cidrs: vec!["10.0.5.0/24".parse::<Ipv4Cidr>().unwrap()],
            inject_tx: overseas_tx,
            kcp_enabled: true,
            quic_enabled: true,
        });

        // overseas -> cn MUST be blocked by BridgeAcl (blocks KcpSrc/QuicSrc ACL bypass).
        assert!(
            check_bridge_acl_for_destination(
                &bridge,
                "overseas",
                "10.0.4.20:50000".parse().unwrap(),
                "10.0.5.10:443".parse().unwrap(),
            )
            .is_err()
        );

        // cn -> overseas port 443 is allowed.
        assert!(
            check_bridge_acl_for_destination(
                &bridge,
                "cn",
                "10.0.5.10:50000".parse().unwrap(),
                "10.0.4.20:443".parse().unwrap(),
            )
            .is_ok()
        );

        // cn -> overseas port 22 is denied.
        assert!(
            check_bridge_acl_for_destination(
                &bridge,
                "cn",
                "10.0.5.10:50000".parse().unwrap(),
                "10.0.4.20:22".parse().unwrap(),
            )
            .is_err()
        );

        // Non-bridged destination is unaffected.
        assert!(
            check_bridge_acl_for_destination(
                &bridge,
                "overseas",
                "10.0.4.20:50000".parse().unwrap(),
                "192.168.1.10:443".parse().unwrap(),
            )
            .is_ok()
        );
    }
}
