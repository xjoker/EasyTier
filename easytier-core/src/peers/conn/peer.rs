use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash as _, Hasher as _},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwapOption;
use atomic_shim::AtomicU64;
use crossbeam_utils::atomic::AtomicCell;
use dashmap::{DashMap, DashSet};
use parking_lot::{Mutex, RwLock};

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::{
    peer_conn::{PeerConn, PeerConnAbortHandle, PeerConnId},
    peer_flow::FlowBindings,
};
use crate::peers::{
    PacketRecvChan,
    context::{ArcPeerContext, PeerEvent},
    path::{
        PathQualityRegistry,
        cost::TransportKind,
        fsm::PathState,
        link_monitor::{
            LinkMonitor,
            switch::{PathOption, SwitchDecision, SwitchGuard},
        },
    },
    util::shrink_dashmap,
};
use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    packet::{FlowKey, ZCPacket},
    peers::error::Error,
    proto::{core_peer::peer::PeerConnInfo, peer_rpc::PeerIdentityType},
};
use tokio_util::task::AbortOnDropHandle;

type ArcPeerConn = Arc<PeerConn>;
type ConnMap = Arc<DashMap<PeerConnId, ArcPeerConn>>;

/// Maximum RTT spread (in microseconds) across healthy connections for W-ECMP
/// when `pqc-multipath-seq-v1` is not negotiated on the session.
const SAFE_WECMP_RTT_DELTA_US: u64 = 15_000;

/// Aggregate node-wide interactive UDP fast-path budget (256 Kbps, 16 KiB burst).
/// Keeps interactive traffic (ICMP/DNS/short flows) safely below 1 Mbps ISP UDP CAR buckets.
const INTERACTIVE_UDP_BUDGET_BYTES_PER_SEC: u64 = 32_000;
const INTERACTIVE_UDP_BUDGET_BURST_BYTES: u64 = 16 * 1024;
const INTERACTIVE_UDP_MAX_PROBE_LOSS: f64 = 0.02;
const SINGLE_CONN_FLOW_CACHE_SLOTS: usize = 64;

fn new_single_conn_flow_cache() -> Arc<[AtomicU64; SINGLE_CONN_FLOW_CACHE_SLOTS]> {
    Arc::new(std::array::from_fn(|_| AtomicU64::new(0)))
}

fn clear_single_conn_flow_cache(cache: &[AtomicU64; SINGLE_CONN_FLOW_CACHE_SLOTS]) {
    for slot in cache {
        slot.store(0, Ordering::Relaxed);
    }
}

#[inline]
fn flow_key_tag(key: FlowKey) -> u64 {
    const K: u64 = 0x517cc1b727220a95;
    let mut h = (key.protocol as u64).wrapping_mul(K);
    for addr in [key.src, key.dst] {
        h = (h.rotate_left(5) ^ (addr.port() as u64)).wrapping_mul(K);
        match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                h = (h.rotate_left(5) ^ (u32::from(v4) as u64)).wrapping_mul(K);
            }
            std::net::IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                h = (h.rotate_left(5) ^ (bits as u64)).wrapping_mul(K);
                h = (h.rotate_left(5) ^ ((bits >> 64) as u64)).wrapping_mul(K);
            }
        }
    }
    // Non-zero tag so 0 always represents an empty cache slot.
    h | 1
}

fn interactive_udp_budget() -> &'static crate::foundation::token_bucket::TokenBucket {
    static BUCKET: std::sync::OnceLock<Arc<crate::foundation::token_bucket::TokenBucket>> =
        std::sync::OnceLock::new();
    BUCKET.get_or_init(|| {
        crate::foundation::token_bucket::TokenBucket::new(
            INTERACTIVE_UDP_BUDGET_BURST_BYTES,
            INTERACTIVE_UDP_BUDGET_BYTES_PER_SEC,
        )
    })
}

fn is_always_interactive_flow(key: FlowKey) -> bool {
    // ICMP (1), ICMPv6 (58), or DNS over UDP (port 53).
    key.protocol == 1
        || key.protocol == 58
        || (key.protocol == 17 && (key.dst.port() == 53 || key.src.port() == 53))
}

fn udp_conn_is_interactive_eligible(conn: &PeerConn) -> bool {
    if conn.is_closed() || !conn.is_multipath_seq_session() {
        return false;
    }
    let Some(eval) = PathQualityRegistry::global().evaluate_conn(conn.get_conn_id()) else {
        return false;
    };
    eval.transport == TransportKind::Udp
        && eval.snapshot.qos_throttled
        && !eval.state.is_unusable()
        && !eval.snapshot.mtu_blackhole
        && eval.snapshot.consecutive_probe_losses == 0
        && eval.snapshot.fast_5s.loss_rate < INTERACTIVE_UDP_MAX_PROBE_LOSS
}

fn conn_effective_state_and_cost_us(conn: &PeerConn) -> (PathState, u64) {
    if let Some(eval) = PathQualityRegistry::global().evaluate_conn(conn.get_conn_id()) {
        let has_signal = eval.snapshot.effective_rtt_p50_ms() > 0.0
            || eval.snapshot.effective_loss_rate() > 0.0
            || eval.snapshot.qos_throttled
            || eval.state.is_unusable();
        if has_signal {
            let state = if eval.snapshot.qos_throttled && matches!(eval.state, PathState::Healthy) {
                PathState::Degraded
            } else {
                eval.state
            };
            return (state, eval.cost.as_selection_cost_us().max(1_000));
        }
    }
    let latency = conn.get_stats().latency_us;
    (PathState::Healthy, latency.max(1_000))
}

fn is_conn_degraded_or_unusable(conn: &PeerConn) -> bool {
    if let Some(eval) = PathQualityRegistry::global().evaluate_conn(conn.get_conn_id()) {
        return eval.snapshot.qos_throttled || !matches!(eval.state, PathState::Healthy);
    }
    false
}

fn wecmp_rendezvous_score(key: FlowKey, conn_id: PeerConnId, cost_us: u64) -> f64 {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    conn_id.hash(&mut hasher);
    let h = hasher.finish();
    // Uniform u in (0, 1) with 53-bit precision; exponential minimum gives exact
    // probability proportional to weight = 1 / cost_us.
    let u = ((h >> 11) as f64 + 0.5) / ((1u64 << 53) as f64);
    let weight = 1_000_000.0 / (cost_us.max(1_000) as f64);
    -u.ln() / weight
}

fn conn_selection_key(conn: &PeerConn) -> (u8, u64) {
    if let Some(eval) = PathQualityRegistry::global().evaluate_conn(conn.get_conn_id()) {
        let has_signal = eval.snapshot.effective_rtt_p50_ms() > 0.0
            || eval.snapshot.effective_loss_rate() > 0.0
            || eval.snapshot.qos_throttled
            || eval.state.is_unusable();
        if has_signal {
            let tier = match eval.state {
                PathState::Healthy if eval.snapshot.qos_throttled => 1,
                PathState::Healthy => 0,
                PathState::Degraded => 1,
                PathState::Failed | PathState::Locked { .. } => 4,
            };
            return (tier, eval.cost.as_selection_cost_us());
        }
    }

    let latency = conn.get_stats().latency_us;
    (
        if latency > 0 {
            0
        } else if conn.is_hole_punched() {
            // Prefer regular connections until hole punching has a measured RTT.
            3
        } else {
            2
        },
        latency,
    )
}

pub struct Peer {
    pub peer_node_id: PeerId,
    conns: ConnMap,
    context: ArcPeerContext,

    packet_recv_chan: PacketRecvChan,

    close_event_sender: mpsc::Sender<PeerConnId>,
    #[allow(dead_code)]
    close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,

    default_conn: Arc<ArcSwapOption<PeerConn>>,
    default_conn_update_lock: Arc<Mutex<()>>,
    conn_count: Arc<AtomicUsize>,
    single_conn_flow_cache: Arc<[AtomicU64; SINGLE_CONN_FLOW_CACHE_SLOTS]>,
    flow_bindings: Mutex<FlowBindings>,
    data_active: Arc<AtomicBool>,
    peer_identity_type: Arc<AtomicCell<Option<PeerIdentityType>>>,
    connection_binding: Arc<RwLock<Option<Vec<u8>>>>,
    pending_admissions: AtomicUsize,
    announced: AtomicBool,
    evicted: AtomicBool,
    active_conn_handles: Arc<Mutex<Vec<(PeerConnId, PeerConnAbortHandle)>>>,
    #[allow(dead_code)]
    default_conn_update_task: AbortOnDropHandle<()>,
}

impl Peer {
    pub(crate) fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        context: ArcPeerContext,
    ) -> Self {
        let conns: ConnMap = Arc::new(DashMap::with_shard_amount(small_map_shard_amount()));
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let peer_identity_type = Arc::new(AtomicCell::new(None));
        let peer_identity_type_copy = peer_identity_type.clone();
        let connection_binding = Arc::new(RwLock::new(None));
        let connection_binding_copy = connection_binding.clone();
        let default_conn = Arc::new(ArcSwapOption::empty());
        let default_conn_update_lock = Arc::new(Mutex::new(()));
        let conn_count = Arc::new(AtomicUsize::new(0));
        let single_conn_flow_cache = new_single_conn_flow_cache();
        let data_active = Arc::new(AtomicBool::new(false));
        let flow_bindings = Mutex::new(FlowBindings::default());

        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let context_copy = context.clone();
        let default_conn_copy = default_conn.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
        let conn_count_copy = conn_count.clone();
        let single_conn_flow_cache_copy = single_conn_flow_cache.clone();
        let close_event_listener = AbortOnDropHandle::new(tokio::spawn(
            async move {
                loop {
                    select! {
                        ret = close_event_receiver.recv() => {
                            if ret.is_none() {
                                break;
                            }
                            let ret = ret.unwrap();
                            tracing::warn!(
                                ?peer_node_id,
                                ?ret,
                                "notified that peer conn is closed",
                            );

                            let removed_conn = {
                                let _update_guard = default_conn_update_lock_copy.lock();
                                let removed_conn = conns_copy.remove(&ret);
                                if let Some((_, conn)) = removed_conn.as_ref() {
                                    conn_count_copy.fetch_sub(1, Ordering::Release);
                                    clear_single_conn_flow_cache(&single_conn_flow_cache_copy);
                                    let cached_conn = default_conn_copy.load();
                                    if cached_conn
                                        .as_ref()
                                        .is_some_and(|cached| Arc::ptr_eq(cached, conn))
                                    {
                                        default_conn_copy.store(None);
                                    }
                                }
                                removed_conn
                            };

                            if let Some((_, conn)) = removed_conn {
                                PathQualityRegistry::global().remove_conn(&ret);
                                context_copy.issue_event(PeerEvent::PeerConnRemoved(
                                    conn.get_conn_info(),
                                ));
                                shrink_dashmap(&conns_copy, Some(4));
                                if conns_copy.is_empty() {
                                    peer_identity_type_copy.store(None);
                                    *connection_binding_copy.write() = None;
                                }
                            }
                        }

                        _ = shutdown_notifier_copy.notified() => {
                            close_event_receiver.close();
                            tracing::warn!(?peer_node_id, "peer close event listener notified");
                        }
                    }
                }
                tracing::info!("peer {} close event listener exit", peer_node_id);
            }
            .instrument(tracing::info_span!(
                "peer_close_event_listener",
                ?peer_node_id,
            )),
        ));

        let conns_copy = conns.clone();
        let default_conn_copy = default_conn.clone();
        let data_active_copy = data_active.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
        let single_conn_flow_cache_copy = single_conn_flow_cache.clone();
        let default_conn_update_task = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut switch_guard = SwitchGuard::default();
            loop {
                crate::foundation::time::sleep(Duration::from_secs(5)).await;
                let active = data_active_copy.swap(false, Ordering::Relaxed);
                let fast_ping = conns_copy.len() > 1 && active;
                let now = Instant::now();
                for conn in conns_copy.iter() {
                    conn.fast_ping.store(fast_ping, Ordering::Relaxed);
                    let info = conn.get_conn_info();
                    let latency_us = info.stats.as_ref().map(|s| s.latency_us).unwrap_or(0);
                    let loss_rate = f64::from(info.loss_rate).clamp(0.0, 1.0);
                    if (latency_us > 0 || loss_rate > 0.0)
                        && PathQualityRegistry::global()
                            .evaluate_conn(conn.get_conn_id())
                            .is_none_or(|e| e.snapshot.medium_60s.sample_count == 0)
                    {
                        let transport = info
                            .tunnel
                            .as_ref()
                            .map(|t| TransportKind::from_tunnel_type(&t.tunnel_type))
                            .unwrap_or_default();
                        PathQualityRegistry::global().record_conn_observation(
                            conn.get_conn_id(),
                            transport,
                            latency_us as f64 / 1000.0,
                            loss_rate,
                            now,
                        );
                    }
                }
                let guard = default_conn_update_lock_copy.lock();
                let Some(current) = default_conn_copy.load_full() else {
                    continue;
                };
                let Some(best) = conns_copy
                    .iter()
                    .filter(|conn| !conn.is_closed())
                    .min_by_key(|conn| conn_selection_key(conn.value()))
                    .map(|conn| conn.value().clone())
                else {
                    continue;
                };
                let option = |conn: &PeerConn| {
                    let (tier, cost_us) = conn_selection_key(conn);
                    PathOption {
                        key: conn.get_conn_id(),
                        cost: cost_us as f64 / 1000.0,
                        usable: tier < 4 && !conn.is_closed(),
                    }
                };
                let monitor = LinkMonitor::global();
                if let SwitchDecision::Switch { reason, .. } = switch_guard.evaluate(
                    &monitor.switch_config(),
                    Some(option(&current)),
                    option(&best),
                ) {
                    default_conn_copy.store(Some(best.clone()));
                    clear_single_conn_flow_cache(&single_conn_flow_cache_copy);
                    drop(guard);
                    monitor.record_switch(
                        (best.get_my_peer_id(), peer_node_id),
                        now,
                        current.get_conn_id().to_string(),
                        best.get_conn_id().to_string(),
                        reason,
                    );
                }
            }
        }));

        Peer {
            peer_node_id,
            conns,
            packet_recv_chan,
            context,

            close_event_sender,
            close_event_listener,

            shutdown_notifier,
            default_conn,
            default_conn_update_lock,
            conn_count,
            single_conn_flow_cache,
            flow_bindings,
            data_active,
            peer_identity_type,
            connection_binding,
            pending_admissions: AtomicUsize::new(0),
            announced: AtomicBool::new(false),
            evicted: AtomicBool::new(false),
            active_conn_handles: Arc::new(Mutex::new(Vec::new())),
            default_conn_update_task,
        }
    }

    pub async fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        if self.is_evicted() {
            return Err(Error::Other(anyhow::anyhow!(
                "peer {} was evicted before connection admission",
                self.peer_node_id
            )));
        }
        let conn_identity_type = conn.get_peer_identity_type();
        let close_notifier = conn.get_close_notifier();
        let conn_info = conn.get_conn_info();
        let conn_pubkey = conn_info.noise_remote_static_pubkey.clone();
        {
            let mut binding = self.connection_binding.write();
            if self.is_evicted() {
                return Err(Error::Other(anyhow::anyhow!(
                    "peer {} was evicted before session admission",
                    self.peer_node_id
                )));
            }
            if let Some(peer_identity_type) = self.peer_identity_type.load()
                && peer_identity_type != conn_identity_type
                && !(peer_identity_type == PeerIdentityType::SharedNode
                    && conn_identity_type == PeerIdentityType::Admin
                    && conn_info.network_name == self.context.network_name()
                    && !conn_pubkey.is_empty())
            {
                return Err(Error::SecretKeyError(format!(
                    "peer identity type mismatch. peer: {:?}, conn: {:?}",
                    peer_identity_type, conn_identity_type
                )));
            }
            if let Some(existing) = binding.as_ref()
                && *existing != conn_pubkey
            {
                return Err(Error::SecretKeyError(format!(
                    "peer public key mismatch. peer_id: {}, existing_len: {}, new_len: {}",
                    self.peer_node_id,
                    existing.len(),
                    conn_pubkey.len()
                )));
            }
            conn.commit_session(&self.context)?;
            self.peer_identity_type.store(Some(conn_identity_type));
            *binding = Some(conn_pubkey);
        }

        let transport = conn_info
            .tunnel
            .as_ref()
            .map(|t| TransportKind::from_tunnel_type(&t.tunnel_type))
            .unwrap_or_default();
        PathQualityRegistry::global().register_conn_for_link(
            conn.get_conn_id(),
            conn_info.my_peer_id,
            self.peer_node_id,
            transport,
        );
        if let Some(tunnel) = conn_info.tunnel.as_ref() {
            let remote_url = tunnel
                .remote_addr
                .as_ref()
                .and_then(|u| url::Url::parse(&u.url).ok());
            if let Some(ip) = remote_url.as_ref().and_then(|u| match u.host() {
                Some(url::Host::Ipv4(v4)) => Some(std::net::IpAddr::V4(v4)),
                Some(url::Host::Ipv6(v6)) => Some(std::net::IpAddr::V6(v6)),
                _ => None,
            }) {
                PathQualityRegistry::global().record_conn_remote_ip(conn.get_conn_id(), ip);
            }
            let local_url = tunnel
                .local_addr
                .as_ref()
                .and_then(|u| url::Url::parse(&u.url).ok());
            let remote_hint = remote_url
                .as_ref()
                .map(crate::peers::path::cost::parse_listener_relay_cost_hint_ms)
                .unwrap_or(0);
            let local_hint = local_url
                .as_ref()
                .map(crate::peers::path::cost::parse_listener_relay_cost_hint_ms)
                .unwrap_or(0);
            let listener_cost_hint_ms = remote_hint.max(local_hint);
            if listener_cost_hint_ms > 0 {
                PathQualityRegistry::global().record_conn_listener_cost_hint_ms(
                    conn.get_conn_id(),
                    i64::from(listener_cost_hint_ms),
                );
            }
        }

        conn.start_recv_loop(self.packet_recv_chan.clone()).await;
        if self.is_evicted() {
            PathQualityRegistry::global().remove_conn(&conn.get_conn_id());
            return Err(Error::Other(anyhow::anyhow!(
                "peer {} was evicted during connection admission",
                self.peer_node_id
            )));
        }
        conn.start_pingpong();
        let conn_id = conn.get_conn_id();
        if self.conns.insert(conn_id, Arc::new(conn)).is_none() {
            let prev = self.conn_count.fetch_add(1, Ordering::AcqRel);
            if prev == 0 {
                clear_single_conn_flow_cache(&self.single_conn_flow_cache);
            } else if prev == 1 {
                let now = Instant::now();
                let mut flows = self.flow_bindings.lock();
                for binding in flows.buckets.values_mut() {
                    binding.last_active = now;
                }
            }
        }
        if self.is_evicted() {
            let _update_guard = self.default_conn_update_lock.lock();
            if let Some((_, removed_conn)) = self.conns.remove(&conn_id) {
                self.conn_count.fetch_sub(1, Ordering::Release);
                clear_single_conn_flow_cache(&self.single_conn_flow_cache);
                if self
                    .default_conn
                    .load()
                    .as_ref()
                    .is_some_and(|cached| Arc::ptr_eq(cached, &removed_conn))
                {
                    self.default_conn.store(None);
                }
            }
            PathQualityRegistry::global().remove_conn(&conn_id);
            return Err(Error::Other(anyhow::anyhow!(
                "peer {} was evicted after connection insertion",
                self.peer_node_id
            )));
        }

        let close_event_sender = self.close_event_sender.clone();
        tokio::spawn(async move {
            let conn_id = close_notifier.get_conn_id();
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            if let Err(e) = close_event_sender.send(conn_id).await {
                tracing::warn!(?conn_id, "failed to send close event: {}", e);
            }
        });

        self.context
            .issue_event(PeerEvent::PeerConnAdded(conn_info));
        Ok(())
    }

    fn select_conn(&self) -> Option<ArcPeerConn> {
        let _update_guard = self.default_conn_update_lock.lock();
        if let Some(conn) = self.default_conn.load_full()
            && !conn.is_closed()
        {
            return Some(conn);
        }

        // Unmeasured paths are usable for startup/recovery, but cannot outrank a
        // measured path merely because their RTT is still zero.
        let selected = self
            .conns
            .iter()
            .filter(|conn| !conn.is_closed())
            .min_by_key(|conn| conn_selection_key(conn.value()))
            .map(|conn| conn.value().clone());

        if let Some(conn) = selected.as_ref() {
            self.default_conn.store(Some(conn.clone()));
            clear_single_conn_flow_cache(&self.single_conn_flow_cache);
        }
        selected
    }

    fn select_wecmp_conn(&self, key: FlowKey) -> Option<ArcPeerConn> {
        let mut live: Vec<(ArcPeerConn, PathState, u64)> = Vec::new();
        for entry in self.conns.iter() {
            let conn = entry.value();
            if conn.is_closed() {
                continue;
            }
            let (state, cost_us) = conn_effective_state_and_cost_us(conn);
            live.push((conn.clone(), state, cost_us));
        }
        if live.is_empty() {
            return None;
        }
        if live.len() == 1 {
            return Some(live.into_iter().next().unwrap().0);
        }

        // Prefer healthy conns; only fall back to degraded/locked if none are healthy.
        let healthy: Vec<(ArcPeerConn, u64)> = live
            .iter()
            .filter(|(_, state, _)| matches!(state, PathState::Healthy))
            .map(|(conn, _, cost)| (conn.clone(), *cost))
            .collect();

        if healthy.len() == 1 {
            return Some(healthy.into_iter().next().unwrap().0);
        }

        let candidates: Vec<(ArcPeerConn, u64)> = if healthy.len() > 1 {
            let has_multipath_seq = healthy.iter().any(|(c, _)| c.is_multipath_seq_session());
            let (min_cost, max_cost) = healthy
                .iter()
                .fold((u64::MAX, 0u64), |(lo, hi), (_, c)| (lo.min(*c), hi.max(*c)));
            let within_safe_rtt = max_cost.saturating_sub(min_cost) <= SAFE_WECMP_RTT_DELTA_US;

            if has_multipath_seq || within_safe_rtt {
                healthy
            } else {
                // Single best healthy conn when RTT spread is large without multipath_seq.
                return self.select_conn();
            }
        } else {
            // All conns degraded/unusable: pick best available.
            return self.select_conn();
        };

        candidates
            .into_iter()
            .min_by(|(c1, cost1), (c2, cost2)| {
                let s1 = wecmp_rendezvous_score(key, c1.get_conn_id(), *cost1);
                let s2 = wecmp_rendezvous_score(key, c2.get_conn_id(), *cost2);
                s1.total_cmp(&s2)
            })
            .map(|(conn, _)| conn)
    }

    fn select_best_healthy_conn(&self) -> Option<ArcPeerConn> {
        self.conns
            .iter()
            .filter(|entry| !entry.value().is_closed())
            .filter(|entry| !is_conn_degraded_or_unusable(entry.value()))
            .min_by_key(|entry| conn_selection_key(entry.value()))
            .map(|entry| entry.value().clone())
    }

    fn select_interactive_udp_conn(&self) -> Option<ArcPeerConn> {
        // Only split interactive flows onto QoS-cooled UDP when a healthy non-UDP
        // alternative exists for bulk traffic.
        self.select_best_healthy_conn()?;
        self.conns
            .iter()
            .filter(|entry| udp_conn_is_interactive_eligible(entry.value()))
            .min_by_key(|entry| entry.value().get_stats().latency_us)
            .map(|entry| entry.value().clone())
    }

    #[inline]
    fn record_single_conn_flow_if_needed(&self, key: FlowKey, conn_id: PeerConnId, pkt_len: usize) {
        let tag = flow_key_tag(key);
        let slot = (tag as usize) & (SINGLE_CONN_FLOW_CACHE_SLOTS - 1);
        if self.single_conn_flow_cache[slot].load(Ordering::Relaxed) == tag {
            return;
        }
        self.record_single_conn_flow_slow(key, conn_id, pkt_len, slot, tag);
    }

    #[cold]
    fn record_single_conn_flow_slow(
        &self,
        key: FlowKey,
        conn_id: PeerConnId,
        pkt_len: usize,
        slot: usize,
        tag: u64,
    ) {
        let now = Instant::now();
        let pkt_bytes = (pkt_len.max(64)) as u64;
        let mut flows = self.flow_bindings.lock();
        let bucket = flows.bucket(key);
        flows.bind(bucket, conn_id, now, pkt_bytes, false);
        self.single_conn_flow_cache[slot].store(tag, Ordering::Relaxed);
    }

    fn select_flow_conn(&self, key: FlowKey, pkt_len: usize) -> Option<ArcPeerConn> {
        if self.conn_count.load(Ordering::Acquire) <= 1 {
            let conn = match self.default_conn.load_full() {
                Some(conn) if !conn.is_closed() => conn,
                _ => self.select_conn()?,
            };
            self.record_single_conn_flow_if_needed(key, conn.get_conn_id(), pkt_len);
            return Some(conn);
        }
        let now = Instant::now();
        let pkt_bytes = (pkt_len.max(64)) as u64;
        let always_interactive = is_always_interactive_flow(key);
        let mut flows = self.flow_bindings.lock();
        let bucket = flows.bucket(key);
        if let Some(binding) = flows.buckets.get_mut(&bucket) {
            let elapsed = now.saturating_duration_since(binding.last_active);
            if elapsed < FlowBindings::IDLE_TIMEOUT {
                let bound = self
                    .conns
                    .get(&binding.conn_id)
                    .map(|conn| conn.value().clone());
                if let Some(conn) = bound.filter(|conn| !conn.is_closed()) {
                    binding.bytes = binding.bytes.saturating_add(pkt_bytes);
                    if binding.interactive_udp {
                        let within_cap = always_interactive
                            || binding.bytes <= FlowBindings::INTERACTIVE_FLOW_MAX_BYTES;
                        if within_cap
                            && udp_conn_is_interactive_eligible(&conn)
                            && interactive_udp_budget().try_consume(pkt_bytes)
                        {
                            binding.last_active = now;
                            return Some(conn);
                        }
                        // One-way promotion UDP -> healthy TCP (reorder-safe, never reverts mid-flow).
                        if let Some(best) = self.select_best_healthy_conn() {
                            binding.conn_id = best.get_conn_id();
                            binding.interactive_udp = false;
                            binding.promoted = true;
                            binding.last_active = now;
                            return Some(best);
                        }
                        binding.last_active = now;
                        return Some(conn);
                    }

                    // Flowlet switching: after an inter-packet gap >= 60ms, if the bound
                    // connection is degraded or unusable, rebind to the highest-weight healthy conn.
                    if elapsed >= FlowBindings::FLOWLET_GAP
                        && is_conn_degraded_or_unusable(&conn)
                        && let Some(best) = self.select_best_healthy_conn()
                        && best.get_conn_id() != conn.get_conn_id()
                    {
                        binding.conn_id = best.get_conn_id();
                        binding.last_active = now;
                        drop(flows);
                        LinkMonitor::global().record_switch(
                            (best.get_my_peer_id(), self.peer_node_id),
                            now,
                            conn.get_conn_id().to_string(),
                            best.get_conn_id().to_string(),
                            "flowlet on degraded path".to_owned(),
                        );
                        return Some(best);
                    }
                    binding.last_active = now;
                    return Some(conn);
                }
            }
        }
        if (always_interactive || pkt_bytes <= FlowBindings::INTERACTIVE_FLOW_MAX_BYTES)
            && let Some(udp_conn) = self.select_interactive_udp_conn()
            && interactive_udp_budget().try_consume(pkt_bytes)
        {
            flows.bind(bucket, udp_conn.get_conn_id(), now, pkt_bytes, true);
            return Some(udp_conn);
        }
        let conn = self.select_wecmp_conn(key)?;
        // A collision joins the bucket's active binding rather than evicting an
        // existing flow. This bounds memory without migrating flows under load.
        flows.bind(bucket, conn.get_conn_id(), now, pkt_bytes, false);
        Some(conn)
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        match self.try_send_msg(msg).await? {
            None => Ok(()),
            Some(_) => Err(Error::PeerNoConnectionError(self.peer_node_id)),
        }
    }

    /// Returns the unsent packet only when no usable connection can be selected.
    pub(crate) async fn try_send_msg(&self, msg: ZCPacket) -> Result<Option<ZCPacket>, Error> {
        if crate::peers::traffic_metrics::data_packet_payload_len(&msg).is_some() {
            self.data_active.store(true, Ordering::Relaxed);
        }
        if let Some(key) = msg.flow_key {
            let pkt_len = msg.buf_len();
            if self.conn_count.load(Ordering::Acquire) <= 1 {
                let default_conn = self.default_conn.load();
                if let Some(conn) = default_conn.as_ref()
                    && !conn.is_closed()
                {
                    self.record_single_conn_flow_if_needed(key, conn.get_conn_id(), pkt_len);
                    conn.send_msg(msg).await?;
                    return Ok(None);
                }
                drop(default_conn);
                let Some(conn) = self.select_conn() else {
                    return Ok(Some(msg));
                };
                self.record_single_conn_flow_if_needed(key, conn.get_conn_id(), pkt_len);
                conn.send_msg(msg).await?;
                return Ok(None);
            }
            let Some(conn) = self.select_flow_conn(key, pkt_len) else {
                return Ok(Some(msg));
            };
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        let default_conn = self.default_conn.load();
        if let Some(conn) = default_conn.as_ref()
            && !conn.is_closed()
        {
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        drop(default_conn);

        let Some(conn) = self.select_conn() else {
            return Ok(Some(msg));
        };
        conn.send_msg(msg).await?;

        Ok(None)
    }

    pub async fn close_peer_conn(&self, conn_id: &PeerConnId) -> Result<(), Error> {
        let has_key = self.conns.contains_key(conn_id);
        if !has_key {
            return Err(Error::NotFound);
        }
        self.close_event_sender.send(*conn_id).await.unwrap();
        Ok(())
    }

    pub async fn list_peer_conns(&self) -> Vec<PeerConnInfo> {
        let mut conns = vec![];
        for conn in self.conns.iter() {
            // do not lock here, otherwise it will cause dashmap deadlock
            conns.push(conn.clone());
        }

        let mut ret = Vec::new();
        for conn in conns {
            let info = conn.get_conn_info();
            if !info.is_closed {
                ret.push(info);
            } else {
                let conn_id = info.conn_id.parse().unwrap();
                let _ = self.close_peer_conn(&conn_id).await;
            }
        }
        ret
    }

    pub fn has_live_conns(&self) -> bool {
        if self
            .default_conn
            .load()
            .as_ref()
            .is_some_and(|conn| !conn.is_closed())
        {
            return true;
        }
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    pub(crate) fn begin_admission(&self) {
        self.pending_admissions.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn end_admission(&self) {
        self.pending_admissions.fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn pending_admissions(&self) -> usize {
        self.pending_admissions.load(Ordering::Acquire)
    }

    pub(crate) fn mark_announced_once(&self) -> bool {
        !self.announced.swap(true, Ordering::AcqRel)
    }

    pub(crate) fn is_announced(&self) -> bool {
        self.announced.load(Ordering::Acquire)
    }

    pub(crate) fn is_evicted(&self) -> bool {
        self.evicted.load(Ordering::Acquire)
    }

    pub(crate) fn register_conn_abort_handle(&self, peer_conn: &PeerConn) -> bool {
        let conn_id = peer_conn.get_conn_id();
        let handle = peer_conn.abort_handle();
        let close_notifier = peer_conn.get_close_notifier();
        {
            let mut handles = self.active_conn_handles.lock();
            if self.is_evicted() {
                return false;
            }
            handles.push((conn_id, handle));
        }

        let active_handles_weak = Arc::downgrade(&self.active_conn_handles);
        tokio::spawn(async move {
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            let Some(active_handles) = active_handles_weak.upgrade() else {
                return;
            };
            let mut guard = active_handles.lock();
            guard.retain(|(id, _)| id != &conn_id);
        });
        true
    }

    pub(crate) fn evict_and_abort_conns(&self) -> usize {
        let handles = {
            let mut guard = self.active_conn_handles.lock();
            self.evicted.store(true, Ordering::Release);
            std::mem::take(&mut *guard)
        };
        let count = handles.len();
        for (_, handle) in handles {
            handle.force_abort();
        }
        count
    }

    #[cfg(test)]
    pub(crate) fn has_active_conn_handles(&self) -> bool {
        !self.active_conn_handles.lock().is_empty()
    }

    pub(crate) fn remove_conn_immediately(&self, conn_id: &PeerConnId) -> bool {
        let removed_conn = {
            let _update_guard = self.default_conn_update_lock.lock();
            let removed_conn = self.conns.remove(conn_id);
            if let Some((_, conn)) = removed_conn.as_ref() {
                self.conn_count.fetch_sub(1, Ordering::Release);
                clear_single_conn_flow_cache(&self.single_conn_flow_cache);
                let cached_conn = self.default_conn.load();
                if cached_conn
                    .as_ref()
                    .is_some_and(|cached| Arc::ptr_eq(cached, conn))
                {
                    self.default_conn.store(None);
                }
            }
            removed_conn
        };

        if let Some((_, conn)) = removed_conn {
            PathQualityRegistry::global().remove_conn(conn_id);
            self.context
                .issue_event(PeerEvent::PeerConnRemoved(conn.get_conn_info()));
            shrink_dashmap(&self.conns, Some(4));
            if self.conns.is_empty() {
                self.peer_identity_type.store(None);
                *self.connection_binding.write() = None;
            }
            drop(conn);
            true
        } else {
            false
        }
    }

    pub(crate) fn direct_client_conn_count_matching_conn(
        &self,
        conn_id: &PeerConnId,
    ) -> Option<usize> {
        let tunnel_type = {
            let entry = self.conns.get(conn_id)?;
            if entry.value().is_closed() {
                return None;
            }
            entry
                .value()
                .get_conn_info()
                .tunnel
                .as_ref()
                .map(|t| t.tunnel_type.clone())
        };
        let count = self
            .conns
            .iter()
            .filter(|entry| {
                let conn = entry.value();
                if conn.is_closed() || conn.is_hole_punched() {
                    return false;
                }
                let info = conn.get_conn_info();
                info.is_client
                    && info.tunnel.as_ref().map(|t| t.tunnel_type.as_str()) == tunnel_type.as_deref()
            })
            .count();
        Some(count)
    }

    pub(crate) fn direct_client_conn_count_for_tunnel_type(&self, tunnel_type: &str) -> usize {
        self.conns
            .iter()
            .filter(|entry| {
                let conn = entry.value();
                if conn.is_closed() || conn.is_hole_punched() {
                    return false;
                }
                let info = conn.get_conn_info();
                info.is_client
                    && info
                        .tunnel
                        .as_ref()
                        .is_some_and(|t| t.tunnel_type == tunnel_type)
            })
            .count()
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub fn direct_conn_count(&self) -> usize {
        self.conns
            .iter()
            .filter(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
            .count()
    }

    pub fn direct_tcp_conn_count(&self) -> usize {
        self.conns
            .iter()
            .filter(|entry| {
                let conn = entry.value();
                !conn.is_closed()
                    && !conn.is_hole_punched()
                    && conn
                        .get_conn_info()
                        .tunnel
                        .as_ref()
                        .is_some_and(|t| t.tunnel_type == "tcp")
            })
            .count()
    }

    pub fn direct_udp_conn_count(&self) -> usize {
        self.conns
            .iter()
            .filter(|entry| {
                let conn = entry.value();
                !conn.is_closed()
                    && !conn.is_hole_punched()
                    && conn
                        .get_conn_info()
                        .tunnel
                        .as_ref()
                        .is_some_and(|t| t.tunnel_type == "udp")
            })
            .count()
    }

    pub(crate) fn has_direct_attached_conn(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !conn.is_hole_punched() && conn.is_attached()
        })
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn
            .load()
            .as_ref()
            .map(|conn| conn.get_conn_id())
            .unwrap_or_default()
    }

    pub fn get_peer_identity_type(&self) -> Option<PeerIdentityType> {
        self.peer_identity_type.load()
    }

    pub fn get_peer_public_key(&self) -> Option<Vec<u8>> {
        self.connection_binding.read().clone()
    }
}

// pritn on drop
impl Drop for Peer {
    fn drop(&mut self) {
        self.conns.retain(|id, conn| {
            PathQualityRegistry::global().remove_conn(id);
            self.context
                .issue_event(PeerEvent::PeerConnRemoved(conn.get_conn_info()));
            false
        });
        self.shutdown_notifier.notify_one();
        tracing::info!("peer {} drop", self.peer_node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::PacketType,
        peers::{
            PeerConnectionOrigin, conn::peer_session::PeerSessionStore, create_packet_recv_chan,
            recv_packet_envelope_from_chan, test_support::NoopPeerContext,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };

    fn flow(port: u16) -> FlowKey {
        FlowKey {
            src: ([10, 0, 0, 1], port).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        }
    }

    async fn add_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let sessions = Arc::new(PeerSessionStore::new());
        let context = Arc::new(NoopPeerContext::default());
        let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
        let mut server = PeerConn::new(2, context, right, sessions);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        server.start_recv_loop(recv).await;
        if let Some(rtt) = rtt {
            client.record_latency_for_test(rtt);
        }
        let id = client.get_conn_id();
        peer.add_peer_conn(client).await.unwrap();
        (id, server)
    }

    fn new_peer() -> Peer {
        let (sender, _receiver) = create_packet_recv_chan();
        Peer::new(2, sender, Arc::new(NoopPeerContext::default()))
    }

    #[tokio::test]
    async fn retired_root_cannot_keep_a_cached_or_flow_bound_tunnel_live() {
        use crate::peers::{conn::peer_session::SessionKey, tests::admin_context};
        let peer = new_peer();
        peer.close_event_listener.abort();
        let mut servers = Vec::new();
        let mut ids = Vec::new();
        let sessions = Arc::new(PeerSessionStore::new());
        let key = SessionKey::new("net".into(), 2);
        for _ in 0..2 {
            let (left, right) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(1, admin_context(1), left, sessions.clone());
            let mut server = PeerConn::new(
                2,
                admin_context(2),
                right,
                Arc::new(PeerSessionStore::new()),
            );
            let (sent, received) = tokio::join!(
                client.do_handshake_as_client(),
                server.do_handshake_as_server_ext(|_, _| Ok(()))
            );
            sent.unwrap();
            received.unwrap();
            ids.push(client.get_conn_id());
            peer.add_peer_conn(client).await.unwrap();
            servers.push(server);
            assert_eq!(
                peer.select_flow_conn(flow(101), 0).unwrap().get_conn_id(),
                *ids.last().unwrap()
            );
            assert!(sessions.get(&key).unwrap().is_valid());
        }
        assert!(peer.conns.get(&ids[0]).unwrap().is_closed());
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), ids[1]);
    }

    #[tokio::test]
    async fn cached_live_connection_does_not_scan_connection_map() {
        let peer = Arc::new(new_peer());
        assert!(!peer.has_live_conns());
        let (sender, _receiver) = create_packet_recv_chan();
        let (conn_id, _server) = add_connection(&peer, sender, Some(1_000)).await;
        assert!(peer.has_live_conns());
        peer.select_conn().unwrap();

        // Cached availability must not wait for the connection map's shard lock.
        let conn_guard = peer.conns.get_mut(&conn_id).unwrap();
        let check_peer = peer.clone();
        let check = tokio::task::spawn_blocking(move || check_peer.has_live_conns());
        let result = crate::foundation::time::timeout(Duration::from_secs(1), check).await;
        drop(conn_guard);
        assert!(result.unwrap().unwrap());
    }

    #[tokio::test]
    async fn send_failure_marks_connection_closed_without_waiting_for_ping() {
        let (left, right) = create_ring_tunnel_pair();
        let (stream, _sink) = right.split();
        drop(stream);
        let conn = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            left,
            Arc::new(PeerSessionStore::new()),
        );
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(conn.is_closed());
    }

    async fn packet_skips_failed_connection_before_cache_cleanup(flow_key: Option<FlowKey>) {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let (_, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        let old_conn = peer.conns.get(&old).unwrap().value().clone();
        peer.default_conn.store(Some(old_conn.clone()));
        if let Some(key) = flow_key {
            assert_eq!(peer.select_flow_conn(key, 1200).unwrap().get_conn_id(), old);
        }
        // Keep the stale cache entry so the result cannot depend on task ordering.
        peer.close_event_listener.abort();
        drop(old_server);
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if old_conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(old_conn.is_closed());
        assert!(peer.has_live_conns());
        assert_eq!(peer.get_default_conn_id(), old);

        let mut packet = ZCPacket::new_with_payload(b"packet after failure");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet.flow_key = flow_key;
        peer.send_msg(packet).await.unwrap();
        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut receiver),
        )
        .await
        .unwrap()
        .unwrap();
        let (packet, ingress) = envelope.into_parts();
        assert_eq!(packet.payload(), b"packet after failure");
        assert_eq!(
            ingress.peer_connection().unwrap().1,
            new_server.get_conn_id()
        );
    }

    #[tokio::test]
    async fn unkeyed_packet_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(None).await;
    }

    #[tokio::test]
    async fn active_flow_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(Some(flow(1234))).await;
    }

    #[tokio::test]
    async fn unmeasured_regular_connection_precedes_unverified_hole_punch() {
        let (tunnel, _remote) = create_ring_tunnel_pair();
        let regular = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        for origin in [
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let (tunnel, _remote) = create_ring_tunnel_pair();
            let hole_punched = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );
            assert!(conn_selection_key(&regular) < conn_selection_key(&hole_punched));
            hole_punched.record_latency_for_test(1_000);
            assert!(conn_selection_key(&hole_punched) < conn_selection_key(&regular));
        }
    }

    fn distinct_flow(peer: &Peer, existing: FlowKey) -> FlowKey {
        let flows = peer.flow_bindings.lock();
        (1..=u16::MAX)
            .map(flow)
            .find(|key| flows.bucket(*key) != flows.bucket(existing))
            .unwrap()
    }

    #[tokio::test]
    async fn active_flow_survives_new_connection_and_periodic_reselection() {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key, 1200).unwrap().get_conn_id(), old);
        let (new, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        // A slow but open connection must keep its existing flow.
        for _ in 0..15 {
            peer.conns
                .get(&old)
                .unwrap()
                .record_latency_for_test(500_000);
        }
        peer.default_conn.store(None);
        assert_eq!(peer.select_flow_conn(key, 1200).unwrap().get_conn_id(), old);
        let new_key = distinct_flow(&peer, key);
        assert_eq!(peer.select_flow_conn(new_key, 1200).unwrap().get_conn_id(), new);

        for (key, expected) in [
            (key, old_server.get_conn_id()),
            (new_key, new_server.get_conn_id()),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"business data");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_key = Some(key);
            peer.send_msg(packet).await.unwrap();
            let envelope = crate::foundation::time::timeout(
                Duration::from_secs(1),
                recv_packet_envelope_from_chan(&mut receiver),
            )
            .await
            .unwrap()
            .unwrap();
            let (packet, ingress) = envelope.into_parts();
            assert_eq!(packet.payload(), b"business data");
            assert_eq!(ingress.peer_connection().unwrap().1, expected);
        }
    }

    #[tokio::test]
    async fn idle_flow_can_rebind_and_closed_connection_cannot_trap_active_flow() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key, 1200).unwrap().get_conn_id(), old);
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        // Activity renews the idle timeout even across repeated intervals.
        for _ in 0..2 {
            {
                let mut flows = peer.flow_bindings.lock();
                let bucket = flows.bucket(key);
                flows.buckets.get_mut(&bucket).unwrap().last_active -=
                    FlowBindings::IDLE_TIMEOUT - Duration::from_secs(1);
            }
            assert_eq!(peer.select_flow_conn(key, 1200).unwrap().get_conn_id(), old);
        }
        {
            let mut flows = peer.flow_bindings.lock();
            let bucket = flows.bucket(key);
            flows.buckets.get_mut(&bucket).unwrap().last_active -= FlowBindings::IDLE_TIMEOUT;
        }
        assert_eq!(peer.select_flow_conn(key, 1200).unwrap().get_conn_id(), new);
        peer.close_peer_conn(&new).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.conns.contains_key(&new) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(peer.select_flow_conn(key, 1200).unwrap().get_conn_id(), old);
    }

    #[tokio::test]
    async fn bucket_collisions_and_capacity_never_evict_an_active_binding() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port), 1200).unwrap().get_conn_id(),
                old
            );
        }
        assert!(peer.flow_bindings.lock().buckets.len() <= FlowBindings::BUCKETS);
        let (_new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port), 1200).unwrap().get_conn_id(),
                old
            );
        }
    }

    #[tokio::test]
    async fn conn_selection_key_prefers_clean_30ms_bgp_relay_over_15ms_4pct_loss_udp_p2p() {
        let (t1, _r1) = create_ring_tunnel_pair();
        let bgp_relay = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            t1,
            Arc::new(PeerSessionStore::new()),
        );
        let (t2, _r2) = create_ring_tunnel_pair();
        let udp_p2p = PeerConn::new_with_peer_id_hint_and_origin(
            1,
            Arc::new(NoopPeerContext::default()),
            t2,
            None,
            Arc::new(PeerSessionStore::new()),
            PeerConnectionOrigin::UdpHolePunch,
        );

        let now = Instant::now();
        let reg = PathQualityRegistry::global();
        // Clean 30ms BGP relay (0% loss, p50=30ms, p95=32ms -> cost ~34)
        reg.record_conn_observation(bgp_relay.get_conn_id(), TransportKind::Tcp, 30.0, 0.0, now);
        reg.record_conn_observation(
            bgp_relay.get_conn_id(),
            TransportKind::Tcp,
            32.0,
            0.0,
            now + Duration::from_millis(100),
        );

        // Throttled 15ms UDP P2P (4% loss -> cost ~303)
        reg.record_conn_observation(udp_p2p.get_conn_id(), TransportKind::Udp, 15.0, 0.04, now);
        reg.record_conn_observation(
            udp_p2p.get_conn_id(),
            TransportKind::Udp,
            25.0,
            0.04,
            now + Duration::from_millis(100),
        );

        let bgp_key = conn_selection_key(&bgp_relay);
        let p2p_key = conn_selection_key(&udp_p2p);
        assert!(
            bgp_key < p2p_key,
            "30ms clean BGP relay ({bgp_key:?}) must decisively beat 15ms 4%-loss UDP P2P ({p2p_key:?})"
        );

        reg.remove_conn(&bgp_relay.get_conn_id());
        reg.remove_conn(&udp_p2p.get_conn_id());
    }

    #[tokio::test]
    async fn wecmp_distributes_100_flows_proportionally_by_inverse_effective_cost() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        // Two healthy conns within safe RTT delta: 10ms vs 20ms (~2:1 inverse cost weight).
        let (fast_id, _fast_server) = add_connection(&peer, sender.clone(), Some(10_000)).await;
        let (slow_id, _slow_server) = add_connection(&peer, sender, Some(20_000)).await;

        let now = Instant::now();
        let reg = PathQualityRegistry::global();
        reg.record_conn_observation(fast_id, TransportKind::Tcp, 10.0, 0.0, now);
        reg.record_conn_observation(slow_id, TransportKind::Tcp, 20.0, 0.0, now);

        let mut fast_count = 0usize;
        let mut slow_count = 0usize;
        let mut seen_buckets = std::collections::HashSet::new();
        let mut port = 10_000u16;
        while seen_buckets.len() < 100 {
            let k = flow(port);
            port += 1;
            let b = peer.flow_bindings.lock().bucket(k);
            if !seen_buckets.insert(b) {
                continue;
            }
            let chosen = peer.select_flow_conn(k, 1200).unwrap().get_conn_id();
            if chosen == fast_id {
                fast_count += 1;
            } else if chosen == slow_id {
                slow_count += 1;
            } else {
                panic!("unexpected conn id");
            }
        }

        assert_eq!(fast_count + slow_count, 100);
        assert!(
            fast_count > slow_count,
            "lower-cost conn should carry more flows (fast={fast_count}, slow={slow_count})"
        );
        assert!(
            slow_count >= 15 && fast_count >= 50,
            "100 flows should distribute proportionally ~2:1 (fast={fast_count}, slow={slow_count})"
        );

        reg.remove_conn(&fast_id);
        reg.remove_conn(&slow_id);
    }

    #[tokio::test]
    async fn flowlet_stays_sticky_during_burst_and_switches_after_60ms_gap_when_degraded() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (orig_id, _orig_server) = add_connection(&peer, sender.clone(), Some(10_000)).await;
        let key = flow(2222);
        assert_eq!(peer.select_flow_conn(key, 1200).unwrap().get_conn_id(), orig_id);

        let (healthy_id, _healthy_server) = add_connection(&peer, sender, Some(10_000)).await;

        let now = Instant::now();
        let reg = PathQualityRegistry::global();
        reg.record_conn_observation(healthy_id, TransportKind::Tcp, 10.0, 0.0, now);
        // Transition orig_id into PathState::Degraded (4% loss).
        reg.record_conn_observation(orig_id, TransportKind::Tcp, 40.0, 0.04, now);
        assert!(is_conn_degraded_or_unusable(
            peer.conns.get(&orig_id).unwrap().value()
        ));

        // During an active burst (< 60ms inter-packet gap), flow stays sticky on orig_id.
        assert_eq!(
            peer.select_flow_conn(key, 1200).unwrap().get_conn_id(),
            orig_id,
            "flow must stay sticky during <60ms burst to avoid mid-window TCP reordering"
        );

        // After an inter-packet gap >= 60ms, flowlet seamlessly rebinds to healthy_id.
        {
            let mut flows = peer.flow_bindings.lock();
            let bucket = flows.bucket(key);
            flows.buckets.get_mut(&bucket).unwrap().last_active -=
                FlowBindings::FLOWLET_GAP + Duration::from_millis(5);
        }
        assert_eq!(
            peer.select_flow_conn(key, 1200).unwrap().get_conn_id(),
            healthy_id,
            "flowlet must switch cleanly to healthy conn after >=60ms idle gap when bound conn is degraded"
        );

        reg.remove_conn(&orig_id);
        reg.remove_conn(&healthy_id);
    }
}
