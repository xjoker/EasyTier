//! Path quality, `NodeZone` cross-zone hard gate, `PathFsm`, and `EffectiveCost` scoring.

pub mod cost;
pub mod fsm;
pub mod quality;
pub mod zone;

use std::{
    sync::OnceLock,
    time::Instant,
};

use dashmap::DashMap;

use crate::{config::PeerId, peers::conn::peer_conn::PeerConnId};

use self::{
    cost::{EffectiveCost, TransportKind},
    fsm::{PathFsm, PathFsmConfig, PathState},
    quality::{PathQualitySnapshot, PathQualityTracker, PingTelemetryTail, UdpQosMicroTrainResult},
};

/// Combined per-connection or per-link quality + FSM + cost record.
#[derive(Clone, Debug)]
struct TrackedPath {
    tracker: PathQualityTracker,
    fsm: PathFsm,
    transport: TransportKind,
}

impl TrackedPath {
    fn new(now: Instant, transport: TransportKind) -> Self {
        Self {
            tracker: PathQualityTracker::new(),
            fsm: PathFsm::new(PathFsmConfig::default(), now),
            transport,
        }
    }

    fn summary(&self, now: Instant) -> PathEvaluation {
        let snapshot = self.tracker.snapshot(now);
        let state = self.fsm.state();
        let cost = EffectiveCost::from_snapshot(&snapshot, state, self.transport);
        PathEvaluation {
            snapshot,
            state,
            cost,
            transport: self.transport,
        }
    }
}

/// Read-only evaluation of a tracked connection or peer link.
#[derive(Clone, Copy, Debug)]
pub struct PathEvaluation {
    pub snapshot: PathQualitySnapshot,
    pub state: PathState,
    pub cost: EffectiveCost,
    pub transport: TransportKind,
}

/// Process-wide lightweight registry linking `PeerConnPinger`, `Peer::conn_selection_key`,
/// `RouteCostCalculatorImpl`, and exit-node health/cost selection without requiring
/// invasive changes to `PeerConn` struct layout.
#[derive(Default)]
pub struct PathQualityRegistry {
    by_conn: DashMap<PeerConnId, TrackedPath>,
    by_link: DashMap<(PeerId, PeerId), TrackedPath>,
}

impl PathQualityRegistry {
    pub fn global() -> &'static Self {
        static INSTANCE: OnceLock<PathQualityRegistry> = OnceLock::new();
        INSTANCE.get_or_init(PathQualityRegistry::default)
    }

    /// Registers or updates transport metadata for a connection ID.
    pub fn register_conn(&self, conn_id: PeerConnId, transport: TransportKind) {
        let now = Instant::now();
        self.by_conn
            .entry(conn_id)
            .and_modify(|entry| entry.transport = transport)
            .or_insert_with(|| TrackedPath::new(now, transport));
    }

    /// Removes a closed connection from the registry.
    pub fn remove_conn(&self, conn_id: &PeerConnId) {
        self.by_conn.remove(conn_id);
    }

    /// Records a connection-level synthetic/observed sample (e.g. from `PeerConnInfo` stats).
    pub fn record_conn_observation(
        &self,
        conn_id: PeerConnId,
        transport: TransportKind,
        rtt_ms: f64,
        loss_rate: f64,
        now: Instant,
    ) -> PathEvaluation {
        let mut entry = self
            .by_conn
            .entry(conn_id)
            .or_insert_with(|| TrackedPath::new(now, transport));
        entry.transport = transport;
        entry.tracker.record_synthetic_sample(now, rtt_ms, loss_rate);
        let snap = entry.tracker.snapshot(now);
        entry.fsm.observe(now, &snap);
        entry.summary(now)
    }

    /// Records an explicit QoS micro-train result for a connection ID.
    pub fn record_conn_qos_train(
        &self,
        conn_id: PeerConnId,
        result: UdpQosMicroTrainResult,
        now: Instant,
    ) -> PathEvaluation {
        let mut entry = self
            .by_conn
            .entry(conn_id)
            .or_insert_with(|| TrackedPath::new(now, TransportKind::Udp));
        entry.tracker.record_qos_train(now, result);
        let snap = entry.tracker.snapshot(now);
        entry.fsm.observe(now, &snap);
        entry.summary(now)
    }

    /// Returns the latest evaluation for a specific connection ID, if tracked.
    pub fn evaluate_conn(&self, conn_id: PeerConnId) -> Option<PathEvaluation> {
        let now = Instant::now();
        self.by_conn.get(&conn_id).map(|e| e.summary(now))
    }

    /// Records a `Pong` sample for a directed `(my_peer_id, peer_id)` link.
    #[allow(clippy::too_many_arguments)]
    pub fn record_link_pong(
        &self,
        my_peer_id: PeerId,
        peer_id: PeerId,
        now: Instant,
        rtt_us: u64,
        local_tx_pkts: u64,
        local_tx_bytes: u64,
        local_rx_bytes: u64,
        remote_tail: Option<PingTelemetryTail>,
    ) -> PathEvaluation {
        let mut entry = self
            .by_link
            .entry((my_peer_id, peer_id))
            .or_insert_with(|| TrackedPath::new(now, TransportKind::Unknown));
        entry.tracker.record_pong(
            now,
            rtt_us,
            local_tx_pkts,
            local_tx_bytes,
            local_rx_bytes,
            remote_tail,
        );
        let snap = entry.tracker.snapshot(now);
        entry.fsm.observe(now, &snap);
        entry.summary(now)
    }

    /// Records a probe loss (timeout or `LivenessEcho`-only recovery) for a directed link.
    pub fn record_link_probe_loss(
        &self,
        my_peer_id: PeerId,
        peer_id: PeerId,
        now: Instant,
    ) -> PathEvaluation {
        let mut entry = self
            .by_link
            .entry((my_peer_id, peer_id))
            .or_insert_with(|| TrackedPath::new(now, TransportKind::Unknown));
        entry.tracker.record_probe_loss(now);
        let snap = entry.tracker.snapshot(now);
        entry.fsm.observe(now, &snap);
        entry.summary(now)
    }

    /// Records a 1,280B UDP QoS micro-train result for a directed link.
    pub fn record_link_qos_train(
        &self,
        my_peer_id: PeerId,
        peer_id: PeerId,
        result: UdpQosMicroTrainResult,
        now: Instant,
    ) -> PathEvaluation {
        let mut entry = self
            .by_link
            .entry((my_peer_id, peer_id))
            .or_insert_with(|| TrackedPath::new(now, TransportKind::Udp));
        entry.tracker.record_qos_train(now, result);
        let snap = entry.tracker.snapshot(now);
        entry.fsm.observe(now, &snap);
        entry.summary(now)
    }

    /// Returns the latest evaluation for a directed `(src, dst)` link, if tracked.
    pub fn evaluate_link(&self, src: PeerId, dst: PeerId) -> Option<PathEvaluation> {
        let now = Instant::now();
        self.by_link.get(&(src, dst)).map(|e| e.summary(now))
    }

    /// Removes a directed link entry (primarily for tests / teardown).
    pub fn remove_link(&self, src: PeerId, dst: PeerId) {
        self.by_link.remove(&(src, dst));
    }
}
