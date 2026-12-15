//! Path quality, `NodeZone` cross-zone hard gate, `PathFsm`, and `EffectiveCost` scoring.

pub mod cost;
pub mod ecmp;
pub mod fsm;
pub mod link_monitor;
pub mod quality;
pub mod zone;

use std::{
    collections::HashSet,
    sync::{OnceLock, atomic::Ordering},
    time::{Duration, Instant},
};

use atomic_shim::AtomicU64;

use dashmap::DashMap;

use crate::{config::PeerId, peers::conn::peer_conn::PeerConnId};

use self::{
    cost::{
        ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS, CAR_GOODPUT_CEILING_BPS, ClassCosts, CostModel,
        EffectiveCost, TrafficClass, TransportKind,
    },
    fsm::{PathFsm, PathFsmConfig, PathState},
    link_monitor::{
        LinkMonitor,
        capacity::{CapacityEstimate, CapacitySample},
        damper::{AdvertDamper, AdvertSample, Degradation},
        transport::{TransportDelta, TransportReading},
    },
    quality::{
        PathQualitySnapshot, PathQualityTracker, PingTelemetryTail, QualitySample,
        UdpQosMicroTrainResult,
    },
};
use crate::tunnel::TransportSample;

/// Combined per-connection or per-link quality + FSM + cost record.
const UDP_QOS_COOLDOWN_LADDER_SECS: [u64; 4] = [120, 300, 900, 1800];
const UDP_QOS_PERSIST_TTL_SECS: u64 = 86_400;
const UDP_QOS_CLEAR_CLEAN_LOAD_SAMPLES: u32 = 3;
const UDP_QOS_LOSS_THRESHOLD: f64 = 0.20;
const UDP_QOS_SEVERE_SINGLE_LOSS: f64 = 0.50;
/// Short TTL fallback for cached `evaluate_link` / `evaluate_conn` results so
/// time-based sliding-window expiry and cooldown transitions stay accurate even
/// without an intervening mutation.
const EVAL_CACHE_TTL: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug)]
struct LinkUdpQosCooldown {
    until: Instant,
    strikes: u32,
    remote_ip: Option<std::net::IpAddr>,
    /// True once cooldown has latched: idle Pongs never clear probation; only
    /// verified clean high-rate delivery (>= 8 Mbps, < 1% loss) or a remote IP
    /// change restores normal UDP priority over healthy TCP.
    probation: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PersistedCooldownEntry {
    src: PeerId,
    dst: PeerId,
    remote_ip: Option<std::net::IpAddr>,
    strikes: u32,
    expires_unix_secs: u64,
}

fn udp_qos_state_path() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("ET_UDP_QOS_STATE_FILE") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return Some(std::path::PathBuf::from(trimmed));
        }
    }
    if let Ok(dir) = std::env::var("ET_STATE_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Some(std::path::PathBuf::from(trimmed).join("udp_qos_cooldowns.json"));
        }
    }
    let var_lib = std::path::Path::new("/var/lib/easytier");
    if var_lib.is_dir() {
        return Some(var_lib.join("udp_qos_cooldowns.json"));
    }
    None
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn udp_qos_cooldown_duration(strikes: u32) -> Duration {
    let idx = (strikes.saturating_sub(1) as usize).min(UDP_QOS_COOLDOWN_LADDER_SECS.len() - 1);
    Duration::from_secs(UDP_QOS_COOLDOWN_LADDER_SECS[idx])
}

#[derive(Clone, Debug)]
struct TrackedPath {
    tracker: PathQualityTracker,
    fsm: PathFsm,
    transport: TransportKind,
    link: Option<(PeerId, PeerId)>,
    transport_delta: TransportDelta,
    transport_loss: Option<f64>,
    outbound_data_rate: Option<(Instant, f64)>,
    remote_ip: Option<std::net::IpAddr>,
    listener_cost_hint_ms: u32,
    udp_qos_cooldown_until: Option<Instant>,
    udp_qos_probation: bool,
    udp_qos_strikes: u32,
    udp_qos_clean_load_samples: u32,
    udp_qos_loss_streak: u32,
}

impl TrackedPath {
    fn new(now: Instant, transport: TransportKind, link: Option<(PeerId, PeerId)>) -> Self {
        Self {
            tracker: PathQualityTracker::new(),
            fsm: PathFsm::new(PathFsmConfig::default(), now),
            transport,
            link,
            transport_delta: TransportDelta::default(),
            transport_loss: None,
            outbound_data_rate: None,
            remote_ip: None,
            listener_cost_hint_ms: 0,
            udp_qos_cooldown_until: None,
            udp_qos_probation: false,
            udp_qos_strikes: 0,
            udp_qos_clean_load_samples: 0,
            udp_qos_loss_streak: 0,
        }
    }

    fn inherit_link_cooldown(&mut self, now: Instant, cd: LinkUdpQosCooldown) {
        if self.transport != TransportKind::Udp {
            return;
        }
        if now < cd.until
            && self
                .udp_qos_cooldown_until
                .is_none_or(|cur| cd.until > cur)
        {
            self.udp_qos_cooldown_until = Some(cd.until);
        }
        if cd.probation || now < cd.until {
            self.udp_qos_probation = true;
        }
        self.udp_qos_strikes = self.udp_qos_strikes.max(cd.strikes);
        self.udp_qos_clean_load_samples = 0;
    }

    fn clear_udp_qos_cooldown(&mut self) {
        self.udp_qos_cooldown_until = None;
        self.udp_qos_probation = false;
        self.udp_qos_strikes = 0;
        self.udp_qos_clean_load_samples = 0;
        self.udp_qos_loss_streak = 0;
        self.tracker.clear_qos_throttled();
    }

    fn udp_qos_cooldown_active(&self, now: Instant) -> bool {
        self.transport == TransportKind::Udp
            && (self.udp_qos_probation
                || self.udp_qos_cooldown_until.is_some_and(|until| now < until))
    }

    /// Updates sticky UDP QoS cooldown state. Idle keepalive Pongs never clear an
    /// active cooldown; only cooldown expiry or sustained clean high-rate delivery
    /// (>= 8 Mbps, < 1% loss) restores normal UDP selection.
    fn update_udp_qos_cooldown(&mut self, now: Instant, explicit_qos_train: Option<bool>) {
        if self.transport != TransportKind::Udp {
            return;
        }
        if self
            .udp_qos_cooldown_until
            .is_some_and(|until| now >= until)
        {
            self.udp_qos_cooldown_until = None;
        }

        let raw = self.tracker.snapshot(now);
        let latest = self.tracker.latest_sample();
        let is_idle_control = self.outbound_data_rate.is_some_and(|(_, bps)| bps == 0.0);
        let car_throttled = !is_idle_control
            && (raw.is_active_car_throttled()
                || raw.is_goodput_cliff(raw.fast_5s.delivered_goodput_bps));
        let high_loss_under_load = !is_idle_control
            && latest.is_some_and(|s| {
                s.dropped_packets >= 5 && s.loss_rate >= UDP_QOS_LOSS_THRESHOLD
            });
        let severe_single_burst = !is_idle_control
            && latest.is_some_and(|s| {
                s.dropped_packets >= 10 && s.loss_rate >= UDP_QOS_SEVERE_SINGLE_LOSS
            });
        if high_loss_under_load {
            self.udp_qos_loss_streak = self.udp_qos_loss_streak.saturating_add(1);
        } else {
            self.udp_qos_loss_streak = 0;
        }

        let triggered = car_throttled
            || severe_single_burst
            || self.udp_qos_loss_streak >= 2
            || explicit_qos_train == Some(true);
        if triggered {
            if self.udp_qos_cooldown_until.is_none() {
                self.udp_qos_strikes = self.udp_qos_strikes.saturating_add(1).min(4);
            }
            let dur = udp_qos_cooldown_duration(self.udp_qos_strikes);
            self.udp_qos_cooldown_until = Some(now + dur);
            self.udp_qos_probation = true;
            self.udp_qos_clean_load_samples = 0;
            return;
        }

        let clean_high_load = raw.fast_5s.delivered_goodput_bps >= CAR_GOODPUT_CEILING_BPS
            && raw.effective_loss_rate() < 0.01
            && !raw.mtu_blackhole
            && raw.consecutive_probe_losses == 0;
        if clean_high_load {
            self.udp_qos_clean_load_samples = self.udp_qos_clean_load_samples.saturating_add(1);
            if self.udp_qos_clean_load_samples >= UDP_QOS_CLEAR_CLEAN_LOAD_SAMPLES {
                self.clear_udp_qos_cooldown();
            }
        } else if raw.fast_5s.delivered_goodput_bps >= ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS {
            self.udp_qos_clean_load_samples = 0;
        }
    }

    fn quality_snapshot(&self, now: Instant) -> PathQualitySnapshot {
        let mut snapshot = self.tracker.snapshot(now);
        if let Some(loss) = self.transport_loss {
            snapshot.fast_5s.loss_rate = snapshot.fast_5s.loss_rate.max(loss);
        }
        if self.udp_qos_cooldown_active(now)
            || (self.transport == TransportKind::Udp && snapshot.is_active_car_throttled())
            || snapshot.is_goodput_cliff(snapshot.fast_5s.delivered_goodput_bps)
        {
            snapshot.qos_throttled = true;
        }
        snapshot
    }

    fn summary(&self, now: Instant) -> PathEvaluation {
        let snapshot = self.quality_snapshot(now);
        let state = self.fsm.state();
        let model = CostModel::current();
        let mut scoring = snapshot;
        if self.outbound_data_rate.is_some_and(|(_, bps)| bps == 0.0)
            && snapshot.consecutive_probe_losses == 0
            && self.transport_loss.is_none()
        {
            // Sparse keepalive and control packets are a reachability signal.
            scoring.fast_5s.loss_rate = 0.0;
            scoring.medium_60s.loss_rate = 0.0;
        }
        let cost = EffectiveCost::from_snapshot_for_class(
            &scoring,
            state,
            self.transport,
            &model,
            model.route_class,
        )
        .with_listener_cost_hint(i64::from(self.listener_cost_hint_ms));
        let mut class_costs = EffectiveCost::class_costs(&scoring, state, self.transport, &model);
        let hint_penalty = f64::from(cost::sanitize_listener_relay_cost_hint_ms(i64::from(
            self.listener_cost_hint_ms,
        )));
        class_costs.latency += hint_penalty;
        class_costs.bulk += hint_penalty;
        PathEvaluation {
            snapshot,
            state,
            cost,
            class_costs,
            transport: self.transport,
            transport_loss: self.transport_loss,
        }
    }
}

/// Read-only evaluation of a tracked connection or peer link.
#[derive(Clone, Copy, Debug)]
pub struct PathEvaluation {
    pub snapshot: PathQualitySnapshot,
    pub state: PathState,
    /// Cost of the configured route class (advertised into OSPF).
    pub cost: EffectiveCost,
    pub class_costs: ClassCosts,
    pub transport: TransportKind,
    /// Transport-level loss (TCP retransmits, QUIC lost packets) of the last interval.
    pub transport_loss: Option<f64>,
}

impl PathEvaluation {
    fn degradation(&self, sample: QualitySample) -> Degradation {
        let loss = sample.loss_rate.max(self.transport_loss.unwrap_or(0.0));
        let recent_loss = self.snapshot.fast_5s.loss_rate;
        let baseline = self.snapshot.baseline_rtt_ms;
        let inflated = baseline > 0.0 && sample.rtt_ms.is_some_and(|rtt| rtt > baseline * 1.25);
        let pressured = (loss > 0.005 && recent_loss > 0.005) || inflated;
        let slow_delivery = self.snapshot.qos_throttled
            && pressured
            && sample.goodput_bps.is_some_and(|bps| {
                self.snapshot.is_goodput_cliff(bps)
                    || (self.transport == TransportKind::Udp
                        && (ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS..CAR_GOODPUT_CEILING_BPS)
                            .contains(&bps))
            });

        let severe_loss = loss >= 0.05 && recent_loss >= 0.05;
        let confirmed_data_loss = sample.dropped_packets >= 2
            && sample
                .goodput_bps
                .is_some_and(|bps| bps >= ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS)
            && (severe_loss || slow_delivery);
        if self.state.is_unusable() || confirmed_data_loss {
            Degradation::Confirmed
        } else if severe_loss || slow_delivery || self.snapshot.consecutive_probe_losses >= 3 {
            Degradation::Severe
        } else if self.state == PathState::Degraded
            && ((loss >= 0.02 && recent_loss >= 0.02)
                || (inflated && self.snapshot.rtt_inflation_ratio() >= 2.5)
                || (sample.lost && self.snapshot.consecutive_probe_losses >= 2)
                || self.snapshot.mtu_blackhole)
        {
            Degradation::Degraded
        } else {
            Degradation::Ordinary
        }
    }

    pub fn has_signal(&self) -> bool {
        self.snapshot.effective_rtt_p50_ms() > 0.0
            || self.snapshot.effective_loss_rate() > 0.0
            || self.state.is_unusable()
    }

    pub fn class_cost(&self, class: TrafficClass) -> f64 {
        self.class_costs.get(class)
    }

    /// History observation of this evaluation.
    pub fn observation(&self) -> link_monitor::history::Observation {
        let s = &self.snapshot;
        let capacity = s.capacity;
        link_monitor::history::Observation {
            rtt_p50_ms: s.effective_rtt_p50_ms(),
            rtt_p95_ms: s.effective_rtt_p95_ms(),
            jitter_ms: s.medium_60s.jitter_ms.max(s.fast_5s.jitter_ms),
            loss_rate: s
                .effective_loss_rate()
                .max(self.transport_loss.unwrap_or(0.0)),
            capacity_bps: capacity.map(|c| c.bps),
            confidence: capacity.map(|c| c.confidence).unwrap_or(0.0),
            source: capacity.map(|c| c.source),
            goodput_bps: s.fast_5s.delivered_goodput_bps,
        }
    }
}

/// Process-wide lightweight registry linking `PeerConnPinger`, `Peer::conn_selection_key`,
/// `RouteCostCalculatorImpl`, and exit-node health/cost selection without requiring
/// invasive changes to `PeerConn` struct layout.
#[derive(Default)]
pub struct PathQualityRegistry {
    by_conn: DashMap<PeerConnId, TrackedPath>,
    link_conns: DashMap<(PeerId, PeerId), HashSet<PeerConnId>>,
    by_link: DashMap<(PeerId, PeerId), TrackedPath>,
    /// Damped OSPF cost advertisement state per directed neighbor link.
    dampers: DashMap<(PeerId, PeerId), AdvertDamper>,
    /// Link-level sticky UDP QoS cooldown shared across reconnected/re-punched UDP PeerConnIds.
    udp_qos_cooldowns: DashMap<(PeerId, PeerId), LinkUdpQosCooldown>,
    /// Cached `evaluate_link` results invalidated on every link/conn mutation, with a
    /// short `EVAL_CACHE_TTL` fallback to avoid per-packet `Vec` allocations and sorting.
    cached_link_evals: DashMap<(PeerId, PeerId), (Instant, PathEvaluation)>,
    /// Cached `evaluate_conn` results invalidated on every conn mutation, with `EVAL_CACHE_TTL`.
    cached_conn_evals: DashMap<PeerConnId, (Instant, PathEvaluation)>,
    /// Monotonic mutation counter used to prevent stale concurrent cache fills.
    eval_cache_gen: AtomicU64,
    /// Optional persistence file (only enabled on `global()` or explicit `load_cooldowns_from`).
    persist_path: Option<std::path::PathBuf>,
    version: AtomicU64,
}

impl PathQualityRegistry {
    pub fn global() -> &'static Self {
        static INSTANCE: OnceLock<PathQualityRegistry> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            let mut reg = PathQualityRegistry::default();
            if let Some(path) = udp_qos_state_path() {
                reg.load_cooldowns_from(&path, Instant::now());
                reg.persist_path = Some(path);
            }
            reg
        })
    }

    fn load_cooldowns_from(&self, path: &std::path::Path, now: Instant) {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(entries) = serde_json::from_str::<Vec<PersistedCooldownEntry>>(&raw) else {
            return;
        };
        let now_unix = unix_now_secs();
        for e in entries {
            if e.expires_unix_secs <= now_unix {
                continue;
            }
            let remaining = (e.expires_unix_secs - now_unix).min(UDP_QOS_PERSIST_TTL_SECS);
            self.udp_qos_cooldowns.insert(
                (e.src, e.dst),
                LinkUdpQosCooldown {
                    until: now + Duration::from_secs(remaining),
                    strikes: e.strikes.clamp(1, 4),
                    remote_ip: e.remote_ip,
                    probation: true,
                },
            );
        }
    }

    fn save_cooldowns_if_configured(&self, now: Instant) {
        let Some(path) = self.persist_path.as_ref() else {
            return;
        };
        let now_unix = unix_now_secs();
        let entries: Vec<PersistedCooldownEntry> = self
            .udp_qos_cooldowns
            .iter()
            .filter_map(|item| {
                let ((src, dst), cd) = (*item.key(), *item.value());
                let rem = if now < cd.until {
                    cd.until.saturating_duration_since(now).as_secs()
                } else if cd.probation {
                    UDP_QOS_PERSIST_TTL_SECS
                } else {
                    return None;
                };
                Some(PersistedCooldownEntry {
                    src,
                    dst,
                    remote_ip: cd.remote_ip,
                    strikes: cd.strikes,
                    expires_unix_secs: now_unix.saturating_add(rem.max(UDP_QOS_PERSIST_TTL_SECS)),
                })
            })
            .collect();
        let Ok(json) = serde_json::to_string(&entries) else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("udp_qos_cooldowns.json");
        let mut created: Option<(std::path::PathBuf, std::fs::File)> = None;
        for _ in 0..8 {
            let suffix: u64 = rand::random();
            let candidate = parent.join(format!(".{file_name}.{suffix:016x}.tmp"));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(file) => {
                    created = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return,
            }
        }
        let Some((tmp, mut file)) = created else {
            return;
        };
        use std::io::Write;
        if file.write_all(json.as_bytes()).is_ok()
            && file.sync_all().is_ok()
            && std::fs::rename(&tmp, path).is_ok()
        {
            return;
        }
        let _ = std::fs::remove_file(&tmp);
    }

    /// Monotonically increasing version counter bumped whenever a link's damped
    /// advertised cost or the tracked membership changes.
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    fn invalidate_link_cache(&self, link: (PeerId, PeerId)) {
        self.eval_cache_gen.fetch_add(1, Ordering::Release);
        self.cached_link_evals.remove(&link);
    }

    fn invalidate_conn_cache(&self, conn_id: PeerConnId, link: Option<(PeerId, PeerId)>) {
        self.eval_cache_gen.fetch_add(1, Ordering::Release);
        self.cached_conn_evals.remove(&conn_id);
        if let Some(link) = link {
            self.cached_link_evals.remove(&link);
        }
    }

    /// Feeds the link's best evaluation to its advertisement damper; bumps the version
    /// only when the advertised cost changes. Must be called without holding a
    /// `by_conn`/`by_link` entry guard.
    fn readvertise(&self, link: Option<(PeerId, PeerId)>, now: Instant) {
        let Some((src, dst)) = link else {
            return;
        };
        let Some((eval, latest_sample)) = self
            .evaluate_link_at(src, dst, now)
            .filter(|(eval, _)| eval.has_signal())
        else {
            return;
        };
        let monitor = LinkMonitor::global();
        let cfg = monitor.damper_config();
        let change = self
            .dampers
            .entry((src, dst))
            .or_default()
            .observe_with_expedite(
                &cfg,
                now,
                AdvertSample {
                    cost: eval.cost.total,
                    state: eval.state,
                    degradation: latest_sample
                        .filter(|sample| sample.at == now)
                        .map(|sample| eval.degradation(sample)),
                },
                rand::random::<f64>(),
                || monitor.reserve_expedited_advert(now),
            );
        if let Some(change) = change {
            self.version.fetch_add(1, Ordering::Release);
            monitor.record_advert((src, dst), now, change);
        }
    }

    /// Damped OSPF cost currently advertised for a directed link, if it has signal.
    pub fn advertised_link_cost(&self, src: PeerId, dst: PeerId) -> Option<i32> {
        self.dampers.get(&(src, dst)).and_then(|d| d.advertised())
    }

    pub(crate) fn holding_link_recovery(&self, src: PeerId, dst: PeerId) -> bool {
        self.dampers
            .get(&(src, dst))
            .is_some_and(|d| d.holding_recovery())
    }

    fn attach_conn_to_link(&self, conn_id: PeerConnId, link: (PeerId, PeerId)) {
        self.link_conns.entry(link).or_default().insert(conn_id);
    }

    /// Registers or updates transport metadata for a connection ID.
    pub fn register_conn(&self, conn_id: PeerConnId, transport: TransportKind) {
        let now = Instant::now();
        let mut link = None;
        self.by_conn
            .entry(conn_id)
            .and_modify(|entry| {
                entry.transport = transport;
                link = entry.link;
            })
            .or_insert_with(|| TrackedPath::new(now, transport, None));
        self.invalidate_conn_cache(conn_id, link);
    }

    /// Registers or updates a connection ID associated with a directed `(my_peer_id, peer_id)` link.
    pub fn register_conn_for_link(
        &self,
        conn_id: PeerConnId,
        my_peer_id: PeerId,
        peer_id: PeerId,
        transport: TransportKind,
    ) {
        let now = Instant::now();
        let link = (my_peer_id, peer_id);
        let inherited = (transport == TransportKind::Udp)
            .then(|| self.udp_qos_cooldowns.get(&link).map(|v| *v))
            .flatten();
        let mut prev_link = None;
        self.by_conn
            .entry(conn_id)
            .and_modify(|entry| {
                prev_link = entry.link;
                entry.transport = transport;
                entry.link = Some(link);
                if let Some(cd) = inherited {
                    entry.inherit_link_cooldown(now, cd);
                }
            })
            .or_insert_with(|| {
                let mut tracked = TrackedPath::new(now, transport, Some(link));
                if let Some(cd) = inherited {
                    tracked.inherit_link_cooldown(now, cd);
                }
                tracked
            });
        self.attach_conn_to_link(conn_id, link);
        self.invalidate_conn_cache(conn_id, Some(link));
        if let Some(prev) = prev_link.filter(|p| *p != link) {
            self.invalidate_link_cache(prev);
        }
    }

    /// Records an untrusted listener relay cost hint (`?cost=<ms>`) for a tracked connection.
    /// Sanitized to a strictly non-negative additive penalty (`0..=10_000 ms`) that flows
    /// into both per-connection selection cost and OSPF advertised link cost.
    pub fn record_conn_listener_cost_hint_ms(&self, conn_id: PeerConnId, raw_hint_ms: i64) {
        let sanitized = cost::sanitize_listener_relay_cost_hint_ms(raw_hint_ms);
        let link = {
            let Some(mut entry) = self.by_conn.get_mut(&conn_id) else {
                return;
            };
            if entry.listener_cost_hint_ms == sanitized {
                return;
            }
            entry.listener_cost_hint_ms = sanitized;
            entry.link
        };
        self.invalidate_conn_cache(conn_id, link);
        self.readvertise(link, Instant::now());
    }

    /// Parses and records an untrusted `?cost=<ms>` listener relay cost hint from a URL.
    pub fn record_conn_listener_url(&self, conn_id: PeerConnId, url: &url::Url) {
        let hint_ms = cost::parse_listener_relay_cost_hint_ms(url);
        if hint_ms > 0 {
            self.record_conn_listener_cost_hint_ms(conn_id, i64::from(hint_ms));
        }
    }

    /// Associates a remote IP with a tracked connection; if the remote IP changed for
    /// a UDP link (e.g. mobile/PPPoE reconnect), invalidates any stale UDP QoS cooldown.
    pub fn record_conn_remote_ip(&self, conn_id: PeerConnId, ip: std::net::IpAddr) {
        let invalidated_link = {
            let Some(mut entry) = self.by_conn.get_mut(&conn_id) else {
                return;
            };
            let prev_ip = entry.remote_ip.replace(ip);
            let link = entry.link;
            let is_udp = entry.transport == TransportKind::Udp;
            let mut cleared = false;
            if is_udp {
                let link_ip_changed = link.is_some_and(|l| {
                    self.udp_qos_cooldowns
                        .get(&l)
                        .is_some_and(|cd| cd.remote_ip.is_some_and(|old| old != ip))
                });
                if prev_ip.is_some_and(|old| old != ip) || link_ip_changed {
                    entry.clear_udp_qos_cooldown();
                    if let Some(l) = link {
                        self.udp_qos_cooldowns.remove(&l);
                    }
                    cleared = true;
                }
            }
            cleared.then_some(link)
        };
        if let Some(link) = invalidated_link {
            self.invalidate_conn_cache(conn_id, link);
        }
    }

    /// Removes a closed connection from the registry.
    pub fn remove_conn(&self, conn_id: &PeerConnId) {
        if let Some((_, removed)) = self.by_conn.remove(conn_id) {
            if let Some(link) = removed.link {
                if let Some(mut set) = self.link_conns.get_mut(&link) {
                    set.remove(conn_id);
                }
                if self.link_conns.remove_if(&link, |_, set| set.is_empty()).is_some()
                    && !self.by_link.contains_key(&link)
                {
                    if let Some(mut damper) = self.dampers.get_mut(&link) {
                        damper.detach();
                    }
                    let now = Instant::now();
                    self.dampers.retain(|_, damper| !damper.expired(now));
                    self.udp_qos_cooldowns.retain(|_, cd| now < cd.until);
                }
            }
            self.invalidate_conn_cache(*conn_id, removed.link);
            self.version.fetch_add(1, Ordering::Release);
        }
    }

    /// Records a `Pong` sample for a specific `PeerConnId`, isolating per-connection
    /// packet/byte counters from other connections to the same peer.
    #[allow(clippy::too_many_arguments)]
    pub fn record_conn_pong(
        &self,
        conn_id: PeerConnId,
        my_peer_id: PeerId,
        peer_id: PeerId,
        transport: TransportKind,
        now: Instant,
        rtt_us: u64,
        local_tx_pkts: u64,
        local_tx_bytes: u64,
        local_rx_bytes: u64,
        remote_tail: Option<PingTelemetryTail>,
    ) -> PathEvaluation {
        let link = (my_peer_id, peer_id);
        self.attach_conn_to_link(conn_id, link);
        let inherited = (transport == TransportKind::Udp)
            .then(|| self.udp_qos_cooldowns.get(&link).map(|v| *v))
            .flatten();
        let mut entry = self
            .by_conn
            .entry(conn_id)
            .or_insert_with(|| TrackedPath::new(now, transport, Some(link)));
        if transport != TransportKind::Unknown {
            entry.transport = transport;
        }
        entry.link = Some(link);
        if let Some(cd) = inherited {
            entry.inherit_link_cooldown(now, cd);
        }
        entry.tracker.record_pong(
            now,
            rtt_us,
            local_tx_pkts,
            local_tx_bytes,
            local_rx_bytes,
            remote_tail,
        );
        entry.update_udp_qos_cooldown(now, None);
        if entry.transport == TransportKind::Udp {
            let mut changed = false;
            if entry.udp_qos_probation || entry.udp_qos_cooldown_until.is_some_and(|u| now < u) {
                let until = entry.udp_qos_cooldown_until.unwrap_or(now);
                let prev = self.udp_qos_cooldowns.insert(
                    link,
                    LinkUdpQosCooldown {
                        until,
                        strikes: entry.udp_qos_strikes.max(1),
                        remote_ip: entry.remote_ip,
                        probation: true,
                    },
                );
                changed = prev.is_none_or(|p| p.strikes != entry.udp_qos_strikes || p.remote_ip != entry.remote_ip);
            } else if entry.udp_qos_strikes == 0 {
                changed = self.udp_qos_cooldowns.remove(&link).is_some();
            }
            if changed {
                self.save_cooldowns_if_configured(now);
            }
        }
        let snap = entry.quality_snapshot(now);
        entry.fsm.observe(now, &snap);
        let eval = entry.summary(now);
        let link = entry.link;
        drop(entry);
        self.invalidate_conn_cache(conn_id, link);
        self.readvertise(link, now);
        eval
    }

    /// Records a missed keepalive with no response from the peer.
    pub fn record_conn_probe_loss(
        &self,
        conn_id: PeerConnId,
        my_peer_id: PeerId,
        peer_id: PeerId,
        now: Instant,
    ) -> PathEvaluation {
        self.record_conn_missed_pong(conn_id, my_peer_id, peer_id, now, false)
    }

    pub(crate) fn record_conn_missed_pong(
        &self,
        conn_id: PeerConnId,
        my_peer_id: PeerId,
        peer_id: PeerId,
        now: Instant,
        received_echo: bool,
    ) -> PathEvaluation {
        let link = (my_peer_id, peer_id);
        self.attach_conn_to_link(conn_id, link);
        let mut entry = self
            .by_conn
            .entry(conn_id)
            .or_insert_with(|| TrackedPath::new(now, TransportKind::Unknown, Some(link)));
        entry.link = Some(link);
        entry.tracker.record_missed_pong(now, received_echo);
        let snap = entry.quality_snapshot(now);
        entry.fsm.observe(now, &snap);
        let eval = entry.summary(now);
        let link = entry.link;
        drop(entry);
        self.invalidate_conn_cache(conn_id, link);
        self.readvertise(link, now);
        eval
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
            .or_insert_with(|| TrackedPath::new(now, transport, None));
        entry.transport = transport;
        entry
            .tracker
            .record_synthetic_sample(now, rtt_ms, loss_rate);
        let snap = entry.quality_snapshot(now);
        entry.fsm.observe(now, &snap);
        let eval = entry.summary(now);
        let link = entry.link;
        drop(entry);
        self.invalidate_conn_cache(conn_id, link);
        self.readvertise(link, now);
        eval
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
            .or_insert_with(|| TrackedPath::new(now, TransportKind::Udp, None));
        entry.tracker.record_qos_train(now, result);
        entry.update_udp_qos_cooldown(now, Some(result.qos_throttled));
        let snap = entry.quality_snapshot(now);
        entry.fsm.observe(now, &snap);
        let eval = entry.summary(now);
        let link = entry.link;
        drop(entry);
        self.invalidate_conn_cache(conn_id, link);
        self.readvertise(link, now);
        eval
    }

    /// Folds a transport statistics sample (`TCP_INFO` / quinn) into a connection.
    pub fn record_conn_transport(
        &self,
        conn_id: PeerConnId,
        now: Instant,
        sample: TransportSample,
    ) -> TransportReading {
        let (reading, link) = {
            let Some(mut entry) = self.by_conn.get_mut(&conn_id) else {
                return TransportReading::default();
            };
            let reading = entry.transport_delta.update(now, sample);
            entry.transport_loss = reading.loss_rate;
            if let Some(capacity) = reading.capacity {
                entry.tracker.record_capacity(now, capacity);
            }
            (reading, entry.link)
        };
        self.invalidate_conn_cache(conn_id, link);
        reading
    }

    /// Records a capacity measurement (e.g. an active probe result) for a connection.
    pub fn record_conn_capacity(&self, conn_id: PeerConnId, now: Instant, sample: CapacitySample) {
        let Some(mut entry) = self.by_conn.get_mut(&conn_id) else {
            return;
        };
        entry.tracker.record_capacity(now, sample);
        let link = entry.link;
        drop(entry);
        self.invalidate_conn_cache(conn_id, link);
        self.readvertise(link, now);
    }

    pub fn conn_capacity(&self, conn_id: PeerConnId, now: Instant) -> Option<CapacityEstimate> {
        self.by_conn
            .get(&conn_id)
            .and_then(|e| e.tracker.snapshot(now).capacity)
    }

    pub(crate) fn record_outbound_data_rate(&self, conn_id: PeerConnId, now: Instant, bps: f64) {
        let link = {
            let Some(mut path) = self.by_conn.get_mut(&conn_id) else {
                return;
            };
            path.outbound_data_rate = Some((now, bps));
            path.link
        };
        self.invalidate_conn_cache(conn_id, link);
    }

    /// A sibling connection carrying data makes this connection an alternative.
    pub fn bulk_flow_on_other_conn(
        &self,
        link: (PeerId, PeerId),
        conn_id: PeerConnId,
        now: Instant,
        threshold_bps: f64,
    ) -> bool {
        let others: Vec<_> = self
            .link_conns
            .get(&link)
            .map(|set| set.iter().copied().filter(|c| *c != conn_id).collect())
            .unwrap_or_default();
        others.into_iter().any(|other| {
            self.by_conn
                .get(&other)
                .and_then(|path| path.outbound_data_rate)
                .is_some_and(|(at, bps)| {
                    now.saturating_duration_since(at) <= Duration::from_secs(5)
                        && bps >= threshold_bps
                })
        })
    }

    /// Returns the latest evaluation for a specific connection ID, if tracked.
    pub fn evaluate_conn(&self, conn_id: PeerConnId) -> Option<PathEvaluation> {
        self.evaluate_conn_cached(conn_id, Instant::now())
    }

    fn evaluate_conn_cached(&self, conn_id: PeerConnId, now: Instant) -> Option<PathEvaluation> {
        if let Some(cached) = self.cached_conn_evals.get(&conn_id) {
            let (cached_at, eval) = *cached;
            if now >= cached_at && now.saturating_duration_since(cached_at) < EVAL_CACHE_TTL {
                return Some(eval);
            }
        }
        let gen_before = self.eval_cache_gen.load(Ordering::Acquire);
        let eval = self.by_conn.get(&conn_id).map(|e| e.summary(now));
        if let Some(eval) = eval {
            if self.eval_cache_gen.load(Ordering::Acquire) == gen_before {
                self.cached_conn_evals.insert(conn_id, (now, eval));
            }
        }
        eval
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
            .or_insert_with(|| {
                TrackedPath::new(now, TransportKind::Unknown, Some((my_peer_id, peer_id)))
            });
        entry.tracker.record_pong(
            now,
            rtt_us,
            local_tx_pkts,
            local_tx_bytes,
            local_rx_bytes,
            remote_tail,
        );
        entry.update_udp_qos_cooldown(now, None);
        let snap = entry.quality_snapshot(now);
        entry.fsm.observe(now, &snap);
        let eval = entry.summary(now);
        let link = entry.link;
        drop(entry);
        if let Some(link) = link {
            self.invalidate_link_cache(link);
        }
        self.readvertise(link, now);
        eval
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
            .or_insert_with(|| {
                TrackedPath::new(now, TransportKind::Unknown, Some((my_peer_id, peer_id)))
            });
        entry.tracker.record_probe_loss(now);
        let snap = entry.tracker.snapshot(now);
        entry.fsm.observe(now, &snap);
        let eval = entry.summary(now);
        let link = entry.link;
        drop(entry);
        if let Some(link) = link {
            self.invalidate_link_cache(link);
        }
        self.readvertise(link, now);
        eval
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
            .or_insert_with(|| {
                TrackedPath::new(now, TransportKind::Udp, Some((my_peer_id, peer_id)))
            });
        entry.tracker.record_qos_train(now, result);
        entry.update_udp_qos_cooldown(now, Some(result.qos_throttled));
        let snap = entry.quality_snapshot(now);
        entry.fsm.observe(now, &snap);
        let eval = entry.summary(now);
        let link = entry.link;
        drop(entry);
        if let Some(link) = link {
            self.invalidate_link_cache(link);
        }
        self.readvertise(link, now);
        eval
    }

    /// Returns the best healthy connection evaluation for a directed `(src, dst)` link,
    /// aggregating all per-`PeerConnId` entries registered for that link (falling back
    /// to `by_link` if no connection-scoped entries exist).
    pub fn evaluate_link(&self, src: PeerId, dst: PeerId) -> Option<PathEvaluation> {
        self.evaluate_link_cached(src, dst, Instant::now())
    }

    fn evaluate_link_cached(
        &self,
        src: PeerId,
        dst: PeerId,
        now: Instant,
    ) -> Option<PathEvaluation> {
        let key = (src, dst);
        if let Some(cached) = self.cached_link_evals.get(&key) {
            let (cached_at, eval) = *cached;
            if now >= cached_at && now.saturating_duration_since(cached_at) < EVAL_CACHE_TTL {
                return Some(eval);
            }
        }
        let gen_before = self.eval_cache_gen.load(Ordering::Acquire);
        let eval = self.evaluate_link_at(src, dst, now).map(|(eval, _)| eval);
        if let Some(eval) = eval {
            if self.eval_cache_gen.load(Ordering::Acquire) == gen_before {
                self.cached_link_evals.insert(key, (now, eval));
            }
        }
        eval
    }

    fn evaluate_link_at(
        &self,
        src: PeerId,
        dst: PeerId,
        now: Instant,
    ) -> Option<(PathEvaluation, Option<QualitySample>)> {
        let conn_ids: Vec<PeerConnId> = self
            .link_conns
            .get(&(src, dst))
            .filter(|set| !set.is_empty())
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();

        if !conn_ids.is_empty() {
            let mut best: Option<(PathEvaluation, Option<QualitySample>)> = None;
            for conn_id in conn_ids {
                let Some(path) = self.by_conn.get(&conn_id) else {
                    continue;
                };
                let eval = path.summary(now);
                best = match best {
                    None => Some((eval, path.tracker.latest_sample())),
                    Some((cur, sample)) => {
                        let cur_key = (
                            !cur.has_signal(),
                            cur.state.is_unusable(),
                            cur.cost.as_selection_cost_us(),
                        );
                        let new_key = (
                            !eval.has_signal(),
                            eval.state.is_unusable(),
                            eval.cost.as_selection_cost_us(),
                        );
                        if new_key < cur_key {
                            Some((eval, path.tracker.latest_sample()))
                        } else {
                            Some((cur, sample))
                        }
                    }
                };
            }
            if best.is_some() {
                return best;
            }
        }

        self.by_link
            .get(&(src, dst))
            .map(|path| (path.summary(now), path.tracker.latest_sample()))
    }

    /// Removes a directed link entry (primarily for tests / teardown).
    pub fn remove_link(&self, src: PeerId, dst: PeerId) {
        self.eval_cache_gen.fetch_add(1, Ordering::Release);
        if let Some((_, conn_ids)) = self.link_conns.remove(&(src, dst)) {
            for cid in conn_ids {
                self.by_conn.remove(&cid);
                self.cached_conn_evals.remove(&cid);
            }
        }
        self.by_link.remove(&(src, dst));
        self.dampers.remove(&(src, dst));
        self.cached_link_evals.remove(&(src, dst));
        self.version.fetch_add(1, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::peers::path::quality::TELEMETRY_FLAG_REMOTE_COUNTERS;

    #[test]
    fn sustained_data_loss_readvertises_while_an_isolated_loss_sample_does_not() {
        let reg = PathQualityRegistry::default();
        let conn = PeerConnId::new_v4();
        let t0 = Instant::now();
        let mut tx = 0;
        let mut rx = 0;
        let mut pong = |seconds, dropped: u64| {
            tx += 100;
            rx += 100 - dropped;
            reg.record_conn_pong(
                conn,
                1,
                2,
                TransportKind::Udp,
                t0 + Duration::from_secs(seconds),
                15_000,
                tx,
                tx * 1_000,
                0,
                Some(PingTelemetryTail::new(
                    TELEMETRY_FLAG_REMOTE_COUNTERS,
                    0,
                    0,
                    rx,
                    rx * 1_000,
                )),
            );
            reg.advertised_link_cost(1, 2).unwrap()
        };

        let clean_cost = pong(0, 0);
        assert_eq!(pong(1, 20), clean_cost);
        assert_eq!(pong(2, 0), clean_cost);
        assert_eq!(pong(8, 0), clean_cost);
        assert_eq!(pong(9, 10), clean_cost);
        assert!(pong(10, 10) > 500);
        assert!(reg.holding_link_recovery(1, 2));
    }

    #[test]
    fn idle_control_loss_keeps_a_relay_available_and_low_rate_payload_loss_still_counts() {
        let reg = PathQualityRegistry::default();
        let conn = PeerConnId::new_v4();
        let t0 = Instant::now();
        let mut advertised = None;
        reg.register_conn_for_link(conn, 1, 2, TransportKind::Udp);
        for i in 0..8 {
            let now = t0 + Duration::from_secs(i * 10);
            let idle = i < 5;
            reg.record_outbound_data_rate(conn, now, if idle { 0.0 } else { 40_000.0 });
            let eval = reg.record_conn_pong(
                conn,
                1,
                2,
                TransportKind::Udp,
                now,
                60_000,
                i * 100,
                i * 5_000,
                0,
                Some(PingTelemetryTail::new(
                    TELEMETRY_FLAG_REMOTE_COUNTERS,
                    0,
                    0,
                    i * 50,
                    i * 2_500,
                )),
            );
            if idle {
                let cost = reg.advertised_link_cost(1, 2).unwrap();
                assert_eq!(*advertised.get_or_insert(cost), cost);
            }
            if i > 0 {
                assert!(eval.snapshot.effective_loss_rate() >= 0.05);
            }
        }
        assert!(reg.advertised_link_cost(1, 2).unwrap() > advertised.unwrap());
    }

    #[test]
    fn reconnect_cannot_reset_cost_advertisement_interval() {
        let reg = PathQualityRegistry::default();
        let (src, dst) = (930_001, 930_002);
        let t0 = Instant::now();
        let first = PeerConnId::new_v4();
        let second = PeerConnId::new_v4();
        let pong = |conn, now, rtt| {
            reg.record_conn_pong(conn, src, dst, TransportKind::Tcp, now, rtt, 0, 0, 0, None);
        };

        pong(first, t0, 10_000);
        let advertised = reg.advertised_link_cost(src, dst).unwrap();
        reg.remove_conn(&first);
        assert!(reg.advertised_link_cost(src, dst).is_none());
        let version = reg.version();
        for seconds in 1..=4 {
            pong(second, t0 + Duration::from_secs(seconds), 100_000);
        }
        assert_eq!(reg.advertised_link_cost(src, dst), Some(advertised));
        assert_eq!(reg.version(), version);
        pong(second, t0 + Duration::from_secs(45), 100_000);
        assert!(reg.advertised_link_cost(src, dst).unwrap() > advertised);
    }

    #[test]
    fn two_peer_conns_on_same_peer_have_zero_counter_aliasing() {
        let reg = PathQualityRegistry::default();
        let src: PeerId = 1001;
        let dst: PeerId = 2002;
        let conn_clean = PeerConnId::new_v4();
        let conn_lossy = PeerConnId::new_v4();
        let t0 = Instant::now();

        let v0 = reg.version();

        // Conn A (TCP): 1000 tx -> 1000 remote rx (0% loss), 25ms RTT
        reg.record_conn_pong(
            conn_clean,
            src,
            dst,
            TransportKind::Tcp,
            t0,
            25_000,
            1_000,
            1_000_000,
            500_000,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                1_000,
                1_000_000,
            )),
        );

        // Interleaved Conn B (UDP): 100 tx -> 100 remote rx initially, 15ms RTT
        reg.record_conn_pong(
            conn_lossy,
            src,
            dst,
            TransportKind::Udp,
            t0,
            15_000,
            100,
            100_000,
            50_000,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                100,
                100_000,
            )),
        );

        // Next second: Conn A sends 100 more and all 100 arrive (0% loss).
        // Conn B sends 100 more and only 50 arrive (50% loss).
        reg.record_conn_pong(
            conn_clean,
            src,
            dst,
            TransportKind::Tcp,
            t0 + Duration::from_secs(1),
            25_000,
            1_100,
            1_100_000,
            550_000,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                1_100,
                1_100_000,
            )),
        );
        reg.record_conn_pong(
            conn_lossy,
            src,
            dst,
            TransportKind::Udp,
            t0 + Duration::from_secs(1),
            15_000,
            200,
            200_000,
            100_000,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                150,
                150_000,
            )),
        );

        let eval_clean = reg.evaluate_conn(conn_clean).unwrap();
        let eval_lossy = reg.evaluate_conn(conn_lossy).unwrap();

        assert!(
            eval_clean.snapshot.effective_loss_rate() < 1e-6,
            "clean conn should have 0% loss, got {}",
            eval_clean.snapshot.effective_loss_rate()
        );
        assert!(
            (eval_lossy.snapshot.effective_loss_rate() - 0.50).abs() < 1e-6,
            "lossy conn should have 50% loss, got {}",
            eval_lossy.snapshot.effective_loss_rate()
        );

        // evaluate_link aggregates the best healthy conn (conn_clean, 25ms, 0% loss)
        // rather than the 50%-loss UDP conn.
        let link_eval = reg.evaluate_link(src, dst).unwrap();
        assert_eq!(link_eval.transport, TransportKind::Tcp);
        assert!(link_eval.cost.total < eval_lossy.cost.total);
        assert!(reg.version() > v0);
    }

    #[test]
    fn passive_car_penalty_expires_but_idle_route_cost_stays_damped() {
        use crate::peers::path::quality::{UdpQosMicroTrain, UdpQosMicroTrainConfig};

        let reg = PathQualityRegistry::default();
        let src: PeerId = 3001;
        let dst: PeerId = 4002;
        let conn_udp = PeerConnId::new_v4();
        let t0 = Instant::now();

        // 1. Idle baseline: 15ms RTT, 0% small-ping loss, idle micro-train fits in 16KB TBF burst
        //    and falsely reports ~600Mbps.
        reg.record_conn_pong(
            conn_udp,
            src,
            dst,
            TransportKind::Udp,
            t0,
            15_000,
            10,
            1_000,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                10,
                1_000,
            )),
        );
        let idle_train = UdpQosMicroTrain::evaluate_with_dispersion(
            UdpQosMicroTrainConfig::default(),
            15.0,
            &[Some(15.0), Some(15.0), Some(15.0), Some(15.1)],
            Some(Duration::from_micros(50)),
        );
        reg.record_conn_qos_train(conn_udp, idle_train, t0 + Duration::from_secs(1));

        // 2. Clean 5Mbps app stream with 0% loss and flat 15ms RTT must NOT false-trigger CAR.
        let eval_clean_5m = reg.record_conn_pong(
            conn_udp,
            src,
            dst,
            TransportKind::Udp,
            t0 + Duration::from_secs(2),
            15_000,
            510,
            626_000,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                510,
                626_000,
            )),
        );
        assert!(!eval_clean_5m.snapshot.qos_throttled);
        assert_eq!(eval_clean_5m.state, PathState::Healthy);

        // 3. Hardware CAR 5mbit under iperf3: 0% small-ping loss, 15ms RTT, 5Mbps goodput,
        //    1.6% in-band tail drops -> flags QoS and raises the cost above a clean relay.
        let eval_car_1 = reg.record_conn_pong(
            conn_udp,
            src,
            dst,
            TransportKind::Udp,
            t0 + Duration::from_secs(3),
            15_000,
            1_010,
            1_256_000,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                1_002,
                1_246_000,
            )),
        );
        assert!(
            eval_car_1.snapshot.qos_throttled,
            "5mbit CAR with 0.8% data loss must flag qos_throttled"
        );
        assert_eq!(eval_car_1.state, PathState::Degraded);
        assert!(
            eval_car_1.cost.total > 200.0,
            "5mbit CAR link ({:.1}) must decisively lose to 34ms clean BGP relay",
            eval_car_1.cost.total
        );

        let impaired_cost = reg.advertised_link_cost(src, dst).unwrap();
        assert!(impaired_cost > 200);
        assert!(reg.holding_link_recovery(src, dst));

        // 4. Sustained CAR remains degraded while keepalives can still reach the peer.
        let eval_car_2 = reg.record_conn_pong(
            conn_udp,
            src,
            dst,
            TransportKind::Udp,
            t0 + Duration::from_secs(4),
            15_000,
            1_510,
            1_886_000,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                1_494,
                1_866_000,
            )),
        );
        assert_eq!(eval_car_2.state, PathState::Degraded);

        // 5. Idle keepalive Pongs during the 5-minute sticky UDP QoS cooldown must NOT
        //    clear qos_throttled or readvertise recovery.
        let eval_idle = reg.record_conn_pong(
            conn_udp,
            src,
            dst,
            TransportKind::Udp,
            t0 + Duration::from_secs(34),
            15_000,
            1_515,
            1_886_500,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                1_499,
                1_866_500,
            )),
        );
        assert!(eval_idle.snapshot.qos_throttled);
        assert_eq!(eval_idle.state, PathState::Degraded);
        assert_eq!(reg.advertised_link_cost(src, dst), Some(impaired_cost));
    }

    #[test]
    fn udp_qos_sticky_cooldown_blocks_idle_recovery_and_escalates_backoff() {
        let reg = PathQualityRegistry::default();
        let src: PeerId = 5001;
        let dst: PeerId = 6002;
        let conn_udp = PeerConnId::new_v4();
        let t0 = Instant::now();

        // Baseline clean idle pong.
        reg.record_conn_pong(
            conn_udp,
            src,
            dst,
            TransportKind::Udp,
            t0,
            20_000,
            10,
            1_000,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                10,
                1_000,
            )),
        );

        // Severe UDP QoS burst: 100 pkts sent, only 20 received (80% loss, ~1 Mbps).
        let collapse_1 = reg.record_conn_pong(
            conn_udp,
            src,
            dst,
            TransportKind::Udp,
            t0 + Duration::from_secs(1),
            25_000,
            110,
            121_000,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                30,
                25_000,
            )),
        );
        assert!(collapse_1.snapshot.qos_throttled);
        assert_eq!(collapse_1.state, PathState::Degraded);

        // Repeated clean idle keepalives at +30s, +90s, +115s must NEVER clear 2m strike-1 cooldown.
        let mut tx_pkts = 110u64;
        let mut rx_pkts = 30u64;
        let mut bytes = 121_000u64;
        for secs in [30u64, 90, 115] {
            tx_pkts += 5;
            rx_pkts += 5;
            bytes += 500;
            let eval = reg.record_conn_pong(
                conn_udp,
                src,
                dst,
                TransportKind::Udp,
                t0 + Duration::from_secs(secs),
                20_000,
                tx_pkts,
                bytes,
                500,
                Some(PingTelemetryTail::new(
                    TELEMETRY_FLAG_REMOTE_COUNTERS,
                    0,
                    0,
                    rx_pkts,
                    bytes,
                )),
            );
            assert!(
                eval.snapshot.qos_throttled,
                "idle pong at +{secs}s must not clear 2m UDP QoS cooldown"
            );
            assert_eq!(eval.state, PathState::Degraded);
        }

        // Reconnected/re-punched UDP PeerConnId on the same link inherits active cooldown immediately.
        let conn_udp_reconnected = PeerConnId::new_v4();
        let inherited = reg.record_conn_pong(
            conn_udp_reconnected,
            src,
            dst,
            TransportKind::Udp,
            t0 + Duration::from_secs(116),
            20_000,
            5,
            500,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                5,
                500,
            )),
        );
        assert!(
            inherited.snapshot.qos_throttled,
            "new UDP PeerConnId must inherit link-level UDP QoS cooldown"
        );
        assert_eq!(inherited.state, PathState::Degraded);

        // After 2m cooldown expires (+125s), a second collapse escalates cooldown to 5m (300s).
        tx_pkts += 100;
        rx_pkts += 20;
        bytes += 120_000;
        let collapse_2 = reg.record_conn_pong(
            conn_udp,
            src,
            dst,
            TransportKind::Udp,
            t0 + Duration::from_secs(125),
            25_000,
            tx_pkts,
            bytes,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                rx_pkts,
                bytes - 96_000,
            )),
        );
        assert!(collapse_2.snapshot.qos_throttled);

        // At +125 + 240 = +365s (4m after strike 2), still locked inside 5m cooldown!
        tx_pkts += 5;
        rx_pkts += 5;
        bytes += 500;
        let still_cooled = reg.record_conn_pong(
            conn_udp,
            src,
            dst,
            TransportKind::Udp,
            t0 + Duration::from_secs(365),
            20_000,
            tx_pkts,
            bytes,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                rx_pkts,
                bytes,
            )),
        );
        assert!(
            still_cooled.snapshot.qos_throttled,
            "second strike must hold 5m cooldown at +240s"
        );

        // Remote IP change (e.g. mobile/PPPoE reconnect) invalidates stale cooldown immediately.
        reg.record_conn_remote_ip(conn_udp, std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1)));
        reg.record_conn_remote_ip(conn_udp, std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 2)));
        let after_ip_change = reg.record_conn_pong(
            conn_udp,
            src,
            dst,
            TransportKind::Udp,
            t0 + Duration::from_secs(366),
            20_000,
            tx_pkts + 5,
            bytes + 500,
            500,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                rx_pkts + 5,
                bytes + 500,
            )),
        );
        assert!(
            !after_ip_change.snapshot.qos_throttled,
            "remote IP change must clear stale UDP QoS cooldown"
        );
    }

    #[test]
    fn listener_cost_hint_url_increases_conn_and_advertised_ospf_cost_by_50() {
        let reg = PathQualityRegistry::default();
        let t0 = Instant::now();
        let src: PeerId = 9001;
        let dst_plain: PeerId = 9002;
        let dst_hinted: PeerId = 9003;
        let conn_plain = PeerConnId::new_v4();
        let conn_hinted = PeerConnId::new_v4();

        reg.register_conn_for_link(conn_plain, src, dst_plain, TransportKind::Tcp);
        reg.register_conn_for_link(conn_hinted, src, dst_hinted, TransportKind::Tcp);

        let plain_url = url::Url::parse("tcp://203.0.113.10:11010").unwrap();
        let hinted_url = url::Url::parse("tcp://203.0.113.11:11010?cost=50").unwrap();
        reg.record_conn_listener_url(conn_plain, &plain_url);
        reg.record_conn_listener_url(conn_hinted, &hinted_url);

        let eval_plain = reg.record_conn_pong(
            conn_plain,
            src,
            dst_plain,
            TransportKind::Tcp,
            t0,
            20_000,
            10,
            10_000,
            10_000,
            None,
        );
        let eval_hinted = reg.record_conn_pong(
            conn_hinted,
            src,
            dst_hinted,
            TransportKind::Tcp,
            t0,
            20_000,
            10,
            10_000,
            10_000,
            None,
        );

        assert!(
            ((eval_hinted.cost.total - eval_plain.cost.total) - 50.0).abs() < 1e-6,
            "expected ?cost=50 listener to add +50ms to EffectiveCost: plain={}, hinted={}",
            eval_plain.cost.total,
            eval_hinted.cost.total
        );
        assert_eq!(
            eval_hinted.cost.as_ospf_cost_i32() - eval_plain.cost.as_ospf_cost_i32(),
            50,
            "expected ?cost=50 listener to add +50 to OSPF cost"
        );
        assert_eq!(
            eval_hinted.cost.as_selection_cost_us() - eval_plain.cost.as_selection_cost_us(),
            50_000,
            "expected ?cost=50 listener to add +50_000us to selection cost"
        );
        let adv_plain = reg.advertised_link_cost(src, dst_plain).unwrap();
        let adv_hinted = reg.advertised_link_cost(src, dst_hinted).unwrap();
        let expected_adv_hinted =
            LinkMonitor::global().damper_config().quantize(eval_hinted.cost.total);
        assert_eq!(
            adv_hinted, expected_adv_hinted,
            "advertised OSPF link cost should match quantized EffectiveCost with +50ms hint: plain={adv_plain}, hinted={adv_hinted}"
        );
        assert!(
            adv_hinted >= adv_plain + 50,
            "expected ?cost=50 listener to increase advertised OSPF link cost by at least 50: plain={adv_plain}, hinted={adv_hinted}"
        );
    }

    #[test]
    fn evaluate_link_and_conn_cache_hits_ttl_expiry_and_invalidates_on_mutations() {
        let reg = PathQualityRegistry::default();
        let src: PeerId = 7001;
        let dst: PeerId = 7002;
        let conn_fast = PeerConnId::new_v4();
        let conn_slow = PeerConnId::new_v4();
        let t0 = Instant::now();

        // Unknown link returns None and does not populate the cache.
        assert!(reg.evaluate_link_cached(src, dst, t0).is_none());
        assert!(!reg.cached_link_evals.contains_key(&(src, dst)));

        reg.record_conn_pong(
            conn_fast,
            src,
            dst,
            TransportKind::Udp,
            t0,
            10_000,
            10,
            1_000,
            1_000,
            None,
        );
        reg.record_conn_pong(
            conn_slow,
            src,
            dst,
            TransportKind::Tcp,
            t0,
            60_000,
            10,
            1_000,
            1_000,
            None,
        );

        // First evaluation populates both caches.
        let link_eval_1 = reg.evaluate_link_cached(src, dst, t0).unwrap();
        let conn_eval_1 = reg.evaluate_conn_cached(conn_fast, t0).unwrap();
        assert_eq!(link_eval_1.transport, TransportKind::Udp);
        assert_eq!(reg.cached_link_evals.get(&(src, dst)).unwrap().0, t0);
        assert_eq!(reg.cached_conn_evals.get(&conn_fast).unwrap().0, t0);

        // Within TTL (100ms < 250ms): cache hit keeps original cached_at timestamp and value.
        let t_hit = t0 + Duration::from_millis(100);
        let link_eval_hit = reg.evaluate_link_cached(src, dst, t_hit).unwrap();
        let conn_eval_hit = reg.evaluate_conn_cached(conn_fast, t_hit).unwrap();
        assert_eq!(reg.cached_link_evals.get(&(src, dst)).unwrap().0, t0);
        assert_eq!(reg.cached_conn_evals.get(&conn_fast).unwrap().0, t0);
        assert_eq!(
            link_eval_hit.cost.as_selection_cost_us(),
            link_eval_1.cost.as_selection_cost_us()
        );
        assert_eq!(
            conn_eval_hit.cost.as_selection_cost_us(),
            conn_eval_1.cost.as_selection_cost_us()
        );

        // At TTL expiry (250ms): recomputes and updates cached_at.
        let t_expired = t0 + EVAL_CACHE_TTL;
        let _ = reg.evaluate_link_cached(src, dst, t_expired).unwrap();
        let _ = reg.evaluate_conn_cached(conn_fast, t_expired).unwrap();
        assert_eq!(reg.cached_link_evals.get(&(src, dst)).unwrap().0, t_expired);
        assert_eq!(reg.cached_conn_evals.get(&conn_fast).unwrap().0, t_expired);

        // Listener cost hint invalidates immediately.
        reg.record_conn_listener_cost_hint_ms(conn_fast, 200);
        assert!(!reg.cached_link_evals.contains_key(&(src, dst)));
        assert!(!reg.cached_conn_evals.contains_key(&conn_fast));
        let link_after_hint = reg.evaluate_link_cached(src, dst, t_expired).unwrap();
        // With +200ms penalty on conn_fast, conn_slow (60ms TCP) becomes the best link conn.
        assert_eq!(link_after_hint.transport, TransportKind::Tcp);

        // New ping sample invalidates immediately and reflects updated RTT.
        reg.record_conn_pong(
            conn_slow,
            src,
            dst,
            TransportKind::Tcp,
            t0 + Duration::from_secs(1),
            120_000,
            20,
            2_000,
            2_000,
            None,
        );
        assert!(!reg.cached_link_evals.contains_key(&(src, dst)));
        assert!(!reg.cached_conn_evals.contains_key(&conn_slow));
        let link_after_pong = reg
            .evaluate_link_cached(src, dst, t0 + Duration::from_secs(1))
            .unwrap();
        assert!(link_after_pong.cost.total > link_after_hint.cost.total);

        // Removing conn_slow invalidates immediately and falls back to conn_fast.
        reg.remove_conn(&conn_slow);
        assert!(!reg.cached_link_evals.contains_key(&(src, dst)));
        assert!(!reg.cached_conn_evals.contains_key(&conn_slow));
        let link_after_remove_slow = reg
            .evaluate_link_cached(src, dst, t0 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(link_after_remove_slow.transport, TransportKind::Udp);

        // Removing the last conn invalidates immediately and returns None.
        reg.remove_conn(&conn_fast);
        assert!(!reg.cached_link_evals.contains_key(&(src, dst)));
        assert!(!reg.cached_conn_evals.contains_key(&conn_fast));
        assert!(reg
            .evaluate_link_cached(src, dst, t0 + Duration::from_secs(1))
            .is_none());
        assert!(reg
            .evaluate_conn_cached(conn_fast, t0 + Duration::from_secs(1))
            .is_none());
    }
}
