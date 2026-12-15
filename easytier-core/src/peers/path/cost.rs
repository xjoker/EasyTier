//! Composite nonlinear `EffectiveCost` path scoring.
//!
//! Formula:
//! ```text
//! EffectiveCost = rtt_p50 + 2.0 * (rtt_p95 - rtt_p50)
//!                 + loss_penalty(p_data)
//!                 + congestion_penalty
//!                 + reference_bytes * 8 / capacity        (per traffic class)
//!                 + transport_bias
//! ```
//! `capacity` is the conservative (confidence-shrunk) estimate from the link monitor's
//! max filter, or `assumed_capacity_bps` for a never-measured link.
//! where:
//! - `p <= 0.3%`           => `0.0`
//! - `0.3% < p <= 2.0%`    => `4000.0 * (p - 0.003)`
//! - `p > 2.0%`            => `68.0 + 10000.0 * (p - 0.02)`
//!
//! Example:
//! - 15ms RTT (p95=25ms), 4% loss throttled UDP P2P => `15 + 20 + 268 = 303`
//! - 30ms RTT (p95=32ms), 0% loss clean BGP relay   => `30 + 4 + 0 = 34`

use super::{fsm::PathState, quality::PathQualitySnapshot};

/// Additional penalty applied when a path is in `Failed` or `Locked` state so healthy
/// alternatives always outrank it in OSPF / exit / connection selection.
pub const LOCKED_PATH_COST_PENALTY: f64 = 100_000.0;
/// Maximum untrusted listener relay cost hint penalty (`0..=10_000 ms`, additive only).
pub const MAX_LISTENER_RELAY_COST_HINT_MS: u32 = 10_000;
/// Penalty applied when a 1,280B UDP QoS micro-train flags ISP shaping.
pub const QOS_THROTTLE_CONGESTION_PENALTY: f64 = 200.0;
/// Active-load goodput below which a lossy UDP link is suspected of CAR policing.
pub const BANDWIDTH_FLOOR_BPS: f64 = 10_000_000.0;
/// Active-load goodput ceiling (8 Mbps) below which a UDP link experiencing data loss
/// or queueing pressure is classified as CAR/token-bucket throttled.
pub const CAR_GOODPUT_CEILING_BPS: f64 = 8_000_000.0;
/// Minimum delivered goodput (1 Mbps) before treating passive goodput as active load
/// (prevents penalizing idle healthy links that only exchange 44B keepalive pings).
pub const ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS: f64 = 1_000_000.0;
/// Capacity floor for the serialization term so a near-zero estimate cannot overflow.
const MIN_CAPACITY_BPS: f64 = 1_000.0;

/// Traffic class a cost is computed for. Each class charges the time to serialize
/// its reference flow over the link's capacity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficClass {
    /// Interactive traffic: small reference flow (default 16 KiB), RTT dominates.
    #[default]
    Latency,
    /// Bulk transfers: large reference flow (default 4 MiB), capacity dominates.
    Bulk,
}

impl TrafficClass {
    pub const ALL: [Self; 2] = [Self::Latency, Self::Bulk];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Latency => "latency",
            Self::Bulk => "bulk",
        }
    }
}

/// Parameters of the per-class capacity term.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CostModel {
    pub route_class: TrafficClass,
    pub latency_reference_bytes: u64,
    pub bulk_reference_bytes: u64,
    pub assumed_capacity_bps: f64,
}

impl Default for CostModel {
    fn default() -> Self {
        super::link_monitor::LinkMonitorConfig::default().cost_model()
    }
}

impl CostModel {
    /// The model of the process-wide link monitor configuration.
    pub fn current() -> Self {
        super::link_monitor::LinkMonitor::global().cost_model()
    }

    pub fn reference_bytes(&self, class: TrafficClass) -> u64 {
        match class {
            TrafficClass::Latency => self.latency_reference_bytes,
            TrafficClass::Bulk => self.bulk_reference_bytes,
        }
    }
}

/// Cost of one link for both traffic classes.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ClassCosts {
    pub latency: f64,
    pub bulk: f64,
}

impl ClassCosts {
    pub fn get(&self, class: TrafficClass) -> f64 {
        match class {
            TrafficClass::Latency => self.latency,
            TrafficClass::Bulk => self.bulk,
        }
    }
}

/// Transport category used for optional bias tuning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransportKind {
    #[default]
    Unknown,
    Tcp,
    Quic,
    Udp,
    Ws,
    Wss,
    Wg,
    FakeTcp,
    Relay,
    Proxy,
}

impl TransportKind {
    pub fn from_tunnel_type(tunnel_type: &str) -> Self {
        match tunnel_type.to_ascii_lowercase().as_str() {
            "tcp" => Self::Tcp,
            "quic" => Self::Quic,
            "udp" => Self::Udp,
            "ws" => Self::Ws,
            "wss" => Self::Wss,
            "wg" => Self::Wg,
            "faketcp" => Self::FakeTcp,
            "relay" => Self::Relay,
            "ss2022" | "vless" | "tcp+proxy" | "ws+proxy" | "wss+proxy" => Self::Proxy,
            _ => Self::Unknown,
        }
    }

    /// Default transport bias in ms-equivalent cost units.
    pub fn default_bias(self) -> f64 {
        0.0
    }
}

/// Inputs to compute [`EffectiveCost`].
#[derive(Clone, Copy, Debug, Default)]
pub struct EffectiveCostInput {
    pub rtt_p50_ms: f64,
    pub rtt_p95_ms: f64,
    pub baseline_rtt_ms: f64,
    pub loss_rate: f64,
    pub qos_throttled: bool,
    /// Conservative capacity estimate; `None` means never measured.
    pub capacity_bps: Option<f64>,
    /// Reference flow size of the traffic class; `0` disables the capacity term.
    pub reference_bytes: u64,
    /// Capacity charged when `capacity_bps` is `None`.
    pub assumed_capacity_bps: f64,
    pub transport: TransportKind,
    pub transport_bias_override: Option<f64>,
    pub state: Option<PathState>,
}

/// Breakdown of the composite effective cost.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct EffectiveCost {
    pub rtt_p50_ms: f64,
    pub tail_jitter_penalty: f64,
    pub loss_penalty: f64,
    pub congestion_penalty: f64,
    pub capacity_penalty: f64,
    pub transport_bias: f64,
    pub state_penalty: f64,
    pub total: f64,
}

/// Sanitizes an untrusted listener relay cost hint into a non-negative additive penalty
/// in `0..=MAX_LISTENER_RELAY_COST_HINT_MS` (`0..=10_000 ms`).
///
/// Negative values are clamped to `0` so untrusted wire hints can never act as a
/// route-hijack discount or override `node_zone`, `p2p_groups`, or `avoid_relay_data`.
pub fn sanitize_listener_relay_cost_hint_ms(raw_hint_ms: i64) -> u32 {
    raw_hint_ms.clamp(0, i64::from(MAX_LISTENER_RELAY_COST_HINT_MS)) as u32
}

/// Parses an optional non-negative additive relay cost hint (`relay_cost` or `cost`, in ms)
/// from a listener URL query string, clamped to `0..=MAX_LISTENER_RELAY_COST_HINT_MS`.
pub fn parse_listener_relay_cost_hint_ms(url: &url::Url) -> u32 {
    url.query_pairs()
        .find(|(k, _)| k == "relay_cost" || k == "cost")
        .and_then(|(_, v)| v.trim().parse::<i64>().ok())
        .map(sanitize_listener_relay_cost_hint_ms)
        .unwrap_or(0)
}

/// Piecewise-linear nonlinear loss penalty:
/// - `p <= 0.3%`        => `0`
/// - `0.3% < p <= 2.0%` => `4000 * (p - 0.003)`
/// - `p > 2.0%`         => `68 + 10000 * (p - 0.02)`
pub fn loss_penalty(p_data: f64) -> f64 {
    let p = p_data.clamp(0.0, 1.0);
    if p <= 0.003 {
        0.0
    } else if p <= 0.02 {
        4000.0 * (p - 0.003)
    } else {
        68.0 + 10_000.0 * (p - 0.02)
    }
}

/// Congestion penalty from QoS micro-train throttling or sustained RTT inflation (>2x baseline).
pub fn congestion_penalty(rtt_p50_ms: f64, baseline_rtt_ms: f64, qos_throttled: bool) -> f64 {
    let mut penalty = if qos_throttled {
        QOS_THROTTLE_CONGESTION_PENALTY
    } else {
        0.0
    };
    if baseline_rtt_ms > 0.0 && rtt_p50_ms > 2.0 * baseline_rtt_ms {
        let excess_ratio = ((rtt_p50_ms / baseline_rtt_ms) - 2.0).min(10.0);
        penalty += 50.0 * excess_ratio;
    }
    penalty
}

/// Milliseconds to serialize `reference_bytes` over the link capacity.
pub fn capacity_penalty(
    reference_bytes: u64,
    capacity_bps: Option<f64>,
    assumed_capacity_bps: f64,
) -> f64 {
    if reference_bytes == 0 {
        return 0.0;
    }
    let bps = capacity_bps
        .filter(|b| b.is_finite() && *b > 0.0)
        .unwrap_or(assumed_capacity_bps);
    if !bps.is_finite() || bps <= 0.0 {
        return 0.0;
    }
    reference_bytes as f64 * 8.0 * 1000.0 / bps.max(MIN_CAPACITY_BPS)
}

impl EffectiveCost {
    pub fn compute(input: EffectiveCostInput) -> Self {
        let rtt_p50 = input.rtt_p50_ms.max(0.0);
        let rtt_p95 = input.rtt_p95_ms.max(rtt_p50);
        let tail_jitter_penalty = 2.0 * (rtt_p95 - rtt_p50);
        let lp = loss_penalty(input.loss_rate);
        let cp = congestion_penalty(rtt_p50, input.baseline_rtt_ms, input.qos_throttled);
        let bp = capacity_penalty(
            input.reference_bytes,
            input.capacity_bps,
            input.assumed_capacity_bps,
        );
        let tb = input
            .transport_bias_override
            .unwrap_or_else(|| input.transport.default_bias());
        let state_penalty = match input.state {
            Some(s) if s.is_unusable() => LOCKED_PATH_COST_PENALTY,
            _ => 0.0,
        };
        let total = (rtt_p50 + tail_jitter_penalty + lp + cp + bp + tb + state_penalty).max(0.0);
        Self {
            rtt_p50_ms: rtt_p50,
            tail_jitter_penalty,
            loss_penalty: lp,
            congestion_penalty: cp,
            capacity_penalty: bp,
            transport_bias: tb,
            state_penalty,
            total,
        }
    }

    /// Cost of the configured route class under the process-wide [`CostModel`].
    pub fn from_snapshot(
        snap: &PathQualitySnapshot,
        state: PathState,
        transport: TransportKind,
    ) -> Self {
        let model = CostModel::current();
        Self::from_snapshot_for_class(snap, state, transport, &model, model.route_class)
    }

    pub fn class_costs(
        snap: &PathQualitySnapshot,
        state: PathState,
        transport: TransportKind,
        model: &CostModel,
    ) -> ClassCosts {
        let cost =
            |class| Self::from_snapshot_for_class(snap, state, transport, model, class).total;
        ClassCosts {
            latency: cost(TrafficClass::Latency),
            bulk: cost(TrafficClass::Bulk),
        }
    }

    pub fn from_snapshot_for_class(
        snap: &PathQualitySnapshot,
        state: PathState,
        transport: TransportKind,
        model: &CostModel,
        class: TrafficClass,
    ) -> Self {
        let gp = snap.fast_5s.delivered_goodput_bps;
        let car_throttled = transport == TransportKind::Udp && snap.is_active_car_throttled();
        let has_congestion_signal = snap.qos_throttled
            || car_throttled
            || snap.rtt_inflation_ratio() > 1.5
            || snap.effective_loss_rate() > 0.003;
        // Under congested load the current goodput is the tightest capacity bound: the
        // max filter may still hold a peak from before a policer engaged.
        let congested_goodput_bps =
            (gp >= ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS && has_congestion_signal).then_some(gp);
        let estimate_bps = snap.capacity.map(|c| c.conservative_bps());
        let capacity_bps = match (estimate_bps, congested_goodput_bps) {
            (Some(est), Some(cgp)) => Some(est.min(cgp)),
            (est, cgp) => est.or(cgp),
        };
        Self::compute(EffectiveCostInput {
            rtt_p50_ms: snap.effective_rtt_p50_ms(),
            rtt_p95_ms: snap.effective_rtt_p95_ms(),
            baseline_rtt_ms: snap.baseline_rtt_ms,
            loss_rate: snap.effective_loss_rate(),
            qos_throttled: snap.qos_throttled || snap.mtu_blackhole || car_throttled,
            capacity_bps,
            reference_bytes: model.reference_bytes(class),
            assumed_capacity_bps: model.assumed_capacity_bps,
            transport,
            transport_bias_override: None,
            state: Some(state),
        })
    }

    /// Applies an untrusted listener relay cost hint as a strictly non-negative additive
    /// penalty (`0..=10_000 ms`). Never reduces cost and never overrides locked/failed state.
    pub fn with_listener_cost_hint(mut self, raw_hint_ms: i64) -> Self {
        let penalty = f64::from(sanitize_listener_relay_cost_hint_ms(raw_hint_ms));
        self.total += penalty;
        self
    }

    /// Converts the effective cost to integer millisecond-equivalent units (`>= 1`) for OSPF.
    pub fn as_ospf_cost_i32(&self) -> i32 {
        let rounded = self.total.round();
        if !rounded.is_finite() || rounded <= 1.0 {
            1
        } else if rounded >= i32::MAX as f64 {
            i32::MAX
        } else {
            rounded as i32
        }
    }

    /// Converts the effective cost to microsecond-equivalent units (`u64`) for `Peer::conn_selection_key`.
    pub fn as_selection_cost_us(&self) -> u64 {
        let scaled = (self.total * 1000.0).round();
        if !scaled.is_finite() || scaled <= 0.0 {
            0
        } else if scaled >= u64::MAX as f64 {
            u64::MAX
        } else {
            scaled as u64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_30ms_bgp_relay_decisively_beats_15ms_4pct_loss_udp_p2p() {
        let clean_bgp = EffectiveCost::compute(EffectiveCostInput {
            rtt_p50_ms: 30.0,
            rtt_p95_ms: 32.0,
            baseline_rtt_ms: 30.0,
            loss_rate: 0.0,
            qos_throttled: false,
            capacity_bps: None,
            reference_bytes: 0,
            assumed_capacity_bps: 0.0,
            transport: TransportKind::Tcp,
            transport_bias_override: None,
            state: Some(PathState::Healthy),
        });

        let throttled_p2p = EffectiveCost::compute(EffectiveCostInput {
            rtt_p50_ms: 15.0,
            rtt_p95_ms: 25.0,
            baseline_rtt_ms: 15.0,
            loss_rate: 0.04,
            qos_throttled: false,
            capacity_bps: None,
            reference_bytes: 0,
            assumed_capacity_bps: 0.0,
            transport: TransportKind::Udp,
            transport_bias_override: None,
            state: Some(PathState::Degraded),
        });

        assert!((clean_bgp.total - 34.0).abs() < 1e-6);
        assert!((throttled_p2p.total - 303.0).abs() < 1e-6);
        assert!(clean_bgp.total < throttled_p2p.total);
        assert!(clean_bgp.as_ospf_cost_i32() < throttled_p2p.as_ospf_cost_i32());
        assert!(clean_bgp.as_selection_cost_us() < throttled_p2p.as_selection_cost_us());
    }

    #[test]
    fn loss_penalty_piecewise_boundaries() {
        assert_eq!(loss_penalty(0.0), 0.0);
        assert_eq!(loss_penalty(0.003), 0.0);
        assert!((loss_penalty(0.01) - 28.0).abs() < 1e-6);
        assert!((loss_penalty(0.02) - 68.0).abs() < 1e-6);
        assert!((loss_penalty(0.04) - 268.0).abs() < 1e-6);
    }

    #[test]
    fn transport_kind_classifies_proxy_tunnel_types() {
        assert_eq!(TransportKind::from_tunnel_type("ss2022"), TransportKind::Proxy);
        assert_eq!(TransportKind::from_tunnel_type("vless"), TransportKind::Proxy);
        assert_eq!(
            TransportKind::from_tunnel_type("tcp+proxy"),
            TransportKind::Proxy
        );
        assert_eq!(
            TransportKind::from_tunnel_type("ws+proxy"),
            TransportKind::Proxy
        );
        assert_eq!(
            TransportKind::from_tunnel_type("wss+proxy"),
            TransportKind::Proxy
        );
        assert_eq!(
            TransportKind::from_tunnel_type("SS2022"),
            TransportKind::Proxy
        );
    }

    fn class_cost(rtt_ms: f64, capacity_mbps: Option<f64>, class: TrafficClass) -> f64 {
        let model = CostModel::default();
        EffectiveCost::compute(EffectiveCostInput {
            rtt_p50_ms: rtt_ms,
            rtt_p95_ms: rtt_ms + 1.0,
            baseline_rtt_ms: rtt_ms,
            capacity_bps: capacity_mbps.map(|m| m * 1e6),
            reference_bytes: model.reference_bytes(class),
            assumed_capacity_bps: model.assumed_capacity_bps,
            transport: TransportKind::Tcp,
            state: Some(PathState::Healthy),
            ..Default::default()
        })
        .total
    }

    /// The four latency x bandwidth combinations, with the expected winner per class.
    #[test]
    fn class_cost_orders_all_four_latency_bandwidth_combos() {
        use TrafficClass::{Bulk, Latency};
        // (rtt ms, capacity Mbps)
        let low_rtt_low_bw = (5.0, Some(4.0));
        let low_rtt_high_bw = (5.0, Some(500.0));
        let high_rtt_low_bw = (80.0, Some(4.0));
        let high_rtt_high_bw = (80.0, Some(500.0));
        let c = |(rtt, bw): (f64, Option<f64>), class| class_cost(rtt, bw, class);

        // Low/low vs high/high is where the classes disagree.
        assert!(c(low_rtt_low_bw, Latency) < c(high_rtt_high_bw, Latency));
        assert!(c(high_rtt_high_bw, Bulk) < c(low_rtt_low_bw, Bulk));
        // Dominated combos lose in both classes.
        for class in TrafficClass::ALL {
            assert!(c(low_rtt_high_bw, class) < c(low_rtt_low_bw, class));
            assert!(c(low_rtt_high_bw, class) < c(high_rtt_high_bw, class));
            assert!(c(low_rtt_low_bw, class) < c(high_rtt_low_bw, class));
            assert!(c(high_rtt_high_bw, class) < c(high_rtt_low_bw, class));
        }
        // A 2 Mbps link is slow even for interactive traffic: 16 KiB takes 65 ms.
        assert!(c((5.0, Some(2.0)), Latency) > c((40.0, Some(500.0)), Latency));
        // Unknown capacity is charged at the assumed 100 Mbps, so a measured fat pipe
        // wins bulk while latency stays RTT-driven.
        assert!(c((20.0, Some(900.0)), Bulk) < c((20.0, None), Bulk));
        assert!(c((5.0, None), Latency) < c((20.0, Some(900.0)), Latency));
    }

    #[test]
    fn capacity_penalty_is_finite_for_degenerate_inputs() {
        assert_eq!(capacity_penalty(0, Some(1.0), 1.0), 0.0);
        assert_eq!(capacity_penalty(16_384, Some(f64::NAN), 0.0), 0.0);
        let tiny = capacity_penalty(4 << 20, Some(1e-9), 1e8);
        assert!(tiny.is_finite() && tiny > 1e6);
        let cost = EffectiveCost {
            total: tiny * 1e6,
            ..Default::default()
        };
        assert_eq!(cost.as_ospf_cost_i32(), i32::MAX);
    }

    #[test]
    fn car_5mbit_15ms_udp_loses_decisively_to_clean_30ms_bgp_relay() {
        use std::time::{Duration, Instant};

        use crate::peers::path::quality::{
            PathQualityTracker, PingTelemetryTail, TELEMETRY_FLAG_REMOTE_COUNTERS,
            UdpQosMicroTrain, UdpQosMicroTrainConfig,
        };

        let clean_relay = EffectiveCost::compute(EffectiveCostInput {
            rtt_p50_ms: 30.0,
            rtt_p95_ms: 32.0,
            baseline_rtt_ms: 30.0,
            loss_rate: 0.0,
            qos_throttled: false,
            capacity_bps: Some(500_000_000.0),
            reference_bytes: 0,
            assumed_capacity_bps: 0.0,
            transport: TransportKind::Tcp,
            transport_bias_override: None,
            state: Some(PathState::Healthy),
        });
        assert!((clean_relay.total - 34.0).abs() < 1e-6);

        // Case 1: 44B ping RTT=15ms / 0% loss, idle micro-train fit in 16KB TBF burst
        // (reported 600Mbps), then active traffic hits 5Mbps CAR with 1% tail drops.
        let t0 = Instant::now();
        let mut tracker = PathQualityTracker::new();
        tracker.record_pong(
            t0,
            15_000,
            100,
            128_000,
            0,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                100,
                128_000,
            )),
        );
        // Idle 4x1280B burst fits inside 16KB token bucket -> falsely high 600Mbps estimate.
        let idle_train = UdpQosMicroTrain::evaluate_with_dispersion(
            UdpQosMicroTrainConfig::default(),
            15.0,
            &[Some(15.0), Some(15.0), Some(15.0), Some(15.1)],
            Some(Duration::from_micros(50)),
        );
        tracker.record_qos_train(t0 + Duration::from_secs(2), idle_train);

        // Active 1s interval: sent 500 pkts (640KB), remote received 495 pkts (625KB = 5Mbps, 1% loss)
        // while 44B ping RTT stays 15ms.
        tracker.record_pong(
            t0 + Duration::from_secs(3),
            15_000,
            600,
            768_000,
            0,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                595,
                753_000,
            )),
        );
        let snap_goodput = tracker.snapshot(t0 + Duration::from_secs(3));
        let cost_goodput =
            EffectiveCost::from_snapshot(&snap_goodput, PathState::Healthy, TransportKind::Udp);
        let model = CostModel::default();
        let expected_ms = capacity_penalty(model.latency_reference_bytes, Some(5.0e6), 0.0);
        assert!(
            cost_goodput.capacity_penalty >= expected_ms * 0.9,
            "5Mbps CAR goodput must bound capacity despite the idle micro-train, got {:?}",
            cost_goodput
        );
        assert!(
            cost_goodput.total > clean_relay.total * 2.5,
            "15ms 5Mbps CAR link ({:.1}) must lose decisively to 30ms clean relay ({:.1})",
            cost_goodput.total,
            clean_relay.total
        );

        // Case 2: 4x1280B micro-train drops 2/4 packets under CAR policing while 44B RTT=15ms.
        let car_train = UdpQosMicroTrain::evaluate_with_dispersion(
            UdpQosMicroTrainConfig::default(),
            15.0,
            &[Some(15.0), Some(16.0), None, None],
            Some(Duration::from_millis(2)),
        );
        assert!(car_train.qos_throttled);
        tracker.record_qos_train(t0 + Duration::from_secs(4), car_train);
        let snap_burst = tracker.snapshot(t0 + Duration::from_secs(4));
        let cost_burst =
            EffectiveCost::from_snapshot(&snap_burst, PathState::Degraded, TransportKind::Udp);
        assert!(
            cost_burst.total > clean_relay.total * 10.0,
            "15ms CAR link dropping 2/4 burst probes ({:.1}) must be decisively worse than 30ms relay ({:.1})",
            cost_burst.total,
            clean_relay.total
        );
    }

    #[test]
    fn listener_relay_cost_hint_is_non_negative_additive_and_clamped() {
        assert_eq!(sanitize_listener_relay_cost_hint_ms(-500), 0);
        assert_eq!(sanitize_listener_relay_cost_hint_ms(i64::MIN), 0);
        assert_eq!(sanitize_listener_relay_cost_hint_ms(0), 0);
        assert_eq!(sanitize_listener_relay_cost_hint_ms(250), 250);
        assert_eq!(
            sanitize_listener_relay_cost_hint_ms(50_000),
            MAX_LISTENER_RELAY_COST_HINT_MS
        );

        let neg_url: url::Url = "tcp://1.2.3.4:11010?relay_cost=-999".parse().unwrap();
        let high_url: url::Url = "tcp://1.2.3.4:11010?cost=999999".parse().unwrap();
        let ok_url: url::Url = "udp://1.2.3.4:11010?relay_cost=350".parse().unwrap();
        let bad_url: url::Url = "tcp://1.2.3.4:11010?cost=nan".parse().unwrap();
        let plain_url: url::Url = "tcp://1.2.3.4:11010".parse().unwrap();

        assert_eq!(parse_listener_relay_cost_hint_ms(&neg_url), 0);
        assert_eq!(
            parse_listener_relay_cost_hint_ms(&high_url),
            MAX_LISTENER_RELAY_COST_HINT_MS
        );
        assert_eq!(parse_listener_relay_cost_hint_ms(&ok_url), 350);
        assert_eq!(parse_listener_relay_cost_hint_ms(&bad_url), 0);
        assert_eq!(parse_listener_relay_cost_hint_ms(&plain_url), 0);

        let base = EffectiveCost::compute(EffectiveCostInput {
            rtt_p50_ms: 20.0,
            rtt_p95_ms: 20.0,
            baseline_rtt_ms: 20.0,
            loss_rate: 0.0,
            qos_throttled: false,
            capacity_bps: None,
            reference_bytes: 0,
            assumed_capacity_bps: 0.0,
            transport: TransportKind::Tcp,
            transport_bias_override: None,
            state: Some(PathState::Healthy),
        });
        assert!((base.with_listener_cost_hint(-500).total - base.total).abs() < 1e-6);
        assert!((base.with_listener_cost_hint(350).total - (base.total + 350.0)).abs() < 1e-6);
        assert!(
            (base.with_listener_cost_hint(99_999).total
                - (base.total + f64::from(MAX_LISTENER_RELAY_COST_HINT_MS)))
            .abs()
                < 1e-6
        );
    }
}
