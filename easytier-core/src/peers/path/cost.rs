//! Composite nonlinear `EffectiveCost` path scoring.
//!
//! Formula:
//! ```text
//! EffectiveCost = rtt_p50 + 2.0 * (rtt_p95 - rtt_p50)
//!                 + loss_penalty(p_data)
//!                 + congestion_penalty
//!                 + transport_bias
//! ```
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
/// Penalty applied when a 1,280B UDP QoS micro-train flags ISP shaping.
pub const QOS_THROTTLE_CONGESTION_PENALTY: f64 = 200.0;
/// Capacity floor (10 Mbps) below which a bandwidth penalty is applied.
pub const BANDWIDTH_FLOOR_BPS: f64 = 10_000_000.0;
/// Active-load goodput ceiling (8 Mbps) below which a UDP link experiencing data loss
/// or queueing pressure is classified as CAR/token-bucket throttled.
pub const CAR_GOODPUT_CEILING_BPS: f64 = 8_000_000.0;
/// Minimum delivered goodput (1 Mbps) before treating passive goodput as active load
/// (prevents penalizing idle healthy links that only exchange 44B keepalive pings).
pub const ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS: f64 = 1_000_000.0;
/// Maximum bandwidth penalty in ms-equivalent cost units for severely throttled links.
pub const MAX_BANDWIDTH_PENALTY: f64 = 150.0;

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
    pub observed_capacity_bps: Option<f64>,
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
    pub bandwidth_penalty: f64,
    pub transport_bias: f64,
    pub state_penalty: f64,
    pub total: f64,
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

/// Bandwidth/capacity penalty when observed capacity or active-load goodput falls
/// below [`BANDWIDTH_FLOOR_BPS`] (10 Mbps).
pub fn bandwidth_penalty(observed_capacity_bps: Option<f64>) -> f64 {
    let Some(bps) = observed_capacity_bps else {
        return 0.0;
    };
    if !bps.is_finite() || bps <= 0.0 || bps >= BANDWIDTH_FLOOR_BPS {
        return 0.0;
    }
    let deficit = (1.0 - (bps / BANDWIDTH_FLOOR_BPS)).clamp(0.0, 1.0);
    MAX_BANDWIDTH_PENALTY * deficit
}

impl EffectiveCost {
    pub fn compute(input: EffectiveCostInput) -> Self {
        let rtt_p50 = input.rtt_p50_ms.max(0.0);
        let rtt_p95 = input.rtt_p95_ms.max(rtt_p50);
        let tail_jitter_penalty = 2.0 * (rtt_p95 - rtt_p50);
        let lp = loss_penalty(input.loss_rate);
        let cp = congestion_penalty(rtt_p50, input.baseline_rtt_ms, input.qos_throttled);
        let bp = bandwidth_penalty(input.observed_capacity_bps);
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
            bandwidth_penalty: bp,
            transport_bias: tb,
            state_penalty,
            total,
        }
    }

    pub fn from_snapshot(
        snap: &PathQualitySnapshot,
        state: PathState,
        transport: TransportKind,
    ) -> Self {
        let gp = snap.fast_5s.delivered_goodput_bps;
        let car_throttled = transport == TransportKind::Udp && snap.is_active_car_throttled();
        let has_congestion_signal = snap.qos_throttled
            || car_throttled
            || snap.rtt_inflation_ratio() > 1.5
            || snap.effective_loss_rate() > 0.003;
        let active_congested_goodput_bps = (gp > 0.0 && has_congestion_signal).then_some(gp);
        let active_fallback_goodput_bps =
            (gp >= ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS).then_some(gp);
        let observed_capacity_bps = match (
            snap.estimated_capacity_bps,
            active_congested_goodput_bps,
            active_fallback_goodput_bps,
        ) {
            // An idle micro-train can fit inside a CAR token bucket (e.g. 5KB < 16KB burst)
            // and report wire-speed capacity; under active congested load, take the tighter bound.
            (Some(est), Some(cgp), _) => Some(est.min(cgp)),
            (Some(est), None, _) => Some(est),
            (None, Some(cgp), _) => Some(cgp),
            (None, None, Some(fgp)) => Some(fgp),
            (None, None, None) => None,
        };
        Self::compute(EffectiveCostInput {
            rtt_p50_ms: snap.effective_rtt_p50_ms(),
            rtt_p95_ms: snap.effective_rtt_p95_ms(),
            baseline_rtt_ms: snap.baseline_rtt_ms,
            loss_rate: snap.effective_loss_rate(),
            qos_throttled: snap.qos_throttled || snap.mtu_blackhole || car_throttled,
            observed_capacity_bps,
            transport,
            transport_bias_override: None,
            state: Some(state),
        })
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
            observed_capacity_bps: None,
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
            observed_capacity_bps: None,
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

    #[test]
    fn effective_cost_penalizes_low_capacity_paths() {
        let fast_path = EffectiveCost::compute(EffectiveCostInput {
            rtt_p50_ms: 25.0,
            rtt_p95_ms: 27.0,
            baseline_rtt_ms: 25.0,
            loss_rate: 0.0,
            qos_throttled: false,
            observed_capacity_bps: Some(50_000_000.0), // 50 Mbps -> no penalty
            transport: TransportKind::Tcp,
            transport_bias_override: None,
            state: Some(PathState::Healthy),
        });
        let throttled_path = EffectiveCost::compute(EffectiveCostInput {
            rtt_p50_ms: 15.0,
            rtt_p95_ms: 17.0,
            baseline_rtt_ms: 15.0,
            loss_rate: 0.0,
            qos_throttled: false,
            observed_capacity_bps: Some(2_000_000.0), // 2 Mbps (< 10 Mbps floor)
            transport: TransportKind::Udp,
            transport_bias_override: None,
            state: Some(PathState::Healthy),
        });
        let idle_path = EffectiveCost::compute(EffectiveCostInput {
            rtt_p50_ms: 25.0,
            rtt_p95_ms: 27.0,
            baseline_rtt_ms: 25.0,
            loss_rate: 0.0,
            qos_throttled: false,
            observed_capacity_bps: None,
            transport: TransportKind::Tcp,
            transport_bias_override: None,
            state: Some(PathState::Healthy),
        });

        assert_eq!(fast_path.bandwidth_penalty, 0.0);
        assert_eq!(idle_path.bandwidth_penalty, 0.0);
        assert!(throttled_path.bandwidth_penalty > 100.0);
        assert!(
            fast_path.total < throttled_path.total,
            "50Mbps 25ms path ({}) must outrank 2Mbps 15ms policed path ({})",
            fast_path.total,
            throttled_path.total
        );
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
            observed_capacity_bps: Some(500_000_000.0),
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
        let cost_goodput = EffectiveCost::from_snapshot(
            &snap_goodput,
            PathState::Healthy,
            TransportKind::Udp,
        );
        assert!(
            cost_goodput.bandwidth_penalty >= 70.0,
            "5Mbps CAR goodput must incur bandwidth penalty despite stale idle estimate, got {:?}",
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
}
