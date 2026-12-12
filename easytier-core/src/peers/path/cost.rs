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

impl EffectiveCost {
    pub fn compute(input: EffectiveCostInput) -> Self {
        let rtt_p50 = input.rtt_p50_ms.max(0.0);
        let rtt_p95 = input.rtt_p95_ms.max(rtt_p50);
        let tail_jitter_penalty = 2.0 * (rtt_p95 - rtt_p50);
        let lp = loss_penalty(input.loss_rate);
        let cp = congestion_penalty(rtt_p50, input.baseline_rtt_ms, input.qos_throttled);
        let tb = input
            .transport_bias_override
            .unwrap_or_else(|| input.transport.default_bias());
        let state_penalty = match input.state {
            Some(s) if s.is_unusable() => LOCKED_PATH_COST_PENALTY,
            _ => 0.0,
        };
        let total = (rtt_p50 + tail_jitter_penalty + lp + cp + tb + state_penalty).max(0.0);
        Self {
            rtt_p50_ms: rtt_p50,
            tail_jitter_penalty,
            loss_penalty: lp,
            congestion_penalty: cp,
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
        Self::compute(EffectiveCostInput {
            rtt_p50_ms: snap.effective_rtt_p50_ms(),
            rtt_p95_ms: snap.effective_rtt_p95_ms(),
            baseline_rtt_ms: snap.baseline_rtt_ms,
            loss_rate: snap.effective_loss_rate(),
            qos_throttled: snap.qos_throttled || snap.mtu_blackhole,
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
}
