//! `PathFsm`: hysteresis-based path health state machine with 5-minute anti-flap lock.
//!
//! Prevents throttled/lossy UDP links from flapping back into active selection
//! immediately after traffic drains and idle RTT looks clean again.

use std::time::{Duration, Instant};

use super::quality::PathQualitySnapshot;

/// Default 5-minute anti-flap lock duration after path failure or sustained QoS throttling.
pub const DEFAULT_LOCK_DURATION: Duration = Duration::from_secs(5 * 60);
/// Default minimum dwell time in `Degraded` before returning to `Healthy`.
pub const DEFAULT_DEGRADED_MIN_DWELL: Duration = Duration::from_secs(15);

/// Health state of a path/connection or exit route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathState {
    Healthy,
    Degraded,
    Failed,
    Locked { until: Instant },
}

impl PathState {
    pub fn is_locked(self) -> bool {
        matches!(self, Self::Locked { .. })
    }

    pub fn is_unusable(self) -> bool {
        matches!(self, Self::Failed | Self::Locked { .. })
    }
}

/// Tuning thresholds for [`PathFsm`].
#[derive(Clone, Copy, Debug)]
pub struct PathFsmConfig {
    /// Loss rate at or above which `Healthy` transitions to `Degraded` (default: 2%).
    pub degraded_loss_threshold: f64,
    /// Loss rate at or above which `Degraded` escalates to `Failed`/`Locked` (default: 5%).
    pub failed_loss_threshold: f64,
    /// Loss rate below which an observation counts as clean for recovery (default: 0.5%).
    pub recovery_loss_threshold: f64,
    /// RTT inflation ratio (fast p50 / baseline) indicating congestion/shaping (default: 2.5x).
    pub rtt_inflation_threshold: f64,
    /// Consecutive degraded observations in `Degraded` before escalating to `Failed`/`Locked`.
    pub degraded_strikes_to_lock: u32,
    /// Consecutive clean observations required to recover `Degraded -> Healthy`.
    pub recovery_clean_samples: u32,
    /// Duration of the `Locked` state (default: 5 minutes).
    pub lock_duration: Duration,
    /// Minimum time spent in `Degraded` before recovering to `Healthy`.
    pub degraded_min_dwell: Duration,
}

impl Default for PathFsmConfig {
    fn default() -> Self {
        Self {
            degraded_loss_threshold: 0.02,
            failed_loss_threshold: 0.05,
            recovery_loss_threshold: 0.005,
            rtt_inflation_threshold: 2.5,
            degraded_strikes_to_lock: 2,
            recovery_clean_samples: 3,
            lock_duration: DEFAULT_LOCK_DURATION,
            degraded_min_dwell: DEFAULT_DEGRADED_MIN_DWELL,
        }
    }
}

/// Hysteresis state machine tracking path health (`Healthy -> Degraded -> Failed -> Locked(5min)`).
#[derive(Clone, Debug)]
pub struct PathFsm {
    config: PathFsmConfig,
    state: PathState,
    state_entered_at: Instant,
    degraded_strikes: u32,
    clean_samples: u32,
}

impl Default for PathFsm {
    fn default() -> Self {
        Self::new(PathFsmConfig::default(), Instant::now())
    }
}

impl PathFsm {
    pub fn new(config: PathFsmConfig, now: Instant) -> Self {
        Self {
            config,
            state: PathState::Healthy,
            state_entered_at: now,
            degraded_strikes: 0,
            clean_samples: 0,
        }
    }

    pub fn state(&self) -> PathState {
        self.state
    }

    pub fn config(&self) -> PathFsmConfig {
        self.config
    }

    /// Evaluates a new quality snapshot at `now` and returns the updated [`PathState`].
    pub fn observe(&mut self, now: Instant, snap: &PathQualitySnapshot) -> PathState {
        let loss = snap.effective_loss_rate();
        let inflation = snap.rtt_inflation_ratio();
        let is_severe = snap.mtu_blackhole
            || snap.consecutive_probe_losses >= 3
            || loss >= self.config.failed_loss_threshold;
        let is_degraded = is_severe
            || snap.qos_throttled
            || snap.consecutive_probe_losses >= 2
            || loss >= self.config.degraded_loss_threshold
            || inflation >= self.config.rtt_inflation_threshold;
        let is_clean = !snap.qos_throttled
            && !snap.mtu_blackhole
            && snap.consecutive_probe_losses == 0
            && loss < self.config.recovery_loss_threshold
            && inflation < 1.5;

        match self.state {
            PathState::Healthy => {
                if is_degraded {
                    self.transition(PathState::Degraded, now);
                    self.degraded_strikes = 1;
                    self.clean_samples = 0;
                }
            }
            PathState::Degraded => {
                if is_severe {
                    self.transition(PathState::Failed, now);
                    self.degraded_strikes = self.degraded_strikes.saturating_add(1);
                    self.clean_samples = 0;
                    // Escalate immediately to Locked when sustained failure strikes hit threshold.
                    if self.degraded_strikes >= self.config.degraded_strikes_to_lock {
                        let until = now + self.config.lock_duration;
                        self.transition(PathState::Locked { until }, now);
                    }
                } else if is_degraded {
                    self.degraded_strikes = self.degraded_strikes.saturating_add(1);
                    self.clean_samples = 0;
                    if self.degraded_strikes >= self.config.degraded_strikes_to_lock {
                        let until = now + self.config.lock_duration;
                        self.transition(PathState::Locked { until }, now);
                    }
                } else if is_clean {
                    self.clean_samples = self.clean_samples.saturating_add(1);
                    let dwelled =
                        now.saturating_duration_since(self.state_entered_at) >= self.config.degraded_min_dwell;
                    if dwelled && self.clean_samples >= self.config.recovery_clean_samples {
                        self.transition(PathState::Healthy, now);
                        self.degraded_strikes = 0;
                        self.clean_samples = 0;
                    }
                } else {
                    self.clean_samples = 0;
                }
            }
            PathState::Failed => {
                // Any subsequent observation from Failed enters the 5-minute anti-flap lock
                // so a cooled-down idle link cannot immediately bounce back to Healthy.
                let until = now + self.config.lock_duration;
                self.transition(PathState::Locked { until }, now);
                self.clean_samples = 0;
            }
            PathState::Locked { until } => {
                if now >= until {
                    // Probation in Degraded: still requires clean hysteresis samples + dwell
                    // before returning to Healthy.
                    self.transition(PathState::Degraded, now);
                    self.degraded_strikes = 0;
                    self.clean_samples = u32::from(is_clean);
                }
            }
        }

        self.state
    }

    fn transition(&mut self, next: PathState, now: Instant) {
        self.state = next;
        self.state_entered_at = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::path::quality::WindowMetrics;

    fn snap_with(rtt_p50_ms: f64, baseline_rtt_ms: f64, loss_rate: f64, qos: bool) -> PathQualitySnapshot {
        let w = WindowMetrics {
            rtt_p50_ms,
            rtt_p95_ms: rtt_p50_ms,
            jitter_ms: 0.0,
            loss_rate,
            delivered_goodput_bps: 0.0,
            sample_count: 10,
        };
        PathQualitySnapshot {
            fast_5s: w,
            medium_60s: w,
            long_10m: w,
            baseline_rtt_ms,
            qos_throttled: qos,
            mtu_blackhole: false,
            consecutive_probe_losses: 0,
            estimated_capacity_bps: None,
        }
    }

    #[test]
    fn fsm_transitions_healthy_degraded_locked_and_blocks_idle_flapping() {
        let t0 = Instant::now();
        let mut fsm = PathFsm::new(PathFsmConfig::default(), t0);
        assert_eq!(fsm.state(), PathState::Healthy);

        // 1st degraded sample (4% loss) -> Degraded
        let bad = snap_with(15.0, 15.0, 0.04, false);
        assert_eq!(fsm.observe(t0 + Duration::from_secs(1), &bad), PathState::Degraded);

        // 2nd degraded sample -> Locked for 5 minutes
        let st = fsm.observe(t0 + Duration::from_secs(2), &bad);
        assert!(matches!(st, PathState::Locked { .. }));

        // Idle RTT immediately recovers to 10ms / 0% loss -> MUST remain Locked for 5 minutes
        let clean = snap_with(10.0, 10.0, 0.0, false);
        for sec in [10, 60, 180, 299] {
            let st = fsm.observe(t0 + Duration::from_secs(2 + sec), &clean);
            assert!(
                st.is_locked(),
                "expected Locked at +{sec}s despite clean idle RTT, got {st:?}"
            );
        }

        // After 5 minutes (300s), enters Degraded probation (not immediately Healthy)
        let unlock_at = t0 + Duration::from_secs(302);
        assert_eq!(fsm.observe(unlock_at, &clean), PathState::Degraded);

        // Still Degraded before dwell + clean samples
        assert_eq!(
            fsm.observe(unlock_at + Duration::from_secs(5), &clean),
            PathState::Degraded
        );

        // After dwell (>= 15s) and 3 clean samples -> recovers to Healthy
        assert_eq!(
            fsm.observe(unlock_at + Duration::from_secs(16), &clean),
            PathState::Healthy
        );
    }

    #[test]
    fn fsm_severe_failure_can_step_through_failed_to_locked() {
        let t0 = Instant::now();
        let mut cfg = PathFsmConfig::default();
        cfg.degraded_strikes_to_lock = 3;
        let mut fsm = PathFsm::new(cfg, t0);

        let degraded = snap_with(20.0, 20.0, 0.03, false);
        let severe = snap_with(20.0, 20.0, 0.12, false);
        let clean = snap_with(15.0, 15.0, 0.0, false);

        assert_eq!(fsm.observe(t0 + Duration::from_secs(1), &degraded), PathState::Degraded);
        assert_eq!(fsm.observe(t0 + Duration::from_secs(2), &severe), PathState::Failed);
        assert!(fsm.observe(t0 + Duration::from_secs(3), &clean).is_locked());
    }
}
