//! BBR-style windowed max filter over delivery-rate samples.
//!
//! The estimate tracks the highest observed delivery rate over a roughly 10 minute
//! window. Confidence comes from the
//! sample source and from corroborating samples near the max, and decays with age.
//! When the window empties, the last estimate is held with decaying confidence so its
//! age can drive the `capacity_max_age_secs` probe rule.

use std::time::{Duration, Instant};

use serde::Serialize;

/// Width of the max filter.
pub const CAPACITY_WINDOW: Duration = Duration::from_secs(10 * 60);
const SLOTS: usize = 10;
/// Samples within this fraction of the max corroborate it.
const CORROBORATE_RATIO: f64 = 0.8;
const MAX_CONFIDENCE: f64 = 0.98;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacitySource {
    Passive,
    TcpInfo,
    Quic,
    Probe,
}

impl CapacitySource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::TcpInfo => "tcp_info",
            Self::Quic => "quic",
            Self::Probe => "probe",
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        [Self::Passive, Self::TcpInfo, Self::Quic, Self::Probe]
            .get(v as usize)
            .copied()
    }
}

/// One delivery-rate observation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CapacitySample {
    pub bps: f64,
    /// Confidence that `bps` reflects the bottleneck rather than an app-limited flow.
    pub confidence: f64,
    pub source: CapacitySource,
}

impl CapacitySample {
    pub fn passive(bps: f64, network_limited: bool) -> Self {
        Self {
            bps,
            confidence: if network_limited { 0.6 } else { 0.3 },
            source: CapacitySource::Passive,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct CapacityEstimate {
    pub bps: f64,
    pub confidence: f64,
    pub source: CapacitySource,
    #[serde(skip)]
    pub measured_at: Instant,
}

impl CapacityEstimate {
    pub fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.measured_at)
    }

    pub fn is_stale(&self, now: Instant, max_age: Duration) -> bool {
        self.age(now) > max_age
    }

    /// Low confidence shrinks the usable capacity toward half the estimate.
    pub fn conservative_bps(&self) -> f64 {
        self.bps * (0.5 + 0.5 * self.confidence.clamp(0.0, 1.0))
    }
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    epoch: u64,
    bps: f64,
    confidence: f64,
    source: CapacitySource,
    at: Instant,
}

#[derive(Clone, Debug)]
pub struct CapacityFilter {
    origin: Option<Instant>,
    slots: [Option<Slot>; SLOTS],
}

impl Default for CapacityFilter {
    fn default() -> Self {
        Self {
            origin: None,
            slots: [None; SLOTS],
        }
    }
}

fn decay(confidence: f64, age: Duration) -> f64 {
    let half_lives = age.as_secs_f64() / CAPACITY_WINDOW.as_secs_f64();
    confidence * 0.5f64.powf(half_lives)
}

impl CapacityFilter {
    fn epoch(&mut self, now: Instant) -> u64 {
        let origin = *self.origin.get_or_insert(now);
        let slot_len = CAPACITY_WINDOW.as_secs_f64() / SLOTS as f64;
        (now.saturating_duration_since(origin).as_secs_f64() / slot_len) as u64
    }

    fn current_epoch(&self, now: Instant) -> Option<u64> {
        let slot_len = CAPACITY_WINDOW.as_secs_f64() / SLOTS as f64;
        self.origin
            .map(|o| (now.saturating_duration_since(o).as_secs_f64() / slot_len) as u64)
    }

    pub fn record(&mut self, now: Instant, sample: CapacitySample) {
        if !sample.bps.is_finite() || sample.bps <= 0.0 || !sample.confidence.is_finite() {
            return;
        }
        let confidence = sample.confidence.clamp(0.0, MAX_CONFIDENCE);
        let epoch = self.epoch(now);
        if sample.source == CapacitySource::Probe {
            // An active probe is a direct answer: it replaces older passive maxima
            // (which may predate a capacity drop) instead of competing with them.
            self.slots = [None; SLOTS];
        }
        let slot = &mut self.slots[(epoch % SLOTS as u64) as usize];
        let new = Slot {
            epoch,
            bps: sample.bps,
            confidence,
            source: sample.source,
            at: now,
        };
        *slot = Some(match *slot {
            Some(cur) if cur.epoch == epoch && cur.bps >= sample.bps => {
                if sample.bps >= cur.bps * CORROBORATE_RATIO {
                    Slot {
                        confidence: cur.confidence.max(confidence),
                        at: now,
                        ..cur
                    }
                } else {
                    cur
                }
            }
            _ => new,
        });
    }

    fn live_estimate(&self, now: Instant) -> Option<CapacityEstimate> {
        let cur = self.current_epoch(now)?;
        let live = self
            .slots
            .iter()
            .flatten()
            .filter(|s| s.epoch + SLOTS as u64 > cur);
        let max = live.clone().max_by(|a, b| a.bps.total_cmp(&b.bps))?;
        let mut miss = 1.0;
        let mut newest = max.at;
        for s in live.filter(|s| s.bps >= max.bps * CORROBORATE_RATIO) {
            miss *= 1.0 - decay(s.confidence, now.saturating_duration_since(s.at));
            if s.at > newest {
                newest = s.at;
            }
        }
        Some(CapacityEstimate {
            bps: max.bps,
            confidence: (1.0 - miss).clamp(0.0, MAX_CONFIDENCE),
            source: max.source,
            measured_at: newest,
        })
    }

    /// Current estimate; after the window empties, the last estimate with decayed confidence.
    pub fn estimate(&self, now: Instant) -> Option<CapacityEstimate> {
        self.live_estimate(now).or_else(|| {
            let newest = self.slots.iter().flatten().max_by_key(|slot| slot.at)?;
            Some(CapacityEstimate {
                bps: newest.bps,
                confidence: decay(newest.confidence, now.saturating_duration_since(newest.at)),
                source: newest.source,
                measured_at: newest.at,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MBPS: f64 = 1_000_000.0;

    #[test]
    fn max_filter_holds_burst_peak_across_quiet_samples() {
        let t0 = Instant::now();
        let mut f = CapacityFilter::default();
        assert!(f.estimate(t0).is_none());
        f.record(t0, CapacitySample::passive(20.0 * MBPS, false));
        f.record(
            t0 + Duration::from_secs(5),
            CapacitySample::passive(95.0 * MBPS, true),
        );
        for s in 6..120 {
            f.record(
                t0 + Duration::from_secs(s),
                CapacitySample::passive(3.0 * MBPS, false),
            );
        }
        let est = f.estimate(t0 + Duration::from_secs(120)).unwrap();
        assert_eq!(est.bps, 95.0 * MBPS);
        assert_eq!(est.source, CapacitySource::Passive);
    }

    #[test]
    fn peak_expires_after_window_and_newer_max_takes_over() {
        let t0 = Instant::now();
        let mut f = CapacityFilter::default();
        f.record(t0, CapacitySample::passive(95.0 * MBPS, true));
        let later = t0 + CAPACITY_WINDOW + Duration::from_secs(90);
        f.record(later, CapacitySample::passive(40.0 * MBPS, true));
        assert_eq!(f.estimate(later).unwrap().bps, 40.0 * MBPS);
    }

    #[test]
    fn expired_peak_does_not_return_when_the_window_empties() {
        let t0 = Instant::now();
        let mut filter = CapacityFilter::default();
        filter.record(t0, CapacitySample::passive(95.0 * MBPS, false));
        filter.record(
            t0 + Duration::from_secs(60),
            CapacitySample::passive(40.0 * MBPS, true),
        );
        let fresh = filter.estimate(t0 + CAPACITY_WINDOW).unwrap();
        let held = filter
            .estimate(t0 + CAPACITY_WINDOW + Duration::from_secs(60))
            .unwrap();
        assert_eq!(fresh.bps, 40.0 * MBPS);
        assert_eq!(held.bps, fresh.bps);
        assert!(held.confidence < fresh.confidence);
    }

    #[test]
    fn confidence_grows_with_corroboration_and_source_quality() {
        let t0 = Instant::now();
        let mut one = CapacityFilter::default();
        one.record(t0, CapacitySample::passive(50.0 * MBPS, false));
        let single = one.estimate(t0).unwrap().confidence;

        let mut many = CapacityFilter::default();
        for i in 0..5 {
            many.record(
                t0 + Duration::from_secs(i * 70),
                CapacitySample::passive(50.0 * MBPS - i as f64 * MBPS, false),
            );
        }
        let corroborated = many
            .estimate(t0 + Duration::from_secs(280))
            .unwrap()
            .confidence;
        assert!(corroborated > single + 0.3, "{corroborated} vs {single}");

        let mut probe = CapacityFilter::default();
        probe.record(
            t0,
            CapacitySample {
                bps: 50.0 * MBPS,
                confidence: 0.9,
                source: CapacitySource::Probe,
            },
        );
        assert!(probe.estimate(t0).unwrap().confidence > single);
    }

    #[test]
    fn held_estimate_decays_and_ages_out_to_stale() {
        let t0 = Instant::now();
        let mut f = CapacityFilter::default();
        f.record(
            t0,
            CapacitySample {
                bps: 80.0 * MBPS,
                confidence: 0.9,
                source: CapacitySource::Probe,
            },
        );
        let at_20m = f.estimate(t0 + Duration::from_secs(1200)).unwrap();
        assert_eq!(
            at_20m.bps,
            80.0 * MBPS,
            "value is held after the window empties"
        );
        assert!(
            (at_20m.confidence - 0.9 * 0.25).abs() < 1e-9,
            "two half-lives"
        );
        let max_age = Duration::from_secs(1800);
        assert!(!at_20m.is_stale(t0 + Duration::from_secs(1200), max_age));
        assert!(at_20m.is_stale(t0 + Duration::from_secs(1801), max_age));
        assert!(at_20m.conservative_bps() < at_20m.bps);
    }

    #[test]
    fn probe_replaces_stale_passive_peak() {
        let t0 = Instant::now();
        let mut f = CapacityFilter::default();
        f.record(t0, CapacitySample::passive(200.0 * MBPS, true));
        f.record(
            t0 + Duration::from_secs(30),
            CapacitySample {
                bps: 10.0 * MBPS,
                confidence: 0.9,
                source: CapacitySource::Probe,
            },
        );
        let est = f.estimate(t0 + Duration::from_secs(30)).unwrap();
        assert_eq!(est.bps, 10.0 * MBPS);
        assert_eq!(est.source, CapacitySource::Probe);
    }

    #[test]
    fn invalid_samples_are_ignored() {
        let t0 = Instant::now();
        let mut f = CapacityFilter::default();
        f.record(t0, CapacitySample::passive(f64::NAN, true));
        f.record(t0, CapacitySample::passive(-1.0, true));
        assert!(f.estimate(t0).is_none());
    }
}
