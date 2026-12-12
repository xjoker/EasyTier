//! Route cost advertisement damping.
//!
//! A link's advertised OSPF cost changes only when all of these hold:
//! - the raw cost left the log-scale deadband (`bucket_ratio`) around the raw cost of the
//!   last advertisement and moved by at least `min_delta_ms`;
//! - it stayed out, in the same direction, for `persist_samples` consecutive samples;
//! - `min_interval` (extended by up to `jitter_ratio`) passed since the last advertisement.
//!
//! The advertised value is the representative of the raw cost's log bucket, so noise
//! inside one bucket never produces a different integer. Confirmed degradation can
//! use a separate process-wide budget to advertise before the interval expires.

use std::time::{Duration, Instant};

use super::config::LinkMonitorConfig;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DamperConfig {
    pub min_interval: Duration,
    pub jitter_ratio: f64,
    pub persist_samples: u32,
    pub bucket_ratio: f64,
    pub min_delta_ms: f64,
}

impl From<&LinkMonitorConfig> for DamperConfig {
    fn from(cfg: &LinkMonitorConfig) -> Self {
        Self {
            min_interval: Duration::from_secs(cfg.min_advertise_interval_secs),
            jitter_ratio: cfg.advertise_jitter_ratio,
            persist_samples: cfg.advertise_persist_samples,
            bucket_ratio: cfg.advertise_bucket_ratio,
            min_delta_ms: cfg.advertise_min_delta_ms,
        }
    }
}

impl DamperConfig {
    fn bucket(&self, cost: f64) -> i64 {
        (cost.max(1.0).ln() / self.bucket_ratio.ln_1p()).floor() as i64
    }

    fn representative(&self, bucket: i64) -> i32 {
        let v = (1.0 + self.bucket_ratio).powf(bucket as f64 + 0.5).round();
        if !v.is_finite() || v >= i32::MAX as f64 {
            i32::MAX
        } else {
            (v as i32).max(1)
        }
    }

    /// Quantizes a raw cost the way it would be advertised.
    pub fn quantize(&self, cost: f64) -> i32 {
        self.representative(self.bucket(cost))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvertReason {
    Initial,
    BecameUnusable,
    Sustained,
    Expedited,
}

impl AdvertReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::BecameUnusable => "became_unusable",
            Self::Sustained => "sustained_change",
            Self::Expedited => "expedited_degradation",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvertChange {
    pub from: Option<i32>,
    pub to: i32,
    pub reason: AdvertReason,
}

#[derive(Clone, Debug, Default)]
pub struct AdvertDamper {
    advertised: Option<i32>,
    /// Raw cost at the last advertisement. The deadband is centered here rather than on
    /// the quantized value so quantization error cannot shrink it.
    reference: f64,
    unusable: bool,
    /// Direction (+1 up / -1 down) and length of the current out-of-deadband streak.
    streak: Option<(i8, u32)>,
    next_allowed_at: Option<Instant>,
    next_expedited_at: Option<Instant>,
    detached: bool,
}

impl AdvertDamper {
    pub fn advertised(&self) -> Option<i32> {
        if self.detached { None } else { self.advertised }
    }

    pub(in crate::peers::path) fn detach(&mut self) {
        self.detached = true;
        self.streak = None;
    }

    pub(in crate::peers::path) fn expired(&self, now: Instant) -> bool {
        self.detached && self.next_allowed_at.is_none_or(|at| now >= at)
    }

    /// Feeds one raw cost sample. `jitter` is uniform in `[0, 1)`.
    pub fn observe(
        &mut self,
        cfg: &DamperConfig,
        now: Instant,
        raw_cost: f64,
        unusable: bool,
        jitter: f64,
    ) -> Option<AdvertChange> {
        self.observe_with_expedite(cfg, now, raw_cost, unusable, jitter, || false)
    }

    /// Reserve an expedited advertisement only when a worsening cost would
    /// otherwise have to wait. Each link can use this path once per hold interval.
    pub(in crate::peers::path) fn observe_with_expedite(
        &mut self,
        cfg: &DamperConfig,
        now: Instant,
        raw_cost: f64,
        unusable: bool,
        jitter: f64,
        reserve_expedited: impl FnOnce() -> bool,
    ) -> Option<AdvertChange> {
        if !raw_cost.is_finite() {
            return None;
        }
        self.detached = false;
        let target = cfg.quantize(raw_cost);

        let reason = match self.advertised {
            None => AdvertReason::Initial,
            Some(adv) => {
                let reference = self.reference.max(1.0);
                let significant = target != adv
                    && (raw_cost - reference).abs() >= cfg.min_delta_ms
                    && (raw_cost.max(1.0) / reference).ln().abs() >= cfg.bucket_ratio.ln_1p();
                if !significant {
                    self.streak = None;
                    return None;
                }
                let dir: i8 = if raw_cost > reference { 1 } else { -1 };
                let count = match self.streak {
                    Some((d, n)) if d == dir => n.saturating_add(1),
                    _ => 1,
                };
                self.streak = Some((dir, count));
                let interval_ok = self.next_allowed_at.is_none_or(|t| now >= t);
                if interval_ok && count >= cfg.persist_samples {
                    if unusable && !self.unusable {
                        AdvertReason::BecameUnusable
                    } else {
                        AdvertReason::Sustained
                    }
                } else if dir > 0
                    && self.next_expedited_at.is_none_or(|t| now >= t)
                    && reserve_expedited()
                {
                    AdvertReason::Expedited
                } else {
                    return None;
                }
            }
        };

        let change = AdvertChange {
            from: self.advertised,
            to: target,
            reason,
        };
        self.advertised = Some(target);
        self.unusable = unusable;
        self.reference = raw_cost;
        self.streak = None;
        let hold = cfg
            .min_interval
            .mul_f64(1.0 + cfg.jitter_ratio * jitter.clamp(0.0, 1.0));
        self.next_allowed_at = Some(now + hold);
        if reason == AdvertReason::Expedited {
            self.next_expedited_at = self.next_allowed_at;
        }
        Some(change)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> DamperConfig {
        DamperConfig::from(&LinkMonitorConfig::default())
    }

    #[test]
    fn noise_inside_the_deadband_never_readvertises() {
        let c = cfg();
        let t0 = Instant::now();
        let mut d = AdvertDamper::default();
        let first = d.observe(&c, t0, 40.0, false, 0.0).unwrap();
        assert_eq!(first.reason, AdvertReason::Initial);
        for i in 1..2000u64 {
            let noise = ((i * 7919) % 13) as f64 / 100.0 - 0.06; // +-6%
            let at = t0 + Duration::from_secs(i * 5);
            assert_eq!(d.observe(&c, at, 40.0 * (1.0 + noise), false, 0.5), None);
        }
    }

    #[test]
    fn sustained_shift_waits_for_persistence_and_interval() {
        let c = cfg();
        let t0 = Instant::now();
        let mut d = AdvertDamper::default();
        d.observe(&c, t0, 40.0, false, 0.0);
        // A single spike is ignored.
        assert!(
            d.observe(&c, t0 + Duration::from_secs(40), 90.0, false, 0.0)
                .is_none()
        );
        assert!(
            d.observe(&c, t0 + Duration::from_secs(45), 40.0, false, 0.0)
                .is_none()
        );
        // Three consecutive samples after the interval advertise once.
        let s = |n: u64| t0 + Duration::from_secs(50 + n * 5);
        assert!(d.observe(&c, s(0), 90.0, false, 0.0).is_none());
        assert!(d.observe(&c, s(1), 92.0, false, 0.0).is_none());
        let change = d.observe(&c, s(2), 91.0, false, 0.0).unwrap();
        assert_eq!(change.reason, AdvertReason::Sustained);
        assert_eq!(change.from, Some(c.quantize(40.0)));
        // Persisting but inside the new interval: no second advertisement.
        for n in 3..8 {
            assert!(d.observe(&c, s(n), 200.0, false, 0.0).is_none());
        }
        assert!(
            d.observe(&c, s(2) + Duration::from_secs(31), 200.0, false, 0.0)
                .is_some()
        );
    }

    #[test]
    fn small_absolute_changes_on_cheap_links_are_ignored() {
        let c = cfg();
        let t0 = Instant::now();
        let mut d = AdvertDamper::default();
        d.observe(&c, t0, 2.0, false, 0.0);
        for n in 1..10 {
            // +100% but only +2 ms: below min_delta_ms.
            assert!(
                d.observe(&c, t0 + Duration::from_secs(60 * n), 4.0, false, 0.0)
                    .is_none()
            );
        }
    }

    #[test]
    fn unusable_link_still_waits_for_interval_and_persistence() {
        let c = cfg();
        let t0 = Instant::now();
        let mut d = AdvertDamper::default();
        d.observe(&c, t0, 30.0, false, 1.0);
        for secs in [1, 2, 30, 35] {
            assert!(
                d.observe(&c, t0 + Duration::from_secs(secs), 100_030.0, true, 0.0)
                    .is_none()
            );
        }
        let change = d
            .observe(&c, t0 + Duration::from_secs(37), 100_030.0, true, 0.0)
            .unwrap();
        assert_eq!(change.reason, AdvertReason::BecameUnusable);
    }

    #[test]
    fn quantize_is_monotonic_and_bounded() {
        let c = cfg();
        let mut prev = 0;
        for cost in [0.0, 1.0, 3.0, 10.0, 100.0, 1e4, 1e7, 1e12] {
            let q = c.quantize(cost);
            assert!(q >= prev && q >= 1);
            prev = q;
        }
        assert_eq!(c.quantize(f64::MAX), i32::MAX);
    }
}
