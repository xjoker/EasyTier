//! Path switch hysteresis: leave the current path only for a sustained improvement of
//! more than `max(ratio * current, min_ms)`.

use super::config::LinkMonitorConfig;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SwitchConfig {
    pub min_improvement_ratio: f64,
    pub min_improvement_ms: f64,
    pub sustain_samples: u32,
}

impl From<&LinkMonitorConfig> for SwitchConfig {
    fn from(cfg: &LinkMonitorConfig) -> Self {
        Self {
            min_improvement_ratio: cfg.switch_min_improvement_ratio,
            min_improvement_ms: cfg.switch_min_improvement_ms,
            sustain_samples: cfg.switch_sustain_samples,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PathOption<K> {
    pub key: K,
    pub cost: f64,
    pub usable: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum SwitchDecision<K> {
    Stay,
    Switch { to: K, reason: String },
}

#[derive(Clone, Debug)]
pub struct SwitchGuard<K> {
    challenger: Option<(K, u32)>,
}

impl<K> Default for SwitchGuard<K> {
    fn default() -> Self {
        Self { challenger: None }
    }
}

impl<K: Copy + PartialEq> SwitchGuard<K> {
    /// Decides between the current path and the best alternative.
    pub fn evaluate(
        &mut self,
        cfg: &SwitchConfig,
        current: Option<PathOption<K>>,
        best: PathOption<K>,
    ) -> SwitchDecision<K> {
        let Some(cur) = current else {
            self.challenger = None;
            return SwitchDecision::Switch {
                to: best.key,
                reason: "no current path".to_owned(),
            };
        };
        if cur.key == best.key {
            self.challenger = None;
            return SwitchDecision::Stay;
        }
        if !cur.usable && best.usable {
            self.challenger = None;
            return SwitchDecision::Switch {
                to: best.key,
                reason: "current path unusable".to_owned(),
            };
        }
        let gain = cur.cost - best.cost;
        let needed = (cur.cost * cfg.min_improvement_ratio).max(cfg.min_improvement_ms);
        if !best.usable || gain <= needed {
            self.challenger = None;
            return SwitchDecision::Stay;
        }
        let streak = match self.challenger {
            Some((k, n)) if k == best.key => n.saturating_add(1),
            _ => 1,
        };
        self.challenger = Some((best.key, streak));
        if streak < cfg.sustain_samples {
            return SwitchDecision::Stay;
        }
        self.challenger = None;
        SwitchDecision::Switch {
            to: best.key,
            reason: format!(
                "cost {:.1} -> {:.1} (-{:.0}%) sustained {streak} samples",
                cur.cost,
                best.cost,
                gain / cur.cost.max(f64::MIN_POSITIVE) * 100.0
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opt(key: u8, cost: f64) -> PathOption<u8> {
        PathOption {
            key,
            cost,
            usable: true,
        }
    }

    #[test]
    fn noisy_equal_paths_never_switch() {
        let cfg = SwitchConfig::from(&LinkMonitorConfig::default());
        let mut g = SwitchGuard::default();
        let mut current = 1u8;
        let mut switches = 0;
        for i in 0..10_000u32 {
            // Two ~200 ms paths with +-7% noise: the apparent winner flips on most samples.
            let n =
                |s: u32| ((s.wrapping_mul(2_654_435_761) >> 16) % 1401) as f64 / 10_000.0 - 0.07;
            let a = opt(1, 200.0 * (1.0 + n(i)));
            let b = opt(2, 200.0 * (1.0 + n(i ^ 0x5555)));
            let (cur, other) = if current == 1 { (a, b) } else { (b, a) };
            let best = if other.cost < cur.cost { other } else { cur };
            if let SwitchDecision::Switch { to, .. } = g.evaluate(&cfg, Some(cur), best) {
                current = to;
                switches += 1;
            }
        }
        assert_eq!(switches, 0);
    }

    #[test]
    fn small_absolute_gain_on_fast_paths_never_switches() {
        let cfg = SwitchConfig::from(&LinkMonitorConfig::default());
        let mut g = SwitchGuard::default();
        for _ in 0..10 {
            // 40% better but only 4 ms.
            assert_eq!(
                g.evaluate(&cfg, Some(opt(1, 10.0)), opt(2, 6.0)),
                SwitchDecision::Stay
            );
        }
    }

    #[test]
    fn sustained_real_improvement_switches_once_after_n_samples() {
        let cfg = SwitchConfig::from(&LinkMonitorConfig::default());
        let mut g = SwitchGuard::default();
        assert_eq!(
            g.evaluate(&cfg, Some(opt(1, 80.0)), opt(2, 40.0)),
            SwitchDecision::Stay
        );
        assert_eq!(
            g.evaluate(&cfg, Some(opt(1, 80.0)), opt(2, 41.0)),
            SwitchDecision::Stay
        );
        assert!(matches!(
            g.evaluate(&cfg, Some(opt(1, 80.0)), opt(2, 39.0)),
            SwitchDecision::Switch { to: 2, .. }
        ));
        // A single good sample interrupted by a bad one restarts the streak.
        let mut g = SwitchGuard::default();
        g.evaluate(&cfg, Some(opt(1, 80.0)), opt(2, 40.0));
        g.evaluate(&cfg, Some(opt(1, 80.0)), opt(2, 75.0));
        g.evaluate(&cfg, Some(opt(1, 80.0)), opt(2, 40.0));
        assert_eq!(
            g.evaluate(&cfg, Some(opt(1, 80.0)), opt(2, 40.0)),
            SwitchDecision::Stay
        );
    }

    #[test]
    fn unusable_current_switches_immediately() {
        let cfg = SwitchConfig::from(&LinkMonitorConfig::default());
        let mut g = SwitchGuard::default();
        let dead = PathOption {
            key: 1u8,
            cost: 10.0,
            usable: false,
        };
        assert!(matches!(
            g.evaluate(&cfg, Some(dead), opt(2, 50.0)),
            SwitchDecision::Switch { to: 2, .. }
        ));
    }
}
