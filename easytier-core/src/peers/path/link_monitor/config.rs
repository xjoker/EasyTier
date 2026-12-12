//! `[link_monitor]` configuration: TOML section, defaults, env overrides, and clamping.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::peers::path::cost::{CostModel, TrafficClass};

/// Absolute ceiling for one active capacity probe. Config values above it are clamped.
pub const PROBE_HARD_CAP_BYTES: u64 = 512 * 1024;
/// Smallest probe worth sending; a budget below this skips the probe instead.
pub const PROBE_MIN_BYTES: u64 = 16 * 1024;
pub const PROBE_MAX_RATE_BYTES_PER_SEC: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkMonitorMode {
    /// Passive measurement plus rare, gated active capacity probes.
    #[default]
    Adaptive,
    /// Never send or accept active capacity probes.
    PassiveOnly,
}

/// Every knob of the link monitor. All fields have defaults so `[link_monitor]` may be
/// partial or absent; each field can be overridden by `ET_LINK_MONITOR_<FIELD>`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LinkMonitorConfig {
    pub mode: LinkMonitorMode,
    /// Traffic class whose cost is advertised into OSPF (`latency` or `bulk`).
    pub route_class: TrafficClass,
    pub latency_reference_bytes: u64,
    pub bulk_reference_bytes: u64,
    /// Capacity assumed for a link that has never been measured.
    pub assumed_capacity_mbps: f64,
    /// Capacity estimates older than this are stale and may be re-probed.
    pub capacity_max_age_secs: u64,
    /// Outbound goodput above which a link counts as carrying a bulk flow.
    pub bulk_flow_threshold_mbps: f64,

    pub probe_budget_bytes: u64,
    pub probe_rate_bytes_per_sec: u64,
    /// Probe bytes spent on a link over `capacity_max_age_secs` stay under this
    /// fraction of the link's capacity over the same span.
    pub probe_capacity_fraction: f64,
    pub probe_backoff_base_secs: u64,
    pub probe_backoff_max_secs: u64,
    /// First probe opportunity per link is delayed by a random 0..this seconds.
    pub probe_initial_jitter_secs: u64,
    pub responder_rate_bytes_per_sec: u64,

    pub min_advertise_interval_secs: u64,
    /// Each advertisement interval is extended by a random 0..this fraction.
    pub advertise_jitter_ratio: f64,
    pub advertise_persist_samples: u32,
    /// Width of one log-scale cost bucket (0.15 = 15%).
    pub advertise_bucket_ratio: f64,
    pub advertise_min_delta_ms: f64,

    pub switch_min_improvement_ratio: f64,
    pub switch_min_improvement_ms: f64,
    pub switch_sustain_samples: u32,

    pub history_max_neighbors: usize,
    pub history_fine_interval_secs: u64,
    pub history_fine_retention_secs: u64,
    pub history_coarse_interval_secs: u64,
    pub history_coarse_retention_secs: u64,
    pub events_capacity: usize,

    pub log_file: Option<String>,
    pub log_max_bytes: u64,
}

impl Default for LinkMonitorConfig {
    fn default() -> Self {
        Self {
            mode: LinkMonitorMode::Adaptive,
            route_class: TrafficClass::Latency,
            latency_reference_bytes: 16 * 1024,
            bulk_reference_bytes: 4 * 1024 * 1024,
            assumed_capacity_mbps: 100.0,
            capacity_max_age_secs: 1800,
            bulk_flow_threshold_mbps: 8.0,
            probe_budget_bytes: 128 * 1024,
            probe_rate_bytes_per_sec: 64 * 1024,
            probe_capacity_fraction: 0.01,
            probe_backoff_base_secs: 300,
            probe_backoff_max_secs: 86_400,
            probe_initial_jitter_secs: 60,
            responder_rate_bytes_per_sec: 64 * 1024,
            min_advertise_interval_secs: 30,
            advertise_jitter_ratio: 0.2,
            advertise_persist_samples: 3,
            advertise_bucket_ratio: 0.15,
            advertise_min_delta_ms: 5.0,
            switch_min_improvement_ratio: 0.15,
            switch_min_improvement_ms: 5.0,
            switch_sustain_samples: 3,
            history_max_neighbors: 256,
            history_fine_interval_secs: 10,
            history_fine_retention_secs: 3600,
            history_coarse_interval_secs: 300,
            history_coarse_retention_secs: 86_400,
            events_capacity: 1024,
            log_file: None,
            log_max_bytes: 8 * 1024 * 1024,
        }
    }
}

const ENV_PREFIX: &str = "ET_LINK_MONITOR_";

fn parse_enum<T: for<'de> Deserialize<'de>>(raw: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(raw.trim().to_ascii_lowercase())).ok()
}

impl LinkMonitorConfig {
    /// Applies `ET_LINK_MONITOR_<FIELD>` overrides from `lookup`, then clamps.
    /// Invalid values are logged and ignored.
    pub fn with_overrides(mut self, lookup: impl Fn(&str) -> Option<String>) -> Self {
        macro_rules! apply {
            ($($field:ident),* $(,)?) => {$(
                let key = format!("{ENV_PREFIX}{}", stringify!($field).to_ascii_uppercase());
                if let Some(raw) = lookup(&key) {
                    match raw.trim().parse() {
                        Ok(v) => self.$field = v,
                        Err(_) => tracing::warn!(%key, %raw, "ignoring invalid link_monitor override"),
                    }
                }
            )*};
        }
        apply!(
            latency_reference_bytes,
            bulk_reference_bytes,
            assumed_capacity_mbps,
            capacity_max_age_secs,
            bulk_flow_threshold_mbps,
            probe_budget_bytes,
            probe_rate_bytes_per_sec,
            probe_capacity_fraction,
            probe_backoff_base_secs,
            probe_backoff_max_secs,
            probe_initial_jitter_secs,
            responder_rate_bytes_per_sec,
            min_advertise_interval_secs,
            advertise_jitter_ratio,
            advertise_persist_samples,
            advertise_bucket_ratio,
            advertise_min_delta_ms,
            switch_min_improvement_ratio,
            switch_min_improvement_ms,
            switch_sustain_samples,
            history_max_neighbors,
            history_fine_interval_secs,
            history_fine_retention_secs,
            history_coarse_interval_secs,
            history_coarse_retention_secs,
            events_capacity,
            log_max_bytes,
        );
        if let Some(raw) = lookup(&format!("{ENV_PREFIX}MODE")) {
            match parse_enum(&raw) {
                Some(v) => self.mode = v,
                None => tracing::warn!(%raw, "ignoring invalid link_monitor mode override"),
            }
        }
        if let Some(raw) = lookup(&format!("{ENV_PREFIX}ROUTE_CLASS")) {
            match parse_enum(&raw) {
                Some(v) => self.route_class = v,
                None => tracing::warn!(%raw, "ignoring invalid link_monitor route_class override"),
            }
        }
        if let Some(raw) = lookup(&format!("{ENV_PREFIX}LOG_FILE")) {
            self.log_file = (!raw.trim().is_empty()).then(|| raw.trim().to_owned());
        }
        self.clamped()
    }

    pub fn with_env_overrides(self) -> Self {
        self.with_overrides(|key| std::env::var(key).ok())
    }

    /// Forces every knob into a range that keeps the storm-control guarantees.
    pub fn clamped(mut self) -> Self {
        let d = Self::default();
        let pos = |v: f64, fallback: f64| {
            if v.is_finite() && v > 0.0 {
                v
            } else {
                fallback
            }
        };
        self.latency_reference_bytes = self.latency_reference_bytes.max(1);
        self.bulk_reference_bytes = self.bulk_reference_bytes.max(1);
        self.assumed_capacity_mbps = pos(self.assumed_capacity_mbps, d.assumed_capacity_mbps);
        self.capacity_max_age_secs = self.capacity_max_age_secs.clamp(60, 86_400 * 365);
        self.bulk_flow_threshold_mbps =
            pos(self.bulk_flow_threshold_mbps, d.bulk_flow_threshold_mbps);
        self.probe_budget_bytes = self.probe_budget_bytes.min(PROBE_HARD_CAP_BYTES);
        self.probe_rate_bytes_per_sec = self
            .probe_rate_bytes_per_sec
            .clamp(1, PROBE_MAX_RATE_BYTES_PER_SEC);
        self.probe_capacity_fraction = pos(self.probe_capacity_fraction, d.probe_capacity_fraction)
            .min(d.probe_capacity_fraction);
        self.probe_backoff_base_secs = self.probe_backoff_base_secs.clamp(1, 86_400 * 365);
        self.probe_backoff_max_secs = self
            .probe_backoff_max_secs
            .clamp(self.probe_backoff_base_secs, 86_400 * 365);
        self.responder_rate_bytes_per_sec = self
            .responder_rate_bytes_per_sec
            .clamp(1, PROBE_MAX_RATE_BYTES_PER_SEC);
        self.probe_initial_jitter_secs = self.probe_initial_jitter_secs.min(86_400);
        self.min_advertise_interval_secs = self.min_advertise_interval_secs.clamp(1, 86_400);
        self.advertise_jitter_ratio = if self.advertise_jitter_ratio.is_finite() {
            self.advertise_jitter_ratio.clamp(0.0, 1.0)
        } else {
            d.advertise_jitter_ratio
        };
        self.advertise_persist_samples = self.advertise_persist_samples.max(1);
        self.advertise_bucket_ratio = pos(self.advertise_bucket_ratio, d.advertise_bucket_ratio);
        self.advertise_min_delta_ms = self.advertise_min_delta_ms.max(0.0);
        self.switch_min_improvement_ratio = self.switch_min_improvement_ratio.max(0.0);
        self.switch_min_improvement_ms = self.switch_min_improvement_ms.max(0.0);
        self.switch_sustain_samples = self.switch_sustain_samples.max(1);
        self.history_max_neighbors = self.history_max_neighbors.clamp(1, 4096);
        self.history_fine_interval_secs = self
            .history_fine_interval_secs
            .clamp(1, u64::from(u32::MAX));
        self.history_coarse_interval_secs = self
            .history_coarse_interval_secs
            .clamp(self.history_fine_interval_secs, u64::from(u32::MAX));
        self.events_capacity = self.events_capacity.clamp(16, 65_536);
        self.log_max_bytes = self.log_max_bytes.max(64 * 1024);
        self
    }

    pub fn probing_enabled(&self) -> bool {
        self.mode == LinkMonitorMode::Adaptive && self.probe_budget_bytes >= PROBE_MIN_BYTES
    }

    pub fn capacity_max_age(&self) -> Duration {
        Duration::from_secs(self.capacity_max_age_secs)
    }

    pub fn bulk_flow_threshold_bps(&self) -> f64 {
        self.bulk_flow_threshold_mbps * 1_000_000.0
    }

    pub fn fine_slots(&self) -> usize {
        (self.history_fine_retention_secs / self.history_fine_interval_secs).clamp(1, 1024) as usize
    }

    pub fn coarse_slots(&self) -> usize {
        (self.history_coarse_retention_secs / self.history_coarse_interval_secs).clamp(1, 1024)
            as usize
    }

    pub fn cost_model(&self) -> CostModel {
        CostModel {
            route_class: self.route_class,
            latency_reference_bytes: self.latency_reference_bytes,
            bulk_reference_bytes: self.bulk_reference_bytes,
            assumed_capacity_bps: self.assumed_capacity_mbps * 1_000_000.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_section_is_optional_and_partial() {
        let cfg: LinkMonitorConfig = toml::from_str("mode = \"passive_only\"\n").unwrap();
        assert_eq!(cfg.mode, LinkMonitorMode::PassiveOnly);
        assert_eq!(cfg.capacity_max_age_secs, 1800);
        assert!(!cfg.probing_enabled());
        assert!(toml::from_str::<LinkMonitorConfig>("bogus = 1\n").is_err());
    }

    #[test]
    fn env_overrides_every_kind_of_knob_and_clamps_the_probe_cap() {
        let env = |key: &str| match key {
            "ET_LINK_MONITOR_MODE" => Some("PASSIVE_ONLY".to_owned()),
            "ET_LINK_MONITOR_ROUTE_CLASS" => Some("bulk".to_owned()),
            "ET_LINK_MONITOR_PROBE_BUDGET_BYTES" => Some("9999999".to_owned()),
            "ET_LINK_MONITOR_MIN_ADVERTISE_INTERVAL_SECS" => Some("45".to_owned()),
            "ET_LINK_MONITOR_PROBE_CAPACITY_FRACTION" => Some("0.5".to_owned()),
            "ET_LINK_MONITOR_ADVERTISE_JITTER_RATIO" => Some("NaN".to_owned()),
            "ET_LINK_MONITOR_LOG_FILE" => Some("/tmp/lm.jsonl".to_owned()),
            "ET_LINK_MONITOR_SWITCH_SUSTAIN_SAMPLES" => Some("not-a-number".to_owned()),
            _ => None,
        };
        let cfg = LinkMonitorConfig::default().with_overrides(env);
        assert_eq!(cfg.mode, LinkMonitorMode::PassiveOnly);
        assert_eq!(cfg.route_class, TrafficClass::Bulk);
        assert_eq!(cfg.probe_budget_bytes, PROBE_HARD_CAP_BYTES);
        assert_eq!(cfg.min_advertise_interval_secs, 45);
        assert_eq!(cfg.advertise_jitter_ratio, 0.2);
        assert_eq!(
            cfg.probe_capacity_fraction, 0.01,
            "1% is a ceiling, not a default"
        );
        assert_eq!(cfg.log_file.as_deref(), Some("/tmp/lm.jsonl"));
        assert_eq!(cfg.switch_sustain_samples, 3);
    }
}
