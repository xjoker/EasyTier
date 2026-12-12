//! Link monitor: passive-first link measurement, gated active capacity probes,
//! cost advertisement damping, path switch hysteresis, and per-neighbor history.
//!
//! The submodules are pure state machines driven by an explicit `now`. [`LinkMonitor`]
//! is the process-wide facade the peer connection code feeds and the RPC layer reads.

pub mod capacity;
pub mod config;
pub mod damper;
pub mod history;
pub mod jsonl;
pub mod probe;
pub mod switch;
pub mod transport;

#[cfg(test)]
mod storm_sim;

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, OnceLock},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use serde::Serialize;

use crate::config::PeerId;

pub use self::config::{LinkMonitorConfig, LinkMonitorMode};
use self::{
    damper::{AdvertChange, DamperConfig},
    history::{NeighborHistory, Observation, RingShape, SampleView},
    jsonl::JsonlLog,
    probe::{ProbeCandidate, ProbeGovernor, ProbeOutcome, ProbeResponder, ProbeVerdict, TokenBucket},
    switch::SwitchConfig,
};
use super::cost::CostModel;

/// Directed `(my_peer_id, neighbor_peer_id)` link.
pub type LinkKey = (PeerId, PeerId);

#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LinkEventKind {
    PathSwitch {
        from: String,
        to: String,
        reason: String,
    },
    CostAdvertised {
        from: Option<i32>,
        to: i32,
        reason: &'static str,
    },
    Probe {
        outcome: &'static str,
        bytes: u64,
        capacity_bps: Option<f64>,
    },
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct LinkEvent {
    pub ts_ms: u64,
    pub my_peer_id: PeerId,
    pub peer_id: PeerId,
    #[serde(flatten)]
    pub kind: LinkEventKind,
}

#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
pub struct LinkTotals {
    pub probe_bytes: u64,
    pub adverts: u64,
    pub switches: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct LinkStatsView {
    pub my_peer_id: PeerId,
    pub peer_id: PeerId,
    pub last_update_unix: u64,
    pub latest: Option<SampleView>,
    pub totals: LinkTotals,
    pub samples: Vec<SampleView>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LinkFilter {
    pub my_peer_id: Option<PeerId>,
    pub peer_id: Option<PeerId>,
    pub since_unix: u64,
}

impl LinkFilter {
    fn matches(&self, link: &LinkKey) -> bool {
        self.my_peer_id.is_none_or(|m| m == link.0) && self.peer_id.is_none_or(|p| p == link.1)
    }
}

#[derive(Debug)]
struct Neighbor {
    history: NeighborHistory,
    totals: LinkTotals,
}

#[derive(Debug)]
struct Inner {
    governor: ProbeGovernor,
    responder: ProbeResponder,
    expedited_adverts: TokenBucket,
    neighbors: HashMap<LinkKey, Neighbor>,
    events: VecDeque<LinkEvent>,
    log: Option<JsonlLog>,
}

pub struct LinkMonitor {
    config: ArcSwap<LinkMonitorConfig>,
    inner: Mutex<Inner>,
    base_instant: Instant,
    base_unix_ms: u64,
}

fn ring_shape(cfg: &LinkMonitorConfig) -> RingShape {
    RingShape {
        fine_interval_secs: cfg.history_fine_interval_secs as u32,
        fine_slots: cfg.fine_slots(),
        coarse_interval_secs: cfg.history_coarse_interval_secs as u32,
        coarse_slots: cfg.coarse_slots(),
    }
}

impl LinkMonitor {
    pub fn global() -> &'static Self {
        static INSTANCE: OnceLock<LinkMonitor> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            Self::new(
                LinkMonitorConfig::default().with_env_overrides(),
                Instant::now(),
            )
        })
    }

    pub fn new(cfg: LinkMonitorConfig, now: Instant) -> Self {
        let cfg = cfg.clamped();
        let base_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let log = cfg
            .log_file
            .as_ref()
            .map(|p| JsonlLog::new(p, cfg.log_max_bytes));
        Self {
            inner: Mutex::new(Inner {
                governor: ProbeGovernor::new(&cfg, now),
                responder: ProbeResponder::new(&cfg, now),
                expedited_adverts: TokenBucket::new(1, 4, now),
                neighbors: HashMap::new(),
                events: VecDeque::new(),
                log,
            }),
            config: ArcSwap::from_pointee(cfg),
            base_instant: now,
            base_unix_ms,
        }
    }

    /// Applies a new configuration (TOML section already merged with env overrides).
    pub fn configure(&self, cfg: LinkMonitorConfig) {
        let cfg = cfg.clamped();
        let mut inner = self.inner.lock();
        inner.governor.reconfigure(&cfg);
        inner.responder.reconfigure(&cfg);
        let old = self.config.load();
        if old.log_file != cfg.log_file || old.log_max_bytes != cfg.log_max_bytes {
            inner.log = cfg
                .log_file
                .as_ref()
                .map(|p| JsonlLog::new(p, cfg.log_max_bytes));
        }
        let remove = inner
            .neighbors
            .len()
            .saturating_sub(cfg.history_max_neighbors);
        if remove != 0 {
            let mut seen: Vec<_> = inner
                .neighbors
                .iter()
                .map(|(link, n)| (n.history.last_unix, *link))
                .collect();
            seen.sort_unstable();
            for (_, link) in seen.into_iter().take(remove) {
                inner.neighbors.remove(&link);
            }
        }
        for neighbor in inner.neighbors.values_mut() {
            neighbor.history.resize(ring_shape(&cfg));
        }
        let remove = inner.events.len().saturating_sub(cfg.events_capacity);
        inner.events.drain(..remove);
        self.config.store(Arc::new(cfg));
    }

    pub fn config(&self) -> Arc<LinkMonitorConfig> {
        self.config.load_full()
    }

    pub fn cost_model(&self) -> CostModel {
        self.config.load().cost_model()
    }

    pub fn damper_config(&self) -> DamperConfig {
        DamperConfig::from(self.config.load().as_ref())
    }

    pub(super) fn reserve_expedited_advert(&self, now: Instant) -> bool {
        self.inner.lock().expedited_adverts.try_take(now, 1)
    }

    pub fn switch_config(&self) -> SwitchConfig {
        SwitchConfig::from(self.config.load().as_ref())
    }

    fn unix_ms(&self, now: Instant) -> u64 {
        let ms = if now >= self.base_instant {
            now.duration_since(self.base_instant).as_millis() as i128
        } else {
            -(self.base_instant.duration_since(now).as_millis() as i128)
        };
        (self.base_unix_ms as i128 + ms).max(0) as u64
    }

    pub fn unix_secs(&self, now: Instant) -> u64 {
        self.unix_ms(now) / 1000
    }

    fn with_neighbor<R>(
        &self,
        inner: &mut Inner,
        link: LinkKey,
        f: impl FnOnce(&mut Neighbor) -> R,
    ) -> R {
        let cfg = self.config.load();
        if !inner.neighbors.contains_key(&link)
            && inner.neighbors.len() >= cfg.history_max_neighbors
        {
            // Evict the neighbor that has been silent longest.
            if let Some(victim) = inner
                .neighbors
                .iter()
                .min_by_key(|(_, n)| n.history.last_unix)
                .map(|(k, _)| *k)
            {
                inner.neighbors.remove(&victim);
            }
        }
        let n = inner.neighbors.entry(link).or_insert_with(|| Neighbor {
            history: NeighborHistory::new(ring_shape(&cfg)),
            totals: LinkTotals::default(),
        });
        f(n)
    }

    fn push_event(&self, inner: &mut Inner, now: Instant, link: LinkKey, kind: LinkEventKind) {
        let event = LinkEvent {
            ts_ms: self.unix_ms(now),
            my_peer_id: link.0,
            peer_id: link.1,
            kind,
        };
        if let Some(log) = inner.log.as_mut()
            && let Ok(line) = serde_json::to_string(&event)
        {
            log.append(&line);
        }
        let cap = self.config.load().events_capacity;
        while inner.events.len() >= cap {
            inner.events.pop_front();
        }
        inner.events.push_back(event);
    }

    /// Records one measurement of `link` into its history.
    pub fn observe(&self, link: LinkKey, now: Instant, obs: &Observation) {
        let unix = self.unix_secs(now) as u32;
        let mut inner = self.inner.lock();
        let logged = self.with_neighbor(&mut inner, link, |n| {
            let before = n.history.flushed;
            n.history.observe(unix, obs);
            (n.history.flushed != before)
                .then(|| n.history.last_flushed())
                .flatten()
        });
        if let (Some(log), Some(sample)) = (inner.log.as_mut(), logged) {
            #[derive(Serialize)]
            struct Line<'a> {
                event: &'static str,
                my_peer_id: PeerId,
                peer_id: PeerId,
                #[serde(flatten)]
                sample: &'a SampleView,
            }
            if let Ok(line) = serde_json::to_string(&Line {
                event: "sample",
                my_peer_id: link.0,
                peer_id: link.1,
                sample: &sample,
            }) {
                log.append(&line);
            }
        }
    }

    pub fn record_advert(&self, link: LinkKey, now: Instant, change: AdvertChange) {
        let unix = self.unix_secs(now) as u32;
        let mut inner = self.inner.lock();
        self.with_neighbor(&mut inner, link, |n| {
            n.history.add_advert(unix);
            n.totals.adverts += 1;
        });
        self.push_event(
            &mut inner,
            now,
            link,
            LinkEventKind::CostAdvertised {
                from: change.from,
                to: change.to,
                reason: change.reason.as_str(),
            },
        );
    }

    pub fn record_switch(
        &self,
        link: LinkKey,
        now: Instant,
        from: String,
        to: String,
        reason: String,
    ) {
        let unix = self.unix_secs(now) as u32;
        let mut inner = self.inner.lock();
        self.with_neighbor(&mut inner, link, |n| {
            n.history.add_switch(unix);
            n.totals.switches += 1;
        });
        self.push_event(
            &mut inner,
            now,
            link,
            LinkEventKind::PathSwitch { from, to, reason },
        );
    }

    pub fn probe_poll(&self, now: Instant, cand: &ProbeCandidate) -> ProbeVerdict {
        let mut inner = self.inner.lock();
        let cfg = self.config.load();
        if inner.responder.is_busy(now) {
            return ProbeVerdict::Skip(probe::ProbeSkip::Busy);
        }
        inner.governor.poll(&cfg, now, cand, rand::random::<f64>())
    }

    pub(crate) fn probe_lease(&self, link: LinkKey, plan: probe::ProbePlan) -> ProbeLease<'_> {
        ProbeLease {
            monitor: self,
            link,
            plan: Some(plan),
        }
    }

    pub fn probe_finish(&self, now: Instant, link: LinkKey, probe_id: u32, outcome: ProbeOutcome) {
        let cfg = self.config.load();
        let unix = self.unix_secs(now) as u32;
        let mut inner = self.inner.lock();
        inner
            .governor
            .finish(&cfg, now, link, probe_id, outcome, rand::random::<f64>());
        let bytes = outcome.bytes_sent();
        let capacity_bps = match outcome {
            ProbeOutcome::Completed { capacity_bps, .. } => capacity_bps,
            _ => None,
        };
        self.with_neighbor(&mut inner, link, |n| {
            n.history.add_probe_bytes(unix, bytes);
            n.totals.probe_bytes += bytes;
        });
        self.push_event(
            &mut inner,
            now,
            link,
            LinkEventKind::Probe {
                outcome: outcome.as_str(),
                bytes,
                capacity_bps,
            },
        );
    }

    pub fn probe_stats(&self) -> probe::GovernorStats {
        self.inner.lock().governor.stats
    }

    pub fn responder_request(
        &self,
        now: Instant,
        link: LinkKey,
        probe_id: u32,
        requested: u64,
    ) -> Option<u64> {
        let mut inner = self.inner.lock();
        let cfg = self.config.load();
        if inner.governor.is_busy() {
            return None;
        }
        inner
            .responder
            .on_request(&cfg, now, link, probe_id, requested)
    }

    pub fn responder_done(&self, link: LinkKey, probe_id: u32) {
        self.inner.lock().responder.on_done(link, probe_id);
    }

    pub fn link_stats(&self, filter: &LinkFilter) -> Vec<LinkStatsView> {
        self.link_stats_page(filter, None, true, usize::MAX)
    }

    pub fn link_stats_page(
        &self,
        filter: &LinkFilter,
        after_peer_id: Option<PeerId>,
        include_samples: bool,
        limit: usize,
    ) -> Vec<LinkStatsView> {
        let inner = self.inner.lock();
        let mut neighbors: Vec<_> = inner
            .neighbors
            .iter()
            .filter(|(key, _)| filter.matches(key) && after_peer_id.is_none_or(|id| key.1 > id))
            .collect();
        neighbors.sort_unstable_by_key(|(key, _)| **key);
        neighbors
            .into_iter()
            .take(limit)
            .map(|(key, n)| LinkStatsView {
                my_peer_id: key.0,
                peer_id: key.1,
                last_update_unix: n.history.last_unix as u64,
                latest: n.history.latest.as_ref().map(SampleView::from),
                totals: n.totals,
                samples: if include_samples {
                    n.history.samples_since(filter.since_unix)
                } else {
                    Vec::new()
                },
            })
            .collect()
    }

    pub fn events(&self, filter: &LinkFilter) -> Vec<LinkEvent> {
        self.inner
            .lock()
            .events
            .iter()
            .filter(|e| filter.matches(&(e.my_peer_id, e.peer_id)))
            .filter(|e| e.ts_ms / 1000 >= filter.since_unix)
            .cloned()
            .collect()
    }

    /// Heap bytes held by per-neighbor histories.
    pub fn history_heap_bytes(&self) -> usize {
        self.inner
            .lock()
            .neighbors
            .values()
            .map(|n| n.history.heap_bytes() + std::mem::size_of::<Neighbor>())
            .sum()
    }
}

pub(crate) struct ProbeLease<'a> {
    monitor: &'a LinkMonitor,
    link: LinkKey,
    plan: Option<probe::ProbePlan>,
}

impl ProbeLease<'_> {
    pub(crate) fn finish(mut self, now: Instant, outcome: ProbeOutcome) {
        if let Some(plan) = self.plan.take() {
            self.monitor
                .probe_finish(now, self.link, plan.probe_id, outcome);
        }
    }
}

impl Drop for ProbeLease<'_> {
    fn drop(&mut self) {
        if let Some(plan) = self.plan {
            self.monitor.probe_finish(
                Instant::now(),
                self.link,
                plan.probe_id,
                ProbeOutcome::Unanswered {
                    bytes_sent: plan.bytes,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::peers::path::link_monitor::capacity::CapacitySource;

    fn obs(rtt: f64) -> Observation {
        Observation {
            rtt_p50_ms: rtt,
            rtt_p95_ms: rtt + 3.0,
            jitter_ms: 1.0,
            loss_rate: 0.002,
            capacity_bps: Some(80e6),
            confidence: 0.6,
            source: Some(CapacitySource::Passive),
            goodput_bps: 1e6,
        }
    }

    #[test]
    fn history_memory_for_250_full_neighbors_fits_a_router() {
        let cfg = LinkMonitorConfig::default();
        let t0 = Instant::now();
        let m = LinkMonitor::new(cfg.clone(), t0);
        // 24 h at 5 min steps then 70 min at 10 s steps fills both rings completely.
        let steps = (0..288u64)
            .map(|i| i * 300)
            .chain((0..420u64).map(|i| 288 * 300 + i * 10));
        for secs in steps {
            let now = t0 + Duration::from_secs(secs);
            for peer in 0..250u32 {
                m.observe((1, 1000 + peer), now, &obs(20.0));
            }
        }
        let used = m.history_heap_bytes();
        let bound = 250
            * (NeighborHistory::max_heap_bytes(&ring_shape(&cfg))
                + std::mem::size_of::<Neighbor>());
        assert!(used <= bound, "{used} > {bound}");
        assert!(
            used < 6 * 1024 * 1024,
            "history uses {used} bytes for 250 neighbors"
        );
        let stats = m.link_stats(&LinkFilter {
            peer_id: Some(1000),
            ..Default::default()
        });
        assert_eq!(stats.len(), 1);
        assert!(stats[0].samples.len() >= 288, "{}", stats[0].samples.len());
    }

    #[test]
    fn neighbor_cap_evicts_the_quietest_neighbor() {
        let cfg = LinkMonitorConfig {
            history_max_neighbors: 4,
            ..Default::default()
        };
        let t0 = Instant::now();
        let m = LinkMonitor::new(cfg, t0);
        for peer in 0..6u32 {
            m.observe(
                (1, peer),
                t0 + Duration::from_secs(peer as u64 * 20),
                &obs(10.0),
            );
        }
        let peers: Vec<_> = m
            .link_stats(&LinkFilter::default())
            .iter()
            .map(|v| v.peer_id)
            .collect();
        assert_eq!(peers, vec![2, 3, 4, 5]);
    }

    #[test]
    fn reconfiguring_applies_smaller_history_and_event_limits() {
        let now = Instant::now();
        let monitor = LinkMonitor::new(LinkMonitorConfig::default(), now);
        for slot in 0..20 {
            for peer in 1..=3 {
                let at = now + Duration::from_secs(slot * 10 + u64::from(peer));
                monitor.observe((0, peer), at, &obs(15.0));
                monitor.record_switch((0, peer), at, "a".into(), "b".into(), "test".into());
            }
        }
        let before = monitor.history_heap_bytes();
        monitor.configure(LinkMonitorConfig {
            history_max_neighbors: 1,
            history_fine_retention_secs: 30,
            events_capacity: 16,
            ..Default::default()
        });
        let stats = monitor.link_stats(&LinkFilter::default());
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].peer_id, 3);
        assert!(monitor.history_heap_bytes() < before);
        assert_eq!(monitor.events(&LinkFilter::default()).len(), 16);
    }

    #[test]
    fn events_are_bounded_filtered_and_serialize_as_jsonl() {
        let cfg = LinkMonitorConfig {
            events_capacity: 16,
            ..Default::default()
        };
        let t0 = Instant::now();
        let m = LinkMonitor::new(cfg, t0);
        for i in 0..40u32 {
            m.record_switch((1, 2 + i % 2), t0, "a".into(), "b".into(), format!("r{i}"));
        }
        assert_eq!(m.events(&LinkFilter::default()).len(), 16);
        let only3 = m.events(&LinkFilter {
            peer_id: Some(3),
            ..Default::default()
        });
        assert_eq!(only3.len(), 8);
        let json = serde_json::to_value(&only3[0]).unwrap();
        assert_eq!(json["event"], "path_switch");
        assert_eq!(json["peer_id"], 3);
        assert_eq!(m.link_stats(&LinkFilter::default())[1].totals.switches, 20);
    }
}
