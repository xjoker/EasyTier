//! Active capacity probing: admission (sender governor, receiver responder) and wire format.
//!
//! A probe runs only on a direct neighbor connection and only when the caller reports an
//! active bulk flow for which this link is an alternative and whose capacity estimate is
//! missing or older than `capacity_max_age_secs`. The sender first asks with a small
//! `Request`; only a `Grant` is followed by the data train. Stock upstream peers drop the
//! unknown packet type, never answer, and are backed off exponentially.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use super::{
    LinkKey,
    capacity::CapacityEstimate,
    config::{LinkMonitorConfig, PROBE_HARD_CAP_BYTES, PROBE_MIN_BYTES},
};

/// Simple byte token bucket.
#[derive(Clone, Debug)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rate_bytes_per_sec: u64, burst_bytes: u64, now: Instant) -> Self {
        Self {
            rate: rate_bytes_per_sec as f64,
            burst: burst_bytes as f64,
            tokens: burst_bytes as f64,
            last: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.rate).min(self.burst);
        self.last = self.last.max(now);
    }

    pub fn try_take(&mut self, now: Instant, bytes: u64) -> bool {
        self.refill(now);
        if self.tokens + 1e-6 >= bytes as f64 {
            self.tokens -= bytes as f64;
            true
        } else {
            false
        }
    }

    pub fn refund(&mut self, bytes: u64) {
        self.tokens = (self.tokens + bytes as f64).min(self.burst);
    }

    pub fn reconfigure(&mut self, rate_bytes_per_sec: u64, burst_bytes: u64) {
        self.rate = rate_bytes_per_sec as f64;
        self.burst = burst_bytes as f64;
        self.tokens = self.tokens.min(self.burst);
    }
}

/// What the integration layer knows about one candidate link when asking to probe.
#[derive(Clone, Copy, Debug)]
pub struct ProbeCandidate {
    pub link: LinkKey,
    pub capacity: Option<CapacityEstimate>,
    /// A bulk flow is active toward a destination for which this link is an alternative.
    pub bulk_flow_needs_alternative: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeSkip {
    Disabled,
    NoBulkFlow,
    CapacityFresh,
    Busy,
    Backoff,
    LinkBudget,
    GlobalBudget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbePlan {
    pub probe_id: u32,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeVerdict {
    Skip(ProbeSkip),
    Start(ProbePlan),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ProbeOutcome {
    Completed {
        bytes_sent: u64,
        capacity_bps: Option<f64>,
    },
    Refused {
        bytes_sent: u64,
    },
    Unanswered {
        bytes_sent: u64,
    },
}

impl ProbeOutcome {
    pub fn bytes_sent(self) -> u64 {
        match self {
            Self::Completed { bytes_sent, .. }
            | Self::Refused { bytes_sent }
            | Self::Unanswered { bytes_sent } => bytes_sent,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Completed { .. } => "completed",
            Self::Refused { .. } => "refused",
            Self::Unanswered { .. } => "unanswered",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct LinkProbeState {
    next_allowed_at: Instant,
    failures: u32,
    window_updated: Instant,
    window_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
struct InFlight {
    link: LinkKey,
    plan: ProbePlan,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GovernorStats {
    pub started: u64,
    pub completed: u64,
    pub refused: u64,
    pub unanswered: u64,
    pub bytes_sent: u64,
}

/// Longest the receiver holds a grant when the sender disappears.
pub const PROBE_IN_FLIGHT_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-node admission for outgoing probes: one global token bucket, one probe in flight,
/// per-link backoff, and the per-link capacity-fraction budget.
#[derive(Debug)]
pub struct ProbeGovernor {
    bucket: TokenBucket,
    links: HashMap<LinkKey, LinkProbeState>,
    in_flight: Option<InFlight>,
    next_probe_id: u32,
    pub stats: GovernorStats,
}

impl ProbeGovernor {
    pub fn new(cfg: &LinkMonitorConfig, now: Instant) -> Self {
        Self {
            bucket: TokenBucket::new(cfg.probe_rate_bytes_per_sec, PROBE_HARD_CAP_BYTES, now),
            links: HashMap::new(),
            in_flight: None,
            next_probe_id: rand::random::<u32>() | 1,
            stats: GovernorStats::default(),
        }
    }

    pub fn reconfigure(&mut self, cfg: &LinkMonitorConfig) {
        self.bucket
            .reconfigure(cfg.probe_rate_bytes_per_sec, PROBE_HARD_CAP_BYTES);
    }

    pub fn in_flight(&self) -> Option<LinkKey> {
        self.in_flight.map(|f| f.link)
    }

    pub fn is_busy(&self) -> bool {
        self.in_flight.is_some()
    }

    /// Decides whether `cand` may start a probe now. `jitter` is uniform in `[0, 1)`.
    pub fn poll(
        &mut self,
        cfg: &LinkMonitorConfig,
        now: Instant,
        cand: &ProbeCandidate,
        jitter: f64,
    ) -> ProbeVerdict {
        use ProbeSkip::*;
        if !cfg.probing_enabled() {
            return ProbeVerdict::Skip(Disabled);
        }
        if !cand.bulk_flow_needs_alternative {
            return ProbeVerdict::Skip(NoBulkFlow);
        }
        if cand
            .capacity
            .is_some_and(|c| !c.is_stale(now, cfg.capacity_max_age()))
        {
            return ProbeVerdict::Skip(CapacityFresh);
        }
        if self.is_busy() {
            return ProbeVerdict::Skip(Busy);
        }
        let max_age = cfg.capacity_max_age();
        if !self.links.contains_key(&cand.link) && self.links.len() >= cfg.history_max_neighbors {
            self.links.retain(|_, state| {
                now < state.next_allowed_at
                    || now.saturating_duration_since(state.window_updated) < max_age
            });
            if self.links.len() >= cfg.history_max_neighbors {
                return ProbeVerdict::Skip(LinkBudget);
            }
        }
        let state = self
            .links
            .entry(cand.link)
            .or_insert_with(|| LinkProbeState {
                next_allowed_at: now
                    + Duration::from_secs(cfg.probe_initial_jitter_secs)
                        .mul_f64(jitter.clamp(0.0, 1.0)),
                failures: 0,
                window_updated: now,
                window_bytes: 0,
            });
        if now < state.next_allowed_at {
            return ProbeVerdict::Skip(Backoff);
        }
        if now.saturating_duration_since(state.window_updated) >= max_age {
            state.window_updated = now;
            state.window_bytes = 0;
        }
        let reference_bps = cand
            .capacity
            .map(|c| c.bps)
            .unwrap_or(cfg.assumed_capacity_mbps * 1e6);
        let link_budget =
            (cfg.probe_capacity_fraction * reference_bps / 8.0 * max_age.as_secs_f64()) as u64;
        let bytes = cfg
            .probe_budget_bytes
            .min(PROBE_HARD_CAP_BYTES)
            .min(link_budget.saturating_sub(state.window_bytes));
        if bytes < PROBE_MIN_BYTES {
            return ProbeVerdict::Skip(LinkBudget);
        }
        if !self.bucket.try_take(now, bytes) {
            return ProbeVerdict::Skip(GlobalBudget);
        }
        state.window_updated = now;
        state.window_bytes += bytes;
        self.next_probe_id = self.next_probe_id.wrapping_add(2);
        let plan = ProbePlan {
            probe_id: self.next_probe_id,
            bytes,
        };
        self.in_flight = Some(InFlight {
            link: cand.link,
            plan,
        });
        self.stats.started += 1;
        ProbeVerdict::Start(plan)
    }

    /// Settles a probe started by [`Self::poll`]. Unused budget is refunded.
    pub fn finish(
        &mut self,
        cfg: &LinkMonitorConfig,
        now: Instant,
        link: LinkKey,
        probe_id: u32,
        outcome: ProbeOutcome,
        jitter: f64,
    ) {
        let Some(f) = self
            .in_flight
            .filter(|f| f.link == link && f.plan.probe_id == probe_id)
        else {
            return;
        };
        self.in_flight = None;
        let sent = outcome.bytes_sent().min(f.plan.bytes);
        self.bucket.refund(f.plan.bytes - sent);
        self.stats.bytes_sent += sent;
        let jitter = jitter.clamp(0.0, 1.0);
        let max_age = cfg.capacity_max_age();
        let Some(state) = self.links.get_mut(&link) else {
            return;
        };
        state.window_updated = now;
        state.window_bytes = state.window_bytes.saturating_sub(f.plan.bytes - sent);
        match outcome {
            ProbeOutcome::Completed { .. } => {
                self.stats.completed += 1;
                state.failures = 0;
                state.next_allowed_at = now + max_age.mul_f64(1.0 + 0.1 * jitter);
            }
            ProbeOutcome::Refused { .. } => {
                self.stats.refused += 1;
                state.failures = 0;
                state.next_allowed_at = now + max_age.mul_f64(1.0 + 0.1 * jitter);
            }
            ProbeOutcome::Unanswered { .. } => {
                self.stats.unanswered += 1;
                let exp = state.failures.min(20);
                state.failures = state.failures.saturating_add(1);
                let backoff = Duration::from_secs(
                    cfg.probe_backoff_base_secs
                        .saturating_mul(1u64 << exp)
                        .min(cfg.probe_backoff_max_secs),
                );
                state.next_allowed_at = now + backoff.mul_f64(1.0 + 0.25 * jitter);
            }
        }
    }
}

/// Per-node admission for incoming probe requests.
#[derive(Debug)]
pub struct ProbeResponder {
    bucket: TokenBucket,
    active: Option<(LinkKey, u32, Instant)>,
    pub granted: u64,
    pub refused: u64,
}

impl ProbeResponder {
    pub fn new(cfg: &LinkMonitorConfig, now: Instant) -> Self {
        Self {
            bucket: TokenBucket::new(cfg.responder_rate_bytes_per_sec, PROBE_HARD_CAP_BYTES, now),
            active: None,
            granted: 0,
            refused: 0,
        }
    }

    pub fn reconfigure(&mut self, cfg: &LinkMonitorConfig) {
        self.bucket
            .reconfigure(cfg.responder_rate_bytes_per_sec, PROBE_HARD_CAP_BYTES);
    }

    pub fn is_busy(&self, now: Instant) -> bool {
        self.active.is_some_and(|(_, _, deadline)| now < deadline)
    }

    /// Returns the granted byte count, or `None` to refuse.
    pub fn on_request(
        &mut self,
        cfg: &LinkMonitorConfig,
        now: Instant,
        link: LinkKey,
        probe_id: u32,
        requested: u64,
    ) -> Option<u64> {
        let granted = requested.min(PROBE_HARD_CAP_BYTES);
        let ok = cfg.probing_enabled()
            && !self.is_busy(now)
            && granted >= PROBE_MIN_BYTES
            && self.bucket.try_take(now, granted);
        if ok {
            self.active = Some((link, probe_id, now + PROBE_IN_FLIGHT_TIMEOUT));
            self.granted += 1;
            Some(granted)
        } else {
            self.refused += 1;
            None
        }
    }

    pub fn on_done(&mut self, link: LinkKey, probe_id: u32) {
        if self
            .active
            .is_some_and(|(l, id, _)| l == link && id == probe_id)
        {
            self.active = None;
        }
    }
}

// ---------------------------------------------------------------------------------------
// Wire format, carried in `PacketType::LinkProbe` payloads.
// ---------------------------------------------------------------------------------------

pub const LINK_PROBE_MAGIC: u32 = u32::from_le_bytes(*b"ETLP");
pub const LINK_PROBE_VERSION: u8 = 1;
pub const LINK_PROBE_HEADER_LEN: usize = 28;
/// Padded payload size for one probe data packet.
pub const LINK_PROBE_DATA_LEN: usize = 1200;
// Charge the peer header and allowance for encryption and tunnel framing per packet.
pub const PROBE_FRAME_OVERHEAD: u64 = 128;
pub const PROBE_CONTROL_BYTES: u64 = LINK_PROBE_HEADER_LEN as u64 + PROBE_FRAME_OVERHEAD;
pub const PROBE_DATA_BYTES: u64 = LINK_PROBE_DATA_LEN as u64 + PROBE_FRAME_OVERHEAD;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProbeMsgKind {
    Request = 1,
    Grant = 2,
    Refuse = 3,
    Data = 4,
    End = 5,
    Report = 6,
}

impl ProbeMsgKind {
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Request,
            2 => Self::Grant,
            3 => Self::Refuse,
            4 => Self::Data,
            5 => Self::End,
            6 => Self::Report,
            _ => return None,
        })
    }
}

/// `Request{a=bytes}`, `Grant{a=bytes}`, `Refuse`, `Data{a=seq}`, `End{a=packets}`,
/// `Report{a=packets, b=bytes, c=span_us}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeMsg {
    pub kind: ProbeMsgKind,
    pub probe_id: u32,
    pub a: u32,
    pub b: u32,
    pub c: u64,
}

impl ProbeMsg {
    pub fn new(kind: ProbeMsgKind, probe_id: u32) -> Self {
        Self {
            kind,
            probe_id,
            a: 0,
            b: 0,
            c: 0,
        }
    }

    pub fn encode(&self) -> [u8; LINK_PROBE_HEADER_LEN] {
        let mut out = [0u8; LINK_PROBE_HEADER_LEN];
        out[0..4].copy_from_slice(&LINK_PROBE_MAGIC.to_le_bytes());
        out[4] = LINK_PROBE_VERSION;
        out[5] = self.kind as u8;
        out[8..12].copy_from_slice(&self.probe_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.a.to_le_bytes());
        out[16..20].copy_from_slice(&self.b.to_le_bytes());
        out[20..28].copy_from_slice(&self.c.to_le_bytes());
        out
    }

    /// Payload bytes for this message; `Data` is padded to [`LINK_PROBE_DATA_LEN`].
    pub fn payload(&self) -> Vec<u8> {
        let mut buf = self.encode().to_vec();
        if self.kind == ProbeMsgKind::Data {
            buf.resize(LINK_PROBE_DATA_LEN, 0);
        }
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        let h = buf.get(..LINK_PROBE_HEADER_LEN)?;
        let u32_at = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap());
        if u32_at(0) != LINK_PROBE_MAGIC || h[4] != LINK_PROBE_VERSION {
            return None;
        }
        let kind = ProbeMsgKind::from_u8(h[5])?;
        let len = if kind == ProbeMsgKind::Data {
            LINK_PROBE_DATA_LEN
        } else {
            LINK_PROBE_HEADER_LEN
        };
        if buf.len() != len {
            return None;
        }
        Some(Self {
            kind,
            probe_id: u32_at(8),
            a: u32_at(12),
            b: u32_at(16),
            c: u64::from_le_bytes(h[20..28].try_into().unwrap()),
        })
    }
}

/// Receiver-side measurement of one granted probe train.
#[derive(Clone, Copy, Debug)]
pub struct ProbeReceiver {
    pub probe_id: u32,
    first_at: Option<Instant>,
    last_at: Option<Instant>,
    first_len: u64,
    packets: u32,
    bytes: u64,
    pub expires_at: Instant,
}

impl ProbeReceiver {
    pub fn new(probe_id: u32, now: Instant) -> Self {
        Self {
            probe_id,
            first_at: None,
            last_at: None,
            first_len: 0,
            packets: 0,
            bytes: 0,
            expires_at: now + PROBE_IN_FLIGHT_TIMEOUT,
        }
    }

    pub fn record(&mut self, now: Instant, wire_len: u64) {
        if self.first_at.is_none() {
            self.first_at = Some(now);
            self.first_len = wire_len;
        }
        self.last_at = Some(now);
        self.packets += 1;
        self.bytes += wire_len;
    }

    pub fn report(&self) -> ProbeMsg {
        let span_us = match (self.first_at, self.last_at) {
            (Some(a), Some(b)) => b.saturating_duration_since(a).as_micros() as u64,
            _ => 0,
        };
        ProbeMsg {
            kind: ProbeMsgKind::Report,
            probe_id: self.probe_id,
            a: self.packets,
            // Rate excludes the first packet: its bytes arrived before the span started.
            b: self
                .bytes
                .saturating_sub(self.first_len)
                .min(u32::MAX as u64) as u32,
            c: span_us,
        }
    }
}

/// Capacity implied by a `Report`, or `None` when the train was too short to time.
pub fn report_capacity_bps(report: &ProbeMsg) -> Option<f64> {
    if report.kind != ProbeMsgKind::Report || report.a < 4 || report.c < 200 {
        return None;
    }
    Some(report.b as f64 * 8.0 / (report.c as f64 / 1e6))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(bulk: bool, capacity: Option<CapacityEstimate>) -> ProbeCandidate {
        ProbeCandidate {
            link: (1, 2),
            capacity,
            bulk_flow_needs_alternative: bulk,
        }
    }

    #[test]
    fn wire_roundtrip_and_rejects_foreign_payloads() {
        let msg = ProbeMsg {
            kind: ProbeMsgKind::Report,
            probe_id: 7,
            a: 100,
            b: 118_750,
            c: 9_500,
        };
        assert_eq!(ProbeMsg::decode(&msg.payload()), Some(msg));
        let data = ProbeMsg::new(ProbeMsgKind::Data, 7).payload();
        assert_eq!(data.len(), LINK_PROBE_DATA_LEN);
        assert!(ProbeMsg::decode(b"ping").is_none());
        let mut bad = msg.encode();
        bad[5] = 99;
        assert!(
            ProbeMsg::decode(&bad).is_none(),
            "unknown kinds are ignored"
        );
        bad[5] = 1;
        bad[4] = 2;
        assert!(
            ProbeMsg::decode(&bad).is_none(),
            "future versions are ignored"
        );
        let bps = report_capacity_bps(&msg).unwrap();
        assert!((bps - 100.0e6).abs() < 1e3, "{bps}");
    }

    #[test]
    fn governor_requires_bulk_flow_and_stale_capacity() {
        let cfg = LinkMonitorConfig {
            probe_initial_jitter_secs: 0,
            ..Default::default()
        };
        let t0 = Instant::now();
        let mut g = ProbeGovernor::new(&cfg, t0);
        assert_eq!(
            g.poll(&cfg, t0, &cand(false, None), 0.0),
            ProbeVerdict::Skip(ProbeSkip::NoBulkFlow)
        );
        let fresh = CapacityEstimate {
            bps: 1e8,
            confidence: 0.9,
            source: super::super::capacity::CapacitySource::Probe,
            measured_at: t0,
        };
        assert_eq!(
            g.poll(&cfg, t0, &cand(true, Some(fresh)), 0.0),
            ProbeVerdict::Skip(ProbeSkip::CapacityFresh)
        );
        let passive_only = LinkMonitorConfig {
            mode: super::super::config::LinkMonitorMode::PassiveOnly,
            ..cfg.clone()
        };
        assert_eq!(
            g.poll(&passive_only, t0, &cand(true, None), 0.0),
            ProbeVerdict::Skip(ProbeSkip::Disabled)
        );
        let ProbeVerdict::Start(plan) = g.poll(&cfg, t0, &cand(true, None), 0.0) else {
            panic!("expected a probe");
        };
        assert_eq!(plan.bytes, 128 * 1024);
        let other = ProbeCandidate {
            link: (1, 3),
            ..cand(true, None)
        };
        assert_eq!(
            g.poll(&cfg, t0, &other, 0.0),
            ProbeVerdict::Skip(ProbeSkip::Busy)
        );
    }

    #[test]
    fn unanswered_backs_off_exponentially_and_refused_waits_max_age() {
        let cfg = LinkMonitorConfig {
            probe_initial_jitter_secs: 0,
            ..Default::default()
        };
        let mut t = Instant::now();
        let mut g = ProbeGovernor::new(&cfg, t);
        let mut gaps = Vec::new();
        let mut last = t;
        for _ in 0..4 {
            loop {
                if let ProbeVerdict::Start(p) = g.poll(&cfg, t, &cand(true, None), 0.0) {
                    gaps.push(t.duration_since(last).as_secs());
                    last = t;
                    g.finish(
                        &cfg,
                        t,
                        (1, 2),
                        p.probe_id,
                        ProbeOutcome::Unanswered {
                            bytes_sent: PROBE_CONTROL_BYTES,
                        },
                        0.0,
                    );
                    break;
                }
                t += Duration::from_secs(10);
            }
        }
        assert_eq!(gaps, vec![0, 300, 600, 1200]);
        assert_eq!(g.stats.bytes_sent, 4 * PROBE_CONTROL_BYTES);

        let mut g = ProbeGovernor::new(&cfg, t);
        let ProbeVerdict::Start(p) = g.poll(&cfg, t, &cand(true, None), 0.0) else {
            panic!()
        };
        g.finish(
            &cfg,
            t,
            (1, 2),
            p.probe_id,
            ProbeOutcome::Refused { bytes_sent: 0 },
            0.0,
        );
        let before = t + cfg.capacity_max_age() - Duration::from_secs(1);
        assert_eq!(
            g.poll(&cfg, before, &cand(true, None), 0.0),
            ProbeVerdict::Skip(ProbeSkip::Backoff)
        );
        assert!(matches!(
            g.poll(&cfg, t + cfg.capacity_max_age(), &cand(true, None), 0.0),
            ProbeVerdict::Start(_)
        ));
    }

    #[test]
    fn slow_links_get_a_smaller_probe_or_none() {
        let cfg = LinkMonitorConfig {
            probe_initial_jitter_secs: 0,
            ..Default::default()
        };
        let t0 = Instant::now();
        let stale = |bps| CapacityEstimate {
            bps,
            confidence: 0.5,
            source: super::super::capacity::CapacitySource::Passive,
            measured_at: t0,
        };
        let now = t0 + Duration::from_secs(4000);
        let mut g = ProbeGovernor::new(&cfg, now);
        // 1% of 50 kbit/s over 1800 s = 112.5 KB < 128 KiB budget.
        let ProbeVerdict::Start(p) = g.poll(&cfg, now, &cand(true, Some(stale(50_000.0))), 0.0)
        else {
            panic!()
        };
        assert_eq!(p.bytes, 112_500);
        g.finish(
            &cfg,
            now,
            (1, 2),
            p.probe_id,
            ProbeOutcome::Unanswered { bytes_sent: 0 },
            0.0,
        );
        let mut g = ProbeGovernor::new(&cfg, now);
        assert_eq!(
            g.poll(&cfg, now, &cand(true, Some(stale(5_000.0))), 0.0),
            ProbeVerdict::Skip(ProbeSkip::LinkBudget)
        );
    }

    #[test]
    fn responder_refuses_when_busy_disabled_or_over_budget() {
        let cfg = LinkMonitorConfig::default();
        let t0 = Instant::now();
        let mut r = ProbeResponder::new(&cfg, t0);
        assert_eq!(
            r.on_request(&cfg, t0, (2, 1), 1, 1 << 30),
            Some(PROBE_HARD_CAP_BYTES)
        );
        assert_eq!(
            r.on_request(&cfg, t0, (3, 1), 3, 128 << 10),
            None,
            "one at a time"
        );
        r.on_done((2, 1), 1);
        assert_eq!(
            r.on_request(&cfg, t0, (3, 1), 3, 128 << 10),
            None,
            "bucket drained"
        );
        let later = t0 + Duration::from_secs(2);
        assert_eq!(
            r.on_request(&cfg, later, (3, 1), 5, 128 << 10),
            Some(128 << 10)
        );
        r.on_done((3, 1), 5);
        let passive = LinkMonitorConfig {
            mode: super::super::config::LinkMonitorMode::PassiveOnly,
            ..cfg
        };
        let much_later = later + Duration::from_secs(60);
        assert_eq!(
            r.on_request(&passive, much_later, (3, 1), 7, 128 << 10),
            None
        );
    }
}
