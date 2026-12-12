//! Per-neighbor measurement history: a fine ring (default 10 s x 1 h) and a coarse ring
//! (default 5 min x 24 h), both of compact fixed-size samples.

use std::collections::VecDeque;

use serde::Serialize;

use super::capacity::CapacitySource;

/// One compact history sample (28 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkSample {
    /// Start of the sample interval, unix seconds.
    pub ts: u32,
    /// RTT and jitter in units of 0.1 ms, saturating.
    pub rtt_p50: u16,
    pub rtt_p95: u16,
    pub jitter: u16,
    /// Loss rate scaled to `u16::MAX`.
    pub loss: u16,
    pub capacity_kbps: u32,
    pub goodput_kbps: u32,
    pub probe_bytes: u32,
    pub confidence_pct: u8,
    /// `CapacitySource as u8`, or `u8::MAX` when capacity is unknown.
    pub source: u8,
    pub adverts: u8,
    pub switches: u8,
}

fn tenth_ms(ms: f64) -> u16 {
    (ms * 10.0).round().clamp(0.0, u16::MAX as f64) as u16
}

fn kbps(bps: f64) -> u32 {
    (bps / 1000.0).round().clamp(0.0, u32::MAX as f64) as u32
}

/// Measurement inputs for one observation.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Observation {
    pub rtt_p50_ms: f64,
    pub rtt_p95_ms: f64,
    pub jitter_ms: f64,
    pub loss_rate: f64,
    pub capacity_bps: Option<f64>,
    pub confidence: f64,
    pub source: Option<CapacitySource>,
    pub goodput_bps: f64,
}

impl LinkSample {
    fn from_observation(ts: u32, o: &Observation) -> Self {
        Self {
            ts,
            rtt_p50: tenth_ms(o.rtt_p50_ms),
            rtt_p95: tenth_ms(o.rtt_p95_ms),
            jitter: tenth_ms(o.jitter_ms),
            loss: (o.loss_rate.clamp(0.0, 1.0) * u16::MAX as f64).round() as u16,
            capacity_kbps: o.capacity_bps.map(kbps).unwrap_or(0),
            goodput_kbps: kbps(o.goodput_bps),
            probe_bytes: 0,
            confidence_pct: (o.confidence.clamp(0.0, 1.0) * 100.0).round() as u8,
            source: o.source.map(CapacitySource::as_u8).unwrap_or(u8::MAX),
            adverts: 0,
            switches: 0,
        }
    }

    /// Folds `next` (a later sample) into this aggregate. `n` is the count already folded.
    fn merge(&mut self, next: &Self, n: u32) {
        let avg = |a: u16, b: u16| {
            ((u64::from(a) * u64::from(n) + u64::from(b)) / (u64::from(n) + 1)) as u16
        };
        self.rtt_p50 = avg(self.rtt_p50, next.rtt_p50);
        self.jitter = avg(self.jitter, next.jitter);
        self.loss = avg(self.loss, next.loss);
        self.rtt_p95 = self.rtt_p95.max(next.rtt_p95);
        self.goodput_kbps = self.goodput_kbps.max(next.goodput_kbps);
        // Capacity is a state, not a rate: keep the latest known value.
        if next.source != u8::MAX {
            self.capacity_kbps = next.capacity_kbps;
            self.confidence_pct = next.confidence_pct;
            self.source = next.source;
        }
        self.probe_bytes = self.probe_bytes.saturating_add(next.probe_bytes);
        self.adverts = self.adverts.saturating_add(next.adverts);
        self.switches = self.switches.saturating_add(next.switches);
    }
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct SampleView {
    pub ts: u64,
    pub rtt_p50_ms: f64,
    pub rtt_p95_ms: f64,
    pub jitter_ms: f64,
    pub loss_rate: f64,
    pub capacity_bps: Option<f64>,
    pub capacity_confidence: f64,
    pub capacity_source: Option<&'static str>,
    pub goodput_bps: f64,
    pub probe_bytes: u64,
    pub adverts: u32,
    pub switches: u32,
}

impl From<&LinkSample> for SampleView {
    fn from(s: &LinkSample) -> Self {
        let source = CapacitySource::from_u8(s.source);
        Self {
            ts: s.ts as u64,
            rtt_p50_ms: s.rtt_p50 as f64 / 10.0,
            rtt_p95_ms: s.rtt_p95 as f64 / 10.0,
            jitter_ms: s.jitter as f64 / 10.0,
            loss_rate: s.loss as f64 / u16::MAX as f64,
            capacity_bps: source.map(|_| s.capacity_kbps as f64 * 1000.0),
            capacity_confidence: s.confidence_pct as f64 / 100.0,
            capacity_source: source.map(CapacitySource::as_str),
            goodput_bps: s.goodput_kbps as f64 * 1000.0,
            probe_bytes: s.probe_bytes as u64,
            adverts: s.adverts as u32,
            switches: s.switches as u32,
        }
    }
}

#[derive(Clone, Debug)]
struct Accum {
    slot: u32,
    sample: LinkSample,
    count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingShape {
    pub fine_interval_secs: u32,
    pub fine_slots: usize,
    pub coarse_interval_secs: u32,
    pub coarse_slots: usize,
}

/// History of one neighbor link.
#[derive(Clone, Debug)]
pub struct NeighborHistory {
    shape: RingShape,
    fine: VecDeque<LinkSample>,
    coarse: VecDeque<LinkSample>,
    fine_acc: Option<Accum>,
    coarse_acc: Option<Accum>,
    pub last_unix: u32,
    pub latest: Option<LinkSample>,
    /// Number of fine samples completed so far.
    pub flushed: u64,
}

impl NeighborHistory {
    pub fn new(shape: RingShape) -> Self {
        Self {
            shape,
            fine: VecDeque::new(),
            coarse: VecDeque::new(),
            fine_acc: None,
            coarse_acc: None,
            last_unix: 0,
            latest: None,
            flushed: 0,
        }
    }

    pub fn resize(&mut self, shape: RingShape) {
        if self.shape == shape {
            return;
        }
        if self.shape.fine_interval_secs != shape.fine_interval_secs
            || self.shape.coarse_interval_secs != shape.coarse_interval_secs
        {
            let latest = self.latest;
            let last_unix = self.last_unix;
            *self = Self::new(shape);
            self.latest = latest;
            self.last_unix = last_unix;
            return;
        }
        self.fine
            .drain(..self.fine.len().saturating_sub(shape.fine_slots));
        self.coarse
            .drain(..self.coarse.len().saturating_sub(shape.coarse_slots));
        if self.fine.capacity() != 0 {
            self.fine
                .reserve_exact(shape.fine_slots.saturating_sub(self.fine.len()));
        }
        if self.coarse.capacity() != 0 {
            self.coarse
                .reserve_exact(shape.coarse_slots.saturating_sub(self.coarse.len()));
        }
        self.fine.shrink_to(shape.fine_slots);
        self.coarse.shrink_to(shape.coarse_slots);
        self.shape = shape;
    }

    /// Upper bound of heap bytes this history can grow to.
    pub fn max_heap_bytes(shape: &RingShape) -> usize {
        // VecDeque rounds capacity up to a power of two only when growing by doubling;
        // budget for that worst case.
        (shape.fine_slots.next_power_of_two() + shape.coarse_slots.next_power_of_two())
            * std::mem::size_of::<LinkSample>()
    }

    pub fn heap_bytes(&self) -> usize {
        (self.fine.capacity() + self.coarse.capacity()) * std::mem::size_of::<LinkSample>()
    }

    fn acc_mut(&mut self, unix: u32) -> &mut LinkSample {
        let unix = unix.max(self.last_unix);
        let slot = unix / self.shape.fine_interval_secs;
        if self.fine_acc.as_ref().is_none_or(|a| a.slot != slot) {
            if let Some(done) = self.fine_acc.take() {
                self.push_fine(done.sample);
            }
            let ts = slot * self.shape.fine_interval_secs;
            let mut sample = self.latest.unwrap_or_default();
            sample.ts = ts;
            sample.probe_bytes = 0;
            sample.adverts = 0;
            sample.switches = 0;
            sample.goodput_kbps = 0;
            self.fine_acc = Some(Accum {
                slot,
                sample,
                count: 0,
            });
        }
        self.last_unix = self.last_unix.max(unix);
        &mut self.fine_acc.as_mut().unwrap().sample
    }

    fn push_fine(&mut self, sample: LinkSample) {
        self.flushed += 1;
        if self.fine.len() == self.shape.fine_slots {
            self.fine.pop_front();
        }
        if self.fine.capacity() == 0 {
            self.fine.reserve_exact(self.shape.fine_slots);
        }
        self.fine.push_back(sample);

        let slot = sample.ts / self.shape.coarse_interval_secs;
        match self.coarse_acc.as_mut() {
            Some(acc) if acc.slot == slot => {
                acc.sample.merge(&sample, acc.count);
                acc.count = acc.count.saturating_add(1);
            }
            _ => {
                if let Some(done) = self.coarse_acc.take() {
                    if self.coarse.len() == self.shape.coarse_slots {
                        self.coarse.pop_front();
                    }
                    if self.coarse.capacity() == 0 {
                        self.coarse.reserve_exact(self.shape.coarse_slots);
                    }
                    self.coarse.push_back(done.sample);
                }
                let mut s = sample;
                s.ts = slot * self.shape.coarse_interval_secs;
                self.coarse_acc = Some(Accum {
                    slot,
                    sample: s,
                    count: 1,
                });
            }
        }
    }

    pub fn observe(&mut self, unix: u32, obs: &Observation) {
        let acc = self.acc_mut(unix);
        let fresh = LinkSample::from_observation(acc.ts, obs);
        acc.rtt_p50 = fresh.rtt_p50;
        acc.rtt_p95 = fresh.rtt_p95;
        acc.jitter = fresh.jitter;
        acc.loss = fresh.loss;
        acc.goodput_kbps = acc.goodput_kbps.max(fresh.goodput_kbps);
        acc.capacity_kbps = fresh.capacity_kbps;
        acc.confidence_pct = fresh.confidence_pct;
        acc.source = fresh.source;
        let snapshot = *acc;
        self.latest = Some(snapshot);
    }

    pub fn add_probe_bytes(&mut self, unix: u32, bytes: u64) {
        let acc = self.acc_mut(unix);
        acc.probe_bytes = acc
            .probe_bytes
            .saturating_add(bytes.min(u32::MAX as u64) as u32);
    }

    pub fn add_advert(&mut self, unix: u32) {
        let acc = self.acc_mut(unix);
        acc.adverts = acc.adverts.saturating_add(1);
    }

    pub fn add_switch(&mut self, unix: u32) {
        let acc = self.acc_mut(unix);
        acc.switches = acc.switches.saturating_add(1);
    }

    /// Samples at or after `since_unix`, fine resolution when the range fits the fine
    /// ring, otherwise coarse. Includes the in-progress interval.
    pub fn samples_since(&self, since_unix: u64) -> Vec<SampleView> {
        let fine_start = self.fine.front().map(|s| s.ts as u64).unwrap_or(u64::MAX);
        let use_fine = since_unix >= fine_start || self.coarse.is_empty();
        let (ring, pending) = if use_fine {
            (&self.fine, self.fine_acc.as_ref())
        } else {
            (&self.coarse, self.coarse_acc.as_ref())
        };
        let mut out: Vec<SampleView> = ring
            .iter()
            .chain(pending.map(|a| &a.sample))
            .filter(|s| s.ts as u64 >= since_unix)
            .map(SampleView::from)
            .collect();
        if !use_fine {
            // Fine samples not yet folded into a finished coarse slot.
            let last_coarse = out.last().map(|s| s.ts).unwrap_or(0);
            out.extend(
                self.fine
                    .iter()
                    .chain(self.fine_acc.as_ref().map(|a| &a.sample))
                    .filter(|s| s.ts as u64 > last_coarse + self.shape.coarse_interval_secs as u64)
                    .map(SampleView::from),
            );
        }
        out
    }

    pub fn last_flushed(&self) -> Option<SampleView> {
        self.fine.back().map(SampleView::from)
    }

    pub fn fine_len(&self) -> usize {
        self.fine.len()
    }

    pub fn coarse_len(&self) -> usize {
        self.coarse.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape() -> RingShape {
        RingShape {
            fine_interval_secs: 10,
            fine_slots: 360,
            coarse_interval_secs: 300,
            coarse_slots: 288,
        }
    }

    fn obs(rtt: f64) -> Observation {
        Observation {
            rtt_p50_ms: rtt,
            rtt_p95_ms: rtt * 1.2,
            jitter_ms: 1.0,
            loss_rate: 0.01,
            capacity_bps: Some(50e6),
            confidence: 0.7,
            source: Some(CapacitySource::TcpInfo),
            goodput_bps: 3e6,
        }
    }

    #[test]
    fn sample_is_compact() {
        assert_eq!(std::mem::size_of::<LinkSample>(), 28);
    }

    #[test]
    fn rings_wrap_at_retention_and_aggregate_coarse() {
        let mut h = NeighborHistory::new(shape());
        let t0 = 1_700_000_000u32;
        for i in 0..(2 * 86_400 / 5) {
            h.observe(t0 + i * 5, &obs(20.0 + (i % 7) as f64));
            if i % 720 == 0 {
                h.add_probe_bytes(t0 + i * 5, 131_072);
            }
        }
        assert_eq!(h.fine_len(), 360);
        assert_eq!(h.coarse_len(), 288);
        assert!(h.heap_bytes() <= NeighborHistory::max_heap_bytes(&shape()));
        let last = h.last_unix as u64;
        let recent = h.samples_since(last - 600);
        assert!((59..=61).contains(&recent.len()), "{}", recent.len());
        let v = &recent[0];
        assert_eq!(v.capacity_source, Some("tcp_info"));
        assert!((v.loss_rate - 0.01).abs() < 1e-4);
        let day = h.samples_since(last - 86_000);
        assert!(day.len() >= 280, "{}", day.len());
        let probe_total: u64 = h.samples_since(0).iter().map(|s| s.probe_bytes).sum();
        assert!(probe_total > 0);
    }
}
