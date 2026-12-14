//! 3-level sliding-window path quality telemetry and 1,280B UDP QoS micro-train probe.
//!
//! Tracks RTT (`p50`, `p95`, jitter), probe & in-band data-plane loss rate, and
//! delivered goodput across 5s / 60s / 10min windows, and provides an upstream-compatible
//! `Ping`/`Pong` telemetry tail plus a 1,280B UDP QoS micro-train detector.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use crate::{
    config::PeerId,
    packet::{PacketType, ZCPacket},
};

use super::link_monitor::capacity::{CapacityEstimate, CapacityFilter, CapacitySample};

/// Magic bytes (`"ETQ1"`) marking an optional in-band telemetry tail in `Ping`/`Pong` payloads.
pub const PING_TELEMETRY_MAGIC: u32 = 0x4554_5131;
/// Telemetry tail flag: counters in this tail were populated by the remote peer (fork node).
pub const TELEMETRY_FLAG_REMOTE_COUNTERS: u32 = 1 << 0;
/// Telemetry tail flag: packet is part of a 1,280B UDP QoS micro-train probe.
pub const TELEMETRY_FLAG_QOS_TRAIN: u32 = 1 << 1;

/// Encoded byte size of [`PingTelemetryTail`] (`magic(4) + flags(4) + 4 * u64(32)` = 40B).
/// Together with the 4-byte upstream `seq` prefix, a telemetry Ping payload is 44 bytes.
pub const PING_TELEMETRY_TAIL_LEN: usize = 40;
/// Upstream `Ping`/`Pong` sequence prefix length.
pub const PING_SEQ_LEN: usize = 4;

/// Default packet payload size for UDP QoS micro-train probes (IPv6 minimum MTU).
pub const UDP_QOS_TRAIN_PACKET_SIZE: usize = 1280;
/// Default packet count per UDP QoS micro-train (4 * 1280B = 5120B).
pub const UDP_QOS_TRAIN_LEN: usize = 4;
/// Tail RTT / baseline RTT ratio above which a UDP link is flagged as QoS-throttled.
pub const UDP_QOS_INFLATION_THRESHOLD: f64 = 2.5;
/// Minimum packet delta before trusting in-band data-plane loss ratio.
const MIN_DATA_LOSS_PKT_DELTA: u64 = 8;
const MIN_EMERGENCY_LOSS_PKT_DELTA: u64 = 32;

/// Fast sliding window (rapid anomaly / spike detection).
pub const WINDOW_FAST: Duration = Duration::from_secs(5);
/// Medium sliding window (steady-state routing cost).
pub const WINDOW_MEDIUM: Duration = Duration::from_secs(60);
/// Long sliding window (baseline RTT and flap history).
pub const WINDOW_LONG: Duration = Duration::from_secs(10 * 60);

/// Optional in-band telemetry tail appended after the 4-byte `seq` in `Ping`/`Pong` payloads.
///
/// Upstream `PeerConn::start_recv_loop` echoes the full `Ping` payload as `Pong`,
/// and upstream `PeerConnPinger` only reads `payload[0..4]`, so this extension is
/// 100% wire-compatible with upstream EasyTier nodes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PingTelemetryTail {
    pub magic: u32,
    pub flags: u32,
    pub tx_pkts: u64,
    pub tx_bytes: u64,
    pub rx_pkts: u64,
    pub rx_bytes: u64,
}

impl PingTelemetryTail {
    pub fn new(flags: u32, tx_pkts: u64, tx_bytes: u64, rx_pkts: u64, rx_bytes: u64) -> Self {
        Self {
            magic: PING_TELEMETRY_MAGIC,
            flags,
            tx_pkts,
            tx_bytes,
            rx_pkts,
            rx_bytes,
        }
    }

    pub fn encode(&self) -> [u8; PING_TELEMETRY_TAIL_LEN] {
        let mut buf = [0u8; PING_TELEMETRY_TAIL_LEN];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..16].copy_from_slice(&self.tx_pkts.to_le_bytes());
        buf[16..24].copy_from_slice(&self.tx_bytes.to_le_bytes());
        buf[24..32].copy_from_slice(&self.rx_pkts.to_le_bytes());
        buf[32..40].copy_from_slice(&self.rx_bytes.to_le_bytes());
        buf
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < PING_TELEMETRY_TAIL_LEN {
            return None;
        }
        let magic = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
        if magic != PING_TELEMETRY_MAGIC {
            return None;
        }
        Some(Self {
            magic,
            flags: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            tx_pkts: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            tx_bytes: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
            rx_pkts: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
            rx_bytes: u64::from_le_bytes(bytes[32..40].try_into().ok()?),
        })
    }

    /// Decodes a telemetry tail from a full `Ping`/`Pong` payload (skipping the 4B `seq` prefix).
    pub fn decode_from_ping_payload(payload: &[u8]) -> Option<Self> {
        if payload.len() < PING_SEQ_LEN + PING_TELEMETRY_TAIL_LEN {
            return None;
        }
        Self::decode(&payload[PING_SEQ_LEN..])
    }

    pub fn has_remote_counters(&self) -> bool {
        (self.flags & TELEMETRY_FLAG_REMOTE_COUNTERS) != 0
    }
}

/// Builds an upstream-compatible `Ping` packet carrying `[seq(4B), PingTelemetryTail(40B)]`.
pub fn build_telemetry_ping_packet(
    my_peer_id: PeerId,
    peer_id: PeerId,
    seq: u32,
    tail: PingTelemetryTail,
) -> ZCPacket {
    let mut payload = [0u8; PING_SEQ_LEN + PING_TELEMETRY_TAIL_LEN];
    payload[0..PING_SEQ_LEN].copy_from_slice(&seq.to_le_bytes());
    payload[PING_SEQ_LEN..].copy_from_slice(&tail.encode());
    let mut packet = ZCPacket::new_with_payload(&payload);
    packet.fill_peer_manager_hdr(my_peer_id, peer_id, PacketType::Ping as u8);
    packet
}

/// Stamps the responder's own `PeerConn` counters and sets `TELEMETRY_FLAG_REMOTE_COUNTERS`
/// in-place on a `Ping` payload carrying `PING_TELEMETRY_MAGIC` before echoing as `Pong`.
///
/// Upstream `Ping` payloads without `PING_TELEMETRY_MAGIC` (e.g. 4-byte `seq`-only) are
/// left completely untouched and return `false`.
pub fn stamp_pong_telemetry_payload(
    payload: &mut [u8],
    tx_pkts: u64,
    tx_bytes: u64,
    rx_pkts: u64,
    rx_bytes: u64,
) -> bool {
    let Some(mut tail) = PingTelemetryTail::decode_from_ping_payload(payload) else {
        return false;
    };
    tail.flags |= TELEMETRY_FLAG_REMOTE_COUNTERS;
    tail.tx_pkts = tx_pkts;
    tail.tx_bytes = tx_bytes;
    tail.rx_pkts = rx_pkts;
    tail.rx_bytes = rx_bytes;
    payload[PING_SEQ_LEN..PING_SEQ_LEN + PING_TELEMETRY_TAIL_LEN].copy_from_slice(&tail.encode());
    true
}

/// Configuration for the 1,280B UDP QoS micro-train probe.
#[derive(Clone, Copy, Debug)]
pub struct UdpQosMicroTrainConfig {
    pub packet_size: usize,
    pub train_len: usize,
    pub rtt_inflation_threshold: f64,
    pub loss_threshold: f64,
}

impl Default for UdpQosMicroTrainConfig {
    fn default() -> Self {
        Self {
            packet_size: UDP_QOS_TRAIN_PACKET_SIZE,
            train_len: UDP_QOS_TRAIN_LEN,
            rtt_inflation_threshold: UDP_QOS_INFLATION_THRESHOLD,
            loss_threshold: 0.25,
        }
    }
}

/// Evaluation result of a 1,280B UDP QoS micro-train probe.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct UdpQosMicroTrainResult {
    pub sent: usize,
    pub received: usize,
    pub loss_rate: f64,
    pub head_rtt_ms: Option<f64>,
    pub tail_rtt_ms: Option<f64>,
    pub inflation_ratio: f64,
    pub mtu_blackhole: bool,
    pub qos_throttled: bool,
    pub estimated_capacity_bps: Option<f64>,
}

/// Helper for building and evaluating 1,280B UDP QoS micro-train probes.
pub struct UdpQosMicroTrain;

impl UdpQosMicroTrain {
    /// Builds one padded `Ping` probe packet of `packet_size` bytes (default 1,280B).
    /// Upstream nodes echo the full payload back as `Pong`, so this works with any peer.
    pub fn build_probe_packet(
        my_peer_id: PeerId,
        peer_id: PeerId,
        seq: u32,
        packet_size: usize,
    ) -> ZCPacket {
        let size = packet_size.max(PING_SEQ_LEN + PING_TELEMETRY_TAIL_LEN);
        let mut payload = vec![0u8; size];
        payload[0..PING_SEQ_LEN].copy_from_slice(&seq.to_le_bytes());
        let tail = PingTelemetryTail::new(TELEMETRY_FLAG_QOS_TRAIN, 0, 0, 0, 0);
        payload[PING_SEQ_LEN..PING_SEQ_LEN + PING_TELEMETRY_TAIL_LEN]
            .copy_from_slice(&tail.encode());
        let mut packet = ZCPacket::new_with_payload(&payload);
        packet.fill_peer_manager_hdr(my_peer_id, peer_id, PacketType::Ping as u8);
        packet
    }

    /// Evaluates the probe RTTs (`Some(rtt_ms)` if echoed, `None` if timed out) against
    /// `baseline_rtt_ms` to detect ISP UDP QoS shaping, tail-packet RTT inflation (>2.5x),
    /// or MTU blackholes.
    pub fn evaluate(
        config: UdpQosMicroTrainConfig,
        baseline_rtt_ms: f64,
        probe_rtts_ms: &[Option<f64>],
    ) -> UdpQosMicroTrainResult {
        Self::evaluate_with_dispersion(config, baseline_rtt_ms, probe_rtts_ms, None)
    }

    /// Evaluates a burst micro-train with optional first-to-last pong arrival dispersion
    /// to estimate bottleneck capacity (`estimated_capacity_bps`).
    pub fn evaluate_with_dispersion(
        config: UdpQosMicroTrainConfig,
        baseline_rtt_ms: f64,
        probe_rtts_ms: &[Option<f64>],
        dispersion: Option<Duration>,
    ) -> UdpQosMicroTrainResult {
        let sent = probe_rtts_ms.len();
        if sent == 0 {
            return UdpQosMicroTrainResult::default();
        }
        let received_rtts: Vec<f64> = probe_rtts_ms.iter().copied().flatten().collect();
        let received = received_rtts.len();
        let loss_rate = 1.0 - (received as f64 / sent as f64);
        let mtu_blackhole = received == 0;
        let head_rtt_ms = received_rtts.first().copied();
        let tail_rtt_ms = received_rtts.last().copied();
        let effective_baseline = if baseline_rtt_ms > 0.0 {
            baseline_rtt_ms
        } else {
            head_rtt_ms.unwrap_or(0.0)
        };
        let inflation_ratio = match (tail_rtt_ms, effective_baseline > 0.0) {
            (Some(tail), true) => tail / effective_baseline,
            _ => 1.0,
        };
        let qos_throttled = mtu_blackhole
            || inflation_ratio > config.rtt_inflation_threshold
            || loss_rate >= config.loss_threshold;
        let estimated_capacity_bps = if received >= 2 {
            dispersion.and_then(|d| {
                let secs = d.as_secs_f64();
                if secs > 1e-6 {
                    Some(((received - 1) * config.packet_size * 8) as f64 / secs)
                } else {
                    None
                }
            })
        } else {
            None
        };

        UdpQosMicroTrainResult {
            sent,
            received,
            loss_rate,
            head_rtt_ms,
            tail_rtt_ms,
            inflation_ratio,
            mtu_blackhole,
            qos_throttled,
            estimated_capacity_bps,
        }
    }
}

/// Computed metrics for a single sliding window.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WindowMetrics {
    pub rtt_p50_ms: f64,
    pub rtt_p95_ms: f64,
    pub jitter_ms: f64,
    pub loss_rate: f64,
    pub delivered_goodput_bps: f64,
    pub sample_count: usize,
}

#[derive(Clone, Copy, Debug)]
struct TimedSample {
    at: Instant,
    rtt_ms: Option<f64>,
    lost: bool,
    delivery: Option<(u64, u64)>,
    data_loss_rate: Option<f64>,
    goodput_bps: Option<f64>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct QualitySample {
    pub at: Instant,
    pub rtt_ms: Option<f64>,
    pub lost: bool,
    pub loss_rate: f64,
    pub dropped_packets: u64,
    pub goodput_bps: Option<f64>,
}

/// Time-bounded sliding window accumulating RTT, loss, and goodput samples.
#[derive(Clone, Debug)]
pub struct SlidingWindow {
    horizon: Duration,
    samples: VecDeque<TimedSample>,
}

impl SlidingWindow {
    pub fn new(horizon: Duration) -> Self {
        Self {
            horizon,
            samples: VecDeque::new(),
        }
    }

    fn evict_expired(&mut self, now: Instant) {
        while self
            .samples
            .front()
            .is_some_and(|s| now.saturating_duration_since(s.at) > self.horizon)
        {
            self.samples.pop_front();
        }
    }

    fn push(&mut self, sample: TimedSample) {
        self.evict_expired(sample.at);
        self.samples.push_back(sample);
    }

    pub fn metrics(&self, now: Instant) -> WindowMetrics {
        let mut rtts = Vec::new();
        let mut total_probes = 0usize;
        let mut lost_probes = 0usize;
        let mut max_data_loss = 0.0f64;
        let mut sent_packets = 0u64;
        let mut received_packets = 0u64;
        let mut goodput_sum = 0.0f64;
        let mut goodput_cnt = 0usize;
        let mut active_goodput_sum = 0.0f64;
        let mut active_goodput_cnt = 0usize;

        for s in &self.samples {
            if now.saturating_duration_since(s.at) > self.horizon {
                continue;
            }
            total_probes += 1;
            if s.lost {
                lost_probes += 1;
            }
            if let Some(rtt) = s.rtt_ms {
                rtts.push(rtt);
            }
            if let Some(dl) = s.data_loss_rate {
                if dl > max_data_loss {
                    max_data_loss = dl;
                }
            }
            if let Some((sent, received)) = s.delivery {
                sent_packets = sent_packets.saturating_add(sent);
                received_packets = received_packets.saturating_add(received);
            }
            if let Some(bw) = s.goodput_bps {
                goodput_sum += bw;
                goodput_cnt += 1;
                if bw >= 64_000.0 {
                    active_goodput_sum += bw;
                    active_goodput_cnt += 1;
                }
            }
        }

        let probe_loss = if lost_probes >= 2 {
            lost_probes as f64 / total_probes as f64
        } else {
            0.0
        };
        // A packet queued across a Ping boundary is late in one interval and
        // early in the next. Sum the counters before estimating missing packets.
        let counter_loss = if sent_packets >= MIN_DATA_LOSS_PKT_DELTA {
            sent_packets.saturating_sub(received_packets) as f64 / sent_packets as f64
        } else {
            0.0
        };
        let loss_rate = probe_loss.max(max_data_loss).max(counter_loss);

        let (rtt_p50_ms, rtt_p95_ms, jitter_ms) = if rtts.is_empty() {
            (0.0, 0.0, 0.0)
        } else {
            // Compute inter-sample jitter before sorting.
            let jitter = if rtts.len() >= 2 {
                let diff_sum: f64 = rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
                diff_sum / (rtts.len() - 1) as f64
            } else {
                0.0
            };
            rtts.sort_by(|a, b| a.total_cmp(b));
            let p50 = percentile(&rtts, 0.50);
            let p95 = percentile(&rtts, 0.95);
            (p50, p95, jitter)
        };

        let delivered_goodput_bps = if active_goodput_cnt > 0 {
            active_goodput_sum / active_goodput_cnt as f64
        } else if goodput_cnt > 0 {
            goodput_sum / goodput_cnt as f64
        } else {
            0.0
        };

        WindowMetrics {
            rtt_p50_ms,
            rtt_p95_ms,
            jitter_ms,
            loss_rate,
            delivered_goodput_bps,
            sample_count: total_probes,
        }
    }
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Snapshot of 3-level sliding-window path quality metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PathQualitySnapshot {
    pub fast_5s: WindowMetrics,
    pub medium_60s: WindowMetrics,
    pub long_10m: WindowMetrics,
    pub baseline_rtt_ms: f64,
    pub qos_throttled: bool,
    pub mtu_blackhole: bool,
    pub consecutive_probe_losses: u32,
    /// Windowed-max capacity estimate (passive goodput, transport stats, probes).
    pub capacity: Option<CapacityEstimate>,
}

impl PathQualitySnapshot {
    /// Primary RTT p50 (ms) preferring the 60s window, falling back to 5s or 10m.
    pub fn effective_rtt_p50_ms(&self) -> f64 {
        if self.medium_60s.rtt_p50_ms > 0.0 {
            self.medium_60s.rtt_p50_ms
        } else if self.fast_5s.rtt_p50_ms > 0.0 {
            self.fast_5s.rtt_p50_ms
        } else {
            self.long_10m.rtt_p50_ms
        }
    }

    /// Primary RTT p95 (ms) preferring the 60s window, falling back to 5s or 10m.
    pub fn effective_rtt_p95_ms(&self) -> f64 {
        if self.medium_60s.rtt_p95_ms > 0.0 {
            self.medium_60s.rtt_p95_ms
        } else if self.fast_5s.rtt_p95_ms > 0.0 {
            self.fast_5s.rtt_p95_ms
        } else {
            self.long_10m.rtt_p95_ms
        }
    }

    /// Prefer fresh measurements so a previous loss burst can age out of routing.
    pub fn effective_loss_rate(&self) -> f64 {
        if self.fast_5s.sample_count > 0 || self.fast_5s.loss_rate > 0.0 {
            self.fast_5s.loss_rate
        } else {
            self.medium_60s.loss_rate
        }
    }

    /// Ratio of current fast RTT p50 to long-term baseline RTT.
    pub fn rtt_inflation_ratio(&self) -> f64 {
        if self.baseline_rtt_ms > 0.0 && self.fast_5s.rtt_p50_ms > 0.0 {
            self.fast_5s.rtt_p50_ms / self.baseline_rtt_ms
        } else {
            1.0
        }
    }

    /// Detects hardware CAR / token-bucket policing under active load:
    /// active delivered goodput is in `[1 Mbps, 8 Mbps)` alongside any send pressure
    /// (in-band data loss > 0.5%, RTT inflation > 1.25x baseline, or tail RTT spread >= 3ms).
    pub fn is_active_car_throttled(&self) -> bool {
        let gp = self.fast_5s.delivered_goodput_bps;
        if !(gp >= super::cost::ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS
            && gp < super::cost::CAR_GOODPUT_CEILING_BPS)
        {
            return false;
        }
        let tail_spread_ms = (self.fast_5s.rtt_p95_ms - self.fast_5s.rtt_p50_ms).max(0.0);
        self.effective_loss_rate() > 0.005
            || self.rtt_inflation_ratio() > 1.25
            || (self.baseline_rtt_ms > 0.0
                && self.fast_5s.rtt_p95_ms > self.baseline_rtt_ms * 1.25)
            || tail_spread_ms >= 3.0
    }

    pub(super) fn is_goodput_cliff(&self, bps: f64) -> bool {
        bps >= super::cost::ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS
            && self
                .capacity
                .is_some_and(|peak| bps < peak.conservative_bps() * 0.25)
            && (self.fast_5s.loss_rate > 0.005 || self.rtt_inflation_ratio() >= 1.5)
    }
}

#[derive(Clone, Copy, Debug)]
struct CounterCheckpoint {
    at: Instant,
    local_tx_pkts: u64,
    local_rx_bytes: u64,
    remote_rx_pkts: Option<u64>,
    remote_rx_bytes: Option<u64>,
}

/// 3-level sliding-window tracker for a single peer connection or peer link.
#[derive(Clone, Debug)]
pub struct PathQualityTracker {
    fast: SlidingWindow,
    medium: SlidingWindow,
    long: SlidingWindow,
    baseline_rtt_ms: f64,
    qos_throttled: bool,
    mtu_blackhole: bool,
    consecutive_probe_losses: u32,
    capacity: CapacityFilter,
    last_counters: Option<CounterCheckpoint>,
}

impl Default for PathQualityTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PathQualityTracker {
    pub fn new() -> Self {
        Self {
            fast: SlidingWindow::new(WINDOW_FAST),
            medium: SlidingWindow::new(WINDOW_MEDIUM),
            long: SlidingWindow::new(WINDOW_LONG),
            baseline_rtt_ms: 0.0,
            qos_throttled: false,
            mtu_blackhole: false,
            consecutive_probe_losses: 0,
            capacity: CapacityFilter::default(),
            last_counters: None,
        }
    }

    /// Records a successful `Pong` RTT sample (in microseconds) plus optional in-band
    /// counter telemetry to compute real data-plane loss `p_data` and goodput `bw_bps`.
    pub fn record_pong(
        &mut self,
        now: Instant,
        rtt_us: u64,
        local_tx_pkts: u64,
        _local_tx_bytes: u64,
        local_rx_bytes: u64,
        remote_tail: Option<PingTelemetryTail>,
    ) {
        let rtt_ms = rtt_us as f64 / 1000.0;
        self.consecutive_probe_losses = 0;
        if rtt_ms > 0.0 {
            if self.baseline_rtt_ms <= 0.0 {
                self.baseline_rtt_ms = rtt_ms;
            } else if rtt_ms < self.baseline_rtt_ms {
                self.baseline_rtt_ms = rtt_ms;
            } else {
                // Slow upward drift so permanent route changes adapt without chasing spikes.
                self.baseline_rtt_ms += (rtt_ms - self.baseline_rtt_ms) * 0.02;
            }
        }

        let (remote_rx_pkts, remote_rx_bytes) = remote_tail
            .filter(PingTelemetryTail::has_remote_counters)
            .map(|t| (Some(t.rx_pkts), Some(t.rx_bytes)))
            .unwrap_or((None, None));

        let mut delivery = None;
        let mut goodput_bps = None;

        if let Some(prev) = self.last_counters {
            let dt = now.saturating_duration_since(prev.at).as_secs_f64();
            if dt > 0.0 {
                let d_bytes =
                    if let (Some(cur_r), Some(prev_r)) = (remote_rx_bytes, prev.remote_rx_bytes) {
                        cur_r.saturating_sub(prev_r)
                    } else {
                        local_rx_bytes.saturating_sub(prev.local_rx_bytes)
                    };
                goodput_bps = Some((d_bytes as f64 * 8.0) / dt);
            }

            if let (Some(cur_remote_rx), Some(prev_remote_rx)) =
                (remote_rx_pkts, prev.remote_rx_pkts)
            {
                delivery = local_tx_pkts
                    .checked_sub(prev.local_tx_pkts)
                    .zip(cur_remote_rx.checked_sub(prev_remote_rx));
            }
        }

        self.last_counters = Some(CounterCheckpoint {
            at: now,
            local_tx_pkts,
            local_rx_bytes,
            remote_rx_pkts,
            remote_rx_bytes,
        });

        let sample = TimedSample {
            at: now,
            rtt_ms: Some(rtt_ms),
            lost: false,
            delivery,
            data_loss_rate: None,
            goodput_bps,
        };
        self.fast.push(sample);
        self.medium.push(sample);
        self.long.push(sample);

        if let Some(bps) =
            goodput_bps.filter(|b| *b >= super::cost::ACTIVE_LOAD_GOODPUT_THRESHOLD_BPS)
        {
            let snap = self.snapshot(now);
            let network_limited = snap.fast_5s.loss_rate > 0.005
                || snap.rtt_inflation_ratio() > 1.5
                || self.qos_throttled;
            self.capacity
                .record(now, CapacitySample::passive(bps, network_limited));
        }
    }

    /// Records a capacity observation from transport stats or an active probe.
    pub fn record_capacity(&mut self, now: Instant, sample: CapacitySample) {
        self.capacity.record(now, sample);
    }

    /// Records a lost probe with no liveness echo.
    pub fn record_probe_loss(&mut self, now: Instant) {
        self.record_missed_pong(now, false);
    }

    pub(super) fn record_missed_pong(&mut self, now: Instant, received_echo: bool) {
        self.consecutive_probe_losses = if received_echo {
            0
        } else {
            self.consecutive_probe_losses.saturating_add(1)
        };
        let sample = TimedSample {
            at: now,
            rtt_ms: None,
            lost: true,
            delivery: None,
            data_loss_rate: None,
            goodput_bps: None,
        };
        self.fast.push(sample);
        self.medium.push(sample);
        self.long.push(sample);
    }

    /// Records an observed external/in-band loss rate (0.0..=1.0) alongside an RTT sample.
    pub fn record_synthetic_sample(&mut self, now: Instant, rtt_ms: f64, loss_rate: f64) {
        if rtt_ms > 0.0 && (self.baseline_rtt_ms <= 0.0 || rtt_ms < self.baseline_rtt_ms) {
            self.baseline_rtt_ms = rtt_ms;
        }
        let sample = TimedSample {
            at: now,
            rtt_ms: (rtt_ms > 0.0).then_some(rtt_ms),
            lost: false,
            delivery: None,
            data_loss_rate: Some(loss_rate.clamp(0.0, 1.0)),
            goodput_bps: None,
        };
        self.fast.push(sample);
        self.medium.push(sample);
        self.long.push(sample);
    }

    /// Records an explicit QoS signal that persists until a clean train.
    pub fn mark_qos_throttled(&mut self) {
        self.qos_throttled = true;
    }

    /// Clears an explicit QoS signal after verified clean active delivery.
    pub fn clear_qos_throttled(&mut self) {
        self.qos_throttled = false;
    }

    /// Applies the outcome of a 1,280B UDP QoS micro-train probe.
    pub fn record_qos_train(&mut self, now: Instant, result: UdpQosMicroTrainResult) {
        if result.qos_throttled {
            self.mark_qos_throttled();
        } else if !self.snapshot(now).is_active_car_throttled() {
            self.qos_throttled = false;
        }
        // The 4-packet train fits inside policer burst buckets, so its dispersion
        // estimate is not trusted as capacity; it only signals CAR and MTU problems.
        self.mtu_blackhole = result.mtu_blackhole;
        if result.loss_rate > 0.0 || result.tail_rtt_ms.is_some() {
            let sample = TimedSample {
                at: now,
                rtt_ms: result.tail_rtt_ms,
                lost: result.mtu_blackhole,
                delivery: None,
                data_loss_rate: Some(result.loss_rate),
                goodput_bps: None,
            };
            self.fast.push(sample);
            self.medium.push(sample);
            self.long.push(sample);
        }
    }

    pub(super) fn latest_sample(&self) -> Option<QualitySample> {
        let sample = self.fast.samples.back()?;
        let (counter_loss, dropped_packets) = sample
            .delivery
            .filter(|(sent, _)| *sent >= MIN_EMERGENCY_LOSS_PKT_DELTA)
            .map_or((0.0, 0), |(sent, received)| {
                let dropped = sent.saturating_sub(received);
                (dropped as f64 / sent as f64, dropped)
            });
        Some(QualitySample {
            at: sample.at,
            rtt_ms: sample.rtt_ms,
            lost: sample.lost,
            loss_rate: counter_loss.max(sample.data_loss_rate.unwrap_or(0.0)),
            dropped_packets,
            goodput_bps: sample.goodput_bps,
        })
    }

    pub fn snapshot(&self, now: Instant) -> PathQualitySnapshot {
        PathQualitySnapshot {
            fast_5s: self.fast.metrics(now),
            medium_60s: self.medium.metrics(now),
            long_10m: self.long.metrics(now),
            baseline_rtt_ms: self.baseline_rtt_ms,
            qos_throttled: self.qos_throttled,
            mtu_blackhole: self.mtu_blackhole,
            consecutive_probe_losses: self.consecutive_probe_losses,
            capacity: self.capacity.estimate(now),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_tail_roundtrip_and_upstream_prefix_compat() {
        let tail = PingTelemetryTail::new(TELEMETRY_FLAG_REMOTE_COUNTERS, 100, 64_000, 96, 61_440);
        let pkt = build_telemetry_ping_packet(1, 2, 0x1234_5678, tail);
        let payload = pkt.payload();
        assert_eq!(payload.len(), PING_SEQ_LEN + PING_TELEMETRY_TAIL_LEN);
        assert_eq!(
            u32::from_le_bytes(payload[0..4].try_into().unwrap()),
            0x1234_5678
        );
        let decoded = PingTelemetryTail::decode_from_ping_payload(payload).unwrap();
        assert_eq!(decoded, tail);
        assert!(decoded.has_remote_counters());
    }

    #[test]
    fn inband_data_plane_loss_and_goodput_computed_from_fork_counters() {
        let mut tracker = PathQualityTracker::new();
        let t0 = Instant::now();
        tracker.record_pong(
            t0,
            15_000,
            100,
            100_000,
            50_000,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                100,
                100_000,
            )),
        );
        // 1 second later: sent 100 more packets (100_000B), remote received 96 (4% loss)
        tracker.record_pong(
            t0 + Duration::from_secs(1),
            16_000,
            200,
            200_000,
            100_000,
            Some(PingTelemetryTail::new(
                TELEMETRY_FLAG_REMOTE_COUNTERS,
                0,
                0,
                196,
                196_000,
            )),
        );
        let snap = tracker.snapshot(t0 + Duration::from_secs(1));
        assert!((snap.effective_loss_rate() - 0.04).abs() < 1e-6);
        assert!((snap.fast_5s.delivered_goodput_bps - 96_000.0 * 8.0).abs() < 1.0);
    }

    #[test]
    fn qos_micro_train_detects_rtt_inflation_and_mtu_blackhole() {
        let cfg = UdpQosMicroTrainConfig::default();

        let clean = UdpQosMicroTrain::evaluate(cfg, 20.0, &[Some(20.0), Some(22.0), Some(21.0), Some(23.0)]);
        assert!(!clean.qos_throttled);
        assert!(!clean.mtu_blackhole);

        // Tail packet inflated > 2.5x baseline (60ms vs 20ms baseline = 3.0x)
        let throttled =
            UdpQosMicroTrain::evaluate(cfg, 20.0, &[Some(21.0), Some(30.0), Some(45.0), Some(60.0)]);
        assert!(throttled.qos_throttled);
        assert!(!throttled.mtu_blackhole);
        assert!(throttled.inflation_ratio > 2.5);

        // All 1280B probes dropped -> MTU blackhole
        let blackhole = UdpQosMicroTrain::evaluate(cfg, 20.0, &[None, None, None, None]);
        assert!(blackhole.mtu_blackhole);
        assert!(blackhole.qos_throttled);
        assert_eq!(blackhole.loss_rate, 1.0);

        let pkt = UdpQosMicroTrain::build_probe_packet(1, 2, 7, UDP_QOS_TRAIN_PACKET_SIZE);
        assert_eq!(pkt.payload().len(), 1280);
    }

    #[test]
    fn counter_intervals_cancel_queue_skew_and_an_isolated_ping_loss() {
        let now = Instant::now();
        let mut tracker = PathQualityTracker::new();
        let pong = |tracker: &mut PathQualityTracker, secs, sent, received| {
            tracker.record_pong(
                now + Duration::from_secs(secs),
                20_000,
                sent,
                sent * 1000,
                0,
                Some(PingTelemetryTail::new(
                    TELEMETRY_FLAG_REMOTE_COUNTERS,
                    0,
                    0,
                    received,
                    received * 1000,
                )),
            );
        };
        pong(&mut tracker, 0, 100, 100);
        pong(&mut tracker, 1, 200, 175);
        tracker.record_probe_loss(now + Duration::from_secs(2));
        pong(&mut tracker, 3, 300, 300);
        assert_eq!(
            tracker.snapshot(now + Duration::from_secs(3)).effective_loss_rate(),
            0.0
        );
    }

    #[test]
    fn responder_ping_to_pong_stamps_remote_counters_and_yields_data_loss_rate() {
        let t0 = Instant::now();
        let mut tracker = PathQualityTracker::new();

        // Ping #1 from initiator with local tx=100 pkts; responder has rx=100 pkts
        let mut ping1 = build_telemetry_ping_packet(
            1,
            2,
            10,
            PingTelemetryTail::new(0, 100, 100_000, 0, 0),
        );
        assert!(stamp_pong_telemetry_payload(
            ping1.mut_payload(),
            50,
            50_000,
            100,
            100_000,
        ));
        let tail1 = PingTelemetryTail::decode_from_ping_payload(ping1.payload()).unwrap();
        assert!(tail1.has_remote_counters());
        assert_eq!(tail1.rx_pkts, 100);
        assert_eq!(tail1.rx_bytes, 100_000);
        tracker.record_pong(t0, 20_000, 100, 100_000, 0, Some(tail1));

        // Ping #2: initiator sent 100 more pkts (total 200), responder only received 90 (total 190) -> 10% loss
        let mut ping2 = build_telemetry_ping_packet(
            1,
            2,
            11,
            PingTelemetryTail::new(0, 200, 200_000, 0, 0),
        );
        assert!(stamp_pong_telemetry_payload(
            ping2.mut_payload(),
            100,
            100_000,
            190,
            190_000,
        ));
        let tail2 = PingTelemetryTail::decode_from_ping_payload(ping2.payload()).unwrap();
        assert!(tail2.has_remote_counters());
        tracker.record_pong(
            t0 + Duration::from_secs(1),
            20_000,
            200,
            200_000,
            0,
            Some(tail2),
        );

        let snap = tracker.snapshot(t0 + Duration::from_secs(1));
        assert!(
            (snap.effective_loss_rate() - 0.10).abs() < 1e-6,
            "expected 10% data loss rate, got {}",
            snap.effective_loss_rate()
        );

        // Upstream 4-byte ping without PING_TELEMETRY_MAGIC must be untouched
        let mut upstream_payload = 42u32.to_le_bytes().to_vec();
        assert!(!stamp_pong_telemetry_payload(
            &mut upstream_payload,
            1,
            2,
            3,
            4
        ));
        assert_eq!(upstream_payload, 42u32.to_le_bytes());
    }
}
