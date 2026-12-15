use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

use rand::{Rng, thread_rng};
use tokio::{
    sync::{broadcast, mpsc::error::TrySendError},
    task::JoinSet,
};

use crate::{
    config::PeerId,
    foundation::time::{Instant, Interval, interval, timeout},
    packet::ZCPacket,
    peers::{
        conn::{peer_conn::PeerConnId, peer_conn_liveness::PeerConnLiveness},
        context::ArcPeerContext,
        error::Error,
        path::{
            PathQualityRegistry,
            cost::TransportKind,
            link_monitor::{
                LinkMonitor,
                capacity::{CapacitySample, CapacitySource},
                probe::{ProbeCandidate, ProbeOutcome, ProbeVerdict},
            },
            quality::{PingTelemetryTail, build_telemetry_ping_packet},
        },
    },
    tunnel::{
        mpsc::MpscTunnelSender,
        stats::{Throughput, WindowLatency},
    },
};

#[derive(Debug)]
enum PingResponse {
    Pong {
        rtt_us: u128,
        remote_tail: Option<PingTelemetryTail>,
        sent_tx_pkts: u64,
        sent_tx_bytes: u64,
    },
    LivenessEcho,
}

/// Byte delta per second above which a connection is considered under active data load
/// and caps ping backoff at 1s (`backoff_idx = 0`) for fast in-band CAR/loss detection.
const ACTIVE_TRAFFIC_PING_BYTES_THRESHOLD: u64 = 16 * 1024;
const ACTIVE_TRAFFIC_MAX_BACKOFF_IDX: i32 = 0;

/// Consecutive ping/pong misses required before declaring a UDP-like peer connection dead.
/// 5 consecutive misses tolerate transient ~2s WAN jitter without false-killing healthy links.
const CONSECUTIVE_LOSS_CLOSE_THRESHOLD_UDP: u32 = 5;
/// Consecutive ping/pong misses required before declaring a TCP-like peer connection dead.
/// 6 consecutive misses tolerate normal WAN TCP RTO retransmits without false-killing healthy links.
const CONSECUTIVE_LOSS_CLOSE_THRESHOLD_TCP: u32 = 6;
/// Default per-probe pong timeout before any RTT sample is recorded (1000ms).
const DEFAULT_PING_TIMEOUT: Duration = Duration::from_millis(1000);
/// Minimum adaptive per-probe pong timeout (500ms).
const MIN_PING_TIMEOUT: Duration = Duration::from_millis(500);
/// Upper bound on adaptive per-probe timeout (1500ms).
const MAX_PING_TIMEOUT: Duration = Duration::from_millis(1500);
/// Interval for checking one-way TX-without-RX stalls (purely local atomic reads;
/// sends zero packets on idle or healthy bidirectional links).
const TX_STALL_CHECK_INTERVAL: Duration = Duration::from_millis(300);
/// Ring size for tracking recent Ping send timestamps so pipeline-delayed Pongs
/// from earlier probes can still be matched and measure true loaded RTT.
const SENT_PING_RING_SIZE: usize = 8;

const QUEUE_RTT_WINDOW: Duration = Duration::from_secs(5 * 60);
const QUEUE_RTT_MULTIPLIER: u32 = 2;
const MIN_QUEUE_DELAY_US: u32 = 50_000;

#[derive(Default)]
struct QueueDelayEstimate {
    samples: VecDeque<(Instant, u32)>,
    baseline_us: Option<u32>,
}

impl QueueDelayEstimate {
    fn record(&mut self, now: Instant, rtt_us: u32) -> u32 {
        while self
            .samples
            .front()
            .is_some_and(|(time, _)| now.duration_since(*time) >= QUEUE_RTT_WINDOW)
        {
            self.samples.pop_front();
        }
        self.samples.push_back((now, rtt_us));

        let minimum_us = self
            .samples
            .iter()
            .map(|(_, sample)| *sample)
            .min()
            .unwrap();
        let baseline_us = match self.baseline_us {
            Some(previous) if minimum_us > previous => {
                previous + (minimum_us - previous).div_ceil(8)
            }
            _ => minimum_us,
        };
        self.baseline_us = Some(baseline_us);
        baseline_us
            .saturating_mul(QUEUE_RTT_MULTIPLIER)
            .max(MIN_QUEUE_DELAY_US)
    }
}

struct PingIntervalController {
    throughput: Arc<Throughput>,
    loss_counter: Arc<AtomicU32>,

    interval: Interval,
    max_interval: Duration,

    logic_time: u64,
    last_send_logic_time: u64,

    backoff_idx: i32,
    max_backoff_idx: i32,

    last_throughput: Throughput,
}

impl std::fmt::Debug for PingIntervalController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PingIntervalController")
            .field("throughput", &self.throughput)
            .field("loss_counter", &self.loss_counter)
            .field("logic_time", &self.logic_time)
            .field("last_send_logic_time", &self.last_send_logic_time)
            .field("backoff_idx", &self.backoff_idx)
            .field("max_backoff_idx", &self.max_backoff_idx)
            .field("max_interval", &self.max_interval)
            .field("last_throughput", &self.last_throughput)
            .finish()
    }
}

impl PingIntervalController {
    fn new(
        throughput: Arc<Throughput>,
        loss_counter: Arc<AtomicU32>,
        max_interval: Duration,
    ) -> Self {
        let last_throughput = (*throughput).clone();

        Self {
            throughput,
            loss_counter,
            interval: interval(Duration::from_secs(1)),
            max_interval,
            logic_time: 0,
            last_send_logic_time: 0,

            backoff_idx: 0,
            max_backoff_idx: 5,

            last_throughput,
        }
    }

    async fn tick(&mut self) {
        self.interval.tick().await;
        self.logic_time += 1;
    }

    fn tx_increase(&self) -> bool {
        self.throughput.tx_packets() > self.last_throughput.tx_packets()
    }

    fn rx_increase(&self) -> bool {
        self.throughput.rx_packets() > self.last_throughput.rx_packets()
    }

    fn should_send_ping(&mut self) -> bool {
        let tx_bytes_delta = self
            .throughput
            .tx_bytes()
            .saturating_sub(self.last_throughput.tx_bytes());
        let rx_bytes_delta = self
            .throughput
            .rx_bytes()
            .saturating_sub(self.last_throughput.rx_bytes());
        if self.loss_counter.load(Ordering::Relaxed) > 0 {
            self.backoff_idx = 0;
        } else if self.tx_increase() && !self.rx_increase() {
            // if tx increase but rx not increase, we should do pingpong more frequently
            self.backoff_idx = 0;
        } else if tx_bytes_delta >= ACTIVE_TRAFFIC_PING_BYTES_THRESHOLD
            || rx_bytes_delta >= ACTIVE_TRAFFIC_PING_BYTES_THRESHOLD
        {
            // Keep 1-2s telemetry cadence during active data transfers so CAR policers
            // and data-plane packet loss are detected within <= 3-5 seconds.
            self.backoff_idx = self.backoff_idx.min(ACTIVE_TRAFFIC_MAX_BACKOFF_IDX);
        }

        self.last_throughput = (*self.throughput).clone();

        let send_interval = Duration::from_secs(1 << self.backoff_idx).min(self.max_interval);
        if Duration::from_secs(self.logic_time - self.last_send_logic_time) < send_interval {
            return false;
        }

        self.backoff_idx = std::cmp::min(self.backoff_idx + 1, self.max_backoff_idx);

        // use this makes two peers not pingpong at the same time
        if self.backoff_idx > self.max_backoff_idx - 2 && thread_rng().gen_bool(0.2) {
            self.backoff_idx -= 1;
        }

        self.last_send_logic_time = self.logic_time;
        true
    }
}

pub struct PeerConnPinger {
    pub(super) fast_ping: Arc<AtomicBool>,
    pub(super) transport_stats: Option<crate::tunnel::TransportStatsProbe>,
    pub(super) probe_resp: Option<broadcast::Sender<ZCPacket>>,
    conn_id: PeerConnId,
    my_peer_id: PeerId,
    peer_id: PeerId,
    transport: TransportKind,
    sink: MpscTunnelSender,
    ctrl_sender: broadcast::Sender<ZCPacket>,
    latency_stats: Arc<WindowLatency>,
    loss_rate_stats: Arc<AtomicU32>,
    throughput_stats: Arc<Throughput>,
    context: ArcPeerContext,
    network_name: String,
    liveness: PeerConnLiveness,
    max_interval: Duration,
    sent_at: [Option<(u32, Instant)>; SENT_PING_RING_SIZE],
}

impl std::fmt::Debug for PeerConnPinger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnPinger")
            .field("conn_id", &self.conn_id)
            .field("my_peer_id", &self.my_peer_id)
            .field("peer_id", &self.peer_id)
            .field("transport", &self.transport)
            .finish()
    }
}

impl PeerConnPinger {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        conn_id: PeerConnId,
        my_peer_id: PeerId,
        peer_id: PeerId,
        transport: TransportKind,
        sink: MpscTunnelSender,
        ctrl_sender: broadcast::Sender<ZCPacket>,
        latency_stats: Arc<WindowLatency>,
        loss_rate_stats: Arc<AtomicU32>,
        throughput_stats: Arc<Throughput>,
        context: ArcPeerContext,
        network_name: String,
        liveness: PeerConnLiveness,
        max_interval: Duration,
    ) -> Self {
        Self {
            conn_id,
            my_peer_id,
            fast_ping: Arc::new(AtomicBool::new(false)),
            transport_stats: None,
            probe_resp: None,
            peer_id,
            transport,
            sink,
            latency_stats,
            ctrl_sender,
            loss_rate_stats,
            throughput_stats,
            context,
            network_name,
            liveness,
            max_interval,
            sent_at: [None; SENT_PING_RING_SIZE],
        }
    }

    fn observe_link(&self, now: std::time::Instant) {
        let registry = PathQualityRegistry::global();
        if let Some(eval) = registry.evaluate_link(self.my_peer_id, self.peer_id) {
            LinkMonitor::global().observe(
                (self.my_peer_id, self.peer_id),
                now,
                &eval.observation(),
            );
        }
    }

    /// Runs an active capacity probe on this conn only when the link monitor admits it:
    /// another conn of this link carries a bulk flow and this conn's capacity is unknown
    /// or stale. Checked on the keepalive cadence, never on its own timer.
    async fn maybe_probe_capacity(&self, rx: Option<&mut broadcast::Receiver<ZCPacket>>) {
        let Some(rx) = rx else {
            return;
        };
        let monitor = LinkMonitor::global();
        let cfg = monitor.config();
        if !cfg.probing_enabled() {
            return;
        }
        let registry = PathQualityRegistry::global();
        let link = (self.my_peer_id, self.peer_id);
        let now = std::time::Instant::now();
        if !registry.bulk_flow_on_other_conn(link, self.conn_id, now, cfg.bulk_flow_threshold_bps())
        {
            return;
        }
        let cand = ProbeCandidate {
            link,
            capacity: registry.conn_capacity(self.conn_id, now),
            bulk_flow_needs_alternative: true,
        };
        let ProbeVerdict::Start(plan) = monitor.probe_poll(now, &cand) else {
            return;
        };
        let lease = monitor.probe_lease(link, plan);
        let outcome =
            super::link_probe::run_probe(&self.sink, rx, self.my_peer_id, self.peer_id, plan).await;
        let done = std::time::Instant::now();
        if let ProbeOutcome::Completed {
            capacity_bps: Some(bps),
            ..
        } = outcome
        {
            registry.record_conn_capacity(
                self.conn_id,
                done,
                CapacitySample {
                    bps,
                    confidence: 0.9,
                    source: CapacitySource::Probe,
                },
            );
        }
        tracing::debug!(?plan, ?outcome, conn_id = ?self.conn_id, "link capacity probe finished");
        lease.finish(done, outcome);
    }

    fn new_ping_packet(
        my_node_id: PeerId,
        peer_id: PeerId,
        seq: u32,
        throughput: &Throughput,
    ) -> ZCPacket {
        let tail = PingTelemetryTail::new(
            0,
            throughput.tx_packets(),
            throughput.tx_bytes(),
            throughput.rx_packets(),
            throughput.rx_bytes(),
        );
        build_telemetry_ping_packet(my_node_id, peer_id, seq, tail)
    }

    fn consecutive_loss_close_threshold(&self) -> u32 {
        match self.transport {
            TransportKind::Udp
            | TransportKind::Wg
            | TransportKind::Quic
            | TransportKind::FakeTcp => CONSECUTIVE_LOSS_CLOSE_THRESHOLD_UDP,
            TransportKind::Tcp
            | TransportKind::Ws
            | TransportKind::Wss
            | TransportKind::Proxy
            | TransportKind::Relay
            | TransportKind::Unknown => CONSECUTIVE_LOSS_CLOSE_THRESHOLD_TCP,
        }
    }

    fn ping_timeout(&self) -> Duration {
        let rtt_us: u64 = self.latency_stats.get_latency_us();
        if rtt_us == 0 {
            DEFAULT_PING_TIMEOUT
        } else {
            Duration::from_micros(rtt_us.saturating_mul(3))
                .clamp(MIN_PING_TIMEOUT, MAX_PING_TIMEOUT)
        }
    }

    fn stall_check_interval(&self) -> Duration {
        let rtt_us: u64 = self.latency_stats.get_latency_us();
        Duration::from_micros(rtt_us.saturating_mul(2)).max(TX_STALL_CHECK_INTERVAL)
    }

    fn record_sent_ping(&mut self, seq: u32, sent_at: Instant) {
        self.sent_at[(seq as usize) % SENT_PING_RING_SIZE] = Some((seq, sent_at));
    }

    fn lookup_sent_ping(&self, resp_seq: u32) -> Option<Instant> {
        self.sent_at[(resp_seq as usize) % SENT_PING_RING_SIZE]
            .and_then(|(s, ts)| (s == resp_seq).then_some(ts))
    }

    fn clear_sent_ping(&mut self, resp_seq: u32) {
        let slot = &mut self.sent_at[(resp_seq as usize) % SENT_PING_RING_SIZE];
        if slot.is_some_and(|(s, _)| s == resp_seq) {
            *slot = None;
        }
    }

    async fn do_pingpong_once(
        &mut self,
        receiver: &mut broadcast::Receiver<ZCPacket>,
        seq: u32,
        liveness_token: Option<u8>,
    ) -> Result<PingResponse, Error> {
        let now = Instant::now();
        self.record_sent_ping(seq, now);
        // Upstream reads payload[0..4] (seq) and echoes the full payload; fork nodes
        // can additionally inspect/populate the trailing PingTelemetryTail.
        let req = Self::new_ping_packet(
            self.my_peer_id,
            self.peer_id,
            seq,
            self.throughput_stats.as_ref(),
        );
        let req_len = req.buf_len() as u64;
        self.sink.send(req).await?;
        let sent_tx_pkts = self.throughput_stats.tx_packets();
        let sent_tx_bytes = self.throughput_stats.tx_bytes();
        self.context.record_control_tx(&self.network_name, req_len);

        let wait_for_pong = async {
            loop {
                match receiver.recv().await {
                    Ok(p) => {
                        let payload = p.payload();
                        let Ok(seq_buf) = payload.get(0..4).unwrap_or_default().try_into() else {
                            tracing::debug!("pingpong recv invalid packet, continue");
                            continue;
                        };
                        let resp_seq = u32::from_le_bytes(seq_buf);
                        if seq.wrapping_sub(resp_seq) <= self.consecutive_loss_close_threshold()
                            && let Some(sent_instant) = self.lookup_sent_ping(resp_seq)
                        {
                            return Ok((
                                resp_seq,
                                sent_instant.elapsed().as_micros(),
                                PingTelemetryTail::decode_from_ping_payload(payload),
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(Error::WaitRespError(format!(
                            "wait ping response error: {:?}",
                            e
                        )));
                    }
                }
            }
        };
        let ping_timeout = self.ping_timeout();
        let resp = timeout(ping_timeout, async {
            if let Some(token) = liveness_token {
                tokio::select! {
                    ret = wait_for_pong => ret.map(|(resp_seq, rtt_us, remote_tail)| (
                        Some(resp_seq),
                        PingResponse::Pong {
                            rtt_us,
                            remote_tail,
                            sent_tx_pkts,
                            sent_tx_bytes,
                        },
                    )),
                    () = self.liveness.wait_for_echo(token) => Ok((None, PingResponse::LivenessEcho)),
                }
            } else {
                wait_for_pong.await.map(|(resp_seq, rtt_us, remote_tail)| {
                    (
                        Some(resp_seq),
                        PingResponse::Pong {
                            rtt_us,
                            remote_tail,
                            sent_tx_pkts,
                            sent_tx_bytes,
                        },
                    )
                })
            }
        })
        .await;

        tracing::trace!(?resp, "wait ping response done");

        let Ok(inner) = resp else {
            return Err(Error::WaitRespError(
                "wait ping response timeout".to_owned(),
            ));
        };

        let (matched_seq, ping_resp) = inner?;
        if let Some(resp_seq) = matched_seq {
            self.clear_sent_ping(resp_seq);
        }
        Ok(ping_resp)
    }

    pub async fn pingpong(&mut self) {
        let my_node_id = self.my_peer_id;

        // one with 1% precision
        let loss_rate_stats_1 = WindowLatency::new(100);
        // disconnect the connection if lost consecutive_loss_close_threshold() pingpong consecutively
        let loss_counter = Arc::new(AtomicU32::new(0));

        let (trigger_sender, mut trigger_receiver) = tokio::sync::mpsc::channel(1);
        let mut controller_tasks = JoinSet::new();
        let throughput = self.throughput_stats.clone();
        let controller_loss_counter = loss_counter.clone();
        let max_interval = self.max_interval;
        let fast_ping = self.fast_ping.clone();
        controller_tasks.spawn(async move {
            let mut controller =
                PingIntervalController::new(throughput, controller_loss_counter, max_interval);
            loop {
                controller.tick().await;
                controller.max_interval = if fast_ping.load(Ordering::Relaxed) {
                    Duration::from_secs(1)
                } else {
                    max_interval
                };
                if !controller.should_send_ping() {
                    continue;
                }
                match trigger_sender.try_send(()) {
                    Ok(()) | Err(TrySendError::Full(())) => {}
                    Err(TrySendError::Closed(())) => break,
                }
            }
        });

        let mut probe_rx = self.probe_resp.as_ref().map(|sender| sender.subscribe());
        let mut req_seq = 0u32;
        let mut queue_delay_estimate = QueueDelayEstimate::default();
        let mut rate_at = std::time::Instant::now();
        let mut tx_data_bytes = self.throughput_stats.tx_data_bytes();
        let mut stall_period = self.stall_check_interval();
        let mut stall_check = interval(stall_period);
        stall_check.tick().await;
        let mut last_stall_tx_pkts = self.throughput_stats.tx_packets();
        let mut last_stall_rx_pkts = self.throughput_stats.rx_packets();
        loop {
            if loss_counter.load(Ordering::Relaxed) == 0 {
                let desired_stall_period = self.stall_check_interval();
                if desired_stall_period != stall_period {
                    stall_period = desired_stall_period;
                    stall_check = interval(stall_period);
                    stall_check.tick().await;
                }
                let mut channel_closed = false;
                loop {
                    tokio::select! {
                        trigger = trigger_receiver.recv() => {
                            if trigger.is_none() {
                                channel_closed = true;
                            }
                            break;
                        }
                        _ = stall_check.tick() => {
                            let tx_pkts = self.throughput_stats.tx_packets();
                            let rx_pkts = self.throughput_stats.rx_packets();
                            let stalled =
                                tx_pkts > last_stall_tx_pkts && rx_pkts == last_stall_rx_pkts;
                            last_stall_tx_pkts = tx_pkts;
                            last_stall_rx_pkts = rx_pkts;
                            if stalled {
                                break;
                            }
                        }
                    }
                }
                if channel_closed {
                    break;
                }
            } else {
                // Already in consecutive loss recovery: drain any buffered controller
                // triggers and probe immediately (the previous probe already waited
                // `ping_timeout()`).
                while trigger_receiver.try_recv().is_ok() {}
            }
            let liveness_token = (loss_counter.load(Ordering::Relaxed) > 0)
                .then(|| self.liveness.start_probe())
                .flatten();
            let mut receiver = self.ctrl_sender.subscribe();
            let ret = self
                .do_pingpong_once(&mut receiver, req_seq, liveness_token)
                .await;
            req_seq = req_seq.wrapping_add(1);

            let wall_now = std::time::Instant::now();
            let bytes = self.throughput_stats.tx_data_bytes();
            let secs = wall_now.saturating_duration_since(rate_at).as_secs_f64();
            let data_rate = bytes.saturating_sub(tx_data_bytes) as f64 * 8.0 / secs.max(0.001);
            rate_at = wall_now;
            tx_data_bytes = bytes;
            PathQualityRegistry::global().record_outbound_data_rate(
                self.conn_id,
                wall_now,
                data_rate,
            );
            if let Some(sample) = self.transport_stats.as_ref().and_then(|probe| probe()) {
                PathQualityRegistry::global().record_conn_transport(self.conn_id, wall_now, sample);
            }
            let inband_data_loss: f64;

            if let Ok(response) = &ret {
                if let Some(token) = liveness_token {
                    self.liveness.finish_probe(token);
                }
                match response {
                    PingResponse::Pong {
                        rtt_us,
                        remote_tail,
                        sent_tx_pkts,
                        sent_tx_bytes,
                    } => {
                        let rtt_u32 = (*rtt_us).min(u32::MAX as u128) as u32;
                        self.latency_stats.record_latency(rtt_u32);
                        let max_delay_us = queue_delay_estimate.record(Instant::now(), rtt_u32);
                        self.sink.set_max_queue_delay_us(max_delay_us);
                        loss_rate_stats_1.record_latency(0);
                        loss_counter.store(0, Ordering::Relaxed);

                        let eval = PathQualityRegistry::global().record_conn_pong(
                            self.conn_id,
                            self.my_peer_id,
                            self.peer_id,
                            self.transport,
                            wall_now,
                            *rtt_us as u64,
                            *sent_tx_pkts,
                            *sent_tx_bytes,
                            self.throughput_stats.rx_bytes(),
                            *remote_tail,
                        );
                        self.observe_link(wall_now);
                        self.maybe_probe_capacity(probe_rx.as_mut()).await;
                        inband_data_loss = eval.snapshot.effective_loss_rate();
                    }
                    PingResponse::LivenessEcho => {
                        // A liveness echo proves reachability (so keep the connection alive by
                        // resetting consecutive liveness failures), but the Ping/Pong probe itself
                        // was lost — record the probe loss so real packet loss is NOT masked as 0%.
                        loss_counter.store(0, Ordering::Relaxed);
                        loss_rate_stats_1.record_latency(1);
                        let eval = PathQualityRegistry::global().record_conn_missed_pong(
                            self.conn_id,
                            self.my_peer_id,
                            self.peer_id,
                            wall_now,
                            true,
                        );
                        self.observe_link(wall_now);
                        inband_data_loss = eval.snapshot.effective_loss_rate();
                    }
                }
            } else {
                loss_rate_stats_1.record_latency(1);
                loss_counter.fetch_add(1, Ordering::Relaxed);
                let eval = PathQualityRegistry::global().record_conn_probe_loss(
                    self.conn_id,
                    self.my_peer_id,
                    self.peer_id,
                    wall_now,
                );
                self.observe_link(wall_now);
                inband_data_loss = eval.snapshot.effective_loss_rate();
            }

            let loss_rate_1: f64 = loss_rate_stats_1.get_latency_us();
            let effective_loss = loss_rate_1.max(inband_data_loss).clamp(0.0, 1.0);

            tracing::trace!(
                ?ret,
                ?self,
                ?loss_rate_1,
                ?effective_loss,
                "pingpong task recv pingpong_once result"
            );

            tracing::debug!(
                "loss_counter: {:?}, loss_rate_1: {}, effective_loss: {}, node_id: {}",
                loss_counter,
                loss_rate_1,
                effective_loss,
                my_node_id
            );

            let close_threshold = self.consecutive_loss_close_threshold();
            if loss_counter.load(Ordering::Relaxed) >= close_threshold {
                tracing::warn!(
                    ?ret,
                    ?self,
                    ?loss_rate_1,
                    ?loss_counter,
                    close_threshold,
                    "too many consecutive pingpong failures, closing the connection",
                );
                break;
            }

            last_stall_tx_pkts = self.throughput_stats.tx_packets();
            last_stall_rx_pkts = self.throughput_stats.rx_packets();

            self.loss_rate_stats
                .store((effective_loss * 100.0).round() as u32, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};

    use super::*;
    use crate::{
        packet::PacketType,
        peers::conn::peer_conn_liveness::PeerConnLiveness,
        peers::test_support::NoopPeerContext,
        tunnel::{
            Tunnel, filter::TunnelWithFilter, mpsc::MpscTunnel, ring::create_ring_tunnel_pair,
        },
    };

    #[test]
    fn queue_delay_uses_recent_minimum_and_adapts_upward_gradually() {
        let start = Instant::now();
        let mut estimate = QueueDelayEstimate::default();
        assert_eq!(estimate.record(start, 90_000), 180_000);
        assert_eq!(
            estimate.record(start + Duration::from_secs(1), 400_000),
            180_000
        );
        assert_eq!(estimate.record(start + QUEUE_RTT_WINDOW, 400_000), 257_500);
        assert_eq!(
            estimate.record(start + QUEUE_RTT_WINDOW + Duration::from_secs(1), 10_000),
            MIN_QUEUE_DELAY_US
        );
    }
    #[tokio::test]
    async fn pong_latency_includes_waiting_for_send_queue_capacity() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (left, right) = create_ring_socket_pair(1);
        let tunnel = MpscTunnel::new(RingTunnel::new(left, None), None);
        let remote = RingTunnel::new(right, None);
        let (mut stream, _sink) = remote.split();
        let sender = tunnel.get_sink();
        // Fill both the underlying ring and the MPSC queue without draining.
        assert!(
            timeout(Duration::from_millis(10), async {
                loop {
                    sender
                        .send(ZCPacket::new_with_payload(b"queued business"))
                        .await
                        .unwrap();
                }
            })
            .await
            .is_err()
        );

        let (ctrl_sender, mut receiver) = broadcast::channel(16);
        let mut pinger = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_001,
            10_002,
            TransportKind::Tcp,
            sender,
            ctrl_sender.clone(),
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(1),
        );
        let probe = pinger.do_pingpong_once(&mut receiver, 1, None);
        tokio::pin!(probe);
        assert!(
            timeout(Duration::from_millis(50), &mut probe)
                .await
                .is_err()
        );
        let reply = tokio::spawn(async move {
            while let Some(Ok(packet)) = stream.next().await {
                if packet.peer_manager_header().unwrap().packet_type == PacketType::Ping as u8 {
                    ctrl_sender.send(packet).unwrap();
                    return;
                }
            }
            panic!("queued Ping was not delivered");
        });
        let PingResponse::Pong { rtt_us: rtt, .. } = timeout(Duration::from_secs(1), probe)
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected a measured Pong");
        };
        assert!(rtt >= 50_000, "send queue wait was excluded: {rtt} us");
        reply.await.unwrap();
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn one_second_limit_disables_ping_backoff() {
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(1),
        );

        let started_at = tokio::time::Instant::now();
        for second in 0..100 {
            controller.tick().await;
            assert_eq!(started_at.elapsed(), Duration::from_secs(second));
            assert!(controller.should_send_ping());
            assert!(!controller.should_send_ping());
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn ping_backoff_respects_non_power_of_two_limit() {
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(3),
        );

        for tick in 1..=100 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), tick == 1 || tick % 3 == 0);
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn default_limit_preserves_backoff_and_loss_retries() {
        let loss_counter = Arc::new(AtomicU32::new(0));
        let mut controller = PingIntervalController::new(
            Arc::new(Throughput::new()),
            loss_counter.clone(),
            Duration::from_secs(32),
        );

        for second in 1..=14 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), matches!(second, 1 | 3 | 7));
        }

        loss_counter.store(1, Ordering::Relaxed);
        for _ in 0..3 {
            controller.tick().await;
            assert!(controller.should_send_ping());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ingress_traffic_does_not_mask_failed_round_trips() {
        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let throughput = Arc::new(Throughput::new());
        let mut pinger = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_003,
            10_004,
            TransportKind::Tcp,
            tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            throughput.clone(),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );

        let ingress = tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_millis(100)).await;
                throughput.record_rx_bytes(1);
            }
        });

        let result = timeout(Duration::from_secs(12), pinger.pingpong()).await;
        ingress.abort();

        assert!(
            result.is_ok(),
            "unrelated ingress traffic kept a failed round-trip alive"
        );
    }

    #[cfg_attr(
        not(target_os = "wasi"),
        tokio::test(flavor = "multi_thread", worker_threads = 2)
    )]
    #[cfg_attr(target_os = "wasi", tokio::test)]
    async fn echoed_business_traffic_keeps_connection_alive_when_pongs_are_lost() {
        let local_liveness = PeerConnLiveness::new();
        let remote_liveness = PeerConnLiveness::new();
        local_liveness.set_enabled(true);
        remote_liveness.set_enabled(true);

        let (local_transport, remote_transport) = create_ring_tunnel_pair();
        let local_transport = TunnelWithFilter::new(local_transport, local_liveness.clone());
        let mut local_tunnel = MpscTunnel::new(local_transport, None);
        let mut local_stream = local_tunnel.get_stream();
        let local_reader =
            tokio::spawn(async move { while local_stream.next().await.is_some() {} });

        let remote_transport = TunnelWithFilter::new(remote_transport, remote_liveness);
        let (mut remote_stream, mut remote_sink) = remote_transport.split();
        let remote = tokio::spawn(async move {
            while let Some(Ok(_packet)) = remote_stream.next().await {
                let mut reply = ZCPacket::new_with_payload(b"business traffic");
                reply.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
                remote_sink.send(reply).await.unwrap();
            }
        });

        let loss_rate_stats = Arc::new(AtomicU32::new(0));
        let (ctrl_sender, _) = broadcast::channel(16);
        let mut pinger = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_005,
            10_006,
            TransportKind::Tcp,
            local_tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            loss_rate_stats.clone(),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            local_liveness,
            Duration::from_secs(32),
        );

        let result = timeout(Duration::from_secs(12), pinger.pingpong()).await;
        remote.abort();
        local_reader.abort();

        assert!(
            result.is_err(),
            "matching business-packet echoes did not keep the connection alive"
        );
        // Decoupled liveness vs loss: LivenessEcho kept the connection alive,
        // yet real probe loss is NOT masked as 0%.
        assert!(
            loss_rate_stats.load(Ordering::Relaxed) > 0,
            "LivenessEcho masked lost Ping/Pong probes as 0% loss"
        );
        let eval = PathQualityRegistry::global().evaluate_conn(pinger.conn_id).unwrap();
        assert!(!eval.state.is_unusable());
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn active_traffic_caps_ping_backoff_for_fast_car_detection() {
        let throughput = Arc::new(Throughput::new());
        let mut controller = PingIntervalController::new(
            throughput.clone(),
            Arc::new(AtomicU32::new(0)),
            Duration::from_secs(32),
        );

        // Idle for 14s: backs off to 1, 3, 7 (same as default).
        for second in 1..=14 {
            controller.tick().await;
            assert_eq!(controller.should_send_ping(), matches!(second, 1 | 3 | 7));
        }

        // Start bidirectional active load (>16KB/s both ways): ping must fire every <= 2s.
        let mut active_pings = 0usize;
        for _ in 0..6 {
            throughput.record_tx_bytes(64 * 1024);
            throughput.record_rx_bytes(32 * 1024);
            controller.tick().await;
            if controller.should_send_ping() {
                active_pings += 1;
            }
        }
        assert!(
            active_pings >= 3,
            "expected at least 3 pings in 6s of active traffic, got {active_pings}"
        );
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn dead_peer_detection_triggers_on_tx_stall_with_wan_safe_threshold() {
        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let throughput = Arc::new(Throughput::new());
        let mut pinger = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_101,
            10_102,
            TransportKind::Udp,
            tunnel.get_sink(),
            ctrl_sender,
            Arc::new(WindowLatency::new(15)),
            Arc::new(AtomicU32::new(0)),
            throughput.clone(),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );

        // Simulate outbound traffic hitting a dead peer (TX advances, RX stays 0).
        let tx_driver = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                throughput.record_tx_bytes(64);
            }
        });

        // TX stall triggers at 300ms; 5 consecutive UDP misses at 1000ms default timeout = 5.3s.
        let started_at = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(6), pinger.pingpong()).await;
        tx_driver.abort();

        assert!(
            result.is_ok(),
            "dead-peer detection exceeded 6.0s budget (elapsed: {:?})",
            started_at.elapsed()
        );
        assert!(
            started_at.elapsed() >= Duration::from_secs(5)
                && started_at.elapsed() <= Duration::from_secs(6),
            "expected UDP dead-peer detection in 5.0s..=6.0s, got {:?}",
            started_at.elapsed()
        );
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn transient_one_or_two_ping_losses_do_not_trigger_false_failover() {
        let (local_tunnel, remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (mut remote_stream, _remote_sink) = remote_tunnel.split();
        let (ctrl_sender, _) = broadcast::channel(16);
        let ctrl_reply = ctrl_sender.clone();

        // Drop the first 2 consecutive pings (seq 0 and seq 1), then echo all subsequent pings.
        let remote = tokio::spawn(async move {
            while let Some(Ok(packet)) = remote_stream.next().await {
                if packet.peer_manager_header().unwrap().packet_type == PacketType::Ping as u8 {
                    let payload = packet.payload();
                    let seq = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    if seq >= 2 {
                        let _ = ctrl_reply.send(packet);
                    }
                }
            }
        });

        let latency = Arc::new(WindowLatency::new(15));
        let mut pinger = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_201,
            10_202,
            TransportKind::Udp,
            tunnel.get_sink(),
            ctrl_sender,
            latency.clone(),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(1),
        );

        let result = tokio::time::timeout(Duration::from_secs(5), pinger.pingpong()).await;
        remote.abort();

        assert!(
            result.is_err(),
            "2 transient ping losses must NOT trigger false failover"
        );
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn transient_three_ping_losses_on_tcp_do_not_close_connection() {
        let (local_tunnel, remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (mut remote_stream, _remote_sink) = remote_tunnel.split();
        let (ctrl_sender, _) = broadcast::channel(16);
        let ctrl_reply = ctrl_sender.clone();

        // Drop the first 3 consecutive pings (seq 0..=2) to simulate a transient WAN TCP RTO,
        // then echo all subsequent pings.
        let remote = tokio::spawn(async move {
            while let Some(Ok(packet)) = remote_stream.next().await {
                if packet.peer_manager_header().unwrap().packet_type == PacketType::Ping as u8 {
                    let payload = packet.payload();
                    let seq = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    if seq >= 3 {
                        let _ = ctrl_reply.send(packet);
                    }
                }
            }
        });

        let latency = Arc::new(WindowLatency::new(15));
        let mut pinger = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_203,
            10_204,
            TransportKind::Tcp,
            tunnel.get_sink(),
            ctrl_sender,
            latency,
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(1),
        );

        let result = tokio::time::timeout(Duration::from_secs(10), pinger.pingpong()).await;
        remote.abort();

        assert!(
            result.is_err(),
            "healthy TCP link with 3 transient misses must NOT close"
        );
    }

    #[tokio::test]
    async fn adaptive_ping_timeout_scales_for_high_rtt_links() {
        let (local_tunnel, _remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (ctrl_sender, _) = broadcast::channel(16);
        let latency = Arc::new(WindowLatency::new(15));
        let pinger = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_301,
            10_302,
            TransportKind::Udp,
            tunnel.get_sink(),
            ctrl_sender,
            latency.clone(),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );

        assert_eq!(pinger.ping_timeout(), Duration::from_millis(1000));
        assert_eq!(
            pinger.consecutive_loss_close_threshold(),
            CONSECUTIVE_LOSS_CLOSE_THRESHOLD_UDP
        );

        // 20ms RTT -> 3 * 20ms = 60ms, clamped to 500ms floor.
        latency.record_latency(20_000);
        assert_eq!(pinger.ping_timeout(), Duration::from_millis(500));

        // 300ms trans-Pacific RTT -> 3 * 300ms = 900ms.
        let high_rtt = Arc::new(WindowLatency::new(1));
        high_rtt.record_latency(300_000);
        let pinger_high = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_303,
            10_304,
            TransportKind::Tcp,
            tunnel.get_sink(),
            broadcast::channel(16).0,
            high_rtt,
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );
        assert_eq!(pinger_high.ping_timeout(), Duration::from_millis(900));
        assert_eq!(
            pinger_high.consecutive_loss_close_threshold(),
            CONSECUTIVE_LOSS_CLOSE_THRESHOLD_TCP
        );

        // 500ms jitter RTT -> 3 * 500ms = 1500ms (MAX_PING_TIMEOUT).
        let jitter_rtt = Arc::new(WindowLatency::new(1));
        jitter_rtt.record_latency(500_000);
        let pinger_jitter = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_307,
            10_308,
            TransportKind::Udp,
            tunnel.get_sink(),
            broadcast::channel(16).0,
            jitter_rtt,
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );
        assert_eq!(pinger_jitter.ping_timeout(), Duration::from_millis(1500));

        // 1000ms satellite RTT -> clamped to 1500ms cap.
        let sat_rtt = Arc::new(WindowLatency::new(1));
        sat_rtt.record_latency(1_000_000);
        let pinger_sat = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_305,
            10_306,
            TransportKind::Udp,
            tunnel.get_sink(),
            broadcast::channel(16).0,
            sat_rtt,
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(32),
        );
        assert_eq!(pinger_sat.ping_timeout(), Duration::from_millis(1500));
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn late_pong_under_bufferbloat_measures_true_rtt_and_adapts_timeout() {
        let (local_tunnel, remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (mut remote_stream, _remote_sink) = remote_tunnel.split();
        let (ctrl_sender, _) = broadcast::channel(16);
        let ctrl_reply = ctrl_sender.clone();

        // Simulate 1100ms loaded TCP bufferbloat: every Ping is echoed as Pong 1100ms later
        // (exceeding the initial 1000ms DEFAULT_PING_TIMEOUT, so seq=0 arrives during seq=1).
        let remote = tokio::spawn(async move {
            while let Some(Ok(packet)) = remote_stream.next().await {
                if packet.peer_manager_header().unwrap().packet_type == PacketType::Ping as u8 {
                    let reply = ctrl_reply.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(1100)).await;
                        let _ = reply.send(packet);
                    });
                }
            }
        });

        let latency = Arc::new(WindowLatency::new(15));
        let mut pinger = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_401,
            10_402,
            TransportKind::Tcp,
            tunnel.get_sink(),
            ctrl_sender,
            latency.clone(),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(1),
        );

        let result = tokio::time::timeout(Duration::from_secs(10), pinger.pingpong()).await;
        remote.abort();

        assert!(
            result.is_err(),
            "healthy 1100ms bufferbloated link must NOT be falsely closed"
        );
        let measured_rtt_us: u64 = latency.get_latency_us();
        assert!(
            measured_rtt_us >= 1_050_000,
            "expected true loaded RTT >= 1050ms, got {} us",
            measured_rtt_us
        );
        assert_eq!(
            pinger.ping_timeout(),
            MAX_PING_TIMEOUT,
            "expected ping_timeout to adapt upward to MAX_PING_TIMEOUT (1500ms) from loaded RTT, got {:?}",
            pinger.ping_timeout()
        );
        assert!(
            pinger.stall_check_interval() >= Duration::from_millis(2000),
            "expected stall_check_interval >= 2 * rtt, got {:?}",
            pinger.stall_check_interval()
        );
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(start_paused = true)]
    async fn dead_peer_detection_at_300ms_rtt_uses_wan_safe_threshold() {
        let (local_tunnel, remote_tunnel) = create_ring_tunnel_pair();
        let tunnel = MpscTunnel::new(local_tunnel, None);
        let (mut remote_stream, _remote_sink) = remote_tunnel.split();
        let (ctrl_sender, _) = broadcast::channel(16);
        let ctrl_reply = ctrl_sender.clone();
        let latency = Arc::new(WindowLatency::new(1));
        latency.record_latency(300_000);

        // Echo the first ping (seq 0) after 300ms to confirm steady-state 300ms RTT,
        // then drop all subsequent pings to simulate a dead peer.
        let remote = tokio::spawn(async move {
            while let Some(Ok(packet)) = remote_stream.next().await {
                if packet.peer_manager_header().unwrap().packet_type == PacketType::Ping as u8 {
                    let payload = packet.payload();
                    let seq = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    if seq == 0 {
                        let reply = ctrl_reply.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            let _ = reply.send(packet);
                        });
                    }
                }
            }
        });

        let mut pinger = PeerConnPinger::new(
            PeerConnId::new_v4(),
            10_501,
            10_502,
            TransportKind::Udp,
            tunnel.get_sink(),
            ctrl_sender,
            latency,
            Arc::new(AtomicU32::new(0)),
            Arc::new(Throughput::new()),
            Arc::new(NoopPeerContext::default()),
            "test".to_owned(),
            PeerConnLiveness::new(),
            Duration::from_secs(1),
        );

        // First ping fires at t=0.0s (echoed at t=0.3s), second ping fires at t=1.0s
        // and starts 5 consecutive UDP missed probes (5 * 900ms = 4.5s -> closes at t=5.5s).
        let started_at = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(8), pinger.pingpong()).await;
        remote.abort();

        assert!(
            result.is_ok(),
            "dead-peer detection at 300ms RTT timed out (elapsed: {:?})",
            started_at.elapsed()
        );
        // Probe 1 starts at t=1.0s; 5 consecutive misses at 900ms = 4.5s.
        let detection_after_failure = started_at
            .elapsed()
            .saturating_sub(Duration::from_secs(1));
        assert!(
            detection_after_failure >= Duration::from_millis(4400)
                && detection_after_failure <= Duration::from_secs(5),
            "expected dead-peer detection at 300ms RTT in 4.4s..=5.0s after first missed probe, got {:?} (total {:?})",
            detection_after_failure,
            started_at.elapsed()
        );
    }
}
