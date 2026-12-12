//! Turns cumulative transport statistics (`TCP_INFO`, quinn path stats) into per-interval
//! capacity samples and transport-level loss.

use std::time::Instant;

use crate::tunnel::{TransportSample, TransportStatsKind};

use super::capacity::{CapacitySample, CapacitySource};

/// Traffic required in an interval for a delivery measurement.
const MIN_ACTIVE_BYTES: u64 = 64 * 1024;
/// Packets sent within one interval before a loss ratio is meaningful.
const MIN_LOSS_PACKETS: u64 = 50;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TransportReading {
    pub capacity: Option<CapacitySample>,
    pub loss_rate: Option<f64>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TransportDelta {
    last: Option<(Instant, TransportSample)>,
}

fn delta(cur: Option<u64>, prev: Option<u64>) -> Option<u64> {
    Some(cur?.saturating_sub(prev?))
}

impl TransportDelta {
    pub fn update(&mut self, now: Instant, s: TransportSample) -> TransportReading {
        let prev = self.last.replace((now, s));
        let Some((prev_at, prev)) = prev else {
            return TransportReading::default();
        };
        if now <= prev_at || s.kind != prev.kind {
            return TransportReading::default();
        }
        let sent = delta(s.sent_packets, prev.sent_packets).unwrap_or(0);
        let lost = delta(s.lost_packets, prev.lost_packets).unwrap_or(0);
        let loss_rate = (sent >= MIN_LOSS_PACKETS).then(|| (lost as f64 / sent as f64).min(1.0));
        let network_limited = loss_rate.is_some_and(|l| l > 0.005);

        let capacity = match s.kind {
            TransportStatsKind::TcpInfo => {
                let acked = delta(s.bytes_acked, prev.bytes_acked).unwrap_or(0);
                s.delivery_rate_bps
                    .filter(|r| *r > 0.0 && acked >= MIN_ACTIVE_BYTES)
                    .map(|bps| CapacitySample {
                        bps,
                        confidence: if s.app_limited { 0.35 } else { 0.8 },
                        source: CapacitySource::TcpInfo,
                    })
            }
            TransportStatsKind::Quic => {
                let bytes = delta(s.bytes_received, prev.bytes_received).unwrap_or(0);
                (bytes >= MIN_ACTIVE_BYTES).then(|| CapacitySample {
                    bps: bytes as f64 * 8.0 / (now - prev_at).as_secs_f64(),
                    confidence: if network_limited { 0.6 } else { 0.45 },
                    source: CapacitySource::Quic,
                })
            }
        };
        TransportReading {
            capacity,
            loss_rate,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn tcp(acked: u64, rate: f64, app_limited: bool, sent: u64, retrans: u64) -> TransportSample {
        TransportSample {
            kind: TransportStatsKind::TcpInfo,
            rtt_us: 20_000,
            rttvar_us: 2_000,
            delivery_rate_bps: Some(rate),
            app_limited,
            bytes_acked: Some(acked),
            bytes_received: None,
            lost_packets: Some(retrans),
            sent_packets: Some(sent),
        }
    }

    #[test]
    fn tcp_info_delivery_rate_only_counts_during_real_bursts() {
        let t0 = Instant::now();
        let mut d = TransportDelta::default();
        assert_eq!(
            d.update(t0, tcp(0, 1e6, true, 0, 0)),
            TransportReading::default()
        );
        // Keepalive-only interval: tiny acked delta, rate ignored.
        let idle = d.update(t0 + Duration::from_secs(5), tcp(200, 1e6, true, 4, 0));
        assert!(idle.capacity.is_none() && idle.loss_rate.is_none());
        // Burst: 5 MB acked, network-limited 80 Mbit/s, 1% retransmits.
        let burst = d.update(
            t0 + Duration::from_secs(10),
            tcp(5_000_200, 80e6, false, 4004, 40),
        );
        let cap = burst.capacity.unwrap();
        assert_eq!((cap.bps, cap.source), (80e6, CapacitySource::TcpInfo));
        assert!(cap.confidence > 0.7);
        assert!((burst.loss_rate.unwrap() - 0.01).abs() < 1e-9);
    }

    #[test]
    fn quic_receive_counters_measure_delivery_and_ignore_keepalives() {
        let t0 = Instant::now();
        let q = |sent, lost, bytes_received| TransportSample {
            kind: TransportStatsKind::Quic,
            rtt_us: 10_000,
            bytes_received: Some(bytes_received),
            lost_packets: Some(lost),
            sent_packets: Some(sent),
            ..Default::default()
        };
        let mut d = TransportDelta::default();
        d.update(t0, q(0, 0, 0));
        let idle = d.update(t0 + Duration::from_secs(1), q(4, 0, 100));
        assert!(idle.capacity.is_none());
        let r = d.update(t0 + Duration::from_secs(2), q(1000, 0, 12_500_100));
        let cap = r.capacity.unwrap();
        assert!((cap.bps - 100e6).abs() < 1.0);
        assert_eq!(cap.source, CapacitySource::Quic);
        assert_eq!(r.loss_rate, Some(0.0));
    }
}
