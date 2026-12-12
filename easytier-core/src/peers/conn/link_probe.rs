//! Both ends of a link monitor capacity probe on one `PeerConn`.
//!
//! The sender side runs inside the connection's pinger task (so it shares the keepalive
//! cadence and never runs as a separate periodic job); the receiver side runs inside the
//! connection's recv loop.

use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use crate::{
    config::PeerId,
    foundation::time::timeout,
    packet::{PacketType, ZCPacket},
    peers::path::link_monitor::{
        LinkMonitor,
        probe::{
            PROBE_CONTROL_BYTES, PROBE_DATA_BYTES, ProbeMsg, ProbeMsgKind, ProbeOutcome, ProbePlan,
            ProbeReceiver, report_capacity_bps,
        },
    },
    tunnel::{TunnelError, mpsc::MpscTunnelSender},
};

const GRANT_TIMEOUT: Duration = Duration::from_secs(2);
const REPORT_TIMEOUT: Duration = Duration::from_secs(5);
const TRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const SEND_RETRIES: u32 = 50;

pub(crate) fn probe_packet(from: PeerId, to: PeerId, msg: &ProbeMsg) -> ZCPacket {
    let mut packet = ZCPacket::new_with_payload(&msg.payload());
    packet.fill_peer_manager_hdr(from, to, PacketType::LinkProbe as u8);
    packet
}

async fn send_probe_msg(
    sink: &MpscTunnelSender,
    from: PeerId,
    to: PeerId,
    msg: &ProbeMsg,
) -> Result<(), TunnelError> {
    for _ in 0..SEND_RETRIES {
        let packet = probe_packet(from, to, msg);
        match sink.try_send(packet) {
            Ok(()) => return Ok(()),
            Err(TunnelError::BufferFull) => {
                crate::foundation::time::sleep(Duration::from_millis(2)).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(TunnelError::BufferFull)
}

async fn wait_for(
    rx: &mut broadcast::Receiver<ZCPacket>,
    probe_id: u32,
    kinds: &[ProbeMsgKind],
    limit: Duration,
) -> Option<ProbeMsg> {
    timeout(limit, async {
        loop {
            match rx.recv().await {
                Ok(p) => {
                    if let Some(msg) = ProbeMsg::decode(p.payload())
                        && msg.probe_id == probe_id
                        && kinds.contains(&msg.kind)
                    {
                        return Some(msg);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
    .await
    .ok()
    .flatten()
}

/// Runs one admitted probe: ask, and only if granted, send the train and read the report.
pub(crate) async fn run_probe(
    sink: &MpscTunnelSender,
    rx: &mut broadcast::Receiver<ZCPacket>,
    my_peer_id: PeerId,
    peer_id: PeerId,
    plan: ProbePlan,
) -> ProbeOutcome {
    let mut request = ProbeMsg::new(ProbeMsgKind::Request, plan.probe_id);
    request.a = plan.bytes.min(u32::MAX as u64) as u32;
    if send_probe_msg(sink, my_peer_id, peer_id, &request)
        .await
        .is_err()
    {
        return ProbeOutcome::Unanswered { bytes_sent: 0 };
    }
    let Some(answer) = wait_for(
        rx,
        plan.probe_id,
        &[ProbeMsgKind::Grant, ProbeMsgKind::Refuse],
        GRANT_TIMEOUT,
    )
    .await
    else {
        return ProbeOutcome::Unanswered {
            bytes_sent: PROBE_CONTROL_BYTES,
        };
    };
    if answer.kind == ProbeMsgKind::Refuse {
        return ProbeOutcome::Refused {
            bytes_sent: PROBE_CONTROL_BYTES,
        };
    }
    let budget = u64::from(answer.a).min(plan.bytes);
    let packets = (budget.saturating_sub(2 * PROBE_CONTROL_BYTES) / PROBE_DATA_BYTES) as u32;
    let mut bytes_sent = PROBE_CONTROL_BYTES;
    let mut sent = 0u32;
    let _ = timeout(TRAIN_TIMEOUT, async {
        for seq in 0..packets {
            let mut data = ProbeMsg::new(ProbeMsgKind::Data, plan.probe_id);
            data.a = seq;
            if send_probe_msg(sink, my_peer_id, peer_id, &data)
                .await
                .is_err()
            {
                break;
            }
            sent += 1;
            bytes_sent += PROBE_DATA_BYTES;
        }
    })
    .await;
    let mut end = ProbeMsg::new(ProbeMsgKind::End, plan.probe_id);
    end.a = sent;
    if packets != 0
        && send_probe_msg(sink, my_peer_id, peer_id, &end)
            .await
            .is_ok()
    {
        bytes_sent += PROBE_CONTROL_BYTES;
    }
    let report = wait_for(rx, plan.probe_id, &[ProbeMsgKind::Report], REPORT_TIMEOUT).await;
    ProbeOutcome::Completed {
        bytes_sent,
        capacity_bps: report
            .as_ref()
            .filter(|report| {
                report.a <= sent && u64::from(report.b) <= u64::from(report.a) * PROBE_DATA_BYTES
            })
            .and_then(report_capacity_bps),
    }
}

/// Receiver-side state of one connection, owned by its recv loop.
#[derive(Default)]
pub(crate) struct ProbeEndpoint {
    receiving: Option<(PeerId, ProbeReceiver, u64)>,
}

impl ProbeEndpoint {
    /// Handles one inbound `LinkProbe` packet. Answers to our own probes are forwarded to
    /// the pinger through `to_pinger`.
    pub(crate) async fn on_packet(
        &mut self,
        packet: ZCPacket,
        sink: &MpscTunnelSender,
        to_pinger: &broadcast::Sender<ZCPacket>,
    ) {
        let now = Instant::now();
        let Some(hdr) = packet.peer_manager_header() else {
            return;
        };
        let (from, to) = (hdr.from_peer_id.get(), hdr.to_peer_id.get());
        let wire_len = packet.buf_len() as u64;
        let Some(msg) = ProbeMsg::decode(packet.payload()) else {
            return;
        };
        if let Some((peer, r, _)) = &self.receiving
            && now >= r.expires_at
        {
            LinkMonitor::global().responder_done((to, *peer), r.probe_id);
            self.receiving = None;
        }
        match msg.kind {
            ProbeMsgKind::Grant | ProbeMsgKind::Refuse | ProbeMsgKind::Report => {
                let _ = to_pinger.send(packet);
            }
            ProbeMsgKind::Request => {
                let busy = self.receiving.is_some();
                let granted = (!busy)
                    .then(|| {
                        LinkMonitor::global().responder_request(
                            now,
                            (to, from),
                            msg.probe_id,
                            msg.a as u64,
                        )
                    })
                    .flatten();
                let mut reply = ProbeMsg::new(
                    if granted.is_some() {
                        ProbeMsgKind::Grant
                    } else {
                        ProbeMsgKind::Refuse
                    },
                    msg.probe_id,
                );
                if let Some(bytes) = granted {
                    reply.a = bytes as u32;
                    let data_budget = bytes.saturating_sub(2 * PROBE_CONTROL_BYTES);
                    self.receiving =
                        Some((from, ProbeReceiver::new(msg.probe_id, now), data_budget));
                }
                let _ = send_probe_msg(sink, to, from, &reply).await;
            }
            ProbeMsgKind::Data => {
                if let Some((peer, r, remaining)) = self.receiving.as_mut()
                    && *peer == from
                    && r.probe_id == msg.probe_id
                {
                    if *remaining >= PROBE_DATA_BYTES {
                        *remaining -= PROBE_DATA_BYTES;
                        r.record(now, wire_len);
                    }
                }
            }
            ProbeMsgKind::End => {
                if let Some((peer, r, _)) = self.receiving
                    && peer == from
                    && r.probe_id == msg.probe_id
                {
                    self.receiving = None;
                    LinkMonitor::global().responder_done((to, from), r.probe_id);
                    let _ = send_probe_msg(sink, to, from, &r.report()).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};

    use super::*;
    use crate::{
        peers::path::quality::{PingTelemetryTail, build_telemetry_ping_packet},
        tunnel::{mpsc::MpscTunnel, ring::create_ring_tunnel_pair},
    };

    #[tokio::test(start_paused = true)]
    async fn stock_peer_echoes_keepalive_and_never_receives_a_probe_train() {
        let (local, remote) = create_ring_tunnel_pair();
        let mut local = MpscTunnel::new(local, None);
        let sender = local.get_sink();
        let mut pong_stream = local.get_stream();
        let (mut stock_stream, mut stock_sink) = remote.split();
        let (_unused, mut rx) = broadcast::channel(8);
        let plan = ProbePlan {
            probe_id: 123,
            bytes: 128 * 1024,
        };

        let stock = async {
            let request = stock_stream.next().await.unwrap().unwrap();
            assert_eq!(request.peer_manager_header().unwrap().packet_type, 23);
            assert_eq!(
                ProbeMsg::decode(request.payload()).unwrap().kind,
                ProbeMsgKind::Request
            );
            let mut ping = stock_stream.next().await.unwrap().unwrap();
            assert_eq!(
                ping.peer_manager_header().unwrap().packet_type,
                PacketType::Ping as u8
            );
            let seq = u32::from_le_bytes(ping.payload()[..4].try_into().unwrap());
            assert_eq!(seq, 42);
            ping.mut_peer_manager_header().unwrap().packet_type = PacketType::Pong as u8;
            stock_sink.send(ping).await.unwrap();
        };
        let local = async {
            assert_eq!(
                run_probe(&sender, &mut rx, 1, 2, plan).await,
                ProbeOutcome::Unanswered {
                    bytes_sent: PROBE_CONTROL_BYTES
                },
            );
            sender
                .send(build_telemetry_ping_packet(
                    1,
                    2,
                    42,
                    PingTelemetryTail::new(0, 0, 0, 0, 0),
                ))
                .await
                .unwrap();
            let pong = pong_stream.next().await.unwrap().unwrap();
            assert_eq!(
                pong.peer_manager_header().unwrap().packet_type,
                PacketType::Pong as u8
            );
            assert_eq!(pong.payload()[..4], 42u32.to_le_bytes());
            let tail = PingTelemetryTail::decode_from_ping_payload(pong.payload()).unwrap();
            assert!(!tail.has_remote_counters());
        };
        timeout(Duration::from_secs(10), async {
            tokio::join!(stock, local)
        })
        .await
        .unwrap();
    }
}
