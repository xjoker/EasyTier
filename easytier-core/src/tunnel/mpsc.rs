use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use futures::SinkExt;
use tokio::{
    sync::{
        OwnedSemaphorePermit, Semaphore,
        mpsc::{Receiver, Sender, channel, error::TrySendError},
    },
    task::JoinHandle,
};

use crate::{
    foundation::time::{Instant, timeout},
    packet::{PacketType, ZCPacket},
    peers::traffic_metrics::{TrafficKind, traffic_kind},
    proto::common::TunnelInfo,
    tunnel::{Tunnel, TunnelError, ZCPacketSink, ZCPacketStream},
};

const ORDINARY_QUEUE_CAPACITY: usize = 32;
pub(crate) const NETWORK_QUEUE_SLOTS: usize = 480;
pub(crate) const MAX_PER_CONN_NETWORK_SLOTS: usize = 128;
const CONTROL_DEFICIT_QUANTUM: u8 = 4;
const DATA_DEFICIT_QUANTUM: u8 = 4;

struct QueuedPacket {
    packet: ZCPacket,
    _slot: Option<OwnedSemaphorePermit>,
    _shared_cap: Option<OwnedSemaphorePermit>,
    enqueued_at: Option<Instant>,
}

pub(crate) fn is_heartbeat(packet: &ZCPacket) -> bool {
    packet.peer_manager_header().is_some_and(|header| {
        header.packet_type == PacketType::Ping as u8 || header.packet_type == PacketType::Pong as u8
    })
}

pub(crate) fn is_control(packet: &ZCPacket) -> bool {
    packet.peer_manager_header().is_some_and(|header| {
        let t = header.packet_type;
        t == PacketType::HandShake as u8
            || t == PacketType::RpcReq as u8
            || t == PacketType::RpcResp as u8
            || t == PacketType::NoiseHandshakeMsg1 as u8
            || t == PacketType::NoiseHandshakeMsg2 as u8
            || t == PacketType::NoiseHandshakeMsg3 as u8
            || t == PacketType::RelayHandshake as u8
            || t == PacketType::RelayHandshakeAck as u8
            || t == PacketType::HandshakeChunk as u8
            || t == PacketType::RevocationGossip as u8
    })
}

fn can_expire(packet: &ZCPacket) -> bool {
    let Some(header) = packet.peer_manager_header() else {
        return false;
    };
    if header.packet_type == PacketType::ForeignNetworkPacket as u8 {
        return !header.is_encrypted()
            && packet
                .foreign_network_inner_packet_type()
                .is_some_and(|kind| traffic_kind(kind) == TrafficKind::Data);
    }
    traffic_kind(header.packet_type) == TrafficKind::Data
}

#[derive(Clone)]
pub struct MpscTunnelSender {
    sender: Sender<QueuedPacket>,
    heartbeat: Option<Sender<QueuedPacket>>,
    control: Option<Sender<QueuedPacket>>,
    base_slots: Option<Arc<Semaphore>>,
    shared_slot_cap: Option<Arc<Semaphore>>,
    network_slots: Option<Arc<Semaphore>>,
    max_queue_delay_us: Option<Arc<AtomicU32>>,
    yield_counter: Arc<AtomicU32>,
}

impl MpscTunnelSender {
    pub(crate) fn set_network_slots(&mut self, slots: Arc<Semaphore>) {
        self.network_slots = Some(slots);
    }

    pub(crate) fn set_max_queue_delay_us(&self, delay: u32) {
        if let Some(max_queue_delay_us) = &self.max_queue_delay_us {
            max_queue_delay_us.store(delay, Ordering::Relaxed);
        }
    }

    fn prepare(
        &self,
        packet: ZCPacket,
    ) -> Result<(&Sender<QueuedPacket>, QueuedPacket), TunnelError> {
        if let Some(heartbeat) = &self.heartbeat
            && is_heartbeat(&packet)
        {
            if heartbeat.is_closed() {
                return Err(TunnelError::Shutdown);
            }
            return Ok((
                heartbeat,
                QueuedPacket {
                    packet,
                    _slot: None,
                    _shared_cap: None,
                    enqueued_at: None,
                },
            ));
        }
        let target = if let Some(control) = &self.control
            && is_control(&packet)
        {
            control
        } else {
            &self.sender
        };
        if target.is_closed() {
            return Err(TunnelError::Shutdown);
        }
        let (slot, shared_cap) = if let Some(base_slots) = &self.base_slots {
            if let Ok(base_permit) = base_slots.clone().try_acquire_owned() {
                (Some(base_permit), None)
            } else {
                let cap_permit = self
                    .shared_slot_cap
                    .as_ref()
                    .ok_or(TunnelError::BufferFull)?
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| TunnelError::BufferFull)?;
                let net_permit = self
                    .network_slots
                    .as_ref()
                    .ok_or(TunnelError::BufferFull)?
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| TunnelError::BufferFull)?;
                (Some(net_permit), Some(cap_permit))
            }
        } else {
            (None, None)
        };
        let enqueued_at = if slot.is_some()
            && self
                .max_queue_delay_us
                .as_ref()
                .is_some_and(|delay| delay.load(Ordering::Relaxed) != 0)
            && can_expire(&packet)
        {
            Some(Instant::now())
        } else {
            None
        };
        Ok((
            target,
            QueuedPacket {
                packet,
                _slot: slot,
                _shared_cap: shared_cap,
                enqueued_at,
            },
        ))
    }

    pub async fn send(&self, item: ZCPacket) -> Result<(), TunnelError> {
        let (sender, item) = self.prepare(item)?;
        match sender.try_send(item) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(item)) => {
                sender.send(item).await.map_err(|_| TunnelError::Shutdown)
            }
            Err(TrySendError::Closed(_)) => Err(TunnelError::Shutdown),
        }
    }

    pub fn try_send(&self, item: ZCPacket) -> Result<(), TunnelError> {
        let (sender, item) = self.prepare(item)?;
        sender.try_send(item).map_err(|e| match e {
            TrySendError::Full(_) => TunnelError::BufferFull,
            TrySendError::Closed(_) => TunnelError::Shutdown,
        })
    }

    pub(crate) fn should_yield_after_send(&self) -> bool {
        const YIELD_STRIDE_MASK: u32 = 15;
        let queued = self.sender.max_capacity() - self.sender.capacity()
            + self
                .control
                .as_ref()
                .map_or(0, |control| control.max_capacity() - control.capacity());
        if queued != ORDINARY_QUEUE_CAPACITY {
            return false;
        }
        (self.yield_counter.fetch_add(1, Ordering::Relaxed) & YIELD_STRIDE_MASK) == 0
    }
}

/// Only connection writers expand batches. Internal RPC rings keep one entry
/// per RPC. Ordinary fragments stay FIFO, including pre-encrypted relay traffic.
///
/// Connection queues use 3 tiers:
/// - Tier 0 (`heartbeat`): `Ping`/`Pong` only, strict priority, bypasses slot accounting.
/// - Tier 1 (`control`): `HandShake`, `RevocationGossip`, `Rpc*`, shares the per-connection
///   `32` base + up to `128` borrowed (`NETWORK_QUEUE_SLOTS`) slot budget with Tier 2,
///   with a 4:4 deficit quantum against Tier 2 data on dequeue.
/// - Tier 2 (`data`): shares the `32` base + up to `128` borrowed slot budget.
pub(crate) struct MpscTunnelReceiver {
    receiver: Receiver<QueuedPacket>,
    heartbeat: Option<Receiver<QueuedPacket>>,
    control: Option<Receiver<QueuedPacket>>,
    max_queue_delay_us: Option<Arc<AtomicU32>>,
    pending_control: std::vec::IntoIter<ZCPacket>,
    pending_data: std::vec::IntoIter<ZCPacket>,
    control_burst: u8,
    data_burst: u8,
    prefer_data: bool,
}

impl MpscTunnelReceiver {
    pub(crate) fn channel(connection: bool) -> (MpscTunnelSender, Self) {
        let (sender, receiver) = channel(if connection {
            ORDINARY_QUEUE_CAPACITY + MAX_PER_CONN_NETWORK_SLOTS
        } else {
            ORDINARY_QUEUE_CAPACITY
        });
        let (heartbeat_tx, heartbeat_rx) = if connection {
            let (tx, rx) = channel(8);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let (control_tx, control_rx) = if connection {
            let (tx, rx) = channel(ORDINARY_QUEUE_CAPACITY + MAX_PER_CONN_NETWORK_SLOTS);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let max_queue_delay_us = connection.then(|| Arc::new(AtomicU32::new(0)));
        (
            MpscTunnelSender {
                sender,
                heartbeat: heartbeat_tx,
                control: control_tx,
                base_slots: connection.then(|| Arc::new(Semaphore::new(ORDINARY_QUEUE_CAPACITY))),
                shared_slot_cap: connection
                    .then(|| Arc::new(Semaphore::new(MAX_PER_CONN_NETWORK_SLOTS))),
                network_slots: None,
                max_queue_delay_us: max_queue_delay_us.clone(),
                yield_counter: Arc::new(AtomicU32::new(0)),
            },
            Self {
                receiver,
                heartbeat: heartbeat_rx,
                control: control_rx,
                max_queue_delay_us,
                pending_control: Vec::new().into_iter(),
                pending_data: Vec::new().into_iter(),
                control_burst: 0,
                data_burst: 0,
                prefer_data: false,
            },
        )
    }

    fn note_control_emitted(&mut self) {
        self.data_burst = 0;
        self.control_burst = self.control_burst.saturating_add(1);
        if self.control_burst >= CONTROL_DEFICIT_QUANTUM {
            self.control_burst = 0;
            self.prefer_data = true;
        }
    }

    fn note_data_emitted(&mut self) {
        self.control_burst = 0;
        self.data_burst = self.data_burst.saturating_add(1);
        if self.data_burst >= DATA_DEFICIT_QUANTUM {
            self.data_burst = 0;
            self.prefer_data = false;
        }
    }

    fn dequeue_control(&mut self, queued: QueuedPacket) -> Option<ZCPacket> {
        let QueuedPacket { mut packet, .. } = queued;
        if self.heartbeat.is_some() {
            self.pending_control = packet.take_batch();
        }
        self.note_control_emitted();
        Some(packet)
    }

    fn dequeue_data(&mut self, queued: QueuedPacket) -> Option<ZCPacket> {
        if let Some(enqueued_at) = queued.enqueued_at
            && let Some(max_queue_delay_us) = &self.max_queue_delay_us
        {
            let limit_us = max_queue_delay_us.load(Ordering::Relaxed);
            if limit_us != 0 {
                let age = enqueued_at.elapsed();
                if age > Duration::from_micros(limit_us.into()) {
                    tracing::trace!(?age, limit_us, "dropping expired peer send packet");
                    return None;
                }
            }
        }

        let QueuedPacket { mut packet, .. } = queued;
        if self.heartbeat.is_some() {
            self.pending_data = packet.take_batch();
        }
        self.note_data_emitted();
        Some(packet)
    }

    fn try_recv_control(&mut self) -> Option<ZCPacket> {
        if let Some(packet) = self.pending_control.next() {
            if self.pending_control.as_slice().is_empty() {
                self.pending_control = Vec::new().into_iter();
            }
            self.note_control_emitted();
            return Some(packet);
        }
        let queued = self.control.as_mut()?.try_recv().ok()?;
        self.dequeue_control(queued)
    }

    fn try_recv_data(&mut self) -> Option<ZCPacket> {
        if let Some(packet) = self.pending_data.next() {
            if self.pending_data.as_slice().is_empty() {
                self.pending_data = Vec::new().into_iter();
            }
            self.note_data_emitted();
            return Some(packet);
        }
        loop {
            let queued = self.receiver.try_recv().ok()?;
            if let Some(packet) = self.dequeue_data(queued) {
                return Some(packet);
            }
        }
    }

    fn try_recv(&mut self) -> Option<ZCPacket> {
        if let Some(heartbeat) = &mut self.heartbeat
            && let Ok(packet) = heartbeat.try_recv()
        {
            return Some(packet.packet);
        }
        if self.prefer_data {
            if let Some(packet) = self.try_recv_data() {
                return Some(packet);
            }
            if let Some(packet) = self.try_recv_control() {
                return Some(packet);
            }
        } else {
            if let Some(packet) = self.try_recv_control() {
                return Some(packet);
            }
            if let Some(packet) = self.try_recv_data() {
                return Some(packet);
            }
        }
        None
    }

    pub(crate) async fn recv(&mut self) -> Option<ZCPacket> {
        enum RecvEvent {
            Heartbeat(Option<QueuedPacket>),
            Control(Option<QueuedPacket>),
            Data(Option<QueuedPacket>),
        }

        loop {
            if let Some(packet) = self.try_recv() {
                return Some(packet);
            }
            let event = match (&mut self.heartbeat, &mut self.control) {
                (Some(heartbeat), Some(control)) => {
                    if self.prefer_data {
                        tokio::select! {
                            biased;
                            packet = heartbeat.recv() => RecvEvent::Heartbeat(packet),
                            packet = self.receiver.recv() => RecvEvent::Data(packet),
                            packet = control.recv() => RecvEvent::Control(packet),
                        }
                    } else {
                        tokio::select! {
                            biased;
                            packet = heartbeat.recv() => RecvEvent::Heartbeat(packet),
                            packet = control.recv() => RecvEvent::Control(packet),
                            packet = self.receiver.recv() => RecvEvent::Data(packet),
                        }
                    }
                }
                (Some(heartbeat), None) => {
                    tokio::select! {
                        biased;
                        packet = heartbeat.recv() => RecvEvent::Heartbeat(packet),
                        packet = self.receiver.recv() => RecvEvent::Data(packet),
                    }
                }
                (None, _) => RecvEvent::Data(self.receiver.recv().await),
            };
            match event {
                RecvEvent::Heartbeat(Some(queued)) => return Some(queued.packet),
                RecvEvent::Control(Some(queued)) => {
                    if let Some(packet) = self.dequeue_control(queued) {
                        return Some(packet);
                    }
                }
                RecvEvent::Data(Some(queued)) => {
                    if let Some(packet) = self.dequeue_data(queued) {
                        return Some(packet);
                    }
                }
                RecvEvent::Heartbeat(None) | RecvEvent::Control(None) | RecvEvent::Data(None) => {
                    return None;
                }
            }
        }
    }

    pub(crate) fn close(&mut self) {
        self.receiver.close();
        if let Some(heartbeat) = &mut self.heartbeat {
            heartbeat.close();
        }
        if let Some(control) = &mut self.control {
            control.close();
        }
    }
}

pub struct MpscTunnel<T> {
    tx: Option<MpscTunnelSender>,
    tunnel: T,
    stream: Option<Pin<Box<dyn ZCPacketStream>>>,
    task: JoinHandle<()>,
}

impl<T: Tunnel> MpscTunnel<T> {
    pub fn new(tunnel: T, send_timeout: Option<Duration>) -> Self {
        Self::new_inner(tunnel, send_timeout, MpscTunnelReceiver::channel(false))
    }

    pub(crate) fn new_peer_conn(tunnel: T, send_timeout: Duration) -> Self {
        Self::new_inner(
            tunnel,
            Some(send_timeout),
            MpscTunnelReceiver::channel(true),
        )
    }

    fn new_inner(
        tunnel: T,
        send_timeout: Option<Duration>,
        (tx, mut rx): (MpscTunnelSender, MpscTunnelReceiver),
    ) -> Self {
        let (stream, mut sink) = tunnel.split();

        let task = tokio::spawn(async move {
            loop {
                if let Err(e) = Self::forward_one_round(&mut rx, &mut sink, send_timeout).await {
                    tracing::error!(?e, "forward error");
                    break;
                }
            }
            rx.close();
            drop(rx);
            let close_ret = timeout(Duration::from_secs(5), sink.close()).await;
            tracing::warn!(?close_ret, "mpsc close sink");
        });

        Self {
            tx: Some(tx),
            tunnel,
            stream: Some(stream),
            task,
        }
    }

    async fn forward_one_round(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        send_timeout_ms: Option<Duration>,
    ) -> Result<(), TunnelError> {
        let item = rx.recv().await.ok_or(TunnelError::Shutdown)?;
        if let Some(timeout_ms) = send_timeout_ms {
            Self::forward_one_round_with_timeout(rx, sink, item, timeout_ms).await
        } else {
            Self::forward_one_round_no_timeout(rx, sink, item).await
        }
    }

    async fn forward_one_round_no_timeout(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        initial_item: ZCPacket,
    ) -> Result<(), TunnelError> {
        let connection = rx.heartbeat.is_some();
        let heartbeat = connection && is_heartbeat(&initial_item);
        sink.feed(initial_item).await?;
        if heartbeat {
            return sink.flush().await;
        }

        // Bound each flush/timeout round; a large RPC must not own one
        // seven-second send future. Check for Ping/Pong between every fragment.
        let limit = if connection { 8 } else { usize::MAX };
        for _ in 1..limit {
            let Some(item) = rx.try_recv() else {
                break;
            };
            let heartbeat = connection && is_heartbeat(&item);
            if let Err(e) = sink.feed(item).await {
                tracing::error!(?e, "feed error");
                return Err(e);
            }
            if heartbeat {
                break;
            }
        }

        sink.flush().await
    }

    async fn forward_one_round_with_timeout(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        initial_item: ZCPacket,
        timeout_ms: Duration,
    ) -> Result<(), TunnelError> {
        match timeout(timeout_ms, async move {
            Self::forward_one_round_no_timeout(rx, sink, initial_item).await
        })
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => {
                tracing::error!(?e, "forward error");
                Err(e)
            }
            Err(e) => {
                tracing::error!(?e, "forward timeout");
                Err(e.into())
            }
        }
    }

    pub fn get_stream(&mut self) -> Pin<Box<dyn ZCPacketStream>> {
        self.stream.take().unwrap()
    }

    pub fn get_sink(&self) -> MpscTunnelSender {
        self.tx.as_ref().unwrap().clone()
    }

    pub fn close(&mut self) {
        self.tx.take();
        self.task.abort();
    }

    pub fn tunnel_info(&self) -> Option<TunnelInfo> {
        self.tunnel.info()
    }
}

impl<T> Drop for MpscTunnel<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sender_falls_back_to_waiting_when_channel_is_full() {
        let (tx, mut rx) = channel(1);
        let sender = MpscTunnelSender {
            sender: tx,
            heartbeat: None,
            control: None,
            base_slots: None,
            shared_slot_cap: None,
            network_slots: None,
            max_queue_delay_us: None,
            yield_counter: Arc::new(AtomicU32::new(0)),
        };
        sender
            .send(ZCPacket::new_with_payload(b"first"))
            .await
            .unwrap();

        let blocked_send = sender.send(ZCPacket::new_with_payload(b"second"));
        tokio::pin!(blocked_send);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut blocked_send)
                .await
                .is_err()
        );

        assert_eq!(rx.recv().await.unwrap().packet.payload(), b"first");
        tokio::time::timeout(Duration::from_secs(1), &mut blocked_send)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.recv().await.unwrap().packet.payload(), b"second");
    }
    fn rpc_fragment(payload: &[u8]) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(payload);
        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        packet
    }

    fn data_fragment(payload: &[u8]) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(payload);
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet
    }

    #[tokio::test(start_paused = true)]
    async fn expired_data_releases_shared_slots_and_preserves_control_and_fifo() {
        let network_slots = Arc::new(Semaphore::new(1));
        let (mut sender, mut receiver) = MpscTunnelReceiver::channel(true);
        sender.set_network_slots(network_slots.clone());
        let make_packet = |kind: PacketType, payload: &[u8]| {
            let mut packet = ZCPacket::new_with_payload(payload);
            packet.fill_peer_manager_hdr(1, 2, kind as u8);
            packet
        };
        sender
            .try_send(make_packet(PacketType::Data, b"no RTT sample"))
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(receiver.recv().await.unwrap().payload(), b"no RTT sample");

        sender.set_max_queue_delay_us(50_000);
        sender
            .try_send(ZCPacket::batch(vec![
                rpc_fragment(b"rpc"),
                rpc_fragment(b"tail"),
            ]))
            .unwrap();
        for _ in 1..ORDINARY_QUEUE_CAPACITY {
            sender
                .try_send(make_packet(PacketType::Data, b"expired"))
                .unwrap();
        }
        sender
            .try_send(ZCPacket::batch(vec![
                make_packet(PacketType::Data, b"expired batch head"),
                make_packet(PacketType::Data, b"expired batch tail"),
            ]))
            .unwrap();
        assert_eq!(network_slots.available_permits(), 0);
        sender
            .try_send(make_packet(PacketType::Ping, b"ping"))
            .unwrap();
        tokio::time::advance(Duration::from_millis(51)).await;
        assert_eq!(receiver.recv().await.unwrap().payload(), b"ping");
        assert_eq!(receiver.recv().await.unwrap().payload(), b"rpc");
        assert_eq!(receiver.recv().await.unwrap().payload(), b"tail");

        // Draining expired data from Tier 2 releases all base + shared slots.
        assert!(receiver.try_recv().is_none());
        assert_eq!(network_slots.available_permits(), 1);

        sender
            .try_send(make_packet(PacketType::Data, b"fresh"))
            .unwrap();
        assert_eq!(receiver.recv().await.unwrap().payload(), b"fresh");
        assert_eq!(network_slots.available_permits(), 1);
        assert!(receiver.try_recv().is_none());
    }

    #[test]
    fn connections_compete_for_shared_slots_and_keep_their_base() {
        let network_slots = Arc::new(Semaphore::new(1));
        let (mut first, first_rx) = MpscTunnelReceiver::channel(true);
        let (mut second, second_rx) = MpscTunnelReceiver::channel(true);
        for sender in [&mut first, &mut second] {
            sender.set_network_slots(network_slots.clone());
            for _ in 0..ORDINARY_QUEUE_CAPACITY {
                sender.try_send(data_fragment(b"base")).unwrap();
            }
        }
        assert_eq!(network_slots.available_permits(), 1);

        let barrier = std::sync::Barrier::new(2);
        let send = |sender: &MpscTunnelSender| {
            barrier.wait();
            sender.try_send(data_fragment(b"borrow"))
        };
        let (first_result, second_result) = std::thread::scope(|scope| {
            let first = scope.spawn(|| send(&first));
            let second = send(&second);
            (first.join().unwrap(), second)
        });
        let (winner_rx, loser, loser_rx) = match (first_result, second_result) {
            (Ok(()), Err(TunnelError::BufferFull)) => (first_rx, second, second_rx),
            (Err(TunnelError::BufferFull), Ok(())) => (second_rx, first, first_rx),
            results => panic!("expected exactly one borrower, got {results:?}"),
        };
        assert_eq!(network_slots.available_permits(), 0);

        let (mut newcomer, _newcomer_rx) = MpscTunnelReceiver::channel(true);
        newcomer.set_network_slots(network_slots.clone());
        let (mut other, _other_rx) = MpscTunnelReceiver::channel(true);
        other.set_network_slots(Arc::new(Semaphore::new(1)));
        for _ in 0..ORDINARY_QUEUE_CAPACITY {
            newcomer.try_send(data_fragment(b"base")).unwrap();
            other.try_send(data_fragment(b"base")).unwrap();
        }
        assert!(matches!(
            newcomer.try_send(data_fragment(b"borrow")),
            Err(TunnelError::BufferFull)
        ));
        other.try_send(data_fragment(b"borrow")).unwrap();

        drop(winner_rx);
        let (channel, queued) = loser.prepare(data_fragment(b"borrow")).unwrap();
        assert_eq!(network_slots.available_permits(), 0);
        drop(loser_rx);
        assert!(matches!(
            channel.try_send(queued),
            Err(TrySendError::Closed(_))
        ));
        assert_eq!(network_slots.available_permits(), 1);
        newcomer.try_send(data_fragment(b"borrow")).unwrap();
    }

    #[test]
    fn borrowed_data_batch_uses_one_slot_and_expands_in_fifo_order() {
        let network_slots = Arc::new(Semaphore::new(1));
        let (mut sender, mut receiver) = MpscTunnelReceiver::channel(true);
        sender.set_network_slots(network_slots.clone());
        for _ in 0..ORDINARY_QUEUE_CAPACITY {
            sender.try_send(data_fragment(b"base")).unwrap();
        }

        let batch = ZCPacket::batch(vec![data_fragment(b"first"), data_fragment(b"last")]);
        sender.try_send(batch).unwrap();
        assert_eq!(network_slots.available_permits(), 0);
        assert!(matches!(
            sender.try_send(data_fragment(b"full")),
            Err(TunnelError::BufferFull)
        ));

        for _ in 0..ORDINARY_QUEUE_CAPACITY {
            assert_eq!(receiver.try_recv().unwrap().payload(), b"base");
        }
        assert_eq!(network_slots.available_permits(), 0);
        assert_eq!(receiver.try_recv().unwrap().payload(), b"first");
        assert_eq!(network_slots.available_permits(), 1);
        sender.try_send(data_fragment(b"next")).unwrap();
        let mut pong = rpc_fragment(b"pong");
        pong.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
        sender.try_send(pong).unwrap();
        assert_eq!(receiver.try_recv().unwrap().payload(), b"pong");
        assert_eq!(receiver.try_recv().unwrap().payload(), b"last");
        assert_eq!(receiver.try_recv().unwrap().payload(), b"next");
    }

    #[tokio::test(start_paused = true)]
    async fn rpc_batch_leaves_room_for_heartbeats_on_slow_connection() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};
        use futures::StreamExt;

        let (local, remote) = create_ring_socket_pair(1);
        let mut tunnel =
            MpscTunnel::new_peer_conn(RingTunnel::new(local, None), Duration::from_secs(7));
        let sender = tunnel.get_sink();
        let (mut received, _) = RingTunnel::new(remote, None).split();
        let packets = (0u32..207)
            .map(|index| {
                let mut packet = ZCPacket::new_with_payload(&index.to_le_bytes());
                packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                packet
            })
            .collect();
        sender.send(ZCPacket::batch(packets)).await.unwrap();
        // Ring sockets reserve at least eight transport slots. Let the
        // writer fill those slots and wait on the next fragment.
        tokio::task::yield_now().await;
        for kind in [PacketType::Ping, PacketType::Pong] {
            let mut packet = ZCPacket::new_with_payload(b"heartbeat");
            packet.fill_peer_manager_hdr(1, 2, kind as u8);
            sender.send(packet).await.unwrap();
        }
        let mut indexes = Vec::new();
        let mut heartbeats = Vec::new();
        for _ in 0..209 {
            let packet = received.next().await.unwrap().unwrap();
            assert_eq!(packet.batch_len(), 1);
            let kind = packet.peer_manager_header().unwrap().packet_type;
            if kind == PacketType::RpcReq as u8 {
                indexes.push(u32::from_le_bytes(packet.payload().try_into().unwrap()));
            } else {
                heartbeats.push((kind, indexes.len()));
            }
            // About 2.93 KB/s for a normal RPC fragment. The complete batch
            // takes much longer than seven seconds, but each flush progresses.
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        assert_eq!(indexes, (0..207).collect::<Vec<_>>());
        assert_eq!(heartbeats.len(), 2);
        assert_eq!(heartbeats[0].0, PacketType::Ping as u8);
        assert_eq!(heartbeats[1].0, PacketType::Pong as u8);
        // Eight packets may already be buffered, and one feed may already
        // be waiting when the heartbeats arrive. Neither can be preempted.
        assert!(heartbeats.iter().all(|(_, before)| *before <= 9));
        tunnel.close();
        tokio::task::yield_now().await;
        assert!(matches!(
            sender.send(rpc_fragment(b"closed")).await,
            Err(TunnelError::Shutdown)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_closes_both_queues_and_releases_pending_batch() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (local, _remote) = create_ring_socket_pair(1);
        let tunnel =
            MpscTunnel::new_peer_conn(RingTunnel::new(local, None), Duration::from_secs(7));
        let sender = tunnel.get_sink();
        sender
            .send(ZCPacket::batch(
                (0..207).map(|_| rpc_fragment(b"fragment")).collect(),
            ))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(8)).await;
        tokio::task::yield_now().await;
        let mut ping = ZCPacket::new_with_payload(b"ping");
        ping.fill_peer_manager_hdr(1, 2, PacketType::Ping as u8);
        assert!(matches!(sender.try_send(ping), Err(TunnelError::Shutdown)));
        assert!(matches!(
            sender.try_send(rpc_fragment(b"data")),
            Err(TunnelError::Shutdown)
        ));
        drop(tunnel);
    }

    #[tokio::test]
    async fn ordinary_batches_remain_fifo_and_control_capacity_is_independent() {
        let (sender, mut receiver) = MpscTunnelReceiver::channel(true);
        for batch in 0u32..32 {
            sender
                .try_send(ZCPacket::batch(
                    (0u32..207)
                        .map(|piece| {
                            rpc_fragment(&[batch.to_le_bytes(), piece.to_le_bytes()].concat())
                        })
                        .collect(),
                ))
                .unwrap();
        }
        assert!(matches!(
            sender.try_send(rpc_fragment(b"full")),
            Err(TunnelError::BufferFull)
        ));
        let mut pong = ZCPacket::new_with_payload(b"pong");
        pong.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
        sender.try_send(pong.clone()).unwrap();
        assert_eq!(receiver.recv().await.unwrap().payload(), b"pong");
        for batch in 0u32..32 {
            for piece in 0u32..207 {
                assert_eq!(
                    receiver.recv().await.unwrap().payload(),
                    &[batch.to_le_bytes(), piece.to_le_bytes()].concat()
                );
            }
        }
        for _ in 0..8 {
            sender.try_send(pong.clone()).unwrap();
        }
        assert!(matches!(
            sender.try_send(pong),
            Err(TunnelError::BufferFull)
        ));
    }

    #[tokio::test]
    async fn rpc_burst_does_not_starve_ping_or_data_with_4_to_4_deficit_quantum() {
        let (sender, mut receiver) = MpscTunnelReceiver::channel(true);

        // Enqueue a 12-fragment RPC burst into Tier 1 (control) and 12 Data packets into Tier 2.
        let rpc_batch = ZCPacket::batch(
            (0u8..12)
                .map(|i| rpc_fragment(&[b'C', i]))
                .collect(),
        );
        sender.try_send(rpc_batch).unwrap();
        for i in 0u8..12 {
            sender.try_send(data_fragment(&[b'D', i])).unwrap();
        }

        // Enqueue a Tier 0 Ping — must strictly preempt both control and data!
        let mut ping = ZCPacket::new_with_payload(b"PING");
        ping.fill_peer_manager_hdr(1, 2, PacketType::Ping as u8);
        sender.try_send(ping).unwrap();

        assert_eq!(receiver.recv().await.unwrap().payload(), b"PING");

        // Remaining 24 packets must interleave in exact 4-control : 4-data quanta:
        // [C0..C3], [D0..D3], [C4..C7], [D4..D7], [C8..C11], [D8..D11].
        let mut observed = Vec::new();
        for _ in 0..24 {
            let pkt = receiver.recv().await.unwrap();
            observed.push((pkt.payload()[0], pkt.payload()[1]));
        }

        let expected: Vec<(u8, u8)> = vec![
            (b'C', 0), (b'C', 1), (b'C', 2), (b'C', 3),
            (b'D', 0), (b'D', 1), (b'D', 2), (b'D', 3),
            (b'C', 4), (b'C', 5), (b'C', 6), (b'C', 7),
            (b'D', 4), (b'D', 5), (b'D', 6), (b'D', 7),
            (b'C', 8), (b'C', 9), (b'C', 10), (b'C', 11),
            (b'D', 8), (b'D', 9), (b'D', 10), (b'D', 11),
        ];
        assert_eq!(observed, expected);
    }

    #[test]
    fn single_connection_capped_at_max_per_conn_shared_slots_and_control_stays_unblocked() {
        let network_slots = Arc::new(Semaphore::new(NETWORK_QUEUE_SLOTS));
        let (mut saturated, mut saturated_rx) = MpscTunnelReceiver::channel(true);
        let (mut peer_b, _peer_b_rx) = MpscTunnelReceiver::channel(true);
        saturated.set_network_slots(network_slots.clone());
        peer_b.set_network_slots(network_slots.clone());

        // Saturate connection A's 32 base slots + 128 shared slots (total 160).
        let max_single_conn = ORDINARY_QUEUE_CAPACITY + MAX_PER_CONN_NETWORK_SLOTS;
        for _ in 0..max_single_conn {
            saturated.try_send(data_fragment(b"bulk")).unwrap();
        }
        // 161st data packet on connection A MUST hit BufferFull even though 352 shared slots remain!
        assert!(matches!(
            saturated.try_send(data_fragment(b"overflow")),
            Err(TunnelError::BufferFull)
        ));
        assert_eq!(
            network_slots.available_permits(),
            NETWORK_QUEUE_SLOTS - MAX_PER_CONN_NETWORK_SLOTS
        );

        // Connection B can still use its own base slots + borrow from the remaining 352 shared slots.
        for _ in 0..max_single_conn {
            peer_b.try_send(data_fragment(b"peer_b")).unwrap();
        }
        assert_eq!(
            network_slots.available_permits(),
            NETWORK_QUEUE_SLOTS - 2 * MAX_PER_CONN_NETWORK_SLOTS
        );

        // Even while connection A's 160-slot budget is completely full, Tier 1 control packets
        // MUST respect the same per-connection + shared slot budget and return BufferFull
        // (only Tier 0 Ping/Pong heartbeats bypass slot accounting).
        for kind in [
            PacketType::HandShake,
            PacketType::RevocationGossip,
            PacketType::RpcReq,
            PacketType::RpcResp,
        ] {
            let mut pkt = ZCPacket::new_with_payload(b"ctrl");
            pkt.fill_peer_manager_hdr(1, 2, kind as u8);
            assert!(matches!(
                saturated.try_send(pkt),
                Err(TunnelError::BufferFull)
            ));
        }
        let mut ping = ZCPacket::new_with_payload(b"ping");
        ping.fill_peer_manager_hdr(1, 2, PacketType::Ping as u8);
        saturated.try_send(ping).unwrap();
        assert_eq!(saturated_rx.try_recv().unwrap().payload(), b"ping");

        // Once 3 slots drain, control packets acquire slots and dequeue ahead of the
        // remaining bulk data within the first deficit quantum!
        for _ in 0..3 {
            assert_eq!(saturated_rx.try_recv().unwrap().payload(), b"bulk");
        }
        for kind in [
            PacketType::HandShake,
            PacketType::RevocationGossip,
            PacketType::RpcReq,
        ] {
            let mut pkt = ZCPacket::new_with_payload(b"ctrl");
            pkt.fill_peer_manager_hdr(1, 2, kind as u8);
            saturated.try_send(pkt).unwrap();
        }
        // 3 slots were freed and re-acquired by control packets, so connection A is full again.
        assert!(matches!(
            saturated.try_send(data_fragment(b"overflow-after-ctrl")),
            Err(TunnelError::BufferFull)
        ));
        for expected_kind in [
            PacketType::HandShake as u8,
            PacketType::RevocationGossip as u8,
            PacketType::RpcReq as u8,
        ] {
            let pkt = saturated_rx.try_recv().unwrap();
            assert_eq!(pkt.peer_manager_header().unwrap().packet_type, expected_kind);
        }
    }

    #[test]
    fn control_packets_respect_shared_network_budget_and_release_permits_on_dequeue() {
        let network_slots = Arc::new(Semaphore::new(2));
        let (mut sender, mut receiver) = MpscTunnelReceiver::channel(true);
        sender.set_network_slots(network_slots.clone());

        // Fill base slots (32) with Data.
        for _ in 0..ORDINARY_QUEUE_CAPACITY {
            sender.try_send(data_fragment(b"base")).unwrap();
        }
        assert_eq!(network_slots.available_permits(), 2);

        // Control packets borrow from the shared network_slots budget.
        let mut handshake = ZCPacket::new_with_payload(b"hs");
        handshake.fill_peer_manager_hdr(1, 2, PacketType::HandShake as u8);
        let mut gossip = ZCPacket::new_with_payload(b"gossip");
        gossip.fill_peer_manager_hdr(1, 2, PacketType::RevocationGossip as u8);
        sender.try_send(handshake).unwrap();
        sender.try_send(gossip).unwrap();
        assert_eq!(network_slots.available_permits(), 0);

        // Once shared budget is exhausted, additional control packets hit BufferFull.
        for kind in [
            PacketType::RpcReq,
            PacketType::RpcResp,
            PacketType::HandShake,
            PacketType::RevocationGossip,
        ] {
            let mut pkt = ZCPacket::new_with_payload(b"denied");
            pkt.fill_peer_manager_hdr(1, 2, kind as u8);
            assert!(matches!(sender.try_send(pkt), Err(TunnelError::BufferFull)));
        }

        // Control packets still dequeue ahead of buffered data and release their shared permits.
        assert_eq!(receiver.try_recv().unwrap().payload(), b"hs");
        assert_eq!(network_slots.available_permits(), 1);
        assert_eq!(receiver.try_recv().unwrap().payload(), b"gossip");
        assert_eq!(network_slots.available_permits(), 2);
    }
}
