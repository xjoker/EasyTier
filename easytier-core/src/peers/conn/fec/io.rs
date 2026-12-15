use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use futures::{FutureExt, SinkExt, Stream, StreamExt, task::noop_waker_ref};
use tokio::task::JoinHandle;

use crate::{
    foundation::time::{Duration, Instant, sleep_until, timeout},
    packet::ZCPacket,
    tunnel::{
        StreamItem, Tunnel, TunnelError, ZCPacketSink, ZCPacketStream,
        filter::TunnelFilter,
        mpsc::{MpscTunnelReceiver, MpscTunnelSender, is_heartbeat},
    },
};

use super::{PeerConnFec, Phase, send::Tx, wire};

const DISABLED_BATCH_LIMIT: usize = 8;

pub(crate) struct PeerConnFecIo {
    sender: Option<MpscTunnelSender>,
    stream: Option<Pin<Box<dyn ZCPacketStream>>>,
    task: JoinHandle<()>,
    fec: Arc<PeerConnFec>,
    closed: Arc<AtomicBool>,
    _tunnel: Box<dyn Tunnel>,
}

struct CloseOnDrop {
    fec: Arc<PeerConnFec>,
    closed: Arc<AtomicBool>,
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.fec.close();
    }
}

impl PeerConnFecIo {
    pub(crate) fn new(
        tunnel: Box<dyn Tunnel>,
        filter: impl TunnelFilter + 'static,
        fec: Arc<PeerConnFec>,
    ) -> Self {
        let (stream, sink) = tunnel.split();
        let (sender, receiver) = MpscTunnelReceiver::channel(true);
        let filter = Arc::new(filter);
        let closed = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(writer(
            receiver,
            sink,
            filter.clone(),
            fec.clone(),
            closed.clone(),
        ));
        Self {
            sender: Some(sender),
            stream: Some(Box::pin(ReceiveStream {
                stream,
                filter,
                fec: fec.clone(),
                closed: closed.clone(),
                disabled: false,
            })),
            task,
            fec,
            closed,
            _tunnel: tunnel,
        }
    }

    pub(crate) fn get_stream(&mut self) -> Pin<Box<dyn ZCPacketStream>> {
        self.stream.take().unwrap()
    }

    pub(crate) fn get_sink(&self) -> MpscTunnelSender {
        self.sender.as_ref().unwrap().clone()
    }

    pub(crate) fn close(&mut self) {
        self.sender.take();
        self.closed.store(true, Ordering::SeqCst);
        self.fec.close();
        self.task.abort();
    }
}

impl Drop for PeerConnFecIo {
    fn drop(&mut self) {
        self.close();
    }
}

async fn deadline(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn write_one(
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
    packet: ZCPacket,
    fec: &PeerConnFec,
    tx: &mut Tx,
) -> Result<(), TunnelError> {
    // Preserve one send future across cache-maintenance wakeups. Retrying a
    // partially accepted Sink::send would duplicate the packet.
    let send = timeout(Duration::from_secs(7), sink.send(packet));
    tokio::pin!(send);
    loop {
        tokio::select! {
            result = &mut send => return result?,
            _ = deadline(fec.deadline().into_iter().chain(tx.expiry_deadline()).min()) => {
                let now = Instant::now();
                fec.expire(now);
                tx.expire(now);
            },
            _ = fec.writer_wake.notified() => {
                if fec.closed() { return Err(TunnelError::Shutdown); }
            }
        }
    }
}

async fn feed_disabled(
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
    packet: ZCPacket,
    fec: &PeerConnFec,
    closed: &AtomicBool,
) -> Result<(), TunnelError> {
    {
        let mut noop_cx = Context::from_waker(noop_waker_ref());
        match sink.as_mut().poll_ready(&mut noop_cx) {
            Poll::Ready(Ok(())) => return sink.as_mut().start_send(packet),
            Poll::Ready(Err(err)) => return Err(err),
            Poll::Pending => {}
        }
    }

    if closed.load(Ordering::Acquire) {
        return Err(TunnelError::Shutdown);
    }
    let feed = timeout(Duration::from_secs(7), sink.feed(packet));
    tokio::pin!(feed);
    loop {
        tokio::select! {
            result = &mut feed => return result?,
            _ = fec.writer_wake.notified() => {
                if closed.load(Ordering::Acquire) {
                    return Err(TunnelError::Shutdown);
                }
            }
        }
    }
}

async fn flush_disabled(
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
    fec: &PeerConnFec,
    closed: &AtomicBool,
) -> Result<(), TunnelError> {
    {
        let mut noop_cx = Context::from_waker(noop_waker_ref());
        match sink.as_mut().poll_flush(&mut noop_cx) {
            Poll::Ready(result) => return result,
            Poll::Pending => {}
        }
    }

    if closed.load(Ordering::Acquire) {
        return Err(TunnelError::Shutdown);
    }
    let flush = timeout(Duration::from_secs(7), sink.flush());
    tokio::pin!(flush);
    loop {
        tokio::select! {
            result = &mut flush => return result?,
            _ = fec.writer_wake.notified() => {
                if closed.load(Ordering::Acquire) {
                    return Err(TunnelError::Shutdown);
                }
            }
        }
    }
}

async fn write_disabled<F: TunnelFilter + 'static>(
    receiver: &mut MpscTunnelReceiver,
    sink: &mut Pin<Box<dyn ZCPacketSink>>,
    filter: &F,
    fec: &PeerConnFec,
    closed: &AtomicBool,
) -> Result<(), TunnelError> {
    loop {
        if closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let first = match receiver.recv().now_or_never() {
            Some(Some(packet)) => packet,
            Some(None) => return Ok(()),
            None => {
                tokio::select! {
                    biased;
                    _ = fec.writer_wake.notified() => {
                        if closed.load(Ordering::Acquire) {
                            return Ok(());
                        }
                        continue;
                    }
                    packet = receiver.recv() => match packet {
                        Some(packet) => packet,
                        None => return Ok(()),
                    },
                }
            }
        };
        let Some(first) = filter.before_send(first) else {
            continue;
        };
        let heartbeat = is_heartbeat(&first);
        feed_disabled(sink, first, fec, closed).await?;
        let mut channel_closed = false;
        if !heartbeat {
            for _ in 1..DISABLED_BATCH_LIMIT {
                match receiver.recv().now_or_never() {
                    Some(Some(packet)) => {
                        let Some(packet) = filter.before_send(packet) else {
                            continue;
                        };
                        let heartbeat = is_heartbeat(&packet);
                        feed_disabled(sink, packet, fec, closed).await?;
                        if heartbeat {
                            break;
                        }
                    }
                    Some(None) => {
                        channel_closed = true;
                        break;
                    }
                    None => break,
                }
            }
        }
        flush_disabled(sink, fec, closed).await?;
        if channel_closed {
            return Ok(());
        }
    }
}

async fn writer<F: TunnelFilter + 'static>(
    mut receiver: MpscTunnelReceiver,
    mut sink: Pin<Box<dyn ZCPacketSink>>,
    filter: Arc<F>,
    fec: Arc<PeerConnFec>,
    closed: Arc<AtomicBool>,
) {
    let _close = CloseOnDrop {
        fec: fec.clone(),
        closed: closed.clone(),
    };
    let mut tx = Tx::new(super::MAX_SYMBOL_SIZE);
    let result: Result<(), TunnelError> = async {
        loop {
            let phase = fec.state.lock().phase;
            match phase {
                Phase::Closed => return Ok(()),
                Phase::Disabled => {
                    return write_disabled(&mut receiver, &mut sink, &*filter, &fec, &closed).await;
                }
                Phase::Waiting | Phase::Active => {}
            }
            let now = Instant::now();
            fec.expire(now);
            tx.expire(now);
            if tx.repairs_due(now) && fec.active() {
                for repair in tx.take_repairs(now) {
                    let bytes = repair.tunnel_payload().len() as u64;
                    write_one(&mut sink, repair, &fec, &mut tx).await?;
                    let mut state = fec.state.lock();
                    state.stats.tx_repairs += 1;
                    state.stats.tx_repair_bytes += bytes;
                    if let Some(metrics) = &state.metrics {
                        metrics.tx_repairs.inc();
                        metrics.tx_repair_bytes.add(bytes);
                    }
                }
            }
            let next_deadline = tx.deadline().into_iter().chain(fec.deadline()).min();
            let packet = tokio::select! {
                biased;
                _ = deadline(next_deadline) => continue,
                _ = fec.writer_wake.notified() => continue,
                packet = receiver.recv() => match packet {
                    Some(packet) => packet,
                    None => return Ok(()),
                },
            };
            let Some(packet) = filter.before_send(packet) else {
                continue;
            };
            if fec.should_encode(&packet)
                && let Some((id, frame)) = tx.prepare(&packet)
            {
                let bytes = frame.tunnel_payload().len() as u64;
                write_one(&mut sink, frame, &fec, &mut tx).await?;
                tx.accepted(id, packet.tunnel_payload(), Instant::now());
                let mut state = fec.state.lock();
                state.stats.tx_sources += 1;
                state.stats.tx_source_bytes += bytes;
                if let Some(metrics) = &state.metrics {
                    metrics.tx_sources.inc();
                    metrics.tx_source_bytes.add(bytes);
                }
            } else {
                write_one(&mut sink, packet, &fec, &mut tx).await?;
            }
        }
    }
    .await;
    if let Err(error) = result {
        tracing::debug!(?error, "UDP FEC writer stopped");
    }
    receiver.close();
    drop(receiver);
    closed.store(true, Ordering::SeqCst);
    fec.close();
    let _ = timeout(Duration::from_secs(5), sink.close()).await;
}

struct ReceiveStream<F> {
    stream: Pin<Box<dyn ZCPacketStream>>,
    filter: Arc<F>,
    fec: Arc<PeerConnFec>,
    closed: Arc<AtomicBool>,
    disabled: bool,
}

impl<F: TunnelFilter + 'static> ReceiveStream<F> {
    fn poll_next_disabled(&mut self, cx: &mut Context<'_>) -> Poll<Option<StreamItem>> {
        for _ in 0..64 {
            if self.closed.load(Ordering::Acquire) {
                return Poll::Ready(None);
            }
            match self.stream.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(packet))) => {
                    let packet = if wire::classify(&packet) == wire::FrameKind::Plain {
                        Some(packet)
                    } else {
                        self.fec.receive(packet, Instant::now())
                    };
                    if let Some(packet) = packet
                        && let Some(result) = self.filter.after_received(Ok(packet))
                    {
                        return Poll::Ready(Some(result));
                    }
                }
                Poll::Ready(Some(Err(error))) => {
                    if let Some(result) = self.filter.after_received(Err(error)) {
                        return Poll::Ready(Some(result));
                    }
                }
                Poll::Ready(None) => {
                    self.closed.store(true, Ordering::SeqCst);
                    self.fec.close();
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    self.fec.reader_wake.register(cx.waker());
                    if self.closed.load(Ordering::SeqCst) {
                        return Poll::Ready(None);
                    }
                    return Poll::Pending;
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<F: TunnelFilter + 'static> Stream for ReceiveStream<F> {
    type Item = StreamItem;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.disabled {
            return this.poll_next_disabled(cx);
        }
        this.fec.reader_wake.register(cx.waker());
        for _ in 0..64 {
            let phase = this.fec.state.lock().phase;
            match phase {
                Phase::Closed => return Poll::Ready(None),
                Phase::Disabled => {
                    this.disabled = true;
                    return this.poll_next_disabled(cx);
                }
                Phase::Active => {
                    if let Some(packet) = this.fec.take_received(Instant::now()) {
                        if let Some(result) = this.filter.after_received(Ok(packet)) {
                            return Poll::Ready(Some(result));
                        }
                        continue;
                    }
                }
                Phase::Waiting => {}
            }
            match this.stream.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(packet))) => {
                    // Classify before any peer filter, even while handshaking.
                    // A framed datagram may overtake the last plain handshake;
                    // changing the parser with activation would misread it.
                    let packet = if wire::classify(&packet) == wire::FrameKind::Plain {
                        Some(packet)
                    } else {
                        this.fec.receive(packet, Instant::now())
                    };
                    if let Some(packet) = packet
                        && let Some(result) = this.filter.after_received(Ok(packet))
                    {
                        return Poll::Ready(Some(result));
                    }
                }
                Poll::Ready(Some(Err(error))) => {
                    if let Some(result) = this.filter.after_received(Err(error)) {
                        return Poll::Ready(Some(result));
                    }
                }
                Poll::Ready(None) => {
                    this.closed.store(true, Ordering::SeqCst);
                    this.fec.close();
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    if this.fec.state.lock().phase != phase {
                        continue;
                    }
                    return Poll::Pending;
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<F> Drop for ReceiveStream<F> {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.fec.close();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use futures::Sink;

    use crate::{
        packet::PacketType,
        proto::common::{Flags, TunnelInfo},
        tunnel::{SplitTunnel, filter::EmptyFilter},
    };

    use super::*;

    struct CountingSink {
        sent: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
    }

    impl Sink<ZCPacket> for CountingSink {
        type Error = TunnelError;

        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), TunnelError>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(self: Pin<&mut Self>, _: ZCPacket) -> Result<(), TunnelError> {
            self.sent.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), TunnelError>> {
            self.flushes.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), TunnelError>> {
            Poll::Ready(Ok(()))
        }
    }

    struct CountingTunnel {
        sent: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
    }

    impl Tunnel for CountingTunnel {
        fn split(&self) -> SplitTunnel {
            (
                Box::pin(futures::stream::pending::<StreamItem>()),
                Box::pin(CountingSink {
                    sent: self.sent.clone(),
                    flushes: self.flushes.clone(),
                }),
            )
        }

        fn info(&self) -> Option<TunnelInfo> {
            None
        }
    }

    #[tokio::test]
    async fn disabled_fec_batches_tx_and_closes_rx_cleanly() {
        let sent = Arc::new(AtomicUsize::new(0));
        let flushes = Arc::new(AtomicUsize::new(0));
        let fec = Arc::new(PeerConnFec::new(&Flags::default(), None));
        fec.set_remote_features(&[super::super::FEATURE.to_owned()]);
        let mut io = PeerConnFecIo::new(
            Box::new(CountingTunnel {
                sent: sent.clone(),
                flushes: flushes.clone(),
            }),
            EmptyFilter,
            fec,
        );
        let mut stream = io.get_stream();
        let sender = io.get_sink();
        for i in 0..16u8 {
            let mut packet = ZCPacket::new_with_payload(&[i; 32]);
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            sender.try_send(packet).unwrap();
        }
        timeout(Duration::from_secs(2), async {
            while sent.load(Ordering::SeqCst) < 16 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("disabled writer did not drain all packets");
        let flush_count = flushes.load(Ordering::SeqCst);
        assert!(
            flush_count > 0 && flush_count < 16,
            "expected batched flushes (< 16), got {flush_count}"
        );
        io.close();
        assert!(
            timeout(Duration::from_secs(2), stream.next())
                .await
                .unwrap()
                .is_none()
        );
    }
}
