use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use dashmap::{DashMap, mapref::entry::Entry};
use parking_lot::Mutex as ParkingMutex;
use tokio::sync::Notify;
use tokio_util::task::AbortOnDropHandle;

use crate::{
    foundation::time,
    socket::udp::{MAX_UDP_DATAGRAM_SIZE, UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory},
};

use super::{
    traits::{
        ProxyRuntimeError, ProxyRuntimeInfo, ProxyRuntimeSnapshot, UdpProxyPolicy,
        UdpProxyResponseSink, UdpProxyRuntime,
    },
    udp_proxy_engine::UdpNatEntryId,
};

/// Maximum IPv4/IPv6 UDP payload size (65,535 bytes) so no datagram is ever truncated,
/// including on the very first response packet.
const UDP_PROXY_RECEIVE_BUFFER_SIZE: usize = MAX_UDP_DATAGRAM_SIZE;

/// Maximum number of 65,535-byte receive buffers retained in the shared pool
/// (`64 * 65,535 = 4,194,240 bytes <= 4 MiB` total even with thousands of idle sockets).
const UDP_PROXY_RECV_BUFFER_POOL_CAPACITY: usize = 64;

struct UdpRecvBufferPool {
    buffers: ParkingMutex<Vec<Vec<u8>>>,
}

impl UdpRecvBufferPool {
    fn new() -> Self {
        Self {
            buffers: ParkingMutex::new(Vec::new()),
        }
    }

    fn rent(&self) -> PooledUdpRecvBuffer<'_> {
        let buf = self
            .buffers
            .lock()
            .pop()
            .unwrap_or_else(|| vec![0u8; UDP_PROXY_RECEIVE_BUFFER_SIZE]);
        PooledUdpRecvBuffer { pool: self, buf }
    }

    fn release(&self, buf: Vec<u8>) {
        if buf.len() != UDP_PROXY_RECEIVE_BUFFER_SIZE {
            return;
        }
        let mut guard = self.buffers.lock();
        if guard.len() < UDP_PROXY_RECV_BUFFER_POOL_CAPACITY {
            guard.push(buf);
        }
        // Otherwise drop `buf` immediately so retained pool memory never exceeds 4 MiB.
    }

    #[cfg(test)]
    fn pooled_len(&self) -> usize {
        self.buffers.lock().len()
    }
}

struct PooledUdpRecvBuffer<'a> {
    pool: &'a UdpRecvBufferPool,
    buf: Vec<u8>,
}

impl Drop for PooledUdpRecvBuffer<'_> {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        if !buf.is_empty() {
            self.pool.release(buf);
        }
    }
}

fn shared_udp_recv_buffer_pool() -> &'static UdpRecvBufferPool {
    static POOL: OnceLock<UdpRecvBufferPool> = OnceLock::new();
    POOL.get_or_init(UdpRecvBufferPool::new)
}

async fn recv_udp_datagram<S: VirtualUdpSocket>(
    socket: &S,
    pool: &UdpRecvBufferPool,
) -> std::io::Result<(Bytes, SocketAddr)> {
    loop {
        if socket.wait_readable().await? {
            let mut rented = pool.rent();
            match socket.try_recv_from(&mut rented.buf) {
                Ok((length, source)) => {
                    let payload = Bytes::copy_from_slice(&rented.buf[..length]);
                    drop(rented);
                    return Ok((payload, source));
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        } else {
            let mut rented = pool.rent();
            let (length, source) = socket.recv_from(&mut rented.buf).await?;
            let payload = Bytes::copy_from_slice(&rented.buf[..length]);
            drop(rented);
            return Ok((payload, source));
        }
    }
}

struct UdpSocketNatEntry<S>
where
    S: VirtualUdpSocket,
{
    socket: Arc<S>,
    receive_task: std::sync::Mutex<Option<AbortOnDropHandle<()>>>,
    closed: AtomicBool,
}

struct UdpSocketEntryState<S>
where
    S: VirtualUdpSocket,
{
    entry: Option<Arc<UdpSocketNatEntry<S>>>,
    error: Option<String>,
}

struct UdpSocketEntrySlot<S>
where
    S: VirtualUdpSocket,
{
    state: std::sync::Mutex<UdpSocketEntryState<S>>,
    changed: Notify,
    closed: AtomicBool,
}

impl<S> UdpSocketEntrySlot<S>
where
    S: VirtualUdpSocket,
{
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::Mutex::new(UdpSocketEntryState {
                entry: None,
                error: None,
            }),
            changed: Notify::new(),
            closed: AtomicBool::new(false),
        })
    }

    async fn wait_for_entry(&self) -> Result<Arc<UdpSocketNatEntry<S>>, ProxyRuntimeError> {
        loop {
            let changed = self.changed.notified();
            {
                let state = self.state.lock().unwrap();
                if let Some(entry) = &state.entry {
                    return Ok(entry.clone());
                }
                if let Some(error) = &state.error {
                    return Err(ProxyRuntimeError::Other(anyhow::anyhow!(error.clone())));
                }
                if self.closed.load(Ordering::Acquire) {
                    return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                        "UDP proxy socket entry was closed while being created"
                    )));
                }
            }
            changed.await;
        }
    }

    fn fail(&self, error: &ProxyRuntimeError) {
        self.state.lock().unwrap().error = Some(error.to_string());
        self.changed.notify_waiters();
    }

    fn cancel_creation(&self) {
        self.closed.store(true, Ordering::Release);
        self.state.lock().unwrap().error =
            Some("UDP proxy socket creation was cancelled".to_owned());
        self.changed.notify_waiters();
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(entry) = self.state.lock().unwrap().entry.take() {
            entry.stop();
        }
        self.changed.notify_waiters();
    }
}

fn remove_entry_slot<S>(
    entries: &DashMap<UdpNatEntryId, Arc<UdpSocketEntrySlot<S>>>,
    entry_id: UdpNatEntryId,
    slot: &Arc<UdpSocketEntrySlot<S>>,
) where
    S: VirtualUdpSocket,
{
    if let Entry::Occupied(entry) = entries.entry(entry_id)
        && Arc::ptr_eq(entry.get(), slot)
    {
        entry.remove();
    }
}

struct UdpSocketCreationGuard<S>
where
    S: VirtualUdpSocket,
{
    entries: Arc<DashMap<UdpNatEntryId, Arc<UdpSocketEntrySlot<S>>>>,
    entry_id: UdpNatEntryId,
    slot: Arc<UdpSocketEntrySlot<S>>,
    armed: bool,
}

impl<S> UdpSocketCreationGuard<S>
where
    S: VirtualUdpSocket,
{
    fn new(
        entries: Arc<DashMap<UdpNatEntryId, Arc<UdpSocketEntrySlot<S>>>>,
        entry_id: UdpNatEntryId,
        slot: Arc<UdpSocketEntrySlot<S>>,
    ) -> Self {
        Self {
            entries,
            entry_id,
            slot,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<S> Drop for UdpSocketCreationGuard<S>
where
    S: VirtualUdpSocket,
{
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.slot.cancel_creation();
        remove_entry_slot(&self.entries, self.entry_id, &self.slot);
    }
}

impl<S> UdpSocketNatEntry<S>
where
    S: VirtualUdpSocket,
{
    fn new(socket: Arc<S>) -> Arc<Self> {
        Arc::new(Self {
            socket,
            receive_task: std::sync::Mutex::new(None),
            closed: AtomicBool::new(false),
        })
    }

    fn start_receive_task(
        self: &Arc<Self>,
        entry_id: UdpNatEntryId,
        entries: Arc<DashMap<UdpNatEntryId, Arc<UdpSocketEntrySlot<S>>>>,
        slot: Weak<UdpSocketEntrySlot<S>>,
        response_sink: Weak<dyn UdpProxyResponseSink>,
        receive_timeout: Duration,
    ) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }

        let socket = self.socket.clone();
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let pool = shared_udp_recv_buffer_pool();
            loop {
                let (payload, source) =
                    match time::timeout(receive_timeout, recv_udp_datagram(socket.as_ref(), pool))
                        .await
                    {
                        Ok(Ok(received)) => received,
                        Ok(Err(error)) => {
                            tracing::error!(?error, ?entry_id, "UDP proxy receive failed");
                            break;
                        }
                        Err(error) => {
                            tracing::error!(?error, ?entry_id, "UDP proxy receive timed out");
                            break;
                        }
                    };

                let Some(response_sink) = response_sink.upgrade() else {
                    break;
                };
                response_sink
                    .handle_socket_response(entry_id, source, payload)
                    .await;
            }

            if let Some(slot) = slot.upgrade() {
                slot.closed.store(true, Ordering::Release);
                remove_entry_slot(&entries, entry_id, &slot);
                if let Some(entry) = slot.state.lock().unwrap().entry.take() {
                    entry.closed.store(true, Ordering::Release);
                }
                slot.changed.notify_waiters();
            }
        }));

        let mut receive_task = self.receive_task.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            drop(task);
        } else {
            receive_task.replace(task);
        }
    }

    fn stop(&self) {
        self.closed.store(true, Ordering::Release);
        self.receive_task.lock().unwrap().take();
    }
}

pub struct UdpSocketProxyRuntime<F, P>
where
    F: VirtualUdpSocketFactory,
    P: UdpProxyPolicy,
{
    factory: Arc<F>,
    policy: Arc<P>,
    bind_options: UdpBindOptions,
    receive_timeout: Duration,
    entries: Arc<DashMap<UdpNatEntryId, Arc<UdpSocketEntrySlot<F::Socket>>>>,
    closing: AtomicBool,
}

impl<F, P> UdpSocketProxyRuntime<F, P>
where
    F: VirtualUdpSocketFactory,
    P: UdpProxyPolicy,
{
    pub fn new(
        factory: Arc<F>,
        policy: Arc<P>,
        bind_options: UdpBindOptions,
        receive_timeout: Duration,
    ) -> Self {
        Self {
            factory,
            policy,
            bind_options,
            receive_timeout,
            entries: Arc::new(DashMap::new()),
            closing: AtomicBool::new(false),
        }
    }

    async fn ensure_socket_entry(
        &self,
        entry_id: UdpNatEntryId,
        response_sink: Weak<dyn UdpProxyResponseSink>,
    ) -> Result<Arc<UdpSocketNatEntry<F::Socket>>, ProxyRuntimeError> {
        if self.closing.load(Ordering::Acquire) {
            return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                "UDP proxy runtime is closing"
            )));
        }

        let (slot, create) = match self.entries.entry(entry_id) {
            Entry::Occupied(entry) => (entry.get().clone(), false),
            Entry::Vacant(entry) => {
                let slot = UdpSocketEntrySlot::new();
                entry.insert(slot.clone());
                (slot, true)
            }
        };
        if self.closing.load(Ordering::Acquire) {
            slot.close();
            self.remove_slot(entry_id, &slot);
            return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                "UDP proxy runtime is closing"
            )));
        }
        if !create {
            return slot.wait_for_entry().await;
        }

        let mut creation =
            UdpSocketCreationGuard::new(self.entries.clone(), entry_id, slot.clone());

        let socket = match self.factory.bind_udp(self.bind_options.clone()).await {
            Ok(socket) => socket,
            Err(error) => {
                let error = ProxyRuntimeError::Other(error);
                slot.fail(&error);
                self.remove_slot(entry_id, &slot);
                creation.disarm();
                return Err(error);
            }
        };
        let candidate = UdpSocketNatEntry::new(socket);
        {
            let mut state = slot.state.lock().unwrap();
            if slot.closed.load(Ordering::Acquire) || self.closing.load(Ordering::Acquire) {
                candidate.stop();
                drop(state);
                slot.changed.notify_waiters();
                self.remove_slot(entry_id, &slot);
                creation.disarm();
                return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                    "UDP proxy socket entry was closed while being created"
                )));
            }
            candidate.start_receive_task(
                entry_id,
                self.entries.clone(),
                Arc::downgrade(&slot),
                response_sink,
                self.receive_timeout,
            );
            state.entry = Some(candidate.clone());
        }
        slot.changed.notify_waiters();
        creation.disarm();
        Ok(candidate)
    }

    fn remove_slot(&self, entry_id: UdpNatEntryId, slot: &Arc<UdpSocketEntrySlot<F::Socket>>) {
        remove_entry_slot(&self.entries, entry_id, slot);
    }

    pub fn close_all(&self) {
        self.closing.store(true, Ordering::Release);
        for slot in self.entries.iter() {
            slot.close();
        }
        self.entries.clear();
        self.entries.shrink_to_fit();
    }
}

impl<F, P> ProxyRuntimeInfo for UdpSocketProxyRuntime<F, P>
where
    F: VirtualUdpSocketFactory,
    P: UdpProxyPolicy,
{
    fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
        self.policy.proxy_runtime_snapshot()
    }

    fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        self.policy.is_ip_local_virtual_ip(ip)
    }
}

#[async_trait::async_trait]
impl<F, P> UdpProxyRuntime for UdpSocketProxyRuntime<F, P>
where
    F: VirtualUdpSocketFactory,
    P: UdpProxyPolicy,
{
    fn should_deny_udp_proxy(&self, dst: SocketAddr) -> bool {
        self.policy.should_deny_udp_proxy(dst)
    }

    fn udp_response_ipv4_mtu(&self) -> usize {
        self.policy.udp_response_ipv4_mtu()
    }

    async fn send_udp_to_socket(
        &self,
        entry_id: UdpNatEntryId,
        dst: SocketAddr,
        payload: Bytes,
        response_sink: Weak<dyn UdpProxyResponseSink>,
    ) -> Result<(), ProxyRuntimeError> {
        let entry = self.ensure_socket_entry(entry_id, response_sink).await?;
        if entry.closed.load(Ordering::Acquire) {
            return Err(ProxyRuntimeError::Other(anyhow::anyhow!(
                "UDP proxy socket entry is closed"
            )));
        }
        entry.socket.send_to(&payload, dst).await?;
        Ok(())
    }

    fn close_udp_socket(&self, entry_id: UdpNatEntryId) {
        if let Some((_, slot)) = self.entries.remove(&entry_id) {
            slot.close();
        }
        self.entries.shrink_to_fit();
    }
}

impl<F, P> Drop for UdpSocketProxyRuntime<F, P>
where
    F: VirtualUdpSocketFactory,
    P: UdpProxyPolicy,
{
    fn drop(&mut self) {
        self.close_all();
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        net::Ipv4Addr,
        sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };

    use super::*;
    use crate::socket::udp::UdpSocketPurpose;

    #[derive(Default)]
    struct RecordingSocket {
        sent: std::sync::Mutex<Vec<(Vec<u8>, SocketAddr)>>,
    }

    #[async_trait::async_trait]
    impl VirtualUdpSocket for RecordingSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:40000".parse().unwrap())
        }

        async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
            self.sent.lock().unwrap().push((data.to_vec(), addr));
            Ok(data.len())
        }

        async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
    }

    #[derive(Default)]
    struct RecordingFactory {
        options: std::sync::Mutex<Vec<UdpBindOptions>>,
        socket: Arc<RecordingSocket>,
    }

    #[async_trait::async_trait]
    impl VirtualUdpSocketFactory for RecordingFactory {
        type Socket = RecordingSocket;

        async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.options.lock().unwrap().push(options);
            Ok(self.socket.clone())
        }
    }

    #[derive(Default)]
    struct DelayedFactory {
        socket: Arc<RecordingSocket>,
        bind_calls: AtomicUsize,
        bind_started: Notify,
        release_bind: Notify,
    }

    #[async_trait::async_trait]
    impl VirtualUdpSocketFactory for DelayedFactory {
        type Socket = RecordingSocket;

        async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.bind_calls.fetch_add(1, AtomicOrdering::AcqRel);
            self.bind_started.notify_one();
            self.release_bind.notified().await;
            Ok(self.socket.clone())
        }
    }

    struct TestPolicy;

    impl ProxyRuntimeInfo for TestPolicy {
        fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
            ProxyRuntimeSnapshot::default()
        }

        fn is_ip_local_virtual_ip(&self, _ip: &IpAddr) -> bool {
            false
        }
    }

    impl UdpProxyPolicy for TestPolicy {
        fn should_deny_udp_proxy(&self, _dst: SocketAddr) -> bool {
            false
        }

        fn udp_response_ipv4_mtu(&self) -> usize {
            1280
        }
    }

    struct NoopResponseSink;

    #[async_trait::async_trait]
    impl UdpProxyResponseSink for NoopResponseSink {
        async fn handle_socket_response(
            &self,
            _entry_id: UdpNatEntryId,
            _src: SocketAddr,
            _payload: Bytes,
        ) {
        }
    }

    #[tokio::test]
    async fn reuses_one_host_socket_per_nat_entry_and_recreates_after_close() {
        let factory = Arc::new(RecordingFactory::default());
        let runtime = UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
        );
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"first"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();
        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"second"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();

        assert_eq!(factory.options.lock().unwrap().len(), 1);
        assert_eq!(
            factory.options.lock().unwrap()[0].purpose,
            UdpSocketPurpose::ProxyNat
        );
        assert_eq!(factory.socket.sent.lock().unwrap().len(), 2);

        runtime.close_udp_socket(entry_id);
        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"third"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();
        assert_eq!(factory.options.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn close_all_cancels_an_inflight_socket_creation() {
        let factory = Arc::new(DelayedFactory::default());
        let runtime = Arc::new(UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
        ));
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let send_task = tokio::spawn({
            let runtime = runtime.clone();
            let sink = Arc::downgrade(&sink);
            async move {
                runtime
                    .send_udp_to_socket(entry_id, destination, Bytes::from_static(b"request"), sink)
                    .await
            }
        });

        factory.bind_started.notified().await;
        runtime.close_all();
        factory.release_bind.notify_one();

        let error = send_task.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("closed while being created"));
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 1);
        assert!(factory.socket.sent.lock().unwrap().is_empty());
        assert!(runtime.entries.is_empty());
    }

    #[tokio::test]
    async fn cancelled_creator_releases_the_slot_for_retry() {
        let factory = Arc::new(DelayedFactory::default());
        let runtime = Arc::new(UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(120),
        ));
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let first_send = tokio::spawn({
            let runtime = runtime.clone();
            let sink = Arc::downgrade(&sink);
            async move {
                runtime
                    .send_udp_to_socket(entry_id, destination, Bytes::from_static(b"first"), sink)
                    .await
            }
        });

        factory.bind_started.notified().await;
        first_send.abort();
        assert!(first_send.await.unwrap_err().is_cancelled());

        let retry = tokio::spawn({
            let runtime = runtime.clone();
            let sink = Arc::downgrade(&sink);
            async move {
                runtime
                    .send_udp_to_socket(entry_id, destination, Bytes::from_static(b"retry"), sink)
                    .await
            }
        });
        factory.bind_started.notified().await;
        factory.release_bind.notify_one();

        time::timeout(Duration::from_secs(1), retry)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(factory.bind_calls.load(AtomicOrdering::Acquire), 2);
        assert_eq!(factory.socket.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn receive_timeout_removes_slot_without_leaking_zombie_entry() {
        let factory = Arc::new(RecordingFactory::default());
        let runtime = Arc::new(UdpSocketProxyRuntime::new(
            factory.clone(),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_millis(25),
        ));
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(NoopResponseSink);
        let entry_id = UdpNatEntryId::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

        runtime
            .send_udp_to_socket(
                entry_id,
                destination,
                Bytes::from_static(b"ping"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();
        assert_eq!(runtime.entries.len(), 1);

        // Wait for the receive task to time out and self-clean its slot.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while !runtime.entries.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            runtime.entries.is_empty(),
            "timed-out UDP NAT receive task must remove its entry slot"
        );
    }

    #[cfg(not(target_family = "wasm"))]
    struct TokioLoopbackUdpSocket {
        socket: tokio::net::UdpSocket,
    }

    #[cfg(not(target_family = "wasm"))]
    #[async_trait::async_trait]
    impl VirtualUdpSocket for TokioLoopbackUdpSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.socket.local_addr()
        }

        async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
            self.socket.send_to(data, addr).await
        }

        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.socket.recv_from(buf).await
        }

        async fn wait_readable(&self) -> io::Result<bool> {
            self.socket.readable().await?;
            Ok(true)
        }

        fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.socket.try_recv_from(buf)
        }
    }

    #[cfg(not(target_family = "wasm"))]
    struct TokioLoopbackUdpFactory;

    #[cfg(not(target_family = "wasm"))]
    #[async_trait::async_trait]
    impl VirtualUdpSocketFactory for TokioLoopbackUdpFactory {
        type Socket = TokioLoopbackUdpSocket;

        async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            Ok(Arc::new(TokioLoopbackUdpSocket { socket }))
        }
    }

    #[cfg(not(target_family = "wasm"))]
    struct ChannelResponseSink {
        tx: tokio::sync::mpsc::UnboundedSender<(UdpNatEntryId, SocketAddr, Bytes)>,
    }

    #[cfg(not(target_family = "wasm"))]
    #[async_trait::async_trait]
    impl UdpProxyResponseSink for ChannelResponseSink {
        async fn handle_socket_response(
            &self,
            entry_id: UdpNatEntryId,
            src: SocketAddr,
            payload: Bytes,
        ) {
            let _ = self.tx.send((entry_id, src, payload));
        }
    }

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn first_4096_byte_udp_response_arrives_intact_without_truncation() {
        let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server_addr = server.local_addr().unwrap();

        let expected_first: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let expected_second: Vec<u8> = (0..8192).map(|i| ((i * 7) % 251) as u8).collect();
        let first_reply = expected_first.clone();
        let second_reply = expected_second.clone();

        let server_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 64];
            let (_n, client_addr) = server.recv_from(&mut req_buf).await.unwrap();
            server.send_to(&first_reply, client_addr).await.unwrap();
            server.send_to(&second_reply, client_addr).await.unwrap();
        });

        let runtime = UdpSocketProxyRuntime::new(
            Arc::new(TokioLoopbackUdpFactory),
            Arc::new(TestPolicy),
            UdpBindOptions::proxy_nat(),
            Duration::from_secs(5),
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let sink: Arc<dyn UdpProxyResponseSink> = Arc::new(ChannelResponseSink { tx });
        let entry_id = UdpNatEntryId::new();

        runtime
            .send_udp_to_socket(
                entry_id,
                server_addr,
                Bytes::from_static(b"hello"),
                Arc::downgrade(&sink),
            )
            .await
            .unwrap();

        let (got_id1, got_src1, got_payload1) = time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .expect("first 4096-byte UDP response must arrive");
        assert_eq!(got_id1, entry_id);
        assert_eq!(got_src1, server_addr);
        assert_eq!(
            got_payload1.len(),
            4096,
            "first 4096-byte UDP response must not be truncated"
        );
        assert_eq!(got_payload1.as_ref(), expected_first.as_slice());

        let (got_id2, got_src2, got_payload2) = time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .expect("second 8192-byte UDP response must arrive");
        assert_eq!(got_id2, entry_id);
        assert_eq!(got_src2, server_addr);
        assert_eq!(got_payload2.len(), 8192);
        assert_eq!(got_payload2.as_ref(), expected_second.as_slice());

        server_task.await.unwrap();
        runtime.close_all();
    }

    #[test]
    fn recv_buffer_pool_is_bounded_to_4_mib() {
        let pool = UdpRecvBufferPool::new();
        assert_eq!(pool.pooled_len(), 0);

        let rented: Vec<_> = (0..(UDP_PROXY_RECV_BUFFER_POOL_CAPACITY + 16))
            .map(|_| pool.rent())
            .collect();
        for buf in &rented {
            assert_eq!(buf.buf.len(), UDP_PROXY_RECEIVE_BUFFER_SIZE);
        }
        drop(rented);

        assert_eq!(pool.pooled_len(), UDP_PROXY_RECV_BUFFER_POOL_CAPACITY);
        assert!(
            pool.pooled_len() * UDP_PROXY_RECEIVE_BUFFER_SIZE <= 4 * 1024 * 1024,
            "retained receive buffer pool must stay <= 4 MiB"
        );
    }
}
