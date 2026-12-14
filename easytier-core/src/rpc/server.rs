use std::{
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use dashmap::DashMap;
use futures::{StreamExt, TryStreamExt};
use prost::Message;
use tokio::task::JoinSet;

use crate::{
    foundation::{
        small_map_shard_amount,
        stats::{ArcRpcMetrics, RpcMetricLabels, RpcMetricsProvider},
        task::reap_joinset_background,
    },
    proto::{
        common::{self, RpcCompressionInfo, RpcPacket, RpcRequest, RpcResponse, TunnelInfo},
        rpc_types::error::Result,
    },
    rpc::packet::BuildRpcPacketArgs,
    tunnel::{
        Tunnel, ZCPacketStream,
        mpsc::{MpscTunnel, MpscTunnelSender},
        ring::create_ring_tunnel_pair,
    },
};

use super::{
    Transport,
    dispatch::dispatch_request,
    packet::{
        PacketMerger, accepted_compression_algo, build_rpc_packet, compress_packet,
        decompress_packet,
    },
    service_registry::ServiceRegistry,
};

const MAX_CONCURRENT_PACKET_MERGERS: usize = 256;
const MAX_PACKET_MERGER_BUFFERED_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PacketMergerKey {
    from_peer_id: crate::config::PeerId,
    transaction_id: i64,
}

fn sub_buffered_bytes(total: &AtomicUsize, delta: usize) {
    if delta == 0 {
        return;
    }
    let _ = total.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        Some(cur.saturating_sub(delta))
    });
}

fn feed_bounded_packet_merger(
    packet_mergers: &DashMap<PacketMergerKey, PacketMerger>,
    total_buffered_bytes: &AtomicUsize,
    key: &PacketMergerKey,
    packet: RpcPacket,
) -> std::result::Result<Option<RpcPacket>, crate::proto::rpc_types::error::Error> {
    if (packet.total_pieces == 0 || packet.total_pieces == 1) && packet.piece_idx == 0 {
        if packet.total_pieces == 1 && packet.descriptor.is_none() {
            return Err(crate::proto::rpc_types::error::Error::MalformatRpcPacket(
                "descriptor is missing".to_owned(),
            ));
        }
        return Ok(Some(packet));
    }

    let is_existing = packet_mergers.contains_key(key);
    if !is_existing && packet_mergers.len() >= MAX_CONCURRENT_PACKET_MERGERS {
        return Err(crate::proto::rpc_types::error::Error::MalformatRpcPacket(
            "rpc packet merger concurrency limit exceeded".to_owned(),
        ));
    }

    let incoming_bytes = packet.body.len();
    if total_buffered_bytes
        .load(Ordering::Relaxed)
        .saturating_add(incoming_bytes)
        > MAX_PACKET_MERGER_BUFFERED_BYTES
    {
        return Err(crate::proto::rpc_types::error::Error::MalformatRpcPacket(
            "rpc packet merger buffered bytes limit exceeded".to_owned(),
        ));
    }

    let (ret, before_bytes, after_bytes) = {
        let mut entry = packet_mergers.entry(key.clone()).or_default();
        let before = entry.buffered_bytes();
        let ret = entry.feed(packet);
        let after = entry.buffered_bytes();
        (ret, before, after)
    };

    if after_bytes >= before_bytes {
        total_buffered_bytes.fetch_add(after_bytes - before_bytes, Ordering::Relaxed);
    } else {
        sub_buffered_bytes(total_buffered_bytes, before_bytes - after_bytes);
    }

    match ret {
        Ok(Some(merged)) => {
            if let Some((_, removed)) = packet_mergers.remove(key) {
                sub_buffered_bytes(total_buffered_bytes, removed.buffered_bytes());
            }
            Ok(Some(merged))
        }
        Ok(None) => Ok(None),
        Err(err) => {
            if !is_existing
                && let Some((_, removed)) = packet_mergers.remove(key)
            {
                sub_buffered_bytes(total_buffered_bytes, removed.buffered_bytes());
            }
            Err(err)
        }
    }
}

pub struct Server {
    registry: Arc<ServiceRegistry>,
    mpsc: Mutex<Option<MpscTunnel<Box<dyn Tunnel>>>>,
    transport: Mutex<Transport>,
    tasks: Arc<Mutex<JoinSet<()>>>,
    handler_tasks: Arc<Mutex<JoinSet<()>>>,
    stopped: Arc<AtomicBool>,
    packet_mergers: Arc<DashMap<PacketMergerKey, PacketMerger>>,
    packet_merger_buffered_bytes: Arc<AtomicUsize>,
    metrics: Option<ArcRpcMetrics>,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    pub fn new() -> Self {
        Server::new_with_registry(Arc::new(ServiceRegistry::new()))
    }

    pub fn new_with_registry(registry: Arc<ServiceRegistry>) -> Self {
        let (ring_a, ring_b) = create_ring_tunnel_pair();

        Self {
            registry,
            mpsc: Mutex::new(Some(MpscTunnel::new(ring_a, None))),
            transport: Mutex::new(MpscTunnel::new(ring_b, None)),
            tasks: Arc::new(Mutex::new(JoinSet::new())),
            handler_tasks: Arc::new(Mutex::new(JoinSet::new())),
            stopped: Arc::new(AtomicBool::new(false)),
            packet_mergers: Arc::new(DashMap::with_shard_amount(small_map_shard_amount())),
            packet_merger_buffered_bytes: Arc::new(AtomicUsize::new(0)),
            metrics: None,
        }
    }

    pub fn new_with_registry_and_stats_manager<T>(
        registry: Arc<ServiceRegistry>,
        stats_manager: T,
    ) -> Self
    where
        T: RpcMetricsProvider,
    {
        let mut server = Self::new_with_registry(registry);
        server.metrics = stats_manager.into_rpc_metrics();
        server
    }

    pub fn new_with_registry_and_metrics(
        registry: Arc<ServiceRegistry>,
        metrics: ArcRpcMetrics,
    ) -> Self {
        let mut server = Self::new_with_registry(registry);
        server.metrics = Some(metrics);
        server
    }

    pub fn registry(&self) -> &ServiceRegistry {
        &self.registry
    }

    pub fn get_transport_sink(&self) -> MpscTunnelSender {
        self.transport.lock().unwrap().get_sink()
    }

    pub fn get_transport_stream(&self) -> Pin<Box<dyn ZCPacketStream>> {
        self.transport.lock().unwrap().get_stream()
    }

    pub fn run(&self) {
        self.run_with_tunnel_info(None);
    }

    pub(crate) fn run_with_tunnel_info(&self, tunnel_info: Option<TunnelInfo>) {
        self.stopped.store(false, Ordering::Relaxed);
        let handler_tasks = self.handler_tasks.clone();
        self.tasks.lock().unwrap().spawn(reap_joinset_background(
            Arc::downgrade(&handler_tasks),
            "rpc server handlers",
        ));

        let mpsc = self.mpsc.lock().unwrap().take().unwrap();

        let packet_merges = self.packet_mergers.clone();
        let packet_merger_buffered_bytes = self.packet_merger_buffered_bytes.clone();
        let reg = self.registry.clone();
        let tunnel_info = tunnel_info.or_else(|| mpsc.tunnel_info());
        let metrics = self.metrics.clone();
        let handler_tasks_weak = Arc::downgrade(&handler_tasks);
        let stopped = self.stopped.clone();
        self.tasks.lock().unwrap().spawn(async move {
            let mut mpsc = mpsc;
            let mut rx = mpsc
                .get_stream()
                .map_ok(|packet| {
                    futures::stream::iter(
                        packet.into_batch().map(Ok::<_, crate::tunnel::TunnelError>),
                    )
                })
                .try_flatten();

            while let Some(packet) = rx.next().await {
                let packet = match packet {
                    Err(err) => {
                        tracing::error!(?err, "Failed to receive packet");
                        continue;
                    }
                    Ok(packet) => packet,
                };
                let packet = match common::RpcPacket::decode(packet.payload()) {
                    Err(err) => {
                        tracing::error!(?err, "Failed to decode packet");
                        continue;
                    }
                    Ok(packet) => packet,
                };

                if !packet.is_request {
                    tracing::warn!(?packet, "Received non-request packet");
                    continue;
                }

                let key = PacketMergerKey {
                    from_peer_id: packet.from_peer,
                    transaction_id: packet.transaction_id,
                };

                tracing::trace!(?key, ?packet, "Received request packet");

                let ret = feed_bounded_packet_merger(
                    &packet_merges,
                    &packet_merger_buffered_bytes,
                    &key,
                    packet,
                );

                match ret {
                    Ok(Some(packet)) => {
                        let Some(handler_tasks) = handler_tasks_weak.upgrade() else {
                            tracing::error!("rpc server handler task set is dropped");
                            return;
                        };
                        let mut handler_tasks = handler_tasks.lock().unwrap();
                        if stopped.load(Ordering::Relaxed) {
                            return;
                        }
                        handler_tasks.spawn(Self::handle_rpc(
                            mpsc.get_sink(),
                            packet,
                            reg.clone(),
                            tunnel_info.clone(),
                            metrics.clone(),
                        ));
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::error!("Failed to feed packet to merger, {}", err);
                    }
                }
            }
        });

        let packet_mergers = self.packet_mergers.clone();
        let packet_merger_buffered_bytes = self.packet_merger_buffered_bytes.clone();
        self.tasks.lock().unwrap().spawn(async move {
            loop {
                crate::foundation::time::sleep(crate::foundation::time::Duration::from_secs(5))
                    .await;
                packet_mergers.retain(|_, v| {
                    if v.last_updated().elapsed().as_secs() < 10 {
                        true
                    } else {
                        sub_buffered_bytes(&packet_merger_buffered_bytes, v.buffered_bytes());
                        false
                    }
                });
                packet_mergers.shrink_to_fit();
            }
        });
    }

    async fn handle_rpc_request(
        packet: RpcPacket,
        descriptor: common::RpcDescriptor,
        reg: Arc<ServiceRegistry>,
        tunnel_info: Option<TunnelInfo>,
    ) -> Result<Bytes> {
        let body = if let Some(compression_info) = packet.compression_info {
            decompress_packet(
                compression_info.algo.try_into().unwrap_or_default(),
                &packet.body,
            )
            .await?
        } else {
            packet.body
        };
        let rpc_request = RpcRequest::decode(Bytes::from(body))?;
        dispatch_request(reg.as_ref(), descriptor, rpc_request, tunnel_info).await
    }

    async fn handle_rpc(
        sender: MpscTunnelSender,
        packet: RpcPacket,
        reg: Arc<ServiceRegistry>,
        tunnel_info: Option<TunnelInfo>,
        metrics: Option<ArcRpcMetrics>,
    ) {
        let from_peer = packet.from_peer;
        let to_peer = packet.to_peer;
        let transaction_id = packet.transaction_id;
        let trace_id = packet.trace_id;
        let Some(desc) = packet.descriptor.clone() else {
            tracing::warn!("received RPC request without a descriptor");
            return;
        };
        let method_name = reg.get_method_name(&desc).unwrap_or("<Nil>".to_owned());
        let labels = RpcMetricLabels {
            network_name: desc.domain_name.clone(),
            src_peer_id: from_peer,
            dst_peer_id: to_peer,
            service_name: desc.service_name.clone(),
            method_name,
        };

        if let Some(metrics) = &metrics {
            metrics.server_rx(&labels);
        }

        let mut resp_msg = RpcResponse::default();
        let now = std::time::Instant::now();

        let compression_info = packet.compression_info;
        let resp_bytes = Self::handle_rpc_request(packet, desc.clone(), reg, tunnel_info).await;

        match &resp_bytes {
            Ok(r) => {
                resp_msg.response = r.clone().into();
                if let Some(metrics) = &metrics {
                    metrics.server_tx(&labels, now.elapsed().as_millis() as u64);
                }
            }
            Err(err) => {
                resp_msg.error = Some(err.into());
                if let Some(metrics) = &metrics {
                    metrics.server_error(
                        &labels,
                        Some(format!("{:?}", err)),
                        now.elapsed().as_millis() as u64,
                    );
                }
            }
        };
        resp_msg.runtime_us = now.elapsed().as_micros() as u64;

        let (compressed_resp, algo) = compress_packet(
            compression_info.unwrap_or_default().accepted_algo(),
            &resp_msg.encode_to_vec(),
        )
        .await
        .unwrap();

        let packets = build_rpc_packet(BuildRpcPacketArgs {
            from_peer: to_peer,
            to_peer: from_peer,
            rpc_desc: desc,
            transaction_id,
            is_req: false,
            content: &compressed_resp,
            trace_id,
            compression_info: RpcCompressionInfo {
                algo: algo.into(),
                accepted_algo: accepted_compression_algo().into(),
            },
        });
        if let Err(err) = sender.send(crate::packet::ZCPacket::batch(packets)).await {
            tracing::error!(?err, "Failed to send response packet");
        }
    }

    pub fn close(&self) {
        self.transport.lock().unwrap().close();
    }

    pub async fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.close();
        let (mut tasks, mut handler_tasks) = {
            let mut task_slot = self.tasks.lock().unwrap();
            let mut handler_task_slot = self.handler_tasks.lock().unwrap();
            (
                std::mem::replace(&mut *task_slot, JoinSet::new()),
                std::mem::replace(&mut *handler_task_slot, JoinSet::new()),
            )
        };
        tasks.abort_all();
        handler_tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        while handler_tasks.join_next().await.is_some() {}
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils {
    use super::Server;

    impl Server {
        #[doc(hidden)]
        pub fn inflight_count(&self) -> usize {
            self.packet_mergers.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fragment(tx_id: i64, piece_idx: u32, total_pieces: u32, body_len: usize) -> RpcPacket {
        RpcPacket {
            from_peer: 1,
            to_peer: 2,
            descriptor: (piece_idx == 0).then(common::RpcDescriptor::default),
            is_request: true,
            total_pieces,
            piece_idx,
            transaction_id: tx_id,
            body: vec![0xAB; body_len],
            trace_id: 0,
            compression_info: None,
        }
    }

    #[test]
    fn packet_merger_enforces_concurrency_cap() {
        let mergers = DashMap::new();
        let bytes = AtomicUsize::new(0);
        for tx_id in 0..MAX_CONCURRENT_PACKET_MERGERS as i64 {
            let key = PacketMergerKey {
                from_peer_id: 1,
                transaction_id: tx_id,
            };
            assert!(
                feed_bounded_packet_merger(&mergers, &bytes, &key, make_fragment(tx_id, 0, 2, 16))
                    .unwrap()
                    .is_none()
            );
        }
        let overflow_key = PacketMergerKey {
            from_peer_id: 1,
            transaction_id: 99999,
        };
        assert!(
            feed_bounded_packet_merger(
                &mergers,
                &bytes,
                &overflow_key,
                make_fragment(99999, 0, 2, 16)
            )
            .is_err()
        );
        assert_eq!(mergers.len(), MAX_CONCURRENT_PACKET_MERGERS);
    }

    #[test]
    fn packet_merger_enforces_total_buffered_bytes_cap() {
        let mergers = DashMap::new();
        let bytes = AtomicUsize::new(0);
        let chunk_size = 1024 * 1024; // 1 MiB
        for tx_id in 0..8 {
            let key = PacketMergerKey {
                from_peer_id: 1,
                transaction_id: tx_id,
            };
            assert!(
                feed_bounded_packet_merger(
                    &mergers,
                    &bytes,
                    &key,
                    make_fragment(tx_id, 0, 2, chunk_size)
                )
                .unwrap()
                .is_none()
            );
        }
        assert_eq!(bytes.load(Ordering::Relaxed), MAX_PACKET_MERGER_BUFFERED_BYTES);

        let key_over = PacketMergerKey {
            from_peer_id: 1,
            transaction_id: 9,
        };
        assert!(
            feed_bounded_packet_merger(&mergers, &bytes, &key_over, make_fragment(9, 0, 2, 1))
                .is_err()
        );
    }
}
