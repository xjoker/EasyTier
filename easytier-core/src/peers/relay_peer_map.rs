use std::sync::Arc;

use dashmap::DashMap;
use prost::Message;
use quanta::Instant;
use snow::params::NoiseParams;
use tokio::sync::{Mutex, OwnedMutexGuard, oneshot};

use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    foundation::time::{Duration, timeout},
    packet::{PacketType, ZCPacket},
    peers::{
        conn::{
            peer_map::PeerMap,
            peer_session::{PeerSession, PeerSessionAction, PeerSessionStore, SessionKey},
        },
        context::ArcPeerContext,
        error::Error,
        foreign_network::client::ForeignNetworkClient,
        route::NextHopPolicy,
        util::shrink_dashmap,
    },
    proto::peer_rpc::RoutePeerInfo,
    proto::peer_rpc::{PeerConnSessionActionPb, RelayNoiseMsg1Pb, RelayNoiseMsg2Pb},
    tunnel::pqc::{
        DEFAULT_HANDSHAKE_CHUNK_PAYLOAD, HandshakeChunkAssembler, MlKem768Keypair, PqcPolicy,
        chunk_handshake_packet, derive_hybrid_root_key, encapsulate as pqc_encapsulate,
    },
};

const RELAY_NOISE_VERSION: u32 = 1;
const RELAY_NOISE_PROLOGUE: &[u8] = b"easytier-relay-noise";
const HANDSHAKE_TIMEOUT_SECS: u64 = 5;
const HANDSHAKE_RETRY_BASE_MS: u64 = 200;
const HANDSHAKE_MAX_ATTEMPTS: u32 = 3;
const MAX_PENDING_PACKETS_PER_PEER: usize = 32;

#[derive(Clone)]
pub struct RelayPeerState {
    pub last_active_at: Instant,
    pub failure_count: u32,
    pub next_retry_at: Option<Instant>,
}

impl Default for RelayPeerState {
    fn default() -> Self {
        Self {
            last_active_at: Instant::now(),
            failure_count: 0,
            next_retry_at: None,
        }
    }
}

pub struct RelayPeerMap {
    route_transport: Arc<dyn RelayRouteTransport>,
    context: ArcPeerContext,
    metric_network_name: String,
    my_peer_id: PeerId,
    peer_session_store: Arc<PeerSessionStore>,
    states: DashMap<PeerId, RelayPeerState>,
    pending_handshakes: DashMap<PeerId, oneshot::Sender<ZCPacket>>,
    handshake_locks: DashMap<PeerId, Arc<Mutex<()>>>,
    pub(crate) pending_packets: DashMap<PeerId, Vec<(ZCPacket, NextHopPolicy)>>,
    chunk_assembler: parking_lot::Mutex<HandshakeChunkAssembler>,

    is_secure_mode_enabled: bool,
}

#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub trait RelayRouteTransport: Send + Sync {
    async fn get_route_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo>;

    async fn send_msg_to_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error>;
}

pub struct PeerMapRelayRouteTransport {
    peer_map: Arc<PeerMap>,
    foreign_network_client: Option<Arc<ForeignNetworkClient>>,
}

#[async_trait::async_trait]
impl RelayRouteTransport for PeerMapRelayRouteTransport {
    async fn get_route_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
        self.peer_map.get_route_peer_info(peer_id).await
    }

    async fn send_msg_to_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        let Some(next_hop) = self
            .peer_map
            .get_gateway_peer_id_for_flow(dst_peer_id, policy, msg.flow_key)
            .await
        else {
            return Err(Error::RouteError(Some(format!(
                "next hop not found in route for peer {dst_peer_id:?}"
            ))));
        };
        if self.peer_map.has_peer(next_hop) {
            self.peer_map.send_msg_directly(msg, next_hop).await
        } else if let Some(foreign_network_client) = &self.foreign_network_client {
            foreign_network_client.send_msg(msg, next_hop).await
        } else {
            Err(Error::RouteError(Some(format!(
                "next hop not found in direct peer map: {next_hop:?}"
            ))))
        }
    }
}

pub fn new_relay_peer_map(
    peer_map: Arc<PeerMap>,
    foreign_network_client: Option<Arc<ForeignNetworkClient>>,
    context: ArcPeerContext,
    my_peer_id: PeerId,
    peer_session_store: Arc<PeerSessionStore>,
) -> Arc<RelayPeerMap> {
    RelayPeerMap::new(
        Arc::new(PeerMapRelayRouteTransport {
            peer_map,
            foreign_network_client,
        }),
        context,
        my_peer_id,
        peer_session_store,
    )
}

impl RelayPeerMap {
    pub(crate) fn new(
        route_transport: Arc<dyn RelayRouteTransport>,
        context: ArcPeerContext,
        my_peer_id: PeerId,
        peer_session_store: Arc<PeerSessionStore>,
    ) -> Arc<Self> {
        let is_secure_mode_enabled = context
            .secure_mode()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false);
        let metric_network_name = context.network_name();
        Arc::new(Self {
            route_transport,
            context,
            metric_network_name,
            my_peer_id,
            peer_session_store,
            states: DashMap::with_shard_amount(small_map_shard_amount()),
            pending_handshakes: DashMap::with_shard_amount(small_map_shard_amount()),
            handshake_locks: DashMap::with_shard_amount(small_map_shard_amount()),
            pending_packets: DashMap::with_shard_amount(small_map_shard_amount()),
            chunk_assembler: parking_lot::Mutex::new(HandshakeChunkAssembler::new()),
            is_secure_mode_enabled,
        })
    }

    pub fn is_secure_mode_enabled(&self) -> bool {
        self.is_secure_mode_enabled
    }

    fn get_local_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let cfg = self
            .context
            .secure_mode()
            .ok_or_else(|| Error::RouteError(Some("secure mode config not set".to_string())))?;
        let private = cfg
            .private_key()
            .map_err(|e| Error::RouteError(Some(format!("invalid private key: {e:?}"))))?;
        let public = cfg
            .public_key()
            .map_err(|e| Error::RouteError(Some(format!("invalid public key: {e:?}"))))?;
        Ok((private.as_bytes().to_vec(), public.as_bytes().to_vec()))
    }

    async fn get_remote_static_pubkey(&self, peer_id: PeerId) -> Result<Vec<u8>, Error> {
        let info = self
            .route_transport
            .get_route_peer_info(peer_id)
            .await
            .ok_or_else(|| Error::RouteError(Some("route peer info not found".to_string())))?;
        if info.noise_static_pubkey.is_empty() {
            return Err(Error::RouteError(Some(
                "remote static pubkey not found".to_string(),
            )));
        }
        Ok(info.noise_static_pubkey)
    }

    fn get_handshake_lock(&self, peer_id: PeerId) -> Arc<Mutex<()>> {
        self.handshake_locks
            .entry(peer_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn send_handshake_packet(
        &self,
        payload: Vec<u8>,
        packet_type: PacketType,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        let mut pkt = ZCPacket::new_with_payload(&payload);
        pkt.fill_peer_manager_hdr(self.my_peer_id, dst_peer_id, packet_type as u8);
        pkt.mut_peer_manager_header()
            .unwrap()
            .set_latency_first(matches!(&policy, NextHopPolicy::LeastCost));
        let should_chunk = if pkt.payload().len() > 1100 {
            let local_strict = PqcPolicy::effective(&self.context.flags().pqc_policy).is_strict();
            if local_strict {
                true
            } else {
                self.route_transport
                    .get_route_peer_info(dst_peer_id)
                    .await
                    .and_then(|info| info.feature_flag)
                    .is_some_and(|ff| ff.support_pqc_mlkem768)
            }
        } else {
            false
        };
        let chunks = if should_chunk {
            chunk_handshake_packet(pkt, DEFAULT_HANDSHAKE_CHUNK_PAYLOAD)
        } else {
            vec![pkt]
        };
        for chunk in chunks {
            let pkt_len = chunk.buf_len() as u64;
            self.send_via_next_hop(chunk, dst_peer_id, policy.clone())
                .await?;
            self.context
                .record_control_tx(&self.metric_network_name, pkt_len);
        }
        Ok(())
    }

    async fn send_via_next_hop(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        self.route_transport
            .send_msg_to_next_hop(msg, dst_peer_id, policy)
            .await
    }

    pub async fn send_msg(
        self: &Arc<Self>,
        mut msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        // Forwarded packets belong to the original sender's end-to-end session.
        // Do not establish another session or encrypt them at this hop.
        if msg
            .peer_manager_header()
            .is_some_and(|hdr| hdr.from_peer_id.get() != self.my_peer_id)
        {
            return self.send_via_next_hop(msg, dst_peer_id, policy).await;
        }

        let now = Instant::now();

        self.states.entry(dst_peer_id).or_default().last_active_at = now;

        if self.is_secure_mode_enabled() {
            match self.ensure_session(dst_peer_id, policy.clone()).await {
                Ok(session) => {
                    // Allocate sequence numbers only when each fragment reaches
                    // the connection writer, including after pending flush.
                    msg.for_each_packet_mut(|packet| packet.peer_session = Some(session.clone()));
                }
                Err(_) => {
                    // Handshake in progress, buffer the packet instead of dropping it
                    self.buffer_pending_packet(dst_peer_id, msg, policy);
                    return Ok(());
                }
            }
        }

        self.send_via_next_hop(msg, dst_peer_id, policy).await
    }

    fn buffer_pending_packet(&self, dst_peer_id: PeerId, pkt: ZCPacket, policy: NextHopPolicy) {
        let mut entry = self.pending_packets.entry(dst_peer_id).or_default();
        for packet in pkt.into_batch() {
            if entry.len() >= MAX_PENDING_PACKETS_PER_PEER {
                break;
            }
            entry.push((packet, policy.clone()));
        }
        // silently drop when buffer is full
    }

    async fn flush_pending_packets(&self, dst_peer_id: PeerId, session: Arc<PeerSession>) {
        let packets = self.pending_packets.remove(&dst_peer_id).map(|(_, v)| v);
        let Some(packets) = packets else { return };
        if packets.is_empty() {
            return;
        }

        tracing::debug!(
            ?dst_peer_id,
            count = packets.len(),
            "flushing pending packets after relay handshake"
        );

        for (mut pkt, policy) in packets {
            pkt.peer_session = Some(session.clone());
            let _ = self.send_via_next_hop(pkt, dst_peer_id, policy).await;
        }
    }

    pub fn has_session(&self, dst_peer_id: PeerId) -> bool {
        self.peer_session_store
            .get(&SessionKey::new(
                self.context.network_identity().network_name,
                dst_peer_id,
            ))
            .is_some()
    }

    /// Ensures a relay session is ready for `dst_peer_id` without blocking or dropping
    /// packets. Returns `true` immediately when secure mode is disabled or an active
    /// `PeerSession` already exists in `PeerSessionStore` (seamlessly reusing a direct
    /// connection's session without running a new handshake). Otherwise kicks off a
    /// background handshake (respecting backoff) and returns `false` so callers can keep
    /// using an existing direct path until the relay session is ready.
    pub fn warm_session(self: &Arc<Self>, dst_peer_id: PeerId, policy: NextHopPolicy) -> bool {
        if !self.is_secure_mode_enabled() || self.has_session(dst_peer_id) {
            return true;
        }
        if let Some(next_retry_at) = self.states.get(&dst_peer_id).and_then(|v| v.next_retry_at)
            && Instant::now() < next_retry_at
        {
            return false;
        }
        let lock = self.get_handshake_lock(dst_peer_id);
        if let Ok(guard) = lock.try_lock_owned() {
            let self_clone = self.clone();
            tokio::spawn(async move {
                let _ = self_clone
                    .handshake_session(dst_peer_id, policy, Some(guard))
                    .await;
            });
        }
        false
    }

    pub async fn ensure_session(
        self: &Arc<Self>,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<Arc<PeerSession>, Error> {
        let network = self.context.network_identity();
        let key = SessionKey::new(network.network_name.clone(), dst_peer_id);
        if let Some(session) = self.peer_session_store.get(&key) {
            return Ok(session);
        }

        let lock = self.get_handshake_lock(dst_peer_id);
        if let Ok(guard) = lock.try_lock_owned() {
            let self_clone = self.clone();
            tokio::spawn(async move {
                self_clone
                    .handshake_session(dst_peer_id, policy, Some(guard))
                    .await
            });
        };
        Err(Error::RouteError(Some(
            "relay handshake in progress".to_string(),
        )))
    }

    #[tracing::instrument(skip(self, _lock_guard), level = "debug", ret)]
    pub async fn handshake_session(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
        _lock_guard: Option<OwnedMutexGuard<()>>,
    ) -> Result<(), Error> {
        let network = self.context.network_identity();
        let key = SessionKey::new(network.network_name.clone(), dst_peer_id);
        if let Some(session) = self.peer_session_store.get(&key) {
            self.flush_pending_packets(dst_peer_id, session).await;
            return Ok(());
        }

        if let Some(next_retry_at) = self.states.get(&dst_peer_id).and_then(|v| v.next_retry_at)
            && Instant::now() < next_retry_at
        {
            self.pending_packets.remove(&dst_peer_id);
            return Err(Error::RouteError(Some(
                "relay handshake backoff".to_string(),
            )));
        }

        let mut last_err = None;
        for attempt in 0..HANDSHAKE_MAX_ATTEMPTS {
            let ret = self
                .handshake_session_once(dst_peer_id, policy.clone())
                .await;
            match ret {
                Ok(session) => {
                    self.register_handshake_success(dst_peer_id);
                    self.flush_pending_packets(dst_peer_id, session).await;
                    return Ok(());
                }
                Err(e) => {
                    last_err = Some(e);
                    self.register_handshake_failure(dst_peer_id, attempt);
                    if attempt + 1 < HANDSHAKE_MAX_ATTEMPTS {
                        let backoff = HANDSHAKE_RETRY_BASE_MS.saturating_mul(1 << attempt);
                        crate::foundation::time::sleep(Duration::from_millis(backoff)).await;
                    }
                }
            }
        }

        // All attempts failed, drop buffered packets
        self.pending_packets.remove(&dst_peer_id);

        Err(last_err
            .unwrap_or_else(|| Error::RouteError(Some("relay handshake failed".to_string()))))
    }

    #[tracing::instrument(skip(self), level = "debug", ret)]
    async fn handshake_session_once(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<Arc<PeerSession>, Error> {
        let network = self.context.network_identity();
        let session_key = SessionKey::new(network.network_name.clone(), dst_peer_id);
        let attempt = self.peer_session_store.begin()?;
        let (local_private_key, _local_public_key) = self.get_local_keypair()?;
        let remote_static = self.get_remote_static_pubkey(dst_peer_id).await?;
        let params: NoiseParams = "Noise_IK_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::RouteError(Some(format!("parse noise params failed: {e:?}"))))?;

        let builder = snow::Builder::new(params);
        let mut hs = builder
            .prologue(RELAY_NOISE_PROLOGUE)
            .map_err(|e| Error::RouteError(Some(format!("set prologue failed: {e:?}"))))?
            .local_private_key(&local_private_key)
            .map_err(|e| Error::RouteError(Some(format!("set local key failed: {e:?}"))))?
            .remote_public_key(&remote_static)
            .map_err(|e| Error::RouteError(Some(format!("set remote key failed: {e:?}"))))?
            .build_initiator()
            .map_err(|e| Error::RouteError(Some(format!("build initiator failed: {e:?}"))))?;

        let a_session_generation = self.peer_session_store.generation(&session_key);
        let pqc_policy = PqcPolicy::effective(&self.context.flags().pqc_policy);
        let mlkem_kp = pqc_policy.is_enabled().then(MlKem768Keypair::generate);
        let a_conn_id = uuid::Uuid::new_v4();
        let msg1_pb = RelayNoiseMsg1Pb {
            version: RELAY_NOISE_VERSION,
            a_session_generation,
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: self.context.flags().encryption_algorithm,
            mlkem768_ek: mlkem_kp
                .as_ref()
                .map(|kp| kp.encapsulation_key_bytes().to_vec()),
        };
        let payload = msg1_pb.encode_to_vec();
        let mut out = vec![0u8; 4096];
        let out_len = hs
            .write_message(&payload, &mut out)
            .map_err(|e| Error::RouteError(Some(format!("noise write msg1 failed: {e:?}"))))?;
        let handshake_hash_after_msg1 = hs.get_handshake_hash().to_vec();
        let (tx, rx) = oneshot::channel();
        self.pending_handshakes.insert(dst_peer_id, tx);

        let send_res = self
            .send_handshake_packet(
                out[..out_len].to_vec(),
                PacketType::RelayHandshake,
                dst_peer_id,
                policy,
            )
            .await;

        if send_res.is_err() {
            self.pending_handshakes.remove(&dst_peer_id);
        }
        send_res?;
        let msg2_pkt = match timeout(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS), rx).await {
            Ok(Ok(pkt)) => pkt,
            Ok(Err(_)) => {
                self.pending_handshakes.remove(&dst_peer_id);
                return Err(Error::RouteError(Some(
                    "relay handshake canceled".to_string(),
                )));
            }
            Err(_) => {
                self.pending_handshakes.remove(&dst_peer_id);
                return Err(Error::RouteError(Some(
                    "relay handshake timeout".to_string(),
                )));
            }
        };

        let msg2_pb = self.decode_handshake_message::<RelayNoiseMsg2Pb>(
            PacketType::RelayHandshakeAck,
            &mut hs,
            msg2_pkt,
        )?;
        if msg2_pb.a_conn_id_echo != Some(a_conn_id.into()) {
            return Err(Error::RouteError(Some(
                "relay msg2 conn_id_echo mismatch".to_string(),
            )));
        }

        let action = PeerConnSessionActionPb::try_from(msg2_pb.action)
            .map_err(|_| Error::RouteError(Some("invalid session action".to_string())))?;
        let session_action = match action {
            PeerConnSessionActionPb::Join => PeerSessionAction::Join,
            PeerConnSessionActionPb::Sync => PeerSessionAction::Sync,
            PeerConnSessionActionPb::Create => PeerSessionAction::Create,
        };
        let remote_static_key = remote_static
            .as_slice()
            .try_into()
            .map_err(anyhow::Error::from)?;
        let base_root_key_bytes = msg2_pb
            .root_key_32
            .as_deref()
            .filter(|v| v.len() == 32)
            .map(|v| {
                let mut key_bytes = [0u8; 32];
                key_bytes.copy_from_slice(v);
                key_bytes
            });
        let (root_key_bytes, handshake_is_pqc) = match (&mlkem_kp, msg2_pb.mlkem768_ct.as_deref()) {
            (Some(kp), Some(ct_bytes)) => {
                let ss_pq = kp.decapsulate(ct_bytes).map_err(|e| {
                    Error::RouteError(Some(format!("relay mlkem768 decapsulate failed: {e:?}")))
                })?;
                let derived = base_root_key_bytes.map(|base_rk| {
                    derive_hybrid_root_key(
                        &base_rk,
                        &ss_pq,
                        kp.encapsulation_key_bytes(),
                        ct_bytes,
                        &handshake_hash_after_msg1,
                        &[0u8; 32],
                    )
                });
                (derived, true)
            }
            (None, Some(_)) => {
                return Err(Error::RouteError(Some(
                    "unexpected relay mlkem768_ct when PQC is off".to_string(),
                )));
            }
            (_, None) => {
                if pqc_policy.is_strict() {
                    return Err(Error::RouteError(Some(
                        "pqc_policy=strict rejected classical relay responder".to_string(),
                    )));
                }
                (base_root_key_bytes, false)
            }
        };
        let algo = self.context.flags().encryption_algorithm;
        let pending = self
            .peer_session_store
            .prepare_initiator_with_pqc(
                attempt,
                session_key,
                session_action,
                msg2_pb.b_session_generation,
                root_key_bytes,
                msg2_pb.initial_epoch,
                algo,
                msg2_pb.server_encryption_algorithm.clone(),
                remote_static_key,
                handshake_is_pqc,
            )
            .map_err(|e| Error::RouteError(Some(format!("{e:?}"))))?;

        Ok(self
            .peer_session_store
            .commit(pending, remote_static_key, || Ok(None))?)
    }

    fn register_handshake_success(&self, dst_peer_id: PeerId) {
        let mut entry = self.states.entry(dst_peer_id).or_default();
        entry.failure_count = 0;
        entry.next_retry_at = None;
    }

    fn register_handshake_failure(&self, dst_peer_id: PeerId, attempt: u32) {
        let mut entry = self.states.entry(dst_peer_id).or_default();
        entry.failure_count = entry.failure_count.saturating_add(1);
        let backoff = HANDSHAKE_RETRY_BASE_MS.saturating_mul(1 << attempt);
        entry.next_retry_at = Some(Instant::now() + Duration::from_millis(backoff));
    }

    fn decode_handshake_message<MsgT: Message + Default>(
        &self,
        expected_type: PacketType,
        hs: &mut snow::HandshakeState,
        pkt: ZCPacket,
    ) -> Result<MsgT, Error> {
        let hdr = pkt.peer_manager_header().ok_or_else(|| {
            Error::RouteError(Some("packet without peer manager header".to_string()))
        })?;
        if hdr.packet_type != expected_type as u8 {
            return Err(Error::RouteError(Some("packet type mismatch".to_string())));
        }
        let mut out = vec![0u8; 4096];
        let out_len = hs
            .read_message(pkt.payload(), &mut out)
            .map_err(|e| Error::RouteError(Some(format!("noise read msg failed: {e:?}"))))?;
        let msg = MsgT::decode(&out[..out_len])
            .map_err(|e| Error::RouteError(Some(format!("decode message failed: {e:?}"))))?;
        Ok(msg)
    }

    pub async fn handle_handshake_packet(&self, packet: ZCPacket) -> Result<(), Error> {
        let hdr = packet
            .peer_manager_header()
            .ok_or_else(|| Error::RouteError(Some("packet without header".to_string())))?;
        self.context
            .record_control_rx(&self.metric_network_name, packet.buf_len() as u64);

        let packet = if hdr.packet_type == PacketType::HandshakeChunk as u8 {
            match self.chunk_assembler.lock().push(&packet) {
                Ok(Some(reassembled)) => reassembled,
                Ok(None) => return Ok(()),
                Err(e) => {
                    return Err(Error::RouteError(Some(format!(
                        "relay handshake chunk reassembly failed: {e:?}"
                    ))));
                }
            }
        } else {
            packet
        };

        let hdr = packet
            .peer_manager_header()
            .ok_or_else(|| Error::RouteError(Some("packet without header".to_string())))?;
        let src_peer_id = hdr.from_peer_id.get();
        match hdr.packet_type {
            x if x == PacketType::RelayHandshake as u8 => {
                tracing::debug!("handle_relay_msg1 from {:?}", src_peer_id);
                self.handle_relay_msg1(packet, src_peer_id).await
            }
            x if x == PacketType::RelayHandshakeAck as u8 => {
                if let Some((_, sender)) = self.pending_handshakes.remove(&src_peer_id) {
                    let _ = sender.send(packet);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn handle_relay_msg1(&self, msg1: ZCPacket, remote_peer_id: PeerId) -> Result<(), Error> {
        let header = msg1
            .peer_manager_header()
            .ok_or_else(|| Error::RouteError(Some("packet without header".to_string())))?;
        let ack_policy = if header.is_latency_first() || header.forward_counter > 0 {
            // Older peers do not mark latency-first handshakes. A forwarded
            // request must still avoid the stale direct-peer shortcut.
            NextHopPolicy::LeastCost
        } else {
            NextHopPolicy::LeastHop
        };

        // Check for bidirectional handshake race condition.
        // If we are also waiting for a RelayHandshakeAck from this peer,
        // use deterministic rule: the peer with smaller peer_id becomes initiator.
        if self.pending_handshakes.contains_key(&remote_peer_id) {
            // We have a pending handshake as initiator.
            // If remote_peer_id < my_peer_id, remote should be initiator, we should be responder.
            // Cancel our pending handshake and proceed as responder.
            if remote_peer_id < self.my_peer_id {
                tracing::debug!(
                    ?remote_peer_id,
                    my_peer_id = ?self.my_peer_id,
                    "bidirectional handshake race: yielding initiator role to smaller peer_id"
                );
                // Remove our pending handshake
                self.pending_handshakes.remove(&remote_peer_id);
            } else {
                // We have smaller peer_id, we should remain initiator.
                // Ignore this RelayHandshake and let our initiator flow complete.
                tracing::debug!(
                    ?remote_peer_id,
                    my_peer_id = ?self.my_peer_id,
                    "bidirectional handshake race: keeping initiator role due to smaller peer_id"
                );
                return Err(Error::RouteError(Some(
                    "bidirectional handshake race: we are initiator".to_string(),
                )));
            }
        }

        let (local_private_key, _local_public_key) = self.get_local_keypair()?;
        let params: NoiseParams = "Noise_IK_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::RouteError(Some(format!("parse noise params failed: {e:?}"))))?;
        let builder = snow::Builder::new(params);
        let mut hs = builder
            .prologue(RELAY_NOISE_PROLOGUE)
            .map_err(|e| Error::RouteError(Some(format!("set prologue failed: {e:?}"))))?
            .local_private_key(&local_private_key)
            .map_err(|e| Error::RouteError(Some(format!("set local key failed: {e:?}"))))?
            .build_responder()
            .map_err(|e| Error::RouteError(Some(format!("build responder failed: {e:?}"))))?;

        let msg1_pb = self.decode_handshake_message::<RelayNoiseMsg1Pb>(
            PacketType::RelayHandshake,
            &mut hs,
            msg1,
        )?;
        let handshake_hash_after_msg1 = hs.get_handshake_hash().to_vec();
        let remote_static = hs
            .get_remote_static()
            .map(|x: &[u8]| x.to_vec())
            .unwrap_or_default();
        let remote_static_key = remote_static
            .as_slice()
            .try_into()
            .map_err(anyhow::Error::from)?;
        let attempt = self.peer_session_store.begin()?;

        // Verify initiator's static public key matches the expected key from route info
        let expected_pubkey = self.get_remote_static_pubkey(remote_peer_id).await?;
        if remote_static != expected_pubkey {
            return Err(Error::RouteError(Some(format!(
                "responder: initiator static pubkey mismatch for peer {}, expected {} bytes, got {} bytes",
                remote_peer_id,
                expected_pubkey.len(),
                remote_static.len()
            ))));
        }

        let pqc_policy = PqcPolicy::effective(&self.context.flags().pqc_policy);
        let pqc_encaps = match msg1_pb.mlkem768_ek.as_deref() {
            Some(ek_bytes) if pqc_policy.is_enabled() => {
                let (ct, ss_pq) = pqc_encapsulate(ek_bytes).map_err(|e| {
                    Error::RouteError(Some(format!("relay mlkem768 encapsulate failed: {e:?}")))
                })?;
                Some((ek_bytes, ct, ss_pq))
            }
            _ => {
                if pqc_policy.is_strict() {
                    return Err(Error::RouteError(Some(
                        "pqc_policy=strict rejected classical relay initiator".to_string(),
                    )));
                }
                None
            }
        };
        let handshake_is_pqc = pqc_encaps.is_some();

        let server_network_name = self.context.network_name();
        let algo = self.context.flags().encryption_algorithm;
        let key = SessionKey::new(server_network_name.clone(), remote_peer_id);
        let mut pending = self
            .peer_session_store
            .prepare_responder_with_pqc(
                attempt,
                key,
                msg1_pb.a_session_generation,
                algo.clone(),
                msg1_pb.client_encryption_algorithm.clone(),
                Some(remote_static_key),
                false,
                handshake_is_pqc,
            )
            .map_err(|e| Error::RouteError(Some(format!("{e:?}"))))?;

        let wire_root_key = pending.root_key();
        let mlkem768_ct = if let Some((ek_bytes, ct, ss_pq)) = pqc_encaps {
            if let Some(base_rk) = wire_root_key {
                let hybrid_rk = derive_hybrid_root_key(
                    &base_rk,
                    &ss_pq,
                    ek_bytes,
                    &ct,
                    &handshake_hash_after_msg1,
                    &[0u8; 32],
                );
                pending.apply_hybrid_root_key(hybrid_rk);
            }
            Some(ct)
        } else {
            None
        };

        let msg2_pb = RelayNoiseMsg2Pb {
            action: match pending.action {
                PeerSessionAction::Join => PeerConnSessionActionPb::Join as i32,
                PeerSessionAction::Sync => PeerConnSessionActionPb::Sync as i32,
                PeerSessionAction::Create => PeerConnSessionActionPb::Create as i32,
            },
            b_session_generation: pending.generation(),
            root_key_32: pending.root_key().map(|k| k.to_vec()),
            initial_epoch: pending.initial_epoch,
            b_conn_id: Some(uuid::Uuid::new_v4().into()),
            a_conn_id_echo: msg1_pb.a_conn_id,
            server_encryption_algorithm: algo,
            mlkem768_ct,
        };
        let payload = msg2_pb.encode_to_vec();
        let mut out = vec![0u8; 4096];
        let out_len = hs
            .write_message(&payload, &mut out)
            .map_err(|e| Error::RouteError(Some(format!("noise write msg2 failed: {e:?}"))))?;

        self.peer_session_store.reserve(&mut pending)?;
        self.send_handshake_packet(
            out[..out_len].to_vec(),
            PacketType::RelayHandshakeAck,
            remote_peer_id,
            ack_policy,
        )
        .await?;

        let session = self
            .peer_session_store
            .commit(pending, remote_static_key, || Ok(None))?;

        // Flush any packets buffered while waiting for the handshake to complete
        self.register_handshake_success(remote_peer_id);
        self.flush_pending_packets(remote_peer_id, session).await;

        Ok(())
    }

    pub async fn decrypt_if_needed(self: &Arc<Self>, packet: &mut ZCPacket) -> Result<bool, Error> {
        if !self.is_secure_mode_enabled() {
            return Ok(false);
        }
        let hdr = packet
            .peer_manager_header()
            .ok_or_else(|| Error::RouteError(Some("packet without header".to_string())))?;
        let from_peer_id = hdr.from_peer_id.get();
        let handshake_policy = if hdr.is_latency_first() || hdr.forward_counter > 0 {
            NextHopPolicy::LeastCost
        } else {
            NextHopPolicy::LeastHop
        };
        let network = self.context.network_identity();
        let key = SessionKey::new(network.network_name.clone(), from_peer_id);
        let Some(session) = self.peer_session_store.get(&key) else {
            tracing::debug!(
                "relay session not found for peer {}, try handshake",
                from_peer_id
            );
            self.ensure_session(from_peer_id, handshake_policy).await?;
            return Ok(false);
        };
        let now = Instant::now();
        let mut entry = self.states.entry(from_peer_id).or_default();
        entry.last_active_at = now;
        session.decrypt_payload(from_peer_id, self.my_peer_id, packet)?;
        Ok(true)
    }

    pub fn evict_idle_sessions(&self, idle: Duration) {
        let now = Instant::now();
        let mut to_remove = Vec::new();
        for entry in self.states.iter() {
            if now.duration_since(entry.last_active_at) > idle {
                to_remove.push(*entry.key());
            }
        }
        for peer_id in to_remove {
            self.states.remove(&peer_id);
            self.pending_handshakes.remove(&peer_id);
            self.handshake_locks.remove(&peer_id);
            self.pending_packets.remove(&peer_id);
        }
        shrink_dashmap(&self.states, None);
        shrink_dashmap(&self.pending_handshakes, None);
        shrink_dashmap(&self.handshake_locks, None);
        shrink_dashmap(&self.pending_packets, None);
    }

    pub fn has_state(&self, peer_id: PeerId) -> bool {
        self.states.contains_key(&peer_id)
    }

    /// Remove relay-specific state for a specific peer.
    /// This does NOT remove the session from PeerSessionStore, because the
    /// session lifecycle is independent of any particular connection type
    /// (relay or direct). The session may still be used by direct connections
    /// or for fast reconnection (Join instead of Create).
    pub fn remove_peer(&self, peer_id: PeerId) {
        self.states.remove(&peer_id);
        self.pending_handshakes.remove(&peer_id);
        self.handshake_locks.remove(&peer_id);
        self.pending_packets.remove(&peer_id);
        shrink_dashmap(&self.states, None);
        shrink_dashmap(&self.pending_handshakes, None);
        shrink_dashmap(&self.handshake_locks, None);
        shrink_dashmap(&self.pending_packets, None);

        tracing::debug!(?peer_id, "RelayPeerMap removed peer relay state");
    }

    /// Force-evict a peer: remove all relay state AND invalidate/remove its
    /// session from PeerSessionStore so evicted or untrusted peers cannot
    /// continue using a ghost relay session.
    pub fn purge_peer(&self, peer_id: PeerId) {
        let network = self.context.network_identity();
        let key = SessionKey::new(network.network_name, peer_id);
        if let Some(session) = self.peer_session_store.get(&key) {
            session.invalidate();
        }
        self.peer_session_store.remove(&key);
        self.remove_peer(peer_id);

        tracing::info!(?peer_id, "RelayPeerMap purged peer relay state and session");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex as StdMutex, Weak};

    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use x25519_dalek::{PublicKey, StaticSecret};

    use super::*;
    use crate::{
        peers::conn::peer_conn::PeerSessionTunnelFilter,
        peers::context::{ArcPeerContext, NetworkIdentity, PeerContext},
        proto::common::{Flags, SecureModeConfig},
        tunnel::filter::TunnelFilter,
    };

    struct RelayTestContext {
        network_identity: NetworkIdentity,
        secure_mode: SecureModeConfig,
        flags: Flags,
    }

    impl PeerContext for RelayTestContext {
        fn network_identity(&self) -> NetworkIdentity {
            self.network_identity.clone()
        }

        fn secure_mode(&self) -> Option<SecureModeConfig> {
            Some(self.secure_mode.clone())
        }

        fn flags(&self) -> Flags {
            self.flags.clone()
        }
    }

    struct TestRelayTransport {
        remote: StdMutex<Option<Weak<RelayPeerMap>>>,
        remote_pubkey: Vec<u8>,
        ack_policies: StdMutex<Vec<NextHopPolicy>>,
        packets: StdMutex<Vec<ZCPacket>>,
        batch_lengths: StdMutex<Vec<usize>>,
        packet_gate: StdMutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    }

    impl TestRelayTransport {
        fn new(remote_pubkey: Vec<u8>) -> Self {
            Self {
                remote: StdMutex::new(None),
                remote_pubkey,
                ack_policies: StdMutex::new(Vec::new()),
                packets: StdMutex::new(Vec::new()),
                batch_lengths: StdMutex::new(Vec::new()),
                packet_gate: StdMutex::new(None),
            }
        }

        fn set_remote(&self, remote: &Arc<RelayPeerMap>) {
            *self.remote.lock().unwrap() = Some(Arc::downgrade(remote));
        }

        fn pause_next_packet(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (entered_tx, entered_rx) = oneshot::channel();
            let (resume_tx, resume_rx) = oneshot::channel();
            *self.packet_gate.lock().unwrap() = Some((entered_tx, resume_rx));
            (entered_rx, resume_tx)
        }
    }

    #[async_trait::async_trait]
    impl RelayRouteTransport for TestRelayTransport {
        async fn get_route_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
            Some(RoutePeerInfo {
                peer_id,
                noise_static_pubkey: self.remote_pubkey.clone(),
                ..Default::default()
            })
        }

        async fn send_msg_to_next_hop(
            &self,
            msg: ZCPacket,
            _dst_peer_id: PeerId,
            policy: NextHopPolicy,
        ) -> Result<(), Error> {
            let packet_type = msg.peer_manager_header().unwrap().packet_type;
            if packet_type != PacketType::RelayHandshake as u8
                && packet_type != PacketType::RelayHandshakeAck as u8
                && packet_type != PacketType::HandshakeChunk as u8
            {
                let gate = self.packet_gate.lock().unwrap().take();
                if let Some((entered, resume)) = gate {
                    entered.send(()).unwrap();
                    resume.await.unwrap();
                }
                self.batch_lengths.lock().unwrap().push(msg.batch_len());
                let filter = PeerSessionTunnelFilter::new_with_peer(0, false);
                for packet in msg.into_batch() {
                    if let Some(packet) = filter.before_send(packet) {
                        self.packets.lock().unwrap().push(packet);
                    }
                }
                return Ok(());
            }
            let is_ack_chunk0 = packet_type == PacketType::HandshakeChunk as u8
                && msg.payload().len() > crate::tunnel::pqc::HANDSHAKE_CHUNK_HEADER_LEN
                && msg.payload()[2] == 0
                && msg.payload()[crate::tunnel::pqc::HANDSHAKE_CHUNK_HEADER_LEN]
                    == PacketType::RelayHandshakeAck as u8;
            if packet_type == PacketType::RelayHandshakeAck as u8 || is_ack_chunk0 {
                self.ack_policies.lock().unwrap().push(policy.clone());
                if matches!(policy, NextHopPolicy::LeastHop) {
                    return Ok(());
                }
            }

            let remote = self
                .remote
                .lock()
                .unwrap()
                .as_ref()
                .and_then(Weak::upgrade)
                .ok_or_else(|| Error::RouteError(Some("test relay is unavailable".to_owned())))?;
            remote.handle_handshake_packet(msg).await
        }
    }

    fn relay_test_context(seed: u8) -> (ArcPeerContext, Vec<u8>) {
        let private = StaticSecret::from([seed; 32]);
        let public = PublicKey::from(&private);
        let context = RelayTestContext {
            network_identity: NetworkIdentity {
                network_name: "test".to_owned(),
                network_secret: Some("secret".to_owned()),
                network_secret_digest: None,
            },
            secure_mode: SecureModeConfig {
                enabled: true,
                local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
                local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
            },
            flags: Flags {
                encryption_algorithm: "aes-gcm".to_owned(),
                ..Default::default()
            },
        };
        (Arc::new(context), public.as_bytes().to_vec())
    }

    fn relay_test_pair() -> (
        Arc<RelayPeerMap>,
        Arc<RelayPeerMap>,
        Arc<TestRelayTransport>,
        Arc<TestRelayTransport>,
    ) {
        let (context_a, pubkey_a) = relay_test_context(1);
        let (context_b, pubkey_b) = relay_test_context(2);
        let transport_a = Arc::new(TestRelayTransport::new(pubkey_b));
        let transport_b = Arc::new(TestRelayTransport::new(pubkey_a));
        let relay_a = RelayPeerMap::new(
            transport_a.clone(),
            context_a,
            1,
            Arc::new(PeerSessionStore::new()),
        );
        let relay_b = RelayPeerMap::new(
            transport_b.clone(),
            context_b,
            2,
            Arc::new(PeerSessionStore::new()),
        );
        transport_a.set_remote(&relay_b);
        transport_b.set_remote(&relay_a);
        (relay_a, relay_b, transport_a, transport_b)
    }

    #[derive(Default)]
    struct ForwardedPacketTransport {
        packets: StdMutex<Vec<(ZCPacket, PeerId, NextHopPolicy)>>,
    }

    #[async_trait::async_trait]
    impl RelayRouteTransport for ForwardedPacketTransport {
        async fn get_route_peer_info(&self, _peer_id: PeerId) -> Option<RoutePeerInfo> {
            None
        }

        async fn send_msg_to_next_hop(
            &self,
            msg: ZCPacket,
            dst_peer_id: PeerId,
            policy: NextHopPolicy,
        ) -> Result<(), Error> {
            self.packets
                .lock()
                .unwrap()
                .push((msg, dst_peer_id, policy));
            Ok(())
        }
    }

    #[tokio::test]
    async fn failed_relay_ack_discards_the_candidate_and_allows_retry() {
        let (client, server, _, transport) = relay_test_pair();
        *transport.remote.lock().unwrap() = None;
        assert!(
            client
                .handshake_session_once(2, NextHopPolicy::LeastCost)
                .await
                .is_err()
        );
        assert_eq!(transport.ack_policies.lock().unwrap().len(), 1);
        let key = SessionKey::new("test".into(), 1);
        assert!(server.peer_session_store.get(&key).is_none());
        transport.set_remote(&client);
        let session = client
            .handshake_session_once(2, NextHopPolicy::LeastCost)
            .await
            .unwrap();
        assert!(session.root_key() == server.peer_session_store.get(&key).unwrap().root_key());
    }

    #[tokio::test]
    async fn inbound_capacity_does_not_block_outgoing_xx_or_relay_ik() {
        use crate::peers::{conn::peer_conn::PeerConn, tests::admin_context};
        let (client, _server, _, _) = relay_test_pair();
        let store = client.peer_session_store.clone();
        let mut inbound = Vec::new();
        while let Ok(attempt) = store.begin_inbound() {
            inbound.push(attempt);
        }
        assert!(!inbound.is_empty());
        let (left, right) = crate::tunnel::ring::create_ring_tunnel_pair();
        let mut outgoing = PeerConn::new(1, admin_context(1), left, store.clone());
        let mut incoming = PeerConn::new(
            3,
            admin_context(3),
            right,
            Arc::new(PeerSessionStore::new()),
        );
        let (sent, received) = tokio::join!(
            outgoing.do_handshake_as_client(),
            incoming.do_handshake_as_server_ext(|_, _| Ok(()))
        );
        sent.unwrap();
        received.unwrap();
        outgoing.commit_session(&admin_context(1)).unwrap();
        incoming.commit_session(&admin_context(3)).unwrap();
        client
            .handshake_session_once(2, NextHopPolicy::LeastCost)
            .await
            .unwrap();
        assert!(store.begin_inbound().is_err());
        drop(inbound);
        assert!(store.begin_inbound().is_ok());
    }

    #[tokio::test]
    async fn secure_relay_forwards_remote_packets_without_changing_payload() {
        let (context, _) = relay_test_context(2);
        let transport = Arc::new(ForwardedPacketTransport::default());
        let relay = RelayPeerMap::new(
            transport.clone(),
            context,
            2,
            Arc::new(PeerSessionStore::new()),
        );

        for packet_type in [
            PacketType::RelayHandshake,
            PacketType::RelayHandshakeAck,
            PacketType::Data,
        ] {
            let mut packet = ZCPacket::new_with_payload(b"end-to-end payload");
            packet.fill_peer_manager_hdr(1, 3, packet_type as u8);
            if matches!(packet_type, PacketType::Data) {
                packet
                    .mut_peer_manager_header()
                    .unwrap()
                    .set_encrypted(true);
            }
            let expected = packet.clone();
            relay
                .send_msg(packet, 3, NextHopPolicy::LeastCost)
                .await
                .unwrap();

            let mut packets = transport.packets.lock().unwrap();
            assert_eq!(
                packets.len(),
                1,
                "forwarded packet was held for a local handshake"
            );
            let (forwarded, destination, policy) = packets.pop().unwrap();
            assert_eq!(forwarded.into_bytes(), expected.into_bytes());
            assert_eq!(destination, 3);
            assert!(matches!(policy, NextHopPolicy::LeastCost));
        }
    }

    #[tokio::test]
    async fn latency_first_handshake_returns_ack_over_least_cost_route() {
        let (relay_a, relay_b, _, transport_b) = relay_test_pair();

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            relay_a.handshake_session(2, NextHopPolicy::LeastCost, None),
        )
        .await
        .expect("relay handshake ack used the blackholed least-hop route")
        .unwrap();

        assert!(relay_a.has_session_without_touch(2));
        assert!(relay_b.has_session_without_touch(1));
        assert!(
            transport_b
                .ack_policies
                .lock()
                .unwrap()
                .iter()
                .all(|policy| matches!(policy, NextHopPolicy::LeastCost))
        );
    }

    #[tokio::test]
    async fn secure_relay_batches_established_sessions_but_bounds_pending_fragments() {
        let (relay_a, relay_b, transport_a, _transport_b) = relay_test_pair();

        for pending in [true, false] {
            let payloads: Vec<_> = (0..207u32)
                .map(|sequence| {
                    let mut payload = vec![u8::from(pending); 1024];
                    payload[..4].copy_from_slice(&sequence.to_le_bytes());
                    payload
                })
                .collect();
            let batch = ZCPacket::batch(
                payloads
                    .iter()
                    .map(|payload| {
                        let mut packet = ZCPacket::new_with_payload(payload);
                        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                        packet
                    })
                    .collect(),
            );
            if pending {
                // Preserve the existing per-packet pending limit while the
                // handshake is unavailable, including its overflow behavior.
                let guard = relay_a.get_handshake_lock(2).lock_owned().await;
                relay_a
                    .send_msg(batch, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
                assert!(!relay_a.has_session_without_touch(2));
                {
                    let queued = relay_a.pending_packets.get(&2).unwrap();
                    assert_eq!(queued.len(), MAX_PENDING_PACKETS_PER_PEER);
                    assert!(queued.iter().all(|(packet, _)| packet.batch_len() == 1));
                }
                assert!(transport_a.packets.lock().unwrap().is_empty());
                drop(guard);
                tokio::time::timeout(
                    Duration::from_secs(5),
                    relay_a.handshake_session(2, NextHopPolicy::LeastCost, None),
                )
                .await
                .expect("pending relay batch handshake timed out")
                .unwrap();
            } else {
                assert!(relay_a.has_session_without_touch(2));
                relay_a
                    .send_msg(batch, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
            }
            assert!(!relay_a.pending_packets.contains_key(&2));
            let packets = {
                let mut packets = transport_a.packets.lock().unwrap();
                std::mem::take(&mut *packets)
            };
            let expected_len = if pending {
                MAX_PENDING_PACKETS_PER_PEER
            } else {
                payloads.len()
            };
            assert_eq!(packets.len(), expected_len);
            let batch_lengths = std::mem::take(&mut *transport_a.batch_lengths.lock().unwrap());
            assert_eq!(
                batch_lengths,
                if pending {
                    vec![1; MAX_PENDING_PACKETS_PER_PEER]
                } else {
                    vec![payloads.len()]
                }
            );
            let mut received = 0;
            for (sequence, mut packet) in packets.into_iter().enumerate() {
                assert_eq!(packet.batch_len(), 1);
                assert!(packet.peer_session.is_none());
                let header = packet.peer_manager_header().unwrap();
                assert_eq!(header.from_peer_id.get(), 1);
                assert_eq!(header.to_peer_id.get(), 2);
                assert_eq!(header.packet_type, PacketType::RpcReq as u8);
                assert!(header.is_encrypted());
                assert!(relay_b.decrypt_if_needed(&mut packet).await.unwrap());
                assert!(!packet.peer_manager_header().unwrap().is_encrypted());
                assert_eq!(packet.payload(), payloads[sequence]);
                received += 1;
            }
            assert_eq!(received, expected_len);
        }
    }

    #[tokio::test]
    async fn concurrent_relay_batch_does_not_preallocate_the_replay_window() {
        for direct in [false, true] {
            let (relay_a, relay_b, transport_a, _transport_b) = relay_test_pair();
            relay_a
                .handshake_session(2, NextHopPolicy::LeastCost, None)
                .await
                .unwrap();
            let batch = ZCPacket::batch(
                (0u32..300)
                    .map(|sequence| {
                        let mut packet = ZCPacket::new_with_payload(&sequence.to_le_bytes());
                        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                        packet
                    })
                    .collect(),
            );
            // Pause before queue admission: the whole batch must still have
            // no sequence numbers when another sender reaches the writer.
            let (entered, resume) = transport_a.pause_next_packet();
            let sender = relay_a.clone();
            let sending =
                tokio::spawn(
                    async move { sender.send_msg(batch, 2, NextHopPolicy::LeastCost).await },
                );
            tokio::time::timeout(Duration::from_secs(1), entered)
                .await
                .unwrap()
                .unwrap();

            let mut overtaking = ZCPacket::new_with_payload(b"overtaking");
            overtaking.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
            if direct {
                // PeerConn's send filter uses this same store entry and only
                // allocates its nonce immediately before an individual send.
                let session = relay_a
                    .peer_session_store
                    .get(&SessionKey::new("test".to_owned(), 2))
                    .unwrap();
                session.encrypt_payload(1, 2, &mut overtaking).unwrap();
                transport_a
                    .send_msg_to_next_hop(overtaking, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
            } else {
                relay_a
                    .send_msg(overtaking, 2, NextHopPolicy::LeastCost)
                    .await
                    .unwrap();
            }
            let mut overtaking = transport_a.packets.lock().unwrap().pop().unwrap();
            assert!(relay_b.decrypt_if_needed(&mut overtaking).await.unwrap());
            assert_eq!(overtaking.payload(), b"overtaking");

            resume.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(1), sending)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let packets = std::mem::take(&mut *transport_a.packets.lock().unwrap());
            let mut received = 0;
            for (sequence, mut packet) in packets
                .into_iter()
                .flat_map(ZCPacket::into_batch)
                .enumerate()
            {
                assert!(relay_b.decrypt_if_needed(&mut packet).await.unwrap());
                assert_eq!(packet.payload(), (sequence as u32).to_le_bytes());
                received += 1;
            }
            assert_eq!(received, 300);
        }
    }

    fn relay_test_context_with_policy(seed: u8, pqc_policy: &str) -> (ArcPeerContext, Vec<u8>) {
        let private = StaticSecret::from([seed; 32]);
        let public = PublicKey::from(&private);
        let context = RelayTestContext {
            network_identity: NetworkIdentity {
                network_name: "test".to_owned(),
                network_secret: Some("secret".to_owned()),
                network_secret_digest: None,
            },
            secure_mode: SecureModeConfig {
                enabled: true,
                local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
                local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
            },
            flags: Flags {
                encryption_algorithm: "aes-gcm".to_owned(),
                pqc_policy: pqc_policy.to_owned(),
                ..Default::default()
            },
        };
        (Arc::new(context), public.as_bytes().to_vec())
    }

    fn relay_test_pair_with_policies(
        policy_a: &str,
        policy_b: &str,
    ) -> (
        Arc<RelayPeerMap>,
        Arc<RelayPeerMap>,
        Arc<PeerSessionStore>,
        Arc<PeerSessionStore>,
    ) {
        let (context_a, pubkey_a) = relay_test_context_with_policy(1, policy_a);
        let (context_b, pubkey_b) = relay_test_context_with_policy(2, policy_b);
        let store_a = Arc::new(PeerSessionStore::new());
        let store_b = Arc::new(PeerSessionStore::new());
        let transport_a = Arc::new(TestRelayTransport::new(pubkey_b));
        let transport_b = Arc::new(TestRelayTransport::new(pubkey_a));
        let relay_a = RelayPeerMap::new(transport_a.clone(), context_a, 1, store_a.clone());
        let relay_b = RelayPeerMap::new(transport_b.clone(), context_b, 2, store_b.clone());
        transport_a.set_remote(&relay_b);
        transport_b.set_remote(&relay_a);
        (relay_a, relay_b, store_a, store_b)
    }

    #[tokio::test]
    async fn relay_pqc_hybrid_fallback_and_strict() {
        // 1. Fork <-> Fork hybrid PQC Noise_IK handshake over chunked HandshakeChunk transport.
        let (relay_a, relay_b, store_a, store_b) =
            relay_test_pair_with_policies("hybrid_prefer", "hybrid_prefer");
        relay_a
            .handshake_session(2, NextHopPolicy::LeastCost, None)
            .await
            .expect("hybrid_prefer <-> hybrid_prefer relay handshake must succeed");
        let sess_a = store_a.get(&SessionKey::new("test".to_owned(), 2)).unwrap();
        let sess_b = store_b.get(&SessionKey::new("test".to_owned(), 1)).unwrap();
        assert!(sess_a.is_pqc());
        assert!(sess_b.is_pqc());
        assert_eq!(sess_a.root_key(), sess_b.root_key());

        let mut pkt = ZCPacket::new_with_payload(b"hello-pqc-relay");
        pkt.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        sess_a.encrypt_payload(1, 2, &mut pkt).unwrap();
        assert!(relay_b.decrypt_if_needed(&mut pkt).await.unwrap());
        assert_eq!(pkt.payload(), b"hello-pqc-relay");

        // 2. Fork (hybrid_prefer) <-> Classical (off) fallback interop.
        for (pa, pb) in [("hybrid_prefer", "off"), ("off", "hybrid_prefer")] {
            let (ra, _rb, sa, sb) = relay_test_pair_with_policies(pa, pb);
            ra.handshake_session(2, NextHopPolicy::LeastCost, None)
                .await
                .expect("hybrid_prefer <-> off relay handshake must fall back cleanly");
            let sess_a = sa.get(&SessionKey::new("test".to_owned(), 2)).unwrap();
            let sess_b = sb.get(&SessionKey::new("test".to_owned(), 1)).unwrap();
            assert!(!sess_a.is_pqc());
            assert!(!sess_b.is_pqc());
            assert_eq!(sess_a.root_key(), sess_b.root_key());
        }

        // 3. strict rejects classical in both directions.
        for (pa, pb) in [("strict", "off"), ("off", "strict")] {
            let (ra, _rb, _sa, _sb) = relay_test_pair_with_policies(pa, pb);
            let res = ra
                .handshake_session_once(2, NextHopPolicy::LeastCost)
                .await;
            assert!(
                res.is_err(),
                "strict relay policy ({pa} <-> {pb}) must reject classical"
            );
        }
    }

    #[tokio::test]
    async fn mid_flow_direct_to_relay_detour_preserves_active_session_without_drops_or_reset() {
        let (context_a, pubkey_a) = relay_test_context(11);
        let (context_b, pubkey_b) = relay_test_context(12);
        let store_a = Arc::new(PeerSessionStore::new());
        let store_b = Arc::new(PeerSessionStore::new());
        let transport_a = Arc::new(TestRelayTransport::new(pubkey_b.clone()));
        let transport_b = Arc::new(TestRelayTransport::new(pubkey_a.clone()));
        let relay_a = RelayPeerMap::new(transport_a.clone(), context_a, 1, store_a.clone());
        let relay_b = RelayPeerMap::new(transport_b.clone(), context_b, 2, store_b.clone());
        transport_a.set_remote(&relay_b);
        transport_b.set_remote(&relay_a);

        // Simulate an already-active direct PeerConn session in PeerSessionStore on both sides.
        let key_a = SessionKey::new("test".to_owned(), 2);
        let key_b = SessionKey::new("test".to_owned(), 1);
        let root_key = [0x42u8; 32];
        let pub_b_arr: [u8; 32] = pubkey_b.as_slice().try_into().unwrap();
        let pub_a_arr: [u8; 32] = pubkey_a.as_slice().try_into().unwrap();
        let pending_a = store_a
            .prepare_initiator_with_pqc(
                store_a.begin().unwrap(),
                key_a.clone(),
                PeerSessionAction::Create,
                7,
                Some(root_key),
                0,
                "aes-gcm".to_owned(),
                "aes-gcm".to_owned(),
                pub_b_arr,
                false,
            )
            .unwrap();
        let direct_sess_a = store_a.commit(pending_a, pub_b_arr, || Ok(None)).unwrap();
        let pending_b = store_b
            .prepare_initiator_with_pqc(
                store_b.begin().unwrap(),
                key_b.clone(),
                PeerSessionAction::Create,
                7,
                Some(root_key),
                0,
                "aes-gcm".to_owned(),
                "aes-gcm".to_owned(),
                pub_a_arr,
                false,
            )
            .unwrap();
        let direct_sess_b = store_b.commit(pending_b, pub_a_arr, || Ok(None)).unwrap();

        // Exchange a packet on the direct path first to advance sequence counters.
        let mut direct_pkt = ZCPacket::new_with_payload(b"direct-in-flight");
        direct_pkt.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        direct_sess_a
            .encrypt_payload(1, 2, &mut direct_pkt)
            .unwrap();
        direct_sess_b
            .decrypt_payload(1, 2, &mut direct_pkt)
            .unwrap();
        assert_eq!(direct_pkt.payload(), b"direct-in-flight");

        // Mid-flow detour: warm_session must reuse the active PeerSession immediately (no handshake).
        assert!(relay_a.warm_session(2, NextHopPolicy::LeastCost));
        assert!(transport_b.ack_policies.lock().unwrap().is_empty());

        // Send 64 packets (> MAX_PENDING_PACKETS_PER_PEER = 32) over relay; zero drops, zero pending.
        for seq in 0u32..64 {
            let mut pkt = ZCPacket::new_with_payload(&seq.to_le_bytes());
            pkt.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            relay_a
                .send_msg(pkt, 2, NextHopPolicy::LeastCost)
                .await
                .unwrap();
        }
        assert!(!relay_a.pending_packets.contains_key(&2));
        let sent = std::mem::take(&mut *transport_a.packets.lock().unwrap());
        assert_eq!(sent.len(), 64, "all 64 mid-flow relayed packets must be sent without drops");
        for (seq, mut pkt) in sent.into_iter().enumerate() {
            assert!(relay_b.decrypt_if_needed(&mut pkt).await.unwrap());
            assert_eq!(pkt.payload(), (seq as u32).to_le_bytes());
        }

        // Verify the exact PeerSession Arc and generation were preserved without reset.
        let after_sess_a = store_a.get(&key_a).unwrap();
        let after_sess_b = store_b.get(&key_b).unwrap();
        assert!(Arc::ptr_eq(&direct_sess_a, &after_sess_a));
        assert!(Arc::ptr_eq(&direct_sess_b, &after_sess_b));
        assert_eq!(after_sess_a.session_generation(), 7);
        assert_eq!(after_sess_b.session_generation(), 7);
        assert!(transport_b.ack_policies.lock().unwrap().is_empty());

        // Also verify warm_session on a peer WITHOUT an existing session returns false initially
        // and asynchronously warms the session so subsequent calls return true.
        let (cold_a, cold_b, _ta, _tb) = relay_test_pair();
        assert!(!cold_a.warm_session(2, NextHopPolicy::LeastCost));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !cold_a.has_session_without_touch(2) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("background warm_session handshake must complete");
        assert!(cold_a.warm_session(2, NextHopPolicy::LeastCost));
        assert!(cold_b.has_session_without_touch(1));
    }

    #[tokio::test]
    async fn purge_peer_invalidates_and_removes_relay_session() {
        let (relay_a, relay_b, transport_a, _transport_b) = relay_test_pair();
        assert!(!relay_a.warm_session(2, NextHopPolicy::LeastCost));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !relay_a.has_session_without_touch(2) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("relay handshake must complete");

        let mut pkt = ZCPacket::new_with_payload(b"before-evict");
        pkt.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        relay_a
            .send_msg(pkt, 2, NextHopPolicy::LeastCost)
            .await
            .unwrap();
        let mut sent = transport_a.packets.lock().unwrap().pop().unwrap();
        assert!(relay_b.decrypt_if_needed(&mut sent).await.unwrap());
        assert_eq!(sent.payload(), b"before-evict");

        let key = SessionKey::new(relay_b.context.network_identity().network_name, 1);
        let old_session = relay_b.peer_session_store.get(&key).unwrap();
        assert!(old_session.is_valid());
        assert!(relay_b.has_state(1));

        // Force-evict peer 1 on relay_b.
        relay_b.purge_peer(1);

        assert!(!relay_b.has_state(1));
        assert!(!relay_b.has_session_without_touch(1));
        assert!(!old_session.is_valid());
        assert!(relay_b.peer_session_store.get(&key).is_none());
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils {
    use super::*;

    impl RelayPeerMap {
        #[doc(hidden)]
        pub(crate) fn has_session_without_touch(&self, dst_peer_id: PeerId) -> bool {
            self.peer_session_store.contains_valid(&SessionKey::new(
                self.context.network_identity().network_name,
                dst_peer_id,
            ))
        }
    }
}
