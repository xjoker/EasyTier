use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use futures::{StreamExt, TryFutureExt};
use std::{
    any::Any,
    fmt::Debug,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering},
    },
};

use tokio::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use guarden::guard;
use hmac::Mac;
use prost::Message;

use tokio::{sync::broadcast, task::JoinSet};

use tracing::Instrument;
use zerocopy::AsBytes;

use snow::{HandshakeState, params::NoiseParams};

use crate::foundation::time::{Duration, timeout};

use super::{
    fec::{PeerConnFec, PeerConnFecIo},
    peer_conn_liveness::{FEATURE as LIVENESS_ECHO_FEATURE, PeerConnLiveness},
    peer_conn_ping::PeerConnPinger,
    peer_session::{PeerSession, PeerSessionAction},
};
use crate::peers::{
    PacketRecvChan, PeerConnectionOrigin, PeerPacketIngress,
    context::{ArcPeerContext, NetworkIdentity, NetworkSecretDigest, TrustedKeySource},
    send_peer_packet_to_chan,
    traffic_metrics::data_packet_payload_len,
};
use crate::{
    config::PeerId,
    foundation::stats::CounterHandle,
    packet::{PacketType, ZCPacket},
    peers::conn::peer_session::{PeerSessionStore, PendingSession, SessionKey},
    peers::error::Error,
    proto::{
        common::{SecureModeConfig, TunnelInfo},
        core_peer::peer::{PeerConnInfo, PeerConnStats},
        peer_rpc::{
            HandshakeRequest, PeerConnNoiseMsg1Pb, PeerConnNoiseMsg2Pb, PeerConnNoiseMsg3Pb,
            PeerConnSessionActionPb, PeerIdentityType, SecureAuthLevel,
        },
    },
    tunnel::{
        Tunnel, TunnelError, ZCPacketStream,
        filter::{StatsRecorderTunnelFilter, TunnelFilter, TunnelFilterChain, TunnelWithFilter},
        mpsc::{MpscTunnel, MpscTunnelSender, is_heartbeat},
        pqc::{
            DEFAULT_HANDSHAKE_CHUNK_PAYLOAD, HandshakeChunkAssembler, MlKem768Keypair,
            PQC_FEATURE_MLKEM768_V1, PqcPolicy, chunk_handshake_packet, derive_hybrid_root_key,
            encapsulate as pqc_encapsulate,
        },
        secure_datagram::MULTIPATH_SEQ_FEATURE,
        stats::{Throughput, WindowLatency},
    },
};

pub type PeerConnId = uuid::Uuid;

const MAGIC: u32 = 0xd1e1a5e1;
const VERSION: u32 = 1;
const ROOT_FEATURE: &str = "encrypted-root-v1";
const ROOT_PATTERN: &str = "Noise_N_25519_ChaChaPoly_SHA256";

struct RootContext<'a> {
    msg1_hash: &'a [u8],
    network: &'a str,
    client_id: PeerId,
    server_id: PeerId,
    client_key: &'a [u8],
}

impl RootContext<'_> {
    fn prologue(&self, response: &PeerConnNoiseMsg2Pb) -> anyhow::Result<Vec<u8>> {
        let mut bytes = b"easytier-peerconn-root-v1/server-to-client".to_vec();
        bytes.extend_from_slice(self.msg1_hash);
        bytes.extend_from_slice(&(self.network.len() as u32).to_be_bytes());
        bytes.extend_from_slice(self.network.as_bytes());
        bytes.extend_from_slice(&self.client_id.to_be_bytes());
        bytes.extend_from_slice(&self.server_id.to_be_bytes());
        for id in [response.a_conn_id_echo, response.b_conn_id] {
            let id = id.ok_or_else(|| anyhow::anyhow!("missing connection id"))?;
            bytes.extend_from_slice(uuid::Uuid::from(id).as_bytes());
        }
        bytes.extend_from_slice(self.client_key);
        bytes.extend_from_slice(&response.action.to_be_bytes());
        bytes.extend_from_slice(&response.b_session_generation.to_be_bytes());
        bytes.extend_from_slice(&response.initial_epoch.to_be_bytes());
        Ok(bytes)
    }

    fn encrypt(&self, response: &PeerConnNoiseMsg2Pb, root: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
        let prologue = self.prologue(response)?;
        let mut sender = snow::Builder::new(ROOT_PATTERN.parse()?)
            .prologue(&prologue)?
            .remote_public_key(self.client_key)?
            .build_initiator()?;
        let mut ciphertext = vec![0; 80];
        anyhow::ensure!(
            sender.write_message(root, &mut ciphertext)? == 80,
            "invalid sealed root length"
        );
        Ok(ciphertext)
    }

    fn read_root(
        &self,
        response: &PeerConnNoiseMsg2Pb,
        private: &[u8],
    ) -> anyhow::Result<Option<[u8; 32]>> {
        let encrypted = response
            .features
            .iter()
            .any(|feature| feature == ROOT_FEATURE);
        let join =
            PeerConnSessionActionPb::try_from(response.action)? == PeerConnSessionActionPb::Join;
        match (
            join,
            encrypted,
            response.root_key_32.as_deref(),
            response.encrypted_root_key.as_deref(),
        ) {
            (true, _, None, None) => Ok(None),
            (false, false, Some(root), None) => Ok(Some(root.try_into()?)),
            (false, true, None, Some(ciphertext)) if ciphertext.len() == 80 => {
                let prologue = self.prologue(response)?;
                let mut receiver = snow::Builder::new(ROOT_PATTERN.parse()?)
                    .prologue(&prologue)?
                    .local_private_key(private)?
                    .build_responder()?;
                let mut root = [0; 32];
                anyhow::ensure!(
                    receiver.read_message(ciphertext, &mut root)? == 32,
                    "invalid root length"
                );
                Ok(Some(root))
            }
            _ => Err(anyhow::anyhow!("unexpected session root fields")),
        }
    }
}

fn declared_key(request: &PeerConnNoiseMsg1Pb) -> anyhow::Result<Option<[u8; 32]>> {
    let encrypted = request
        .features
        .iter()
        .any(|feature| feature == ROOT_FEATURE);
    match (encrypted, request.client_static_pubkey.as_deref()) {
        (false, None) => Ok(None),
        (true, Some(key)) if request.a_conn_id.is_some() => Ok(Some(key.try_into()?)),
        _ => Err(anyhow::anyhow!("invalid client key declaration")),
    }
}

/// The proof of client secret.
struct SecretProof {
    challenge: Vec<u8>,
    proof: Vec<u8>,
}

/// The result of noise handshake.
struct NoiseHandshakeResult {
    peer_id: PeerId,
    pending: Option<PendingSession>,
    local_static_pubkey: Vec<u8>,
    remote_static_pubkey: Vec<u8>,
    secure_auth_level: SecureAuthLevel,
    peer_identity_type: PeerIdentityType,
    remote_network_name: String,

    secret_digest: NetworkSecretDigest,

    remote_secret_proof: Option<SecretProof>,
    remote_features: Vec<String>,
}

#[derive(Clone)]
pub(crate) struct PeerSessionTunnelFilter {
    enabled: bool,
    my_peer_id: Arc<AtomicCell<PeerId>>,
    peer_id: Arc<AtomicCell<Option<PeerId>>>,
    session: Arc<ArcSwapOption<PeerSession>>,
    subflow_id: Arc<AtomicU16>,
}

impl PeerSessionTunnelFilter {
    pub(crate) fn new_with_peer(my_peer_id: PeerId, enabled: bool) -> Self {
        Self {
            enabled,
            my_peer_id: Arc::new(AtomicCell::new(my_peer_id)),
            peer_id: Arc::new(AtomicCell::new(None)),
            session: Arc::new(ArcSwapOption::empty()),
            subflow_id: Arc::new(AtomicU16::new(0)),
        }
    }

    fn set_my_peer_id(&self, my_peer_id: PeerId) {
        self.my_peer_id.store(my_peer_id);
    }

    fn set_peer_id(&self, peer_id: PeerId) {
        self.peer_id.store(Some(peer_id));
    }

    fn set_session(&self, session: Arc<PeerSession>) {
        let subflow_id = session.allocate_subflow_id();
        self.subflow_id.store(subflow_id, Ordering::Relaxed);
        self.session.store(Some(session));
    }

    fn should_skip_encrypt(&self, hdr: &crate::packet::PeerManagerHeader) -> bool {
        hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg2 as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg3 as u8
            || hdr.packet_type == PacketType::RelayHandshake as u8
            || hdr.packet_type == PacketType::RelayHandshakeAck as u8
            || hdr.packet_type == PacketType::HandshakeChunk as u8
            || hdr.packet_type == PacketType::Ping as u8
            || hdr.packet_type == PacketType::Pong as u8
    }
}

impl TunnelFilter for PeerSessionTunnelFilter {
    type FilterOutput = ();

    fn before_send(&self, mut data: crate::tunnel::SinkItem) -> Option<crate::tunnel::SinkItem> {
        let relay_session = data.peer_session.take();
        if !self.enabled && relay_session.is_none() {
            return Some(data);
        }

        let Some(hdr) = data.peer_manager_header() else {
            if relay_session.is_some() {
                return None;
            }
            return Some(data);
        };

        if self.should_skip_encrypt(hdr) || hdr.is_encrypted() {
            return Some(data);
        }

        let from_peer_id = hdr.from_peer_id.get();
        let to_peer_id = hdr.to_peer_id.get();
        let session_guard = self.session.load();
        let (session, subflow_id) = if let Some(session) = relay_session.as_deref() {
            // RelayPeerMap traffic always uses subflow_id = 0.
            (session, 0u16)
        } else {
            if from_peer_id != self.my_peer_id.load() || Some(to_peer_id) != self.peer_id.load() {
                return Some(data);
            }
            let Some(session) = session_guard.as_deref() else {
                return Some(data);
            };
            (session, self.subflow_id.load(Ordering::Relaxed))
        };
        if let Err(e) =
            session.encrypt_payload_for_subflow(from_peer_id, to_peer_id, subflow_id, &mut data)
        {
            tracing::warn!(
                ?from_peer_id,
                ?to_peer_id,
                ?e,
                "PeerSessionTunnelFilter: encrypt failed, dropping packet"
            );
            return None;
        }

        Some(data)
    }

    fn after_received(&self, data: crate::tunnel::StreamItem) -> Option<crate::tunnel::StreamItem> {
        if !self.enabled {
            return Some(data);
        }

        let mut data = match data {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };

        let Some(hdr) = data.peer_manager_header() else {
            return Some(Ok(data));
        };

        if self.should_skip_encrypt(hdr) {
            return Some(Ok(data));
        }

        let from_peer_id = hdr.from_peer_id.get();
        let Some(peer_id) = self.peer_id.load() else {
            return Some(Ok(data));
        };

        let my_peer_id = self.my_peer_id.load();
        let to_peer_id = hdr.to_peer_id.get();

        if from_peer_id == 0 {
            if to_peer_id == my_peer_id && !hdr.is_encrypted() {
                tracing::warn!(
                    link_peer_id = ?peer_id,
                    ?to_peer_id,
                    packet_type = hdr.packet_type,
                    "PeerSessionTunnelFilter: dropping unencrypted zero-source packet in secure_mode"
                );
                return None;
            }
            return Some(Ok(data));
        }

        if from_peer_id != peer_id {
            if to_peer_id == my_peer_id && !hdr.is_encrypted() {
                tracing::warn!(
                    ?from_peer_id,
                    link_peer_id = ?peer_id,
                    ?to_peer_id,
                    packet_type = hdr.packet_type,
                    "PeerSessionTunnelFilter: dropping unencrypted spoofed packet in secure_mode"
                );
                return None;
            }
            return Some(Ok(data));
        }

        let session_guard = self.session.load();
        let Some(session) = session_guard.as_ref() else {
            if to_peer_id == my_peer_id && !hdr.is_encrypted() {
                tracing::warn!(
                    ?from_peer_id,
                    ?to_peer_id,
                    packet_type = hdr.packet_type,
                    "PeerSessionTunnelFilter: dropping unencrypted packet without session in secure_mode"
                );
                return None;
            }
            return Some(Ok(data));
        };

        if to_peer_id != my_peer_id {
            return Some(Ok(data));
        }

        if !hdr.is_encrypted() {
            tracing::warn!(
                ?from_peer_id,
                ?to_peer_id,
                packet_type = hdr.packet_type,
                "PeerSessionTunnelFilter: dropping unencrypted direct packet in secure_mode"
            );
            return None;
        }

        if let Err(e) = session.decrypt_payload(from_peer_id, my_peer_id, &mut data) {
            if !session.is_valid() {
                // Session auto-invalidated after too many consecutive failures.
                // Close the connection to trigger reconnection with a fresh handshake.
                tracing::error!(?e, "session invalidated, closing connection");
                return Some(Err(TunnelError::InternalError(
                    "session invalidated due to consecutive decrypt failures".to_string(),
                )));
            }
            // Transient failure, drop this packet but keep the connection alive.
            return None;
        }

        Some(Ok(data))
    }

    fn filter_output(&self) {}
}

pub struct PeerConnCloseNotify {
    conn_id: PeerConnId,
    sender: Arc<std::sync::Mutex<Option<broadcast::Sender<()>>>>,
}

impl PeerConnCloseNotify {
    fn new(conn_id: PeerConnId) -> Self {
        let (sender, _) = broadcast::channel(1);
        Self {
            conn_id,
            sender: Arc::new(std::sync::Mutex::new(Some(sender))),
        }
    }

    fn notify_close(&self) {
        self.sender.lock().unwrap().take();
    }

    pub async fn get_waiter(&self) -> Option<broadcast::Receiver<()>> {
        if let Some(sender) = self.sender.lock().unwrap().as_mut() {
            let receiver = sender.subscribe();
            return Some(receiver);
        }
        None
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub fn is_closed(&self) -> bool {
        self.sender.lock().unwrap().is_none()
    }
}

#[derive(Clone)]
pub(crate) struct PeerConnAbortHandle {
    tasks: Arc<parking_lot::Mutex<JoinSet<Result<(), TunnelError>>>>,
    close_event_notifier: Arc<PeerConnCloseNotify>,
    session_filter: PeerSessionTunnelFilter,
    peer_session_store: Arc<PeerSessionStore>,
    network_name: String,
    peer_id: PeerId,
}

impl PeerConnAbortHandle {
    pub(crate) fn force_abort(&self) {
        self.tasks.lock().abort_all();
        self.close_event_notifier.notify_close();
        if let Some(session) = self.session_filter.session.load_full() {
            session.invalidate();
        }
        let key = SessionKey::new(self.network_name.clone(), self.peer_id);
        if let Some(session) = self.peer_session_store.get(&key) {
            session.invalidate();
        }
        self.peer_session_store.remove(&key);
    }
}

/// If ordinary (non-heartbeat) sends continuously hit `TunnelError::BufferFull`
/// for longer than this per-connection jittered duration (`12..=20s`, derived
/// from `conn_id`) with zero successful ordinary sends, treat the writer as
/// wedged and close the connection so it recycles without thundering-herd
/// synchronized reconnects across many peers.
const BUFFER_FULL_WEDGE_TIMEOUT_MIN_SECS: u64 = 12;
const BUFFER_FULL_WEDGE_TIMEOUT_MAX_SECS: u64 = 20;

fn buffer_full_wedge_timeout_for_conn(conn_id: PeerConnId) -> Duration {
    let bytes = conn_id.as_bytes();
    let lo = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let hi = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let mix = lo ^ hi.rotate_left(17);
    let span_ms = (BUFFER_FULL_WEDGE_TIMEOUT_MAX_SECS - BUFFER_FULL_WEDGE_TIMEOUT_MIN_SECS) * 1000;
    let jitter_ms = mix % (span_ms + 1);
    Duration::from_secs(BUFFER_FULL_WEDGE_TIMEOUT_MIN_SECS) + Duration::from_millis(jitter_ms)
}

pub struct PeerConn {
    conn_id: PeerConnId,
    origin: PeerConnectionOrigin,

    my_peer_id: PeerId,
    peer_id_hint: Option<PeerId>,
    context: ArcPeerContext,

    secure_mode_cfg: Option<SecureModeConfig>,
    session_filter: PeerSessionTunnelFilter,
    noise_handshake_result: Option<NoiseHandshakeResult>,
    foreign_context: Option<ArcPeerContext>,

    #[allow(dead_code)]
    tunnel: Arc<Mutex<Box<dyn Any + Send + 'static>>>,
    sink: MpscTunnelSender,
    send_queue_full: Option<CounterHandle>,
    tx_yield_counter: AtomicU32,
    buffer_full_active: AtomicBool,
    buffer_full_since: parking_lot::Mutex<Option<crate::foundation::time::Instant>>,
    buffer_full_wedge_timeout: Duration,
    recv: Mutex<Option<Pin<Box<dyn ZCPacketStream>>>>,
    tunnel_info: Option<TunnelInfo>,

    tasks: Arc<parking_lot::Mutex<JoinSet<Result<(), TunnelError>>>>,

    info: Option<HandshakeRequest>,
    is_client: Option<bool>,

    close_event_notifier: Arc<PeerConnCloseNotify>,

    ctrl_resp_sender: broadcast::Sender<ZCPacket>,
    /// Link monitor probe answers (`Grant`/`Refuse`/`Report`) for this conn's pinger.
    probe_resp_sender: broadcast::Sender<ZCPacket>,
    transport_stats: Option<crate::tunnel::TransportStatsProbe>,

    latency_stats: Arc<WindowLatency>,
    pub(super) fast_ping: Arc<AtomicBool>,
    throughput: Arc<Throughput>,
    loss_rate_stats: Arc<AtomicU32>,
    liveness: PeerConnLiveness,
    fec: Option<Arc<PeerConnFec>>,

    peer_session_store: Arc<PeerSessionStore>,
    my_encrypt_algo: String,
    require_pqc_over_proxy: bool,
    require_encryption_over_proxy: bool,
}

impl Debug for PeerConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConn")
            .field("conn_id", &self.conn_id)
            .field("my_peer_id", &self.my_peer_id)
            .field("info", &self.info)
            .finish()
    }
}

impl PeerConn {
    #[cfg(test)]
    pub(crate) fn new(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        peer_session_store: Arc<PeerSessionStore>,
    ) -> Self {
        Self::new_with_peer_id_hint_and_origin(
            my_peer_id,
            context,
            tunnel,
            None,
            peer_session_store,
            PeerConnectionOrigin::Manual,
        )
    }

    pub(crate) fn new_with_peer_id_hint_and_origin(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        peer_id_hint: Option<PeerId>,
        peer_session_store: Arc<PeerSessionStore>,
        origin: PeerConnectionOrigin,
    ) -> Self {
        let flags = context.flags();
        let tunnel_info = tunnel.info();
        let transport_stats = tunnel.transport_stats_probe();
        let (ctrl_sender, _ctrl_receiver) = broadcast::channel(8);
        let (probe_resp_sender, _probe_resp_receiver) = broadcast::channel(8);

        let secure_mode_cfg = context.secure_mode();
        let session_filter = PeerSessionTunnelFilter::new_with_peer(
            my_peer_id,
            secure_mode_cfg
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false),
        );

        let peer_conn_tunnel_filter = StatsRecorderTunnelFilter::new();
        let throughput = peer_conn_tunnel_filter.filter_output();
        let liveness = PeerConnLiveness::new();
        let filter_chain = TunnelFilterChain::new(session_filter.clone(), peer_conn_tunnel_filter)
            .chain(liveness.clone());
        let fec = tunnel_info
            .as_ref()
            .is_some_and(|info| info.tunnel_type == "udp")
            .then(|| Arc::new(PeerConnFec::new(&flags, context.udp_fec_metrics())));
        let (recv, sink, tunnel_owner): (_, _, Box<dyn Any + Send>) = if let Some(fec) = &fec {
            let mut io = PeerConnFecIo::new(tunnel, filter_chain, fec.clone());
            (io.get_stream(), io.get_sink(), Box::new(io))
        } else {
            let peer_conn_tunnel = TunnelWithFilter::new(tunnel, filter_chain);
            let mut mpsc_tunnel =
                MpscTunnel::new_peer_conn(peer_conn_tunnel, Duration::from_secs(7));
            (
                mpsc_tunnel.get_stream(),
                mpsc_tunnel.get_sink(),
                Box::new(guard!([mut mpsc_tunnel] mpsc_tunnel.close())),
            )
        };

        let conn_id = PeerConnId::new_v4();
        let my_encrypt_algo = flags.encryption_algorithm;
        let security_cfg = context.security_config();
        let require_pqc_over_proxy = security_cfg.effective_require_pqc_over_proxy();
        let require_encryption_over_proxy = security_cfg.require_encryption_over_proxy;

        PeerConn {
            conn_id,
            origin,

            my_peer_id,
            peer_id_hint,
            context,

            secure_mode_cfg,
            session_filter,
            noise_handshake_result: None,
            foreign_context: None,

            tunnel: Arc::new(Mutex::new(tunnel_owner)),
            sink,
            send_queue_full: None,
            tx_yield_counter: AtomicU32::new(0),
            buffer_full_active: AtomicBool::new(false),
            buffer_full_since: parking_lot::Mutex::new(None),
            buffer_full_wedge_timeout: buffer_full_wedge_timeout_for_conn(conn_id),
            recv: Mutex::new(Some(recv)),
            tunnel_info,

            tasks: Arc::new(parking_lot::Mutex::new(JoinSet::new())),

            info: None,
            is_client: None,

            close_event_notifier: Arc::new(PeerConnCloseNotify::new(conn_id)),

            ctrl_resp_sender: ctrl_sender,
            probe_resp_sender,
            transport_stats,

            latency_stats: Arc::new(WindowLatency::new(15)),
            fast_ping: Arc::new(AtomicBool::new(false)),
            throughput,
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            liveness,
            fec,

            peer_session_store,
            my_encrypt_algo,
            require_pqc_over_proxy,
            require_encryption_over_proxy,
        }
    }

    pub fn is_untrusted_proxy_link(&self) -> bool {
        self.tunnel_info.as_ref().is_some_and(|info| {
            crate::config::security::is_untrusted_proxy_tunnel(
                &info.tunnel_type,
                info.remote_addr.as_ref().map(|u| u.url.as_str()),
            ) || info.resolved_remote_addr.as_ref().is_some_and(|u| {
                crate::config::security::is_untrusted_proxy_tunnel(
                    &info.tunnel_type,
                    Some(u.url.as_str()),
                )
            })
        })
    }

    fn tunnel_type_label(&self) -> &str {
        self.tunnel_info
            .as_ref()
            .map(|info| info.tunnel_type.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown")
    }

    fn pqc_policy(&self) -> PqcPolicy {
        PqcPolicy::effective_for_link(
            &self.context.flags().pqc_policy,
            self.is_untrusted_proxy_link(),
            self.require_pqc_over_proxy,
        )
    }

    /// Refuses plaintext data-plane handshakes over untrusted proxy links when
    /// `require_encryption_over_proxy` is enabled.
    ///
    /// When `[secure_mode]` is active, `PeerSessionTunnelFilter` encrypts the
    /// entire data plane with per-session AEAD keys even if global
    /// `enable_encryption` is `false`.
    fn enforce_proxy_encryption_policy(&self) -> Result<(), Error> {
        if !self.is_untrusted_proxy_link() || !self.require_encryption_over_proxy {
            return Ok(());
        }
        if !self.is_secure_mode_enabled() && !self.context.flags().enable_encryption {
            tracing::warn!(
                tunnel_type = self.tunnel_type_label(),
                my_peer_id = self.my_peer_id,
                "refusing unencrypted handshake over untrusted proxy link; inner encryption or [secure_mode] is required"
            );
            return Err(Error::WaitRespError(
                "refusing unencrypted handshake over untrusted proxy link; inner encryption or [secure_mode] is required"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// The legacy `HandShake` exchange negotiates no session keys at all, so a
    /// strict policy has to refuse it rather than only police the Noise path.
    fn reject_legacy_handshake_if_strict(&self) -> Result<(), Error> {
        if self.pqc_policy().is_strict() {
            if self.is_untrusted_proxy_link() && self.require_pqc_over_proxy {
                tracing::warn!(
                    tunnel_type = self.tunnel_type_label(),
                    my_peer_id = self.my_peer_id,
                    "refusing classical-only handshake over untrusted proxy link; enable [secure_mode] for ML-KEM-768 PQC or explicitly set [security] require_pqc_over_proxy = false"
                );
                return Err(Error::WaitRespError(
                    "refusing classical-only handshake over untrusted proxy link; enable [secure_mode] for ML-KEM-768 PQC or explicitly set [security] require_pqc_over_proxy = false"
                        .to_owned(),
                ));
            }
            return Err(Error::WaitRespError(
                "pqc_policy=strict rejected legacy handshake (requires [secure_mode] on both ends)"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub fn is_pqc_session(&self) -> bool {
        self.session_filter
            .session
            .load()
            .as_ref()
            .is_some_and(|s| s.is_pqc())
            || self
                .noise_handshake_result
                .as_ref()
                .and_then(|r| r.pending.as_ref())
                .is_some_and(|p| p.is_pqc())
    }

    pub fn is_multipath_seq_session(&self) -> bool {
        self.session_filter
            .session
            .load()
            .as_ref()
            .is_some_and(|s| s.is_multipath_seq_enabled())
            || self
                .noise_handshake_result
                .as_ref()
                .and_then(|r| r.pending.as_ref())
                .is_some_and(|p| p.is_multipath_seq_enabled())
    }

    fn local_features(&self) -> Vec<String> {
        let mut features = vec![LIVENESS_ECHO_FEATURE.to_owned()];
        if self.is_secure_mode_enabled() {
            features.push(MULTIPATH_SEQ_FEATURE.to_owned());
            if self.pqc_policy().is_enabled() {
                features.push(PQC_FEATURE_MLKEM768_V1.to_owned());
            }
        }
        if let Some(fec) = &self.fec {
            features.extend_from_slice(fec.local_features());
        }
        features
    }

    fn get_peer_session_store(&self) -> &Arc<PeerSessionStore> {
        &self.peer_session_store
    }

    pub fn is_secure_mode_enabled(&self) -> bool {
        self.secure_mode_cfg
            .as_ref()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false)
    }

    // pri, pub
    fn get_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let cfg = self
            .secure_mode_cfg
            .as_ref()
            .ok_or_else(|| Error::WaitRespError("secure mode config not set".to_owned()))?;
        Ok((
            cfg.private_key()?.as_bytes().to_vec(),
            cfg.public_key()?.as_bytes().to_vec(),
        ))
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub(crate) fn is_attached(&self) -> bool {
        self.origin == PeerConnectionOrigin::Attached
    }

    pub fn is_hole_punched(&self) -> bool {
        matches!(
            self.origin,
            PeerConnectionOrigin::TcpHolePunch | PeerConnectionOrigin::UdpHolePunch
        )
    }

    fn max_ping_interval(&self) -> Duration {
        match self.origin {
            // TCP hole-punched connections need frequent traffic to stay alive.
            PeerConnectionOrigin::TcpHolePunch => Duration::from_secs(1),
            PeerConnectionOrigin::Manual
            | PeerConnectionOrigin::Direct
            | PeerConnectionOrigin::Listener
            | PeerConnectionOrigin::UdpHolePunch
            | PeerConnectionOrigin::Attached => Duration::from_secs(32),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.close_event_notifier.is_closed() || self.session_retired()
    }

    fn session_retired(&self) -> bool {
        self.session_filter
            .session
            .load()
            .as_ref()
            .is_some_and(|session| !session.is_valid())
    }

    async fn wait_handshake(&self, need_retry: &mut bool) -> Result<HandshakeRequest, Error> {
        *need_retry = false;

        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();
        let rsp = match recv.next().await {
            Some(Ok(rsp)) => rsp,
            Some(Err(e)) => {
                return Err(Error::WaitRespError(format!(
                    "conn recv error during wait handshake response, err: {:?}",
                    e
                )));
            }
            None => {
                return Err(Error::WaitRespError(
                    "conn closed during wait handshake response".to_owned(),
                ));
            }
        };

        *need_retry = true;
        let rsp_len = rsp.buf_len() as u64;

        let Some(peer_mgr_hdr) = rsp.peer_manager_header() else {
            return Err(Error::WaitRespError(format!(
                "unexpected packet: {:?}, cannot decode peer manager hdr",
                rsp
            )));
        };

        if peer_mgr_hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type: {:?}, packet: {:?}",
                peer_mgr_hdr.packet_type, rsp
            )));
        }

        let rsp = HandshakeRequest::decode(rsp.payload()).map_err(|e| {
            Error::WaitRespError(format!("decode handshake response error: {:?}", e))
        })?;

        if rsp.network_secret_digest.len() != std::mem::size_of::<NetworkSecretDigest>() {
            return Err(Error::WaitRespError(
                "invalid network secret digest".to_owned(),
            ));
        }

        self.record_control_rx(&rsp.network_name, rsp_len);

        Ok(rsp)
    }

    async fn wait_handshake_loop(&self) -> Result<HandshakeRequest, Error> {
        timeout(Duration::from_secs(5), async move {
            loop {
                let mut need_retry = true;
                match self.wait_handshake(&mut need_retry).await {
                    Ok(rsp) => return Ok(rsp),
                    Err(e) => {
                        tracing::warn!("wait handshake error: {:?}", e);
                        if !need_retry {
                            return Err(e);
                        }
                    }
                }
            }
        })
        .map_err(|e| Error::WaitRespError(format!("wait handshake timeout: {:?}", e)))
        .await?
    }

    async fn send_handshake(
        &self,
        send_secret_digest: bool,
        metric_network_name: &str,
        network_name_override: Option<String>,
    ) -> Result<(), Error> {
        let network = self.context.network_identity();
        let mut req = HandshakeRequest {
            magic: MAGIC,
            my_peer_id: self.my_peer_id,
            version: VERSION,
            features: self.local_features(),
            network_name: network_name_override.unwrap_or_else(|| network.network_name.clone()),
            ..Default::default()
        };

        // only send network secret digest if the network is the same
        if send_secret_digest {
            req.network_secret_digest
                .extend_from_slice(&network.secret_digest().unwrap_or_default());
        } else {
            // fill zero
            req.network_secret_digest
                .extend_from_slice(&[0u8; std::mem::size_of::<NetworkSecretDigest>()]);
        }

        let hs_req = req.encode_to_vec();
        let mut zc_packet = ZCPacket::new_with_payload(hs_req.as_bytes());
        zc_packet.fill_peer_manager_hdr(
            self.my_peer_id,
            PeerId::default(),
            PacketType::HandShake as u8,
        );
        let pkt_len = zc_packet.buf_len() as u64;

        self.sink.send(zc_packet).await.map_err(|e| {
            tracing::warn!("send handshake request error: {:?}", e);
            Error::WaitRespError("send handshake request error".to_owned())
        })?;
        self.record_control_tx(metric_network_name, pkt_len);

        // yield to send the response packet
        tokio::task::yield_now().await;

        Ok(())
    }

    fn decode_handshake_packet(pkt: &ZCPacket) -> Result<HandshakeRequest, Error> {
        let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "unexpected packet: cannot decode peer manager hdr".to_owned(),
            ));
        };

        if peer_mgr_hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type: {:?}",
                peer_mgr_hdr.packet_type
            )));
        }

        let rsp = HandshakeRequest::decode(pkt.payload()).map_err(|e| {
            Error::WaitRespError(format!("decode handshake response error: {:?}", e))
        })?;

        if rsp.network_secret_digest.len() != std::mem::size_of::<NetworkSecretDigest>() {
            return Err(Error::WaitRespError(
                "invalid network secret digest".to_owned(),
            ));
        }

        Ok(rsp)
    }

    async fn recv_next_peer_manager_packet(
        &self,
        expected_pkt_type: Option<PacketType>,
    ) -> Result<ZCPacket, Error> {
        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();
        let mut chunk_assembler = HandshakeChunkAssembler::new();

        loop {
            let Some(ret) = recv.next().await else {
                return Err(Error::WaitRespError(
                    "conn closed during wait handshake response".to_owned(),
                ));
            };
            let pkt = match ret {
                Ok(v) => v,
                Err(e) => {
                    return Err(Error::WaitRespError(format!(
                        "conn recv error during wait handshake response, err: {:?}",
                        e
                    )));
                }
            };

            let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
                continue;
            };

            let pkt = if peer_mgr_hdr.packet_type == PacketType::HandshakeChunk as u8 {
                match chunk_assembler.push(&pkt) {
                    Ok(Some(reassembled)) => reassembled,
                    Ok(None) => continue,
                    Err(e) => {
                        return Err(Error::WaitRespError(format!(
                            "handshake chunk reassembly failed: {e:?}"
                        )));
                    }
                }
            } else {
                pkt
            };

            let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
                continue;
            };

            if expected_pkt_type.is_none()
                || peer_mgr_hdr.packet_type == *expected_pkt_type.as_ref().unwrap() as u8
            {
                return Ok(pkt);
            }
        }
    }

    fn decode_b64_32(input: &str) -> Result<Vec<u8>, Error> {
        let decoded = BASE64_STANDARD
            .decode(input)
            .map_err(|e| Error::WaitRespError(format!("base64 decode failed: {e:?}")))?;
        if decoded.len() != 32 {
            return Err(Error::WaitRespError(format!(
                "invalid key length: {}",
                decoded.len()
            )));
        }
        Ok(decoded)
    }

    fn get_pinned_remote_static_pubkey_b64(&self) -> Option<String> {
        self.context
            .pinned_remote_static_pubkey(self.tunnel_info.as_ref())
    }

    fn is_datagram_tunnel(&self) -> bool {
        self.tunnel_info.as_ref().is_some_and(|info| {
            let base = info
                .tunnel_type
                .rsplit('-')
                .next()
                .unwrap_or(&info.tunnel_type);
            matches!(base, "udp" | "wg" | "quic" | "faketcp")
        })
    }

    fn chunk_noise_msg(&self, pkt: ZCPacket) -> Vec<ZCPacket> {
        if self.is_datagram_tunnel() {
            chunk_handshake_packet(pkt, DEFAULT_HANDSHAKE_CHUNK_PAYLOAD)
        } else {
            vec![pkt]
        }
    }

    fn encode_noise_msg<Msg: prost::Message>(
        &self,
        pb: Msg,
        packet_type: PacketType,
        remote_peer_id: PeerId,
        hs: &mut snow::HandshakeState,
    ) -> Result<ZCPacket, Error> {
        tracing::debug!(?packet_type, ?remote_peer_id, "send noise message");
        let payload = pb.encode_to_vec();
        let mut msg = vec![0u8; 4096];
        let msg_len = hs
            .write_message(&payload, &mut msg)
            .map_err(|e| Error::WaitRespError(format!("noise write failed: {e:?}")))?;
        let mut pkt = ZCPacket::new_with_payload(&msg[..msg_len]);
        pkt.fill_peer_manager_hdr(self.my_peer_id, remote_peer_id, packet_type as u8);
        Ok(pkt)
    }

    /// Unified remote peer authentication verification.
    ///
    /// Auth outcome matrix (current behavior):
    ///
    /// | Client role | Server role | Typical credential condition | Client auth level | Server auth level | Client sees server type | Server sees client type |
    /// | --- | --- | --- | --- | --- | --- | --- |
    /// | Admin | Admin | same network_secret, proof verified | NetworkSecretConfirmed | NetworkSecretConfirmed | Admin | Admin |
    /// | Credential | Admin | admin key is pinned and client key is trusted | PeerVerified | PeerVerified | Admin | Credential |
    /// | Credential | Admin | client pubkey is trusted, admin key is not pinned | EncryptedUnauthenticated | PeerVerified | SharedNode | Credential |
    /// | Credential | Admin | client pubkey is unknown | handshake may fail | handshake reject | unknown | unknown |
    /// | Admin | SharedNode | pinned key match | PeerVerified | EncryptedUnauthenticated | SharedNode | Admin |
    /// | Admin | SharedNode | local has no pinned key requirement | EncryptedUnauthenticated | EncryptedUnauthenticated | SharedNode | Admin |
    /// | Credential | SharedNode | no pin and not trusted | EncryptedUnauthenticated | EncryptedUnauthenticated | SharedNode | Credential |
    /// | Credential | Credential | both keys are trusted | PeerVerified | PeerVerified | Credential | Credential |
    ///
    /// Logic (in priority order):
    /// 1. **NetworkSecretConfirmed**: proof verification succeeds
    /// 2. **PeerVerified**: pinned_pubkey matches
    /// 3. **PeerVerified**: pubkey is in trusted list
    /// 4. **EncryptedUnauthenticated**: initiator cannot verify an admin proof
    /// 5. **Reject**: none of the above
    #[allow(clippy::too_many_arguments)]
    fn verify_remote_auth(
        &self,
        proof: Option<&[u8]>,
        handshake_hash: &[u8],
        remote_pubkey: &[u8],
        pinned_pubkey: Option<&[u8]>,
        has_network_secret: bool,
        is_initiator: bool,
        remote_network_name: &str,
    ) -> Result<SecureAuthLevel, Error> {
        // 1. Verify proof
        if pinned_pubkey.is_some_and(|pinned| pinned != remote_pubkey) {
            return Err(Error::WaitRespError(
                "pinned remote static pubkey mismatch".to_owned(),
            ));
        }
        if let Some(proof) = proof
            && let Some(mac) = self.context.secret_proof(handshake_hash)
            && mac.verify_slice(proof).is_ok()
        {
            return Ok(SecureAuthLevel::NetworkSecretConfirmed);
        }

        // 2. Check pinned pubkey
        if pinned_pubkey.is_some()
            && (!has_network_secret || remote_network_name != self.context.network_name())
        {
            return Ok(SecureAuthLevel::PeerVerified);
        }

        // 3. Check if pubkey is in trusted list
        if self
            .context
            .is_credential_trusted(remote_pubkey, remote_network_name)
            || (!has_network_secret
                && self.context.is_pubkey_trusted_with_source(
                    remote_pubkey,
                    remote_network_name,
                    TrustedKeySource::OspfNode,
                ))
        {
            return Ok(SecureAuthLevel::PeerVerified);
        }

        // 4. An unverifiable admin proof permits only a connection-local bootstrap.
        if is_initiator && !has_network_secret && proof.is_some_and(|mac| mac.len() == 32) {
            return Ok(SecureAuthLevel::EncryptedUnauthenticated);
        }

        // 5. Reject
        Err(Error::WaitRespError(
            "authentication failed: invalid proof and unknown credential".to_owned(),
        ))
    }

    fn classify_remote_identity(
        &self,
        remote_network_name: &str,
        remote_key: &[u8],
        secure_auth_level: SecureAuthLevel,
        remote_role_hint_is_same_network: bool,
        remote_sent_secret_proof: bool,
        is_client: bool,
    ) -> PeerIdentityType {
        if is_client && secure_auth_level == SecureAuthLevel::EncryptedUnauthenticated {
            return PeerIdentityType::SharedNode;
        }
        if !remote_role_hint_is_same_network || remote_network_name != self.context.network_name() {
            if is_client {
                PeerIdentityType::SharedNode
            } else if remote_sent_secret_proof {
                PeerIdentityType::Admin
            } else {
                PeerIdentityType::Credential
            }
        } else {
            if matches!(secure_auth_level, SecureAuthLevel::NetworkSecretConfirmed)
                || (self.context.network_identity().network_secret.is_none()
                    && (self.context.is_pubkey_trusted_with_source(
                        remote_key,
                        remote_network_name,
                        TrustedKeySource::OspfNode,
                    ) || (is_client
                        && secure_auth_level == SecureAuthLevel::PeerVerified
                        && !self
                            .context
                            .is_credential_trusted(remote_key, remote_network_name))))
            {
                return PeerIdentityType::Admin;
            }

            PeerIdentityType::Credential
        }
    }

    async fn do_noise_handshake_as_client(&self) -> Result<NoiseHandshakeResult, Error> {
        let attempt = self.peer_session_store.begin()?;
        let prologue = b"easytier-peerconn-noise".to_vec();

        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::WaitRespError(format!("parse noise params failed: {e:?}")))?;

        let pinned_remote_pubkey = self
            .get_pinned_remote_static_pubkey_b64()
            .map(|v| Self::decode_b64_32(&v))
            .transpose()?;

        let builder = snow::Builder::new(params);
        let (local_private_key, local_static_pubkey) = self.get_keypair()?;

        let network = self.context.network_identity();
        let a_session_generation = self.peer_id_hint.and_then(|peer_id| {
            self.get_peer_session_store()
                .generation(&SessionKey::new(network.network_name.clone(), peer_id))
        });

        let pqc_policy = self.pqc_policy();
        let mlkem_kp = pqc_policy.is_enabled().then(MlKem768Keypair::generate);
        let trust_mgr = crate::security::SecurityRegistry::global().get(&network.network_name);
        let local_cert_json = trust_mgr.as_ref().and_then(|tm| tm.local_cert_json());
        let local_cert_epoch = trust_mgr
            .as_ref()
            .map(|tm| tm.epoch())
            .filter(|&epoch| epoch > 0);

        let a_conn_id = uuid::Uuid::new_v4();
        let mut features = self.local_features();
        features.push(ROOT_FEATURE.to_owned());
        let msg1_pb = PeerConnNoiseMsg1Pb {
            version: VERSION,
            a_network_name: network.network_name.clone(),
            a_session_generation,
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: self.my_encrypt_algo.clone(),
            features,
            client_static_pubkey: Some(local_static_pubkey.clone()),
            mlkem768_ek: mlkem_kp
                .as_ref()
                .map(|kp| kp.encapsulation_key_bytes().to_vec()),
            node_cert_json: local_cert_json,
            cert_epoch: local_cert_epoch,
        };

        let mut hs = builder
            .prologue(&prologue)?
            .local_private_key(&local_private_key)?
            .build_initiator()?;

        let msg1 = self.encode_noise_msg(
            msg1_pb,
            PacketType::NoiseHandshakeMsg1,
            PeerId::default(),
            &mut hs,
        )?;
        for chunk in self.chunk_noise_msg(msg1) {
            let chunk_len = chunk.buf_len() as u64;
            self.sink.send(chunk).await?;
            self.record_control_tx(&network.network_name, chunk_len);
        }

        let server_handshake_hash = hs.get_handshake_hash().to_vec();

        let msg2 = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(Some(PacketType::NoiseHandshakeMsg2)),
        )
        .await??;
        self.record_control_rx(&network.network_name, msg2.buf_len() as u64);
        let remote_peer_id = msg2.get_src_peer_id().expect("missing src peer id");
        if let Some(hint) = self.peer_id_hint
            && hint != remote_peer_id
        {
            return Err(Error::WaitRespError("peer_id mismatch".to_owned()));
        }
        let msg2_pb = Self::decode_handshake_message::<PeerConnNoiseMsg2Pb>(
            PacketType::NoiseHandshakeMsg2,
            Some(&mut hs),
            msg2,
        )?;
        if msg2_pb.a_conn_id_echo != Some(a_conn_id.into()) || msg2_pb.b_conn_id.is_none() {
            return Err(Error::WaitRespError(
                "noise msg2 conn_id_echo mismatch".to_owned(),
            ));
        }
        let action = PeerConnSessionActionPb::try_from(msg2_pb.action)
            .map_err(|_| Error::WaitRespError("invalid session action".to_owned()))?;
        let remote_network_name = msg2_pb.b_network_name.clone();
        let protected = msg2_pb
            .features
            .iter()
            .any(|feature| feature == ROOT_FEATURE);
        let session_key = SessionKey::new(network.network_name.clone(), remote_peer_id);
        if !protected {
            self.peer_session_store.reject_downgrade(&session_key)?;
        }
        let remote_sent_secret_proof = msg2_pb.secret_proof_32.is_some();

        if remote_network_name == network.network_name && msg2_pb.role_hint != 1 {
            return Err(Error::WaitRespError(
                "role_hint must be 1 when network_name is same".to_owned(),
            ));
        }

        let handshake_hash_for_proof = hs.get_handshake_hash().to_vec();
        let secret_proof_32 = self
            .context
            .secret_proof(&handshake_hash_for_proof)
            .map(|mac| mac.finalize().into_bytes().to_vec());

        // Send a full digest even without a network secret, so servers that
        // expect exactly 32 bytes can read it.
        let secret_digest =
            Self::noise_secret_digest_from_msg3(&self.context.secret_digest(&network))?;

        let msg3_pb = PeerConnNoiseMsg3Pb {
            a_conn_id_echo: Some(a_conn_id.into()),
            b_conn_id_echo: msg2_pb.b_conn_id,
            secret_proof_32,
            secret_digest: secret_digest.to_vec(),
        };
        let remote_static_key = Self::remote_key(&hs)?;

        if let Some(tm) = &trust_mgr
            && tm.auth_mode().enforces_ca()
            && remote_network_name == network.network_name
        {
            match msg2_pb.node_cert_json.as_deref() {
                Some(cert_json) => {
                    let verified = tm
                        .verify_peer_cert(
                            cert_json,
                            &network.network_name,
                            &remote_static_key,
                            crate::security::current_unix_secs(),
                        )
                        .map_err(|e| {
                            Error::WaitRespError(format!("peer CA certificate rejected: {e}"))
                        })?;
                    tm.register_peer_cert(remote_peer_id, verified.cert);
                }
                None => {
                    if tm.auth_mode().is_ca_strict() {
                        return Err(Error::WaitRespError(
                            "peer certificate required in ca-strict mode".to_owned(),
                        ));
                    }
                }
            }
        }

        // Verify server authentication using unified logic
        let secure_auth_level = if msg2_pb.role_hint != 1 && pinned_remote_pubkey.is_none() {
            SecureAuthLevel::EncryptedUnauthenticated
        } else {
            self.verify_remote_auth(
                msg2_pb.secret_proof_32.as_deref(),
                &server_handshake_hash,
                &remote_static_key,
                pinned_remote_pubkey.as_deref(),
                network.network_secret.is_some(),
                true, // is_initiator
                &remote_network_name,
            )?
        };
        let peer_identity_type = self.classify_remote_identity(
            &remote_network_name,
            &remote_static_key,
            secure_auth_level,
            msg2_pb.role_hint == 1,
            remote_sent_secret_proof,
            true,
        );

        let algo = self.context.flags().encryption_algorithm.clone();
        if self.is_attached() && network.network_name != remote_network_name {
            return Err(Error::SecretKeyError(
                "attached peer outside local network".to_owned(),
            ));
        }
        let base_root_key = RootContext {
            msg1_hash: &server_handshake_hash,
            network: &network.network_name,
            client_id: self.my_peer_id,
            server_id: remote_peer_id,
            client_key: &local_static_pubkey,
        }
        .read_root(&msg2_pb, &local_private_key)?;

        let active_epoch = if let Some(tm) = &trust_mgr {
            tm.select_handshake_epoch(msg2_pb.cert_epoch).map_err(|e| {
                Error::WaitRespError(format!("handshake epoch rejected: {e}"))
            })?
        } else {
            0
        };
        let epoch_psk_bind_32 =
            crate::security::TrustManager::derive_epoch_psk(&network.network_name, active_epoch);

        let (root_key, handshake_is_pqc) = match (&mlkem_kp, msg2_pb.mlkem768_ct.as_deref()) {
            (Some(kp), Some(ct_bytes)) => {
                let ss_pq = kp.decapsulate(ct_bytes).map_err(|e| {
                    Error::WaitRespError(format!("mlkem768 decapsulate failed: {e:?}"))
                })?;
                let derived = base_root_key.map(|base_rk| {
                    derive_hybrid_root_key(
                        &base_rk,
                        &ss_pq,
                        kp.encapsulation_key_bytes(),
                        ct_bytes,
                        &server_handshake_hash,
                        &epoch_psk_bind_32,
                    )
                });
                (derived, true)
            }
            (None, Some(_)) => {
                return Err(Error::WaitRespError(
                    "unexpected mlkem768_ct from responder when PQC is off".to_owned(),
                ));
            }
            (_, None) => {
                if pqc_policy.is_strict() {
                    if self.is_untrusted_proxy_link() && self.require_pqc_over_proxy {
                        tracing::warn!(
                            tunnel_type = self.tunnel_type_label(),
                            peer_id = remote_peer_id,
                            "refusing classical-only handshake over untrusted proxy link; remote peer must support ML-KEM-768 PQC"
                        );
                        return Err(Error::WaitRespError(
                            "refusing classical-only handshake over untrusted proxy link; remote peer must support ML-KEM-768 PQC"
                                .to_owned(),
                        ));
                    }
                    return Err(Error::WaitRespError(
                        "pqc_policy=strict rejected classical responder".to_owned(),
                    ));
                }
                (base_root_key, false)
            }
        };

        let session_action = match action {
            PeerConnSessionActionPb::Join => PeerSessionAction::Join,
            PeerConnSessionActionPb::Sync => PeerSessionAction::Sync,
            PeerConnSessionActionPb::Create => PeerSessionAction::Create,
        };
        let mut pending = self.get_peer_session_store().prepare_initiator_with_pqc(
            attempt,
            session_key,
            session_action,
            msg2_pb.b_session_generation,
            root_key,
            msg2_pb.initial_epoch,
            algo,
            msg2_pb.server_encryption_algorithm.clone(),
            remote_static_key,
            protected,
            handshake_is_pqc,
        )?;
        let msg3 = self.encode_noise_msg(
            msg3_pb,
            PacketType::NoiseHandshakeMsg3,
            remote_peer_id,
            &mut hs,
        )?;
        let msg3_chunks = self.chunk_noise_msg(msg3);
        let msg3_len: u64 = msg3_chunks.iter().map(|c| c.buf_len() as u64).sum();
        self.peer_session_store.reserve(&mut pending)?;
        self.peer_session_store.before_send(&pending, |_| {
            for chunk in msg3_chunks {
                self.sink.try_send(chunk)?;
            }
            Ok(())
        })?;
        self.record_control_tx(&network.network_name, msg3_len);

        if handshake_is_pqc && self.is_untrusted_proxy_link() {
            tracing::info!(
                pqc = "ML-KEM-768+X25519",
                tunnel_type = self.tunnel_type_label(),
                peer_id = remote_peer_id,
                role = "client",
                "completed hybrid PQC handshake over untrusted proxy link"
            );
        }

        Ok(NoiseHandshakeResult {
            peer_id: remote_peer_id,
            pending: Some(pending),
            local_static_pubkey: local_static_pubkey.to_vec(),
            remote_static_pubkey: remote_static_key.to_vec(),
            secure_auth_level,
            peer_identity_type,
            remote_network_name,
            // we have authorized the peer with noise handshake, so just set secret digest same as us even remote is a shared node.
            secret_digest,
            remote_secret_proof: msg2_pb.secret_proof_32.map(|proof| SecretProof {
                challenge: server_handshake_hash,
                proof,
            }),
            remote_features: msg2_pb.features,
        })
    }

    /// Converts the secret digest carried by Noise msg3 into a full network digest.
    ///
    /// An initiator without a network secret sends an empty digest when HMAC
    /// digests are enabled. Treat it like the all-zero digest, which already
    /// means "no digest". Any other length is malformed.
    fn noise_secret_digest_from_msg3(digest: &[u8]) -> Result<NetworkSecretDigest, Error> {
        if digest.is_empty() {
            return Ok(NetworkSecretDigest::default());
        }

        NetworkSecretDigest::try_from(digest).map_err(|_| {
            Error::WaitRespError(format!(
                "invalid network secret digest length: {}",
                digest.len()
            ))
        })
    }

    fn decode_handshake_message<MsgT>(
        expected_pkt_type: PacketType,
        hs: Option<&mut HandshakeState>,
        pkt: ZCPacket,
    ) -> Result<MsgT, Error>
    where
        MsgT: prost::Message + Default,
    {
        tracing::debug!(
            ?expected_pkt_type,
            payload_len = pkt.payload().len(),
            "decode handshake message"
        );
        let Some(hdr) = pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "packet without peer manager header".to_owned(),
            ));
        };

        if hdr.packet_type != expected_pkt_type as u8 {
            return Err(Error::WaitRespError(format!(
                "packet type not {:?}",
                expected_pkt_type
            )));
        }

        let msg = match hs {
            Some(hs) => {
                let mut out = vec![0u8; 4096];
                let out_len = hs
                    .read_message(pkt.payload(), &mut out)
                    .map_err(|e| Error::WaitRespError(format!("noise read msg failed: {e:?}")))?;
                MsgT::decode(&out[..out_len])
                    .map_err(|e| Error::WaitRespError(format!("decode message failed: {e:?}")))?
            }
            None => MsgT::decode(pkt.payload())
                .map_err(|e| Error::WaitRespError(format!("decode message failed: {e:?}")))?,
        };

        Ok(msg)
    }

    async fn do_noise_handshake_as_server<Fn>(
        &mut self,
        first_msg1: ZCPacket,
        mut handshake_recved: Fn,
    ) -> Result<NoiseHandshakeResult, Error>
    where
        Fn: FnMut(&mut PeerConn, &str) -> Result<(), Error> + Send,
    {
        let attempt = self.peer_session_store.begin_inbound()?;
        let prologue = b"easytier-peerconn-noise".to_vec();

        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::WaitRespError(format!("parse noise params failed: {e:?}")))?;
        let builder = snow::Builder::new(params);

        let (local_static_private_key, local_static_pubkey) = self.get_keypair()?;

        let mut hs = builder
            .prologue(&prologue)?
            .local_private_key(&local_static_private_key)?
            .build_responder()?;

        let remote_peer_id = first_msg1
            .get_src_peer_id()
            .expect("msg1 must have src peer id");
        let first_msg1_len = first_msg1.buf_len() as u64;

        let msg1_pb = Self::decode_handshake_message::<PeerConnNoiseMsg1Pb>(
            PacketType::NoiseHandshakeMsg1,
            Some(&mut hs),
            first_msg1,
        )?;
        let remote_network_name = msg1_pb.a_network_name.clone();
        let declared = declared_key(&msg1_pb)?;
        self.record_control_rx(&remote_network_name, first_msg1_len);

        // this may update my peer id
        handshake_recved(self, &remote_network_name)?;

        let server_network_name = self.context.network_name();
        let name_matches = msg1_pb.a_network_name == server_network_name;
        if remote_peer_id == self.my_peer_id || (self.is_attached() && !name_matches) {
            return Err(Error::SecretKeyError("invalid peer or network".to_owned()));
        }
        // Reply with our real name only to a peer that already declared it (the
        // normal same-network join). Any other peer gets an echo of its own declared
        // name instead: msg2 is sent before the secret proof in msg3 is verified, so
        // it must not disclose ours.
        // The "fg-" prefix keeps the echo from ever matching the peer's own name,
        // which would trip the peer-side check that a matching name requires
        // role_hint == 1.
        let b_network_name_for_reply = if name_matches {
            server_network_name.clone()
        } else {
            format!("fg-{}", msg1_pb.a_network_name)
        };
        let (role_hint, secret_proof_32) = if name_matches {
            (
                1,
                self.context
                    .secret_proof(hs.get_handshake_hash())
                    .map(|m| m.finalize().into_bytes().to_vec()),
            )
        } else {
            (2, None)
        };

        let handshake_hash_after_msg1 = hs.get_handshake_hash().to_vec();
        let pqc_policy = self.pqc_policy();
        let pqc_encaps = match msg1_pb.mlkem768_ek.as_deref() {
            Some(ek_bytes) if pqc_policy.is_enabled() => {
                let (ct, ss_pq) = pqc_encapsulate(ek_bytes).map_err(|e| {
                    Error::WaitRespError(format!("mlkem768 encapsulate failed: {e:?}"))
                })?;
                Some((ek_bytes, ct, ss_pq))
            }
            _ => {
                if pqc_policy.is_strict() {
                    if self.is_untrusted_proxy_link() && self.require_pqc_over_proxy {
                        tracing::warn!(
                            tunnel_type = self.tunnel_type_label(),
                            peer_id = remote_peer_id,
                            "refusing classical-only handshake over untrusted proxy link; remote peer must support ML-KEM-768 PQC"
                        );
                        return Err(Error::WaitRespError(
                            "refusing classical-only handshake over untrusted proxy link; remote peer must support ML-KEM-768 PQC"
                                .to_owned(),
                        ));
                    }
                    return Err(Error::WaitRespError(
                        "pqc_policy=strict rejected classical initiator".to_owned(),
                    ));
                }
                None
            }
        };
        let handshake_is_pqc = pqc_encaps.is_some();

        let algo = self.context.flags().encryption_algorithm.clone();
        let mut pending = self.peer_session_store.prepare_responder_with_pqc(
            attempt,
            SessionKey::new(remote_network_name.clone(), remote_peer_id),
            msg1_pb.a_session_generation,
            algo.clone(),
            msg1_pb.client_encryption_algorithm.clone(),
            declared,
            !name_matches && self.foreign_context.is_none(),
            declared.is_some(),
            handshake_is_pqc,
        )?;

        let trust_mgr = if name_matches {
            crate::security::SecurityRegistry::global().get(&server_network_name)
        } else {
            None
        };
        let active_epoch = if let Some(tm) = &trust_mgr {
            tm.select_handshake_epoch(msg1_pb.cert_epoch).map_err(|e| {
                Error::WaitRespError(format!("handshake epoch rejected: {e}"))
            })?
        } else {
            0
        };
        let epoch_psk_bind_32 =
            crate::security::TrustManager::derive_epoch_psk(&server_network_name, active_epoch);

        let wire_root_key = pending.root_key();
        let mlkem768_ct = if let Some((ek_bytes, ct, ss_pq)) = pqc_encaps {
            if let Some(base_rk) = wire_root_key {
                let hybrid_rk = derive_hybrid_root_key(
                    &base_rk,
                    &ss_pq,
                    ek_bytes,
                    &ct,
                    &handshake_hash_after_msg1,
                    &epoch_psk_bind_32,
                );
                pending.apply_hybrid_root_key(hybrid_rk);
            }
            Some(ct)
        } else {
            None
        };

        let local_cert_json = trust_mgr.as_ref().and_then(|tm| tm.local_cert_json());
        let reply_cert_epoch = if active_epoch > 0 {
            Some(active_epoch)
        } else {
            trust_mgr
                .as_ref()
                .map(|tm| tm.epoch())
                .filter(|&epoch| epoch > 0)
        };

        let b_conn_id = uuid::Uuid::new_v4();
        let mut msg2_pb = PeerConnNoiseMsg2Pb {
            b_network_name: b_network_name_for_reply,
            role_hint,
            action: match pending.action {
                PeerSessionAction::Join => PeerConnSessionActionPb::Join as i32,
                PeerSessionAction::Sync => PeerConnSessionActionPb::Sync as i32,
                PeerSessionAction::Create => PeerConnSessionActionPb::Create as i32,
            },
            b_session_generation: pending.generation(),
            root_key_32: None,
            encrypted_root_key: None,
            initial_epoch: pending.initial_epoch,
            b_conn_id: Some(b_conn_id.into()),
            a_conn_id_echo: msg1_pb.a_conn_id,
            secret_proof_32,
            server_encryption_algorithm: algo,
            features: self.local_features(),
            mlkem768_ct,
            node_cert_json: local_cert_json,
            cert_epoch: reply_cert_epoch,
        };
        if let Some(client_key) = declared {
            msg2_pb.features.push(ROOT_FEATURE.to_owned());
            let context = RootContext {
                msg1_hash: hs.get_handshake_hash(),
                network: &remote_network_name,
                client_id: remote_peer_id,
                server_id: self.my_peer_id,
                client_key: &client_key,
            };
            msg2_pb.encrypted_root_key = pending
                .root_key()
                .map(|root| context.encrypt(&msg2_pb, &root))
                .transpose()?;
        } else {
            msg2_pb.root_key_32 = pending.root_key().map(|root| root.to_vec());
        }
        let msg2 = self.encode_noise_msg(
            msg2_pb,
            PacketType::NoiseHandshakeMsg2,
            remote_peer_id,
            &mut hs,
        )?;
        let msg2_chunks = self.chunk_noise_msg(msg2);
        let msg2_len: u64 = msg2_chunks.iter().map(|c| c.buf_len() as u64).sum();
        self.peer_session_store.reserve(&mut pending)?;
        self.peer_session_store
            .before_send(&pending, |admin_auth| {
                if let Some(key) = declared
                    && pending.action == PeerSessionAction::Sync
                {
                    self.authorize_sync(&remote_network_name, &key, admin_auth)?;
                }
                for chunk in msg2_chunks {
                    self.sink.try_send(chunk)?;
                }
                Ok(())
            })?;
        self.record_control_tx(&remote_network_name, msg2_len);

        let handshake_hash_for_proof = hs.get_handshake_hash().to_vec();

        let msg3_pkt = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(Some(PacketType::NoiseHandshakeMsg3)),
        )
        .await??;
        self.record_control_rx(&remote_network_name, msg3_pkt.buf_len() as u64);
        if msg3_pkt.get_src_peer_id() != Some(remote_peer_id) {
            return Err(Error::WaitRespError(
                "noise msg3 peer id mismatch".to_owned(),
            ));
        }
        let msg3_pb = Self::decode_handshake_message::<PeerConnNoiseMsg3Pb>(
            PacketType::NoiseHandshakeMsg3,
            Some(&mut hs),
            msg3_pkt,
        )?;

        if msg3_pb.a_conn_id_echo != msg1_pb.a_conn_id {
            return Err(Error::WaitRespError(
                "noise msg3 a_conn_id mismatch".to_owned(),
            ));
        }
        if msg3_pb.b_conn_id_echo != Some(b_conn_id.into()) {
            return Err(Error::WaitRespError(
                "noise msg3 b_conn_id mismatch".to_owned(),
            ));
        }
        let secret_digest = Self::noise_secret_digest_from_msg3(&msg3_pb.secret_digest)?;

        let remote_static = Self::remote_key(&hs)?;
        if declared.is_some_and(|key| key != remote_static) {
            return Err(Error::WaitRespError("noise client key mismatch".to_owned()));
        }

        // Verify client authentication using unified logic before publishing the session
        // Note: Server doesn't use pinned_pubkey since it's the responder
        if let Some(tm) = &trust_mgr
            && tm.auth_mode().enforces_ca()
            && role_hint == 1
        {
            match msg1_pb.node_cert_json.as_deref() {
                Some(cert_json) => {
                    let verified = tm
                        .verify_peer_cert(
                            cert_json,
                            &server_network_name,
                            &remote_static,
                            crate::security::current_unix_secs(),
                        )
                        .map_err(|e| {
                            Error::WaitRespError(format!("peer CA certificate rejected: {e}"))
                        })?;
                    tm.register_peer_cert(remote_peer_id, verified.cert);
                }
                None => {
                    if tm.auth_mode().is_ca_strict() {
                        return Err(Error::WaitRespError(
                            "peer certificate required in ca-strict mode".to_owned(),
                        ));
                    }
                }
            }
        }
        let secure_auth_level = if role_hint == 1 {
            self.verify_remote_auth(
                msg3_pb.secret_proof_32.as_deref(),
                &handshake_hash_for_proof,
                &remote_static,
                None, // Server doesn't have pinned_remote_pubkey
                self.context.network_identity().network_secret.is_some(),
                false, // is_initiator
                &remote_network_name,
            )?
        } else {
            SecureAuthLevel::EncryptedUnauthenticated
        };

        let peer_identity_type = self.classify_remote_identity(
            &remote_network_name,
            &remote_static,
            secure_auth_level,
            role_hint == 1,
            msg3_pb.secret_proof_32.is_some(),
            false,
        );

        if handshake_is_pqc && self.is_untrusted_proxy_link() {
            tracing::info!(
                pqc = "ML-KEM-768+X25519",
                tunnel_type = self.tunnel_type_label(),
                peer_id = remote_peer_id,
                role = "server",
                "completed hybrid PQC handshake over untrusted proxy link"
            );
        }

        Ok(NoiseHandshakeResult {
            peer_id: remote_peer_id,
            pending: Some(pending),
            local_static_pubkey: local_static_pubkey.to_vec(),
            remote_static_pubkey: remote_static.to_vec(),
            secure_auth_level,
            peer_identity_type,
            remote_network_name,
            secret_digest,
            remote_secret_proof: msg3_pb.secret_proof_32.as_ref().map(|p| SecretProof {
                challenge: handshake_hash_for_proof,
                proof: p.clone(),
            }),
            remote_features: msg1_pb.features,
        })
    }

    fn remote_key(handshake: &HandshakeState) -> Result<[u8; 32], Error> {
        handshake
            .get_remote_static()
            .and_then(|key| key.try_into().ok())
            .ok_or_else(|| Error::WaitRespError("missing remote static key".to_owned()))
    }

    pub(crate) fn set_foreign_context(&mut self, context: ArcPeerContext) {
        self.foreign_context = Some(context);
    }

    fn admin_auth(&self) -> Option<[u8; 32]> {
        self.context
            .secret_proof(b"easytier-peerconn-local-admin-binding-v1")
            .map(|mac| mac.finalize().into_bytes().into())
    }

    fn authorize_sync(
        &self,
        network: &str,
        key: &[u8; 32],
        admin_auth: Option<[u8; 32]>,
    ) -> anyhow::Result<()> {
        let local = network == self.context.network_name();
        let context = if local {
            &self.context
        } else {
            self.foreign_context
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("unknown foreign network"))?
        };
        let credential = if local {
            context.is_credential_trusted(key, network)
        } else {
            context.is_pubkey_trusted_with_source(key, network, TrustedKeySource::OspfCredential)
        };
        let admin = admin_auth.is_some() && admin_auth == self.admin_auth();
        let known_node =
            context.is_pubkey_trusted_with_source(key, network, TrustedKeySource::OspfNode);
        anyhow::ensure!(
            credential || admin || (known_node && (local || !self.context.flags().private_mode)),
            "no current authorization for SYNC"
        );
        Ok(())
    }

    fn is_unverified_client(&self) -> bool {
        self.is_client == Some(true)
            && self.noise_handshake_result.as_ref().is_some_and(|noise| {
                noise.secure_auth_level == SecureAuthLevel::EncryptedUnauthenticated
            })
    }

    pub(crate) fn commit_session(&mut self, admission: &ArcPeerContext) -> Result<(), Error> {
        let Some(noise) = self.noise_handshake_result.as_mut() else {
            let network = if self.is_client == Some(true) {
                self.context.network_name()
            } else {
                self.get_network_identity().network_name
            };
            self.peer_session_store
                .reject_downgrade(&SessionKey::new(network, self.get_peer_id()))?;
            return Ok(());
        };
        let pending = noise
            .pending
            .take()
            .ok_or_else(|| anyhow::anyhow!("session already consumed"))?;
        let key = noise
            .remote_static_pubkey
            .as_slice()
            .try_into()
            .map_err(anyhow::Error::from)?;
        let foreign = self.foreign_context.take();
        let noise = self.noise_handshake_result.as_ref().unwrap();
        if self.is_unverified_client() {
            let session = self.peer_session_store.connection_only(pending, key)?;
            if noise.remote_features.iter().any(|f| f == MULTIPATH_SEQ_FEATURE) {
                session.set_multipath_seq(true);
            }
            self.session_filter.set_peer_id(noise.peer_id);
            self.session_filter.set_session(session);
            return Ok(());
        }
        let session = self.peer_session_store.commit(pending, key, || {
            let network = &noise.remote_network_name;
            let local = *network == self.context.network_name();
            if local && noise.secure_auth_level == SecureAuthLevel::NetworkSecretConfirmed {
                anyhow::ensure!(
                    self.matches_local_secret_proof(),
                    "network authorization changed"
                );
                return Ok(self.admin_auth());
            }
            if local && noise.peer_identity_type == PeerIdentityType::Credential {
                anyhow::ensure!(
                    self.context.is_credential_trusted(&key, network),
                    "credential no longer trusted"
                );
            }
            if local
                && self.is_client == Some(false)
                && noise.peer_identity_type == PeerIdentityType::Admin
            {
                anyhow::ensure!(
                    self.context.network_identity().network_secret.is_none()
                        && self.context.is_pubkey_trusted_with_source(
                            &key,
                            network,
                            TrustedKeySource::OspfNode
                        ),
                    "node authorization changed"
                );
            }
            if !local && self.is_client == Some(false) {
                anyhow::ensure!(
                    foreign.is_none_or(|context| Arc::ptr_eq(&context, admission)),
                    "foreign network changed"
                );
                let credential = admission.is_pubkey_trusted_with_source(
                    &key,
                    network,
                    TrustedKeySource::OspfCredential,
                );
                if noise.peer_identity_type == PeerIdentityType::Credential {
                    anyhow::ensure!(credential, "foreign credential no longer trusted");
                }
                if self.matches_local_secret_proof() {
                    return Ok(self.admin_auth());
                }
                anyhow::ensure!(
                    !self.context.flags().private_mode || credential,
                    "private network authorization changed"
                );
            }
            Ok(None)
        })?;
        if noise.remote_features.iter().any(|f| f == MULTIPATH_SEQ_FEATURE) {
            session.set_multipath_seq(true);
        }
        self.session_filter.set_peer_id(noise.peer_id);
        self.session_filter.set_session(session);
        Ok(())
    }

    fn build_handshake_rsp(&self, noise: &NoiseHandshakeResult) -> HandshakeRequest {
        HandshakeRequest {
            magic: MAGIC,
            my_peer_id: noise.peer_id,
            version: VERSION,
            network_name: noise.remote_network_name.clone(),

            features: noise.remote_features.clone(),
            network_secret_digest: noise.secret_digest.to_vec(),
        }
    }

    #[tracing::instrument(skip(handshake_recved))]
    pub async fn do_handshake_as_server_ext<Fn>(
        &mut self,
        mut handshake_recved: Fn,
    ) -> Result<(), Error>
    where
        Fn: FnMut(&mut PeerConn, &str) -> Result<(), Error> + Send,
    {
        self.enforce_proxy_encryption_policy()?;
        let first_pkt = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(None),
        )
        .await??;
        let Some(hdr) = first_pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "first packet must have peer manager header".to_owned(),
            ));
        };

        if self.is_secure_mode_enabled() && hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8
        {
            let noise = self
                .do_noise_handshake_as_server(first_pkt, handshake_recved)
                .await?;
            // construct handshake rsp from noise result for compat.
            let handshake_rsp = self.build_handshake_rsp(&noise);
            self.noise_handshake_result = Some(noise);

            self.info = Some(handshake_rsp);
            self.is_client = Some(false);
        } else if hdr.packet_type == PacketType::HandShake as u8 {
            self.reject_legacy_handshake_if_strict()?;
            let rsp = Self::decode_handshake_packet(&first_pkt)?;
            self.peer_session_store
                .reject_downgrade(&SessionKey::new(rsp.network_name.clone(), rsp.my_peer_id))?;
            handshake_recved(self, &rsp.network_name)?;
            tracing::info!("handshake request: {:?}", rsp);
            self.record_control_rx(&rsp.network_name, first_pkt.buf_len() as u64);
            self.info = Some(rsp);
            self.is_client = Some(false);

            let send_digest = self.get_network_identity() == self.context.network_identity();
            // Same rule as the noise msg2 path: reply with the real name only to a
            // peer that already declared it, echo from the peer's own name otherwise.
            let my_name = self.context.network_identity().network_name;
            let peer_name = self
                .info
                .as_ref()
                .map(|i| i.network_name.clone())
                .unwrap_or_default();
            let reply_name = if peer_name == my_name {
                None
            } else {
                Some(format!("fg-{}", peer_name))
            };
            self.send_handshake(
                send_digest,
                &self.get_network_identity().network_name,
                reply_name,
            )
            .await?;
        } else {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type during handshake: {}",
                hdr.packet_type
            )));
        }

        self.liveness
            .set_remote_features(&self.info.as_ref().unwrap().features);
        if let Some(fec) = &self.fec {
            fec.set_remote_features(&self.info.as_ref().unwrap().features);
        }

        if self.get_peer_id() == self.my_peer_id {
            Err(Error::WaitRespError("peer id conflict".to_owned()))
        } else {
            Ok(())
        }
    }

    #[tracing::instrument]
    pub async fn do_handshake_as_client(&mut self) -> Result<(), Error> {
        self.enforce_proxy_encryption_policy()?;
        if self.is_secure_mode_enabled() {
            let noise = self.do_noise_handshake_as_client().await?;

            let handshake_rsp = self.build_handshake_rsp(&noise);
            self.noise_handshake_result = Some(noise);
            self.info = Some(handshake_rsp);
            self.is_client = Some(true);
        } else {
            self.reject_legacy_handshake_if_strict()?;
            let network = self.context.network_identity();
            self.send_handshake(true, &network.network_name, None)
                .await?;
            tracing::info!("waiting for handshake request from server");
            let rsp = self.wait_handshake_loop().await?;
            tracing::info!("handshake response: {:?}", rsp);
            self.info = Some(rsp);
            self.is_client = Some(true);
        }

        self.liveness
            .set_remote_features(&self.info.as_ref().unwrap().features);
        if let Some(fec) = &self.fec {
            fec.set_remote_features(&self.info.as_ref().unwrap().features);
        }

        if self.get_peer_id() == self.my_peer_id {
            Err(Error::WaitRespError(
                "peer id conflict, are you connecting to yourself?".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn record_control_tx(&self, network_name: &str, bytes: u64) {
        self.context.record_control_tx(network_name, bytes);
    }

    fn record_control_rx(&self, network_name: &str, bytes: u64) {
        self.context.record_control_rx(network_name, bytes);
    }

    pub async fn start_recv_loop(&mut self, packet_recv_chan: PacketRecvChan) {
        let mut stream = self.recv.lock().await.take().unwrap();
        let sink = self.sink.clone();
        let sender = packet_recv_chan.clone();
        let close_event_notifier = self.close_event_notifier.clone();
        let ctrl_sender = self.ctrl_resp_sender.clone();
        let probe_resp_sender = self.probe_resp_sender.clone();
        let link = (self.my_peer_id, self.get_peer_id());
        let direct = self.origin != PeerConnectionOrigin::Attached;
        let mut probe_endpoint = super::link_probe::ProbeEndpoint::default();
        let throughput = self.throughput.clone();
        let conn_info_for_instrument = self.get_conn_info();
        let context = self.context.clone();
        let ingress = PeerPacketIngress::Peer {
            peer_id: self.get_peer_id(),
            conn_id: self.conn_id,
            origin: self.origin,
        };
        let control_network_name = conn_info_for_instrument.network_name.clone();

        let is_foreign_network =
            conn_info_for_instrument.network_name != self.context.network_identity().network_name;
        let recv_limiter = self
            .context
            .recv_limiter(&conn_info_for_instrument.network_name, is_foreign_network);

        self.tasks.lock().spawn(
            async move {
                tracing::info!("start recving peer conn packet");
                let mut task_ret = Ok(());
                while let Some(ret) = stream.next().await {
                    if ret.is_err() {
                        tracing::error!(error = ?ret, "peer conn recv error");
                        task_ret = Err(ret.err().unwrap());
                        break;
                    }

                    let mut zc_packet = ret.unwrap();
                    let buf_len = zc_packet.buf_len() as u64;
                    if let Some(payload_len) = data_packet_payload_len(&zc_packet)
                        && let Some(limiter) = recv_limiter.as_ref()
                        && !limiter.try_consume(payload_len)
                    {
                        continue;
                    }
                    let Some(peer_mgr_hdr) = zc_packet.mut_peer_manager_header() else {
                        tracing::error!(
                            "unexpected packet: {:?}, cannot decode peer manager hdr",
                            zc_packet
                        );
                        break;
                    };

                    if peer_mgr_hdr.packet_type == PacketType::Ping as u8 {
                        context.record_control_rx(&control_network_name, buf_len);
                        peer_mgr_hdr.packet_type = PacketType::Pong as u8;
                        crate::peers::path::quality::stamp_pong_telemetry_payload(
                            zc_packet.mut_payload(),
                            throughput.tx_packets(),
                            throughput.tx_bytes(),
                            throughput.rx_packets(),
                            throughput.rx_bytes(),
                        );
                        match sink.try_send(zc_packet) {
                            Ok(()) => {
                                context.record_control_tx(&control_network_name, buf_len);
                            }
                            Err(TunnelError::BufferFull) => {
                                tracing::debug!("peer conn pong dropped: send queue full");
                            }
                            Err(e) => {
                                tracing::error!(?e, "peer conn send pong error");
                            }
                        }
                    } else if peer_mgr_hdr.packet_type == PacketType::Pong as u8 {
                        context.record_control_rx(&control_network_name, buf_len);
                        if let Err(e) = ctrl_sender.send(zc_packet) {
                            tracing::error!(?e, "peer conn send ctrl resp error");
                        }
                    } else if peer_mgr_hdr.packet_type == PacketType::LinkProbe as u8 {
                        if direct
                            && peer_mgr_hdr.forward_counter == 1
                            && (
                                peer_mgr_hdr.to_peer_id.get(),
                                peer_mgr_hdr.from_peer_id.get(),
                            ) == link
                        {
                            context.record_control_rx(&control_network_name, buf_len);
                            probe_endpoint
                                .on_packet(zc_packet, &sink, &probe_resp_sender)
                                .await;
                        }
                    } else if send_peer_packet_to_chan(&sender, zc_packet, ingress)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }

                tracing::info!("end recving peer conn packet");

                drop(sink);
                close_event_notifier.notify_close();

                task_ret
            }
            .instrument(
                tracing::info_span!("peer conn recv loop", conn_info = ?conn_info_for_instrument),
            ),
        );
    }

    pub fn start_pingpong(&mut self) {
        let transport = self
            .tunnel_info
            .as_ref()
            .map(|t| crate::peers::path::cost::TransportKind::from_tunnel_type(&t.tunnel_type))
            .unwrap_or_default();
        let mut pingpong = PeerConnPinger::new(
            self.conn_id,
            self.my_peer_id,
            self.get_peer_id(),
            transport,
            self.sink.clone(),
            self.ctrl_resp_sender.clone(),
            self.latency_stats.clone(),
            self.loss_rate_stats.clone(),
            self.throughput.clone(),
            self.context.clone(),
            self.get_conn_info().network_name,
            self.liveness.clone(),
            self.max_ping_interval(),
        );
        pingpong.fast_ping = self.fast_ping.clone();
        pingpong.transport_stats = self.transport_stats.clone();
        if self.origin != PeerConnectionOrigin::Attached {
            pingpong.probe_resp = Some(self.probe_resp_sender.clone());
        }

        let close_event_notifier = self.close_event_notifier.clone();
        let conn_id = self.conn_id;
        let session = self.session_filter.session.load_full();

        self.tasks.lock().spawn(
            async move {
                if let Some(session) = session {
                    tokio::select! {
                        _ = session.retired() => (),
                        _ = pingpong.pingpong() => (),
                    }
                } else {
                    pingpong.pingpong().await;
                }

                tracing::warn!(?pingpong, "pingpong task exit");

                close_event_notifier.notify_close();

                Ok(())
            }
            .instrument(tracing::info_span!("peer_conn_pingpong", ?conn_id)),
        );
    }

    pub(super) fn set_network_queue_slots(&mut self, slots: Arc<tokio::sync::Semaphore>) {
        self.sink.set_network_slots(slots);
    }

    pub(super) fn set_send_queue_full_counter(&mut self, counter: CounterHandle) {
        self.send_queue_full = Some(counter);
    }

    fn record_buffer_full_and_check_wedged(&self) -> bool {
        let now = crate::foundation::time::Instant::now();
        let mut since = self.buffer_full_since.lock();
        let first = *since.get_or_insert(now);
        self.buffer_full_active.store(true, Ordering::Release);
        now.saturating_duration_since(first) > self.buffer_full_wedge_timeout
    }

    fn clear_buffer_full_wedge(&self) {
        if self.buffer_full_active.load(Ordering::Acquire) {
            let mut since = self.buffer_full_since.lock();
            *since = None;
            self.buffer_full_active.store(false, Ordering::Release);
        }
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        if self.session_retired() {
            self.close_event_notifier.notify_close();
            return Err(Error::SecretKeyError("retired peer session".into()));
        }
        // A slow ordinary queue must not stall a shared packet dispatcher.
        // Drop the current item (including its whole RPC batch) on overflow.
        let is_hb = is_heartbeat(&msg);
        let result = if is_hb {
            self.sink.send(msg).await
        } else {
            let result = self.sink.try_send(msg);
            if result.is_ok()
                && self
                    .tx_yield_counter
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_add(1)
                    & 31
                    == 0
                && self.sink.should_yield_after_send()
            {
                // Let the writer run before a ready producer fills the next
                // turn with drops, without checking/yielding on every packet
                // while the sink is draining cleanly.
                tokio::task::yield_now().await;
            }
            result
        };
        if let Err(error) = result {
            if matches!(error, TunnelError::BufferFull) {
                if let Some(counter) = &self.send_queue_full {
                    counter.inc();
                }
                if !is_hb && self.record_buffer_full_and_check_wedged() {
                    tracing::warn!(
                        conn_id = ?self.conn_id,
                        my_peer_id = self.my_peer_id,
                        "peer_conn writer wedged with continuous BufferFull for > {:?}; closing connection",
                        self.buffer_full_wedge_timeout
                    );
                    self.close_event_notifier.notify_close();
                }
            } else {
                self.close_event_notifier.notify_close();
            }
            return Err(error.into());
        }
        if !is_hb {
            self.clear_buffer_full_wedge();
        }
        Ok(())
    }

    pub fn get_peer_id(&self) -> PeerId {
        self.info.as_ref().unwrap().my_peer_id
    }

    pub fn get_network_identity(&self) -> NetworkIdentity {
        let info = self.info.as_ref().unwrap();
        let mut ret = NetworkIdentity {
            network_name: info.network_name.clone(),
            network_secret: None,
            network_secret_digest: Some([0u8; 32]),
        };
        ret.network_secret_digest
            .as_mut()
            .unwrap()
            .copy_from_slice(&info.network_secret_digest);
        ret
    }

    fn network_secret_digest_is_empty(network: &NetworkIdentity) -> bool {
        network
            .secret_digest()
            .as_ref()
            .is_none_or(|digest| digest.iter().all(|byte| *byte == 0))
    }

    fn matches_local_secret_proof(&self) -> bool {
        let Some(secret_proof) = self
            .noise_handshake_result
            .as_ref()
            .and_then(|noise| noise.remote_secret_proof.as_ref())
        else {
            return false;
        };

        self.context
            .secret_proof(&secret_proof.challenge)
            .is_some_and(|mac| mac.verify_slice(&secret_proof.proof).is_ok())
    }

    pub fn matches_local_network_secret(&self) -> bool {
        if self.matches_local_secret_proof() {
            return true;
        }

        let my_identity = self.context.network_identity();
        let peer_identity = self.get_network_identity();

        !Self::network_secret_digest_is_empty(&my_identity)
            && !Self::network_secret_digest_is_empty(&peer_identity)
            && my_identity.secret_digest() == peer_identity.secret_digest()
    }

    pub fn get_close_notifier(&self) -> Arc<PeerConnCloseNotify> {
        self.close_event_notifier.clone()
    }

    #[cfg(test)]
    pub(crate) fn session_for_test(&self) -> Arc<PeerSession> {
        self.session_filter.session.load_full().unwrap()
    }

    #[cfg(test)]
    pub(super) fn record_latency_for_test(&self, latency_us: u32) {
        self.latency_stats.record_latency(latency_us);
    }

    pub fn get_stats(&self) -> PeerConnStats {
        PeerConnStats {
            latency_us: self.latency_stats.get_latency_us(),

            tx_bytes: self.throughput.tx_bytes(),
            rx_bytes: self.throughput.rx_bytes(),

            tx_packets: self.throughput.tx_packets(),
            rx_packets: self.throughput.rx_packets(),
        }
    }

    pub fn get_conn_info(&self) -> PeerConnInfo {
        let info = self.info.as_ref().unwrap();
        PeerConnInfo {
            conn_id: self.conn_id.to_string(),
            my_peer_id: self.my_peer_id,
            peer_id: self.get_peer_id(),
            features: info.features.clone(),
            tunnel: self.tunnel_info.clone(),
            stats: Some(self.get_stats()),
            fec: self.fec.as_ref().map(|fec| fec.stats()),
            loss_rate: (f64::from(self.loss_rate_stats.load(Ordering::Relaxed)) / 100.0) as f32,
            is_client: self.is_client.unwrap_or_default(),
            network_name: info.network_name.clone(),
            is_closed: self.is_closed(),
            noise_local_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.local_static_pubkey.clone())
                .unwrap_or_default(),
            noise_remote_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.remote_static_pubkey.clone())
                .unwrap_or_default(),
            secure_auth_level: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.secure_auth_level as i32)
                .unwrap_or_default(),
            peer_identity_type: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.peer_identity_type as i32)
                .unwrap_or(PeerIdentityType::Admin as i32),
        }
    }

    pub fn get_peer_identity_type(&self) -> PeerIdentityType {
        self.noise_handshake_result
            .as_ref()
            .map(|x| x.peer_identity_type)
            .unwrap_or(PeerIdentityType::Admin)
    }

    pub fn set_peer_id(&mut self, peer_id: PeerId) {
        if self.info.is_some() {
            panic!("set_peer_id should only be called before handshake");
        }
        self.my_peer_id = peer_id;
        self.session_filter.set_my_peer_id(peer_id);
    }

    pub fn get_my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    pub(crate) fn abort_handle(&self) -> PeerConnAbortHandle {
        let network_name = self
            .info
            .as_ref()
            .map(|info| info.network_name.clone())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| self.context.network_identity().network_name);
        PeerConnAbortHandle {
            tasks: self.tasks.clone(),
            close_event_notifier: self.close_event_notifier.clone(),
            session_filter: self.session_filter.clone(),
            peer_session_store: self.peer_session_store.clone(),
            network_name,
            peer_id: self.get_peer_id(),
        }
    }
}

impl Drop for PeerConn {
    fn drop(&mut self) {
        // if someone drop a conn manually, abort tasks and notify close immediately.
        self.tasks.lock().abort_all();
        self.close_event_notifier.notify_close();
    }
}

#[cfg(test)]
#[path = "peer_conn_fec_tests.rs"]
mod fec_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        foundation::stats::{LabelSet, MetricName, StatsManager},
        peers::test_support::NoopPeerContext,
        tunnel::ring::create_ring_tunnel_pair,
    };
    use futures::FutureExt;

    #[test]
    fn root_envelope_authenticates_receiver_and_handshake_context() {
        let private = x25519_dalek::StaticSecret::from([9; 32]);
        let public = x25519_dalek::PublicKey::from(&private);
        let context = RootContext {
            msg1_hash: &[11; 32],
            network: "mesh",
            client_id: 1,
            server_id: 2,
            client_key: public.as_bytes(),
        };
        let root = PeerSession::new_root_key();
        for action in [
            PeerConnSessionActionPb::Create,
            PeerConnSessionActionPb::Sync,
        ] {
            let mut response = PeerConnNoiseMsg2Pb {
                features: vec![ROOT_FEATURE.into()],
                a_conn_id_echo: Some(uuid::Uuid::new_v4().into()),
                b_conn_id: Some(uuid::Uuid::new_v4().into()),
                action: action.into(),
                b_session_generation: 1,
                ..Default::default()
            };
            let ciphertext = context.encrypt(&response, &root).unwrap();
            assert_eq!(ciphertext.len(), 80);
            assert!(context.encrypt(&response, &root).unwrap() != ciphertext);
            response.encrypted_root_key = Some(ciphertext);
            assert!(context.read_root(&response, private.as_bytes()).unwrap() == Some(root));
            assert!(context.read_root(&response, &[1; 32]).is_err());
            for changed in [
                RootContext {
                    network: "other",
                    ..context
                },
                RootContext {
                    client_id: 3,
                    ..context
                },
                RootContext {
                    server_id: 4,
                    ..context
                },
                RootContext {
                    msg1_hash: &[0; 32],
                    ..context
                },
                RootContext {
                    client_key: &[0; 32],
                    ..context
                },
            ] {
                assert!(changed.read_root(&response, private.as_bytes()).is_err());
            }
            for changed in [
                PeerConnNoiseMsg2Pb {
                    initial_epoch: 2,
                    ..response.clone()
                },
                PeerConnNoiseMsg2Pb {
                    b_session_generation: 2,
                    ..response.clone()
                },
                PeerConnNoiseMsg2Pb {
                    action: 3 - response.action,
                    ..response.clone()
                },
                PeerConnNoiseMsg2Pb {
                    a_conn_id_echo: response.b_conn_id,
                    ..response.clone()
                },
                PeerConnNoiseMsg2Pb {
                    b_conn_id: response.a_conn_id_echo,
                    ..response.clone()
                },
            ] {
                assert!(context.read_root(&changed, private.as_bytes()).is_err());
            }
            response.encrypted_root_key.as_mut().unwrap()[79] ^= 1;
            assert!(context.read_root(&response, private.as_bytes()).is_err());
        }
    }

    #[test]
    fn root_fields_must_match_the_negotiated_action() {
        let mut request = PeerConnNoiseMsg1Pb {
            a_conn_id: Some(uuid::Uuid::new_v4().into()),
            ..Default::default()
        };
        assert!(declared_key(&request).unwrap().is_none());
        request.features.push(ROOT_FEATURE.into());
        assert!(declared_key(&request).is_err());
        request.client_static_pubkey = Some(vec![1; 31]);
        assert!(declared_key(&request).is_err());
        request.client_static_pubkey = Some(vec![2; 32]);
        assert!(declared_key(&request).unwrap().is_some());
        request.features.clear();
        assert!(declared_key(&request).is_err());
        let context = RootContext {
            msg1_hash: &[0; 32],
            network: "mesh",
            client_id: 1,
            server_id: 2,
            client_key: &[2; 32],
        };
        for encrypted in [true, false] {
            let mut response = PeerConnNoiseMsg2Pb::default();
            if encrypted {
                response.features.push(ROOT_FEATURE.into());
            }
            let read = |response: &PeerConnNoiseMsg2Pb| context.read_root(response, &[1; 32]);
            assert!(read(&response).unwrap().is_none());
            response.root_key_32 = Some(vec![3; 32]);
            assert!(read(&response).is_err());
            response.action = PeerConnSessionActionPb::Create.into();
            assert_eq!(read(&response).is_ok(), !encrypted);
            response.encrypted_root_key = Some(vec![0; 80]);
            assert!(read(&response).is_err());
            response.root_key_32 = None;
            response.encrypted_root_key = Some(vec![0; 79]);
            assert!(read(&response).is_err());
            response.encrypted_root_key = None;
            assert!(read(&response).is_err());
        }
    }

    #[test]
    fn noise_msg3_secret_digest_accepts_only_empty_or_full_length() {
        assert_eq!(
            PeerConn::noise_secret_digest_from_msg3(&[]).unwrap(),
            NetworkSecretDigest::default()
        );
        assert_eq!(
            PeerConn::noise_secret_digest_from_msg3(&[7; 32]).unwrap(),
            [7; 32]
        );

        for digest_len in [1, 31, 33, 64] {
            let ret = PeerConn::noise_secret_digest_from_msg3(&vec![7; digest_len]);
            assert!(
                matches!(&ret, Err(Error::WaitRespError(message))
                    if message.contains("invalid network secret digest length")),
                "digest_len={digest_len}, ret={ret:?}"
            );
        }
    }

    #[tokio::test]
    async fn full_ordinary_queue_drops_items_without_blocking_other_connections() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        for tunnel_type in ["tcp", "ws", "wss", "quic", "udp"] {
            let (local, _remote) = create_ring_socket_pair(1);
            let info = TunnelInfo {
                tunnel_type: tunnel_type.to_owned(),
                ..Default::default()
            };
            let mut conn = PeerConn::new(
                1,
                Arc::new(NoopPeerContext::default()),
                Box::new(RingTunnel::new(local, Some(info))),
                Arc::new(PeerSessionStore::new()),
            );
            let network_slots = Arc::new(tokio::sync::Semaphore::new(1));
            conn.set_network_queue_slots(network_slots.clone());
            let stats = StatsManager::new();
            conn.set_send_queue_full_counter(
                stats.get_counter(MetricName::PeerSendQueueFull, LabelSet::new()),
            );
            let packet = |kind| {
                let mut packet = ZCPacket::new_with_payload(b"queued");
                packet.fill_peer_manager_hdr(1, 2, kind as u8);
                packet
            };
            // Pre-fill without yielding to the writer, then exercise the
            // connection's admission policy with its ordinary queue full.
            for _ in 0..32 {
                conn.sink.try_send(packet(PacketType::Data)).unwrap();
            }
            assert_eq!(network_slots.available_permits(), 1);
            conn.send_msg(packet(PacketType::Data))
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!(network_slots.available_permits(), 0, "{tunnel_type}");
            let session = Arc::new(PeerSession::new(
                2,
                [7; 32],
                0,
                0,
                "aes-gcm".to_owned(),
                "aes-gcm".to_owned(),
                None,
            ));
            let weak = Arc::downgrade(&session);
            let batch = ZCPacket::batch(
                (0..207)
                    .map(|_| {
                        let mut fragment = packet(PacketType::RpcReq);
                        fragment.peer_session = Some(session.clone());
                        fragment
                    })
                    .collect(),
            );
            drop(session);
            for rejected in [packet(PacketType::Data), batch] {
                assert!(matches!(
                    conn.send_msg(rejected).now_or_never(),
                    Some(Err(Error::Tunnel(TunnelError::BufferFull)))
                ));
                assert!(!conn.is_closed(), "{tunnel_type}");
            }
            assert!(
                weak.upgrade().is_none(),
                "rejected batch retained its session"
            );

            let (other, _remote) = create_ring_tunnel_pair();
            let other = PeerConn::new(
                1,
                Arc::new(NoopPeerContext::default()),
                other,
                Arc::new(PeerSessionStore::new()),
            );
            other
                .send_msg(packet(PacketType::Data))
                .now_or_never()
                .expect("the next connection must not wait for the full queue")
                .unwrap();

            for kind in [PacketType::Ping, PacketType::Pong]
                .into_iter()
                .cycle()
                .take(8)
            {
                conn.send_msg(packet(kind)).now_or_never().unwrap().unwrap();
            }
            assert!(
                conn.send_msg(packet(PacketType::Pong))
                    .now_or_never()
                    .is_none(),
                "a full heartbeat queue must keep its waiting behavior"
            );
            assert!(!conn.is_closed(), "{tunnel_type}");
            // One per rejected send, a whole batch included; waiting
            // heartbeats are not rejections.
            assert!(
                stats
                    .export_prometheus()
                    .contains("peer_send_queue_full 2\n"),
                "{tunnel_type}"
            );
        }
    }

    #[tokio::test]
    async fn closed_writer_still_marks_connection_closed() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        for tunnel_type in ["tcp", "ws", "wss", "quic", "udp"] {
            let (local, remote) = create_ring_socket_pair(1);
            drop(remote);
            let conn = PeerConn::new(
                1,
                Arc::new(NoopPeerContext::default()),
                Box::new(RingTunnel::new(
                    local,
                    Some(TunnelInfo {
                        tunnel_type: tunnel_type.to_owned(),
                        ..Default::default()
                    }),
                )),
                Arc::new(PeerSessionStore::new()),
            );
            timeout(Duration::from_secs(1), async {
                loop {
                    let mut packet = ZCPacket::new_with_payload(b"closed");
                    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                    match conn.send_msg(packet).await {
                        Err(Error::Tunnel(TunnelError::Shutdown)) => break,
                        Err(Error::Tunnel(TunnelError::BufferFull)) => {
                            assert!(!conn.is_closed(), "{tunnel_type}");
                        }
                        Ok(()) => {}
                        other => panic!("unexpected send result: {other:?}"),
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(conn.is_closed(), "{tunnel_type}");
        }
    }

    #[test]
    fn relay_session_is_consumed_once_and_invalid_sessions_fail_closed() {
        let session = Arc::new(PeerSession::new(
            2,
            [7; 32],
            0,
            0,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            None,
        ));
        let receiver = PeerSession::new(
            1,
            [7; 32],
            0,
            0,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            None,
        );
        let filter = PeerSessionTunnelFilter::new_with_peer(1, true);
        filter.set_peer_id(2);
        filter.set_session(session.clone());
        let mut packet = ZCPacket::new_with_payload(b"relay");
        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        packet.peer_session = Some(session.clone());

        let encrypted = filter.before_send(packet).unwrap();
        assert!(encrypted.peer_session.is_none());
        // A route may now be direct. Do not allocate another nonce or encrypt
        // twice, including when an already encrypted packet is forwarded.
        let mut encrypted = filter.before_send(encrypted).unwrap();
        receiver.decrypt_payload(1, 2, &mut encrypted).unwrap();
        assert_eq!(encrypted.payload(), b"relay");

        let mut packet = ZCPacket::new_with_payload(b"invalid");
        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        packet.peer_session = Some(session.clone());
        session.invalidate();
        assert!(filter.before_send(packet).is_none());

        let mut heartbeat = ZCPacket::new_with_payload(b"pong");
        heartbeat.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
        assert!(filter.before_send(heartbeat).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_releases_queued_relay_sessions() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (local, _remote) = create_ring_socket_pair(1);
        let filter = PeerSessionTunnelFilter::new_with_peer(1, false);
        let tunnel = MpscTunnel::new_peer_conn(
            TunnelWithFilter::new(RingTunnel::new(local, None), filter),
            Duration::from_secs(7),
        );
        let session = Arc::new(PeerSession::new(
            3,
            [7; 32],
            0,
            0,
            "aes-gcm".to_owned(),
            "aes-gcm".to_owned(),
            None,
        ));
        let weak = Arc::downgrade(&session);
        let batch = ZCPacket::batch(
            (0..207)
                .map(|_| {
                    let mut packet = ZCPacket::new_with_payload(b"queued");
                    packet.fill_peer_manager_hdr(1, 3, PacketType::RpcReq as u8);
                    packet.peer_session = Some(session.clone());
                    packet
                })
                .collect(),
        );
        drop(session);
        let sender = tunnel.get_sink();
        sender.send(batch).await.unwrap();
        tokio::task::yield_now().await;
        assert!(weak.upgrade().is_some());
        tokio::time::advance(Duration::from_secs(8)).await;
        tokio::task::yield_now().await;
        assert!(weak.upgrade().is_none());
        let mut packet = ZCPacket::new_with_payload(b"closed");
        packet.fill_peer_manager_hdr(1, 3, PacketType::RpcReq as u8);
        assert!(matches!(
            sender.try_send(packet),
            Err(TunnelError::Shutdown)
        ));
    }

    #[tokio::test]
    async fn connection_origin_determines_hole_punch_and_ping_policy() {
        for (origin, is_hole_punched, max_interval) in [
            (PeerConnectionOrigin::Manual, false, 32),
            (PeerConnectionOrigin::Direct, false, 32),
            (PeerConnectionOrigin::Listener, false, 32),
            (PeerConnectionOrigin::TcpHolePunch, true, 1),
            (PeerConnectionOrigin::UdpHolePunch, true, 32),
            (PeerConnectionOrigin::Attached, false, 32),
        ] {
            // Admission determines the policy even when the transport is a ring.
            let (tunnel, _remote_tunnel) = create_ring_tunnel_pair();
            let conn = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );

            assert_eq!(conn.is_hole_punched(), is_hole_punched, "{origin:?}");
            assert_eq!(
                conn.max_ping_interval(),
                Duration::from_secs(max_interval),
                "{origin:?}",
            );
            assert_eq!(conn.is_attached(), origin == PeerConnectionOrigin::Attached);
        }
    }

    struct PqcTestPeerContext {
        inner: NoopPeerContext,
        flags: crate::proto::common::Flags,
    }

    impl crate::peers::context::PeerContext for PqcTestPeerContext {
        fn network_identity(&self) -> NetworkIdentity {
            self.inner.network_identity()
        }

        fn secure_mode(&self) -> Option<SecureModeConfig> {
            self.inner.secure_mode()
        }

        fn secret_proof(&self, handshake_hash: &[u8]) -> Option<hmac::Hmac<sha2::Sha256>> {
            self.inner.secret_proof(handshake_hash)
        }

        fn flags(&self) -> crate::proto::common::Flags {
            self.flags.clone()
        }
    }

    fn pqc_test_context(seed: u8, pqc_policy: &str) -> ArcPeerContext {
        let private = x25519_dalek::StaticSecret::from([seed; 32]);
        let public = x25519_dalek::PublicKey::from(&private);
        let inner = NoopPeerContext::new(NetworkIdentity {
            network_name: "pqc-net".to_owned(),
            network_secret: Some("pqc-secret".to_owned()),
            network_secret_digest: None,
        })
        .with_secure_mode(SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
            local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
        });
        Arc::new(PqcTestPeerContext {
            inner,
            flags: crate::proto::common::Flags {
                encryption_algorithm: "aes-gcm".to_owned(),
                pqc_policy: pqc_policy.to_owned(),
                ..Default::default()
            },
        })
    }

    async fn run_peer_conn_handshake(
        client_policy: &str,
        server_policy: &str,
        client_store: Arc<PeerSessionStore>,
        server_store: Arc<PeerSessionStore>,
        peer_id_hint: Option<PeerId>,
    ) -> Result<(PeerConn, PeerConn), Error> {
        let (t_client, t_server) = create_ring_tunnel_pair();
        let client_ctx = pqc_test_context(11, client_policy);
        let server_ctx = pqc_test_context(22, server_policy);
        let mut client = PeerConn::new_with_peer_id_hint_and_origin(
            10,
            client_ctx.clone(),
            t_client,
            peer_id_hint,
            client_store,
            PeerConnectionOrigin::Direct,
        );
        let mut server = PeerConn::new_with_peer_id_hint_and_origin(
            20,
            server_ctx.clone(),
            t_server,
            None,
            server_store,
            PeerConnectionOrigin::Listener,
        );

        let (c_res, s_res) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        c_res?;
        s_res?;
        client.commit_session(&client_ctx)?;
        server.commit_session(&server_ctx)?;
        Ok((client, server))
    }

    #[tokio::test]
    async fn pqc_require_rejects_classical_on_both_sides_and_default_interops() {
        // require_pqc escalates to "strict": initiator-strict vs classical responder and
        // responder-strict vs classical initiator must both fail closed.
        for (cp, sp) in [("strict", "off"), ("off", "strict")] {
            let res = run_peer_conn_handshake(
                cp,
                sp,
                Arc::new(PeerSessionStore::new()),
                Arc::new(PeerSessionStore::new()),
                None,
            )
            .await;
            assert!(res.is_err(), "{cp}<->{sp} must reject classical handshake");
        }
        // require_pqc=false (default): hybrid_prefer <-> off still interops classically.
        let (c, s) = run_peer_conn_handshake(
            "hybrid_prefer",
            "off",
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
            None,
        )
        .await
        .expect("default policy must fall back to classical");
        assert!(!c.is_pqc_session() && !s.is_pqc_session());
    }

    #[tokio::test]
    async fn pqc_peer_conn_hybrid_fallback_strict_and_relay_handoff() {
        // 1. Fork <-> Fork hybrid PQC handshake over PeerConn (Noise_XX) with micro-chunking.
        let c_store = Arc::new(PeerSessionStore::new());
        let s_store = Arc::new(PeerSessionStore::new());
        let (client, server) = run_peer_conn_handshake(
            "hybrid_prefer",
            "hybrid_prefer",
            c_store.clone(),
            s_store.clone(),
            None,
        )
        .await
        .expect("hybrid_prefer <-> hybrid_prefer handshake must succeed");
        assert!(client.is_pqc_session());
        assert!(server.is_pqc_session());
        assert!(
            client
                .get_conn_info()
                .features
                .contains(&PQC_FEATURE_MLKEM768_V1.to_owned())
        );

        let key_c = SessionKey::new("pqc-net".to_owned(), 20);
        let key_s = SessionKey::new("pqc-net".to_owned(), 10);
        let sess_c = c_store.get(&key_c).unwrap();
        let sess_s = s_store.get(&key_s).unwrap();
        assert_eq!(sess_c.root_key(), sess_s.root_key());

        let mut pkt = ZCPacket::new_with_payload(b"hello-pqc-peerconn");
        pkt.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        sess_c.encrypt_payload(10, 20, &mut pkt).unwrap();
        sess_s.decrypt_payload(10, 20, &mut pkt).unwrap();
        assert_eq!(pkt.payload(), b"hello-pqc-peerconn");

        // 2. Relay -> Direct P2P handoff (with peer_id_hint -> Join, and without hint -> Sync + SyncRxGrace)
        // preserving PQ session with zero drops.
        let mut inflight_over_relay = ZCPacket::new_with_payload(b"inflight-relay-pqc");
        inflight_over_relay.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        sess_c
            .encrypt_payload(10, 20, &mut inflight_over_relay)
            .unwrap();

        let (c_join, s_join) = run_peer_conn_handshake(
            "hybrid_prefer",
            "hybrid_prefer",
            c_store.clone(),
            s_store.clone(),
            Some(20),
        )
        .await
        .expect("PQC Join handoff must succeed");
        assert!(c_join.is_pqc_session());
        assert!(s_join.is_pqc_session());

        let (c_sync, s_sync) = run_peer_conn_handshake(
            "hybrid_prefer",
            "hybrid_prefer",
            c_store.clone(),
            s_store.clone(),
            None,
        )
        .await
        .expect("PQC Sync handoff must succeed");
        assert!(c_sync.is_pqc_session());
        assert!(s_sync.is_pqc_session());
        // In-flight relay packet encrypted before Sync still decrypts via SyncRxGrace!
        s_store
            .get(&key_s)
            .unwrap()
            .decrypt_payload(10, 20, &mut inflight_over_relay)
            .expect("in-flight packet before PQC Sync must decrypt with zero drops");
        assert_eq!(inflight_over_relay.payload(), b"inflight-relay-pqc");

        // 3. Sticky is_pqc: classical ("off") PeerConn must be rejected against existing PQ session!
        let downgrade = run_peer_conn_handshake(
            "off",
            "hybrid_prefer",
            Arc::new(PeerSessionStore::new()),
            s_store.clone(),
            None,
        )
        .await;
        assert!(
            downgrade.is_err(),
            "classical handshake against existing PQC session must fail"
        );

        // 4. Fork (hybrid_prefer) <-> Classical (off) fallback interop (fresh stores).
        for (cp, sp) in [("hybrid_prefer", "off"), ("off", "hybrid_prefer")] {
            let cs = Arc::new(PeerSessionStore::new());
            let ss = Arc::new(PeerSessionStore::new());
            let (c, s) = run_peer_conn_handshake(cp, sp, cs.clone(), ss.clone(), None)
                .await
                .expect("hybrid_prefer <-> off must fall back cleanly to classical");
            assert!(!c.is_pqc_session());
            assert!(!s.is_pqc_session());
            assert_eq!(
                cs.get(&key_c).unwrap().root_key(),
                ss.get(&key_s).unwrap().root_key()
            );
        }

        // 5. strict rejects classical in both directions.
        for (cp, sp) in [("strict", "off"), ("off", "strict")] {
            let res = run_peer_conn_handshake(
                cp,
                sp,
                Arc::new(PeerSessionStore::new()),
                Arc::new(PeerSessionStore::new()),
                None,
            )
            .await;
            assert!(
                res.is_err(),
                "strict policy ({cp} <-> {sp}) must reject classical"
            );
        }
    }

    #[test]
    fn secure_mode_filter_drops_spoofed_plaintext_and_tags_direct_decrypt() {
        let filter = PeerSessionTunnelFilter::new_with_peer(20, true);
        filter.set_peer_id(10);
        let session = Arc::new(PeerSession::new(
            10,
            [0x42u8; 32],
            1,
            1,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        filter.set_session(session.clone());

        // 1. Plaintext spoofed packet (from_peer_id != link peer_id, is_encrypted == false) must be dropped.
        let mut spoofed = ZCPacket::new_with_payload(b"spoofed-plaintext");
        spoofed.fill_peer_manager_hdr(99, 20, PacketType::Data as u8);
        assert!(
            filter.after_received(Ok(spoofed)).is_none(),
            "plaintext packet with spoofed from_peer_id must be dropped in secure_mode"
        );

        // 2. Relayed encrypted packet (from_peer_id != link peer_id, is_encrypted == true) passes through untagged.
        let mut relayed = ZCPacket::new_with_payload(b"relayed-ciphertext");
        relayed.fill_peer_manager_hdr(99, 20, PacketType::Data as u8);
        relayed
            .mut_peer_manager_header()
            .unwrap()
            .set_encrypted(true);
        let relayed_out = filter
            .after_received(Ok(relayed))
            .expect("encrypted relayed packet must pass through to relay_peer_map")
            .unwrap();
        assert!(relayed_out.peer_session.is_none());
        assert!(relayed_out.peer_manager_header().unwrap().is_encrypted());

        // 3. Direct plaintext packet (is_encrypted == false) must also be dropped in secure_mode.
        let mut direct_plain = ZCPacket::new_with_payload(b"direct-plaintext");
        direct_plain.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        assert!(
            filter.after_received(Ok(direct_plain)).is_none(),
            "unencrypted direct packet must be dropped in secure_mode"
        );

        // 4. Direct encrypted packet is decrypted cleanly.
        let mut direct = ZCPacket::new_with_payload(b"direct-secret");
        direct.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        session.encrypt_payload(10, 20, &mut direct).unwrap();
        let direct_out = filter
            .after_received(Ok(direct))
            .expect("valid direct encrypted packet must decrypt")
            .unwrap();
        assert_eq!(direct_out.payload(), b"direct-secret");
        assert!(!direct_out.peer_manager_header().unwrap().is_encrypted());
        assert!(direct_out.peer_session.is_none());
    }

    async fn run_tunnel_info_handshake(
        client_ctx: ArcPeerContext,
        server_ctx: ArcPeerContext,
        client_info: Option<TunnelInfo>,
        server_info: Option<TunnelInfo>,
        client_require_pqc_over_proxy: bool,
        client_require_encryption_over_proxy: bool,
    ) -> Result<(PeerConn, PeerConn), Error> {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (local, remote) = create_ring_socket_pair(16);
        let mut client = PeerConn::new_with_peer_id_hint_and_origin(
            10,
            client_ctx.clone(),
            Box::new(RingTunnel::new(local, client_info)),
            None,
            Arc::new(PeerSessionStore::new()),
            PeerConnectionOrigin::Manual,
        );
        client.require_pqc_over_proxy = client_require_pqc_over_proxy;
        client.require_encryption_over_proxy = client_require_encryption_over_proxy;

        let mut server = PeerConn::new_with_peer_id_hint_and_origin(
            20,
            server_ctx.clone(),
            Box::new(RingTunnel::new(remote, server_info)),
            None,
            Arc::new(PeerSessionStore::new()),
            PeerConnectionOrigin::Listener,
        );

        let (c_res, s_res) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        c_res?;
        s_res?;
        client.commit_session(&client_ctx)?;
        server.commit_session(&server_ctx)?;
        Ok((client, server))
    }

    #[tokio::test]
    async fn untrusted_proxy_link_enforces_mlkem768_pqc_and_rejects_classical_downgrade() {
        let proxy_info = Some(TunnelInfo {
            tunnel_type: "tcp+proxy".to_owned(),
            remote_addr: Some(crate::proto::common::Url {
                url: "tcp://203.0.113.10:11010?proxy=zone:hk".to_owned(),
            }),
            ..Default::default()
        });
        let direct_info = Some(TunnelInfo {
            tunnel_type: "tcp".to_owned(),
            remote_addr: Some(crate::proto::common::Url {
                url: "tcp://203.0.113.10:11010".to_owned(),
            }),
            ..Default::default()
        });

        // 1. Proxied link with require_pqc_over_proxy=true succeeds when remote supports ML-KEM-768,
        //    even if global enable_encryption is false (secure_mode PeerSessionTunnelFilter encrypts data).
        let (c_pqc, s_pqc) = run_tunnel_info_handshake(
            pqc_test_context(11, "hybrid_prefer"),
            pqc_test_context(22, "hybrid_prefer"),
            proxy_info.clone(),
            direct_info.clone(),
            true,
            true,
        )
        .await
        .expect("proxied link against PQC responder must succeed with ML-KEM-768");
        assert!(c_pqc.is_untrusted_proxy_link());
        assert!(c_pqc.is_pqc_session());
        assert!(s_pqc.is_pqc_session());

        // 2. Proxied link with require_pqc_over_proxy=true rejects classical-only responder
        //    even when local pqc_policy is "hybrid_prefer" (default) or "off".
        for local_policy in ["hybrid_prefer", "off"] {
            let err = run_tunnel_info_handshake(
                pqc_test_context(11, local_policy),
                pqc_test_context(22, "off"),
                proxy_info.clone(),
                direct_info.clone(),
                true,
                true,
            )
            .await
            .expect_err("proxied link must reject classical-only responder");
            let msg = format!("{err:?}");
            assert!(
                msg.contains("refusing classical-only handshake over untrusted proxy link; remote peer must support ML-KEM-768 PQC"),
                "unexpected error for local_policy={local_policy}: {msg}"
            );
        }

        // 3. Direct non-proxied link still allows classical fallback when global ET_REQUIRE_PQC is false.
        let (c_direct, s_direct) = run_tunnel_info_handshake(
            pqc_test_context(11, "hybrid_prefer"),
            pqc_test_context(22, "off"),
            direct_info.clone(),
            direct_info.clone(),
            true,
            true,
        )
        .await
        .expect("direct link must keep classical fallback for legacy peers");
        assert!(!c_direct.is_untrusted_proxy_link());
        assert!(!c_direct.is_pqc_session());
        assert!(!s_direct.is_pqc_session());
    }

    #[tokio::test]
    async fn untrusted_proxy_link_rejects_unencrypted_handshake_when_encryption_disabled() {
        let proxy_info = Some(TunnelInfo {
            tunnel_type: "tcp+proxy".to_owned(),
            remote_addr: Some(crate::proto::common::Url {
                url: "tcp://203.0.113.10:11010?proxy=zone:hk".to_owned(),
            }),
            ..Default::default()
        });

        let plaintext_ctx = || -> ArcPeerContext {
            let inner = NoopPeerContext::new(NetworkIdentity {
                network_name: "plain-net".to_owned(),
                network_secret: Some("plain-secret".to_owned()),
                network_secret_digest: None,
            });
            Arc::new(PqcTestPeerContext {
                inner,
                flags: crate::proto::common::Flags {
                    enable_encryption: false,
                    ..Default::default()
                },
            })
        };

        // Even if PQC over proxy is explicitly opted out, plaintext data plane is still refused
        // when require_encryption_over_proxy is true.
        let err = run_tunnel_info_handshake(
            plaintext_ctx(),
            plaintext_ctx(),
            proxy_info,
            None,
            false,
            true,
        )
        .await
        .expect_err("proxied link must refuse unencrypted handshake when enable_encryption=false");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("refusing unencrypted handshake over untrusted proxy link"),
            "unexpected error: {msg}"
        );
    }

    #[tokio::test]
    async fn peer_conn_respects_loaded_toml_security_config_require_pqc_over_proxy() {
        use crate::{
            config::{runtime::CoreRuntimeConfigStore, toml::TomlConfig},
            instance::CoreInstanceConfig,
            peers::context::{CorePeerContext, CorePeerContextAdapters},
            tunnel::ring::{RingTunnel, create_ring_socket_pair},
        };

        let build_ctx_from_toml = |toml_str: &str| -> ArcPeerContext {
            let toml_cfg = TomlConfig::new_from_str(toml_str).unwrap();
            let normalized = CoreInstanceConfig::from_toml(&toml_cfg).unwrap();
            let store = CoreRuntimeConfigStore::new(
                normalized.connectivity.runtime,
                Arc::new(normalized.peer.snapshot),
            );
            Arc::new(CorePeerContext::new(
                store,
                Arc::new(()),
                CorePeerContextAdapters {
                    stun_info_source: None,
                    events: Arc::new(()),
                    credential_storage: None,
                },
            ))
        };

        let proxy_info = Some(TunnelInfo {
            tunnel_type: "tcp+proxy".to_owned(),
            remote_addr: Some(crate::proto::common::Url {
                url: "tcp://198.51.100.2:14010?proxy=zone:hk".to_owned(),
            }),
            ..Default::default()
        });

        // 1. Default TOML (no [security] opt-out, no [secure_mode]) fails closed with actionable error.
        let default_ctx = build_ctx_from_toml(
            r#"
[network_identity]
network_name = "toml-sec-test"
network_secret = "toml-sec-secret"
"#,
        );
        let (local1, remote1) = create_ring_socket_pair(16);
        let mut client_default = PeerConn::new(
            101,
            default_ctx.clone(),
            Box::new(RingTunnel::new(local1, proxy_info.clone())),
            Arc::new(PeerSessionStore::new()),
        );
        let mut server_default = PeerConn::new(
            202,
            default_ctx.clone(),
            Box::new(RingTunnel::new(remote1, None)),
            Arc::new(PeerSessionStore::new()),
        );
        assert!(client_default.require_pqc_over_proxy);
        let (c_res, _) = tokio::join!(
            client_default.do_handshake_as_client(),
            server_default.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        let err_msg = format!("{:?}", c_res.expect_err("default TOML must fail closed"));
        assert!(
            err_msg.contains(
                "refusing classical-only handshake over untrusted proxy link; enable [secure_mode] for ML-KEM-768 PQC or explicitly set [security] require_pqc_over_proxy = false"
            ),
            "unexpected error: {err_msg}"
        );

        // 2. Explicit TOML `[security]\nrequire_pqc_over_proxy = false` is wired into PeerConn::new
        //    and allows legacy handshake over proxy when inner encryption is enabled.
        let opt_out_ctx = build_ctx_from_toml(
            r#"
[network_identity]
network_name = "toml-sec-test"
network_secret = "toml-sec-secret"

[security]
require_pqc_over_proxy = false
"#,
        );
        let (local2, remote2) = create_ring_socket_pair(16);
        let mut client_opt_out = PeerConn::new(
            103,
            opt_out_ctx.clone(),
            Box::new(RingTunnel::new(local2, proxy_info)),
            Arc::new(PeerSessionStore::new()),
        );
        let mut server_opt_out = PeerConn::new(
            204,
            opt_out_ctx.clone(),
            Box::new(RingTunnel::new(remote2, None)),
            Arc::new(PeerSessionStore::new()),
        );
        assert!(!client_opt_out.require_pqc_over_proxy);
        let (c_res2, s_res2) = tokio::join!(
            client_opt_out.do_handshake_as_client(),
            server_opt_out.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        c_res2.expect("TOML require_pqc_over_proxy = false must allow legacy handshake");
        s_res2.expect("server handshake must succeed");
    }

    #[tokio::test(start_paused = true)]
    async fn sustained_buffer_full_wedge_closes_conn_while_brief_burst_and_recovery_do_not() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};
        use futures::FutureExt;

        let packet = |kind| {
            let mut pkt = ZCPacket::new_with_payload(b"wedged");
            pkt.fill_peer_manager_hdr(1, 2, kind as u8);
            pkt
        };

        // 1. Brief BufferFull burst (< 10s) must NOT close the connection; heartbeats
        //    succeeding in between must NOT reset the data-plane wedge timer; once
        //    BufferFull persists > 10s with zero successful ordinary sends, close fires.
        let (local, remote) = create_ring_socket_pair(1);
        let (mut remote_rx, _remote_tx) = remote.split();
        let conn = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            Box::new(RingTunnel::new(
                local,
                Some(TunnelInfo {
                    tunnel_type: "udp".to_owned(),
                    ..Default::default()
                }),
            )),
            Arc::new(PeerSessionStore::new()),
        );
        // Wedge the writer on the unread 1-slot ring socket and completely fill the
        // ordinary queue so every subsequent non-heartbeat send hits BufferFull even
        // across tokio::time::advance() yields, while heartbeats still pass.
        while conn.sink.try_send(packet(PacketType::Data)).is_ok() {}
        tokio::task::yield_now().await;
        while conn.sink.try_send(packet(PacketType::Data)).is_ok() {}
        // t = 0s: first BufferFull starts the wedge timer.
        assert!(matches!(
            conn.send_msg(packet(PacketType::Data)).now_or_never(),
            Some(Err(Error::Tunnel(TunnelError::BufferFull)))
        ));
        assert!(!conn.is_closed());

        // t = 5s: brief burst still does not close, and a green heartbeat does not reset the timer.
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(matches!(
            conn.send_msg(packet(PacketType::Data)).now_or_never(),
            Some(Err(Error::Tunnel(TunnelError::BufferFull)))
        ));
        assert!(!conn.is_closed());
        conn.send_msg(packet(PacketType::Ping))
            .now_or_never()
            .unwrap()
            .unwrap();
        assert!(!conn.is_closed());

        let wedge_timeout = conn.buffer_full_wedge_timeout;
        assert!(
            wedge_timeout >= Duration::from_secs(BUFFER_FULL_WEDGE_TIMEOUT_MIN_SECS)
                && wedge_timeout <= Duration::from_secs(BUFFER_FULL_WEDGE_TIMEOUT_MAX_SECS),
            "expected jittered wedge timeout in 12..=20s, got {:?}",
            wedge_timeout
        );

        // Drain 1 frame from the ring socket at t = 5s so MpscTunnel's 7s write
        // timeout resets while the ordinary queue remains full (zero successful
        // PeerConn::send_msg ordinary sends).
        assert!(remote_rx.next().await.is_some());
        tokio::time::sleep(Duration::from_millis(10)).await;
        while conn.sink.try_send(packet(PacketType::Data)).is_ok() {}

        // Advance to 1s before this connection's jittered wedge timeout: must remain open.
        // Keep draining 1 frame every 5s so MpscTunnel's 7s write timeout does not fire first.
        let mut elapsed = Duration::from_secs(5) + Duration::from_millis(10);
        let pre_close_target = wedge_timeout - Duration::from_secs(1);
        while elapsed < pre_close_target {
            let step = (pre_close_target - elapsed).min(Duration::from_secs(5));
            tokio::time::advance(step).await;
            elapsed += step;
            assert!(matches!(
                conn.send_msg(packet(PacketType::Data)).now_or_never(),
                Some(Err(Error::Tunnel(TunnelError::BufferFull)))
            ));
            assert!(!conn.is_closed());
            if elapsed < pre_close_target {
                assert!(remote_rx.next().await.is_some());
                tokio::time::sleep(Duration::from_millis(10)).await;
                elapsed += Duration::from_millis(10);
                while conn.sink.try_send(packet(PacketType::Data)).is_ok() {}
            }
        }

        // Advance past this connection's jittered wedge timeout: must close!
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(matches!(
            conn.send_msg(packet(PacketType::Data)).now_or_never(),
            Some(Err(Error::Tunnel(TunnelError::BufferFull)))
        ));
        assert!(
            conn.is_closed(),
            "sustained >{:?} BufferFull wedge must trigger notify_close()",
            wedge_timeout
        );

        // 2. A successful ordinary send resets the wedge timer so intermittent congestion
        //    never falsely closes the connection.
        let (local2, remote2) = create_ring_socket_pair(1);
        let (mut remote2_rx, _remote2_tx) = remote2.split();
        let mut conn2 = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            Box::new(RingTunnel::new(
                local2,
                Some(TunnelInfo {
                    tunnel_type: "udp".to_owned(),
                    ..Default::default()
                }),
            )),
            Arc::new(PeerSessionStore::new()),
        );
        // Use a 1-permit network semaphore + wedged writer so we can toggle BufferFull on/off deterministically.
        let net_slots = Arc::new(tokio::sync::Semaphore::new(1));
        conn2.set_network_queue_slots(net_slots.clone());
        let held_permit = net_slots.clone().acquire_owned().await.unwrap();
        while conn2.sink.try_send(packet(PacketType::Data)).is_ok() {}
        tokio::task::yield_now().await;
        while conn2.sink.try_send(packet(PacketType::Data)).is_ok() {}

        // t = 0s: BufferFull starts timer.
        assert!(matches!(
            conn2.send_msg(packet(PacketType::Data)).now_or_never(),
            Some(Err(Error::Tunnel(TunnelError::BufferFull)))
        ));
        assert!(!conn2.is_closed());

        // t = 6s: drain 1 frame to keep MpscTunnel alive past t = 12s, and release permit
        // so an ordinary send succeeds and resets the wedge timer.
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(remote2_rx.next().await.is_some());
        tokio::time::sleep(Duration::from_millis(10)).await;
        while conn2.sink.try_send(packet(PacketType::Data)).is_ok() {}
        drop(held_permit);
        conn2
            .send_msg(packet(PacketType::Data))
            .now_or_never()
            .unwrap()
            .unwrap();
        assert!(!conn2.is_closed());

        // Now queue has 0 remaining permits because the successful send holds the 1 permit;
        // t = 6s starts a brand new BufferFull streak.
        assert!(matches!(
            conn2.send_msg(packet(PacketType::Data)).now_or_never(),
            Some(Err(Error::Tunnel(TunnelError::BufferFull)))
        ));
        assert!(!conn2.is_closed());

        // t = 12s (6s into the new streak, 12s since the old one): must still be open!
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(matches!(
            conn2.send_msg(packet(PacketType::Data)).now_or_never(),
            Some(Err(Error::Tunnel(TunnelError::BufferFull)))
        ));
        assert!(
            !conn2.is_closed(),
            "successful ordinary send must have reset the BufferFull wedge timer"
        );
    }

    #[test]
    fn buffer_full_wedge_timeout_is_jittered_in_12_to_20s_range() {
        let mut distinct = std::collections::HashSet::new();
        for _ in 0..64 {
            let id = PeerConnId::new_v4();
            let t1 = buffer_full_wedge_timeout_for_conn(id);
            let t2 = buffer_full_wedge_timeout_for_conn(id);
            assert_eq!(t1, t2, "jitter must be deterministic per conn_id");
            assert!(
                t1 >= Duration::from_secs(BUFFER_FULL_WEDGE_TIMEOUT_MIN_SECS)
                    && t1 <= Duration::from_secs(BUFFER_FULL_WEDGE_TIMEOUT_MAX_SECS),
                "jittered timeout out of 12..=20s range: {:?}",
                t1
            );
            distinct.insert(t1);
        }
        assert!(
            distinct.len() > 16,
            "expected diverse jitter spread across 64 conn_ids, got only {} distinct values",
            distinct.len()
        );
    }
}
