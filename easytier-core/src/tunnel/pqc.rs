//! Pure-Rust Hybrid Post-Quantum Key Exchange (`X25519 + ML-KEM-768`) and
//! handshake micro-chunking for MTU-safe transport.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use anyhow::{anyhow, ensure};
use hmac::{Hmac, Mac};
use ml_kem::{
    B32, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, Seed,
};
use quanta::Instant;
use rand::RngCore as _;
use sha2::{Digest, Sha256};

use crate::config::PeerId;
use crate::packet::{PacketType, ZCPacket};

type HmacSha256 = Hmac<Sha256>;

/// Feature advertised in `PeerConnNoiseMsg1Pb.features` / `PeerConnNoiseMsg2Pb.features`.
pub const PQC_FEATURE_MLKEM768_V1: &str = "pqc-mlkem768-v1";

/// ML-KEM-768 encapsulation key length (FIPS 203).
pub const MLKEM768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length (FIPS 203).
pub const MLKEM768_CT_LEN: usize = 1088;
/// ML-KEM-768 shared secret length (FIPS 203).
pub const MLKEM768_SS_LEN: usize = 32;

/// HKDF-SHA256 info domain separator for hybrid root key derivation.
pub const HYBRID_KDF_INFO: &[u8] = b"et-hybrid-x25519-mlkem768-v1";

/// Default maximum chunk payload bytes (excluding 4B chunk header & outer headers).
/// A ~1340B PQ handshake splits into 2 chunks of ~670B payload each (~745B on IPv6 UDP wire),
/// staying well within the 1280B IPv6 minimum PMTU without IP fragmentation.
pub const DEFAULT_HANDSHAKE_CHUNK_PAYLOAD: usize = 900;

/// Chunk header size: `[hs_id: u16 (LE), idx: u8, total: u8]`.
pub const HANDSHAKE_CHUNK_HEADER_LEN: usize = 4;

const MAX_PENDING_HANDSHAKES: usize = 64;
const MAX_CHUNKS_PER_HANDSHAKE: u8 = 16;
const MAX_REASSEMBLED_BYTES: usize = 16 * 1024;
const DEFAULT_ASSEMBLER_TTL: Duration = Duration::from_secs(10);

static NEXT_HANDSHAKE_ID: AtomicU16 = AtomicU16::new(1);

/// When truthy, forces strict PQC: classical handshakes are rejected on first contact.
pub const ENV_REQUIRE_PQC: &str = "ET_REQUIRE_PQC";

/// Hybrid PQC policy controlled by `Flags.pqc_policy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PqcPolicy {
    /// Prefer hybrid `X25519 + ML-KEM-768`, falling back to classical X25519
    /// when communicating with legacy/upstream peers.
    #[default]
    HybridPrefer,
    /// Require hybrid `X25519 + ML-KEM-768`; reject classical-only peers.
    Strict,
    /// Disable ML-KEM-768 and use classical X25519 only.
    Off,
}

impl PqcPolicy {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Self::Strict,
            "off" | "disabled" | "none" => Self::Off,
            "" | "hybrid_prefer" | "prefer" | "hybrid" => Self::HybridPrefer,
            _ => Self::HybridPrefer,
        }
    }

    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }

    pub fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }

    /// Parses `raw`, escalating to [`Self::Strict`] when `require_pqc` is set so
    /// that both initiator and responder fail closed on classical handshakes.
    pub fn parse_with_require(raw: &str, require_pqc: bool) -> Self {
        if require_pqc {
            Self::Strict
        } else {
            Self::parse(raw)
        }
    }

    /// The policy in force for this process: `raw` escalated by `ET_REQUIRE_PQC`.
    /// Every handshake path must use this rather than [`Self::parse`].
    pub fn effective(raw: &str) -> Self {
        Self::parse_with_require(raw, Self::require_pqc_from_env())
    }

    /// Resolves the effective PQC policy for a specific link without reading env vars.
    ///
    /// Untrusted/proxied links escalate to [`Self::Strict`] whenever
    /// `require_pqc_over_proxy` is true, while direct non-proxied links preserve
    /// the global policy (`raw` + `global_require_pqc`).
    pub fn resolve_for_link(
        raw: &str,
        global_require_pqc: bool,
        is_untrusted_proxy: bool,
        require_pqc_over_proxy: bool,
    ) -> Self {
        let force_strict = global_require_pqc || (is_untrusted_proxy && require_pqc_over_proxy);
        Self::parse_with_require(raw, force_strict)
    }

    /// Resolves the effective PQC policy for a specific link using `ET_REQUIRE_PQC`
    /// plus per-link untrusted proxy enforcement.
    pub fn effective_for_link(
        raw: &str,
        is_untrusted_proxy: bool,
        require_pqc_over_proxy: bool,
    ) -> Self {
        Self::resolve_for_link(
            raw,
            Self::require_pqc_from_env(),
            is_untrusted_proxy,
            require_pqc_over_proxy,
        )
    }

    /// Reads `ET_REQUIRE_PQC` (default `false`).
    pub fn require_pqc_from_env() -> bool {
        std::env::var(ENV_REQUIRE_PQC).is_ok_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
    }
}

/// Bridges workspace `rand::rngs::OsRng` (`rand 0.8.8`) to `ml-kem 0.3.7`
/// without enabling `ml-kem`'s `getrandom` feature (keeping WASM builds clean).
#[derive(Default, Clone, Copy)]
pub struct CoreOsRng;

impl CoreOsRng {
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        rand::rngs::OsRng.fill_bytes(dest);
    }

    pub fn gen_seed(&mut self) -> Seed {
        let mut bytes = [0u8; 64];
        self.fill_bytes(&mut bytes);
        Seed::from(bytes)
    }

    pub fn gen_b32(&mut self) -> B32 {
        let mut bytes = [0u8; 32];
        self.fill_bytes(&mut bytes);
        B32::from(bytes)
    }
}

/// Ephemeral ML-KEM-768 keypair generated by the handshake initiator.
pub struct MlKem768Keypair {
    dk: DecapsulationKey<MlKem768>,
    ek_bytes: Vec<u8>,
}

impl std::fmt::Debug for MlKem768Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem768Keypair")
            .field("ek_len", &self.ek_bytes.len())
            .finish_non_exhaustive()
    }
}

impl MlKem768Keypair {
    pub fn generate() -> Self {
        let mut rng = CoreOsRng;
        let seed = rng.gen_seed();
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
        let ek_bytes = dk.encapsulation_key().to_bytes().as_slice().to_vec();
        debug_assert_eq!(ek_bytes.len(), MLKEM768_EK_LEN);
        Self { dk, ek_bytes }
    }

    pub fn encapsulation_key_bytes(&self) -> &[u8] {
        &self.ek_bytes
    }

    pub fn decapsulation_key(&self) -> &DecapsulationKey<MlKem768> {
        &self.dk
    }

    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<[u8; MLKEM768_SS_LEN], anyhow::Error> {
        decapsulate(&self.dk, ct_bytes)
    }
}

/// Encapsulate a fresh 32-byte shared secret to a remote ML-KEM-768 encapsulation key.
pub fn encapsulate(ek_bytes: &[u8]) -> Result<(Vec<u8>, [u8; MLKEM768_SS_LEN]), anyhow::Error> {
    ensure!(
        ek_bytes.len() == MLKEM768_EK_LEN,
        "invalid ML-KEM-768 encapsulation key length: expected {}, got {}",
        MLKEM768_EK_LEN,
        ek_bytes.len()
    );
    let ek_arr = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(ek_bytes)
        .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key slice"))?;
    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
        .map_err(|_| anyhow!("ML-KEM-768 encapsulation key validation failed"))?;

    let mut rng = CoreOsRng;
    let m = rng.gen_b32();
    let (ct, ss) = ek.encapsulate_deterministic(&m);

    let mut ss_out = [0u8; MLKEM768_SS_LEN];
    ss_out.copy_from_slice(ss.as_slice());
    let ct_vec = ct.as_slice().to_vec();
    debug_assert_eq!(ct_vec.len(), MLKEM768_CT_LEN);
    Ok((ct_vec, ss_out))
}

/// Decapsulate an ML-KEM-768 ciphertext using the initiator's decapsulation key.
pub fn decapsulate(
    dk: &DecapsulationKey<MlKem768>,
    ct_bytes: &[u8],
) -> Result<[u8; MLKEM768_SS_LEN], anyhow::Error> {
    ensure!(
        ct_bytes.len() == MLKEM768_CT_LEN,
        "invalid ML-KEM-768 ciphertext length: expected {}, got {}",
        MLKEM768_CT_LEN,
        ct_bytes.len()
    );
    let ct = Ciphertext::<MlKem768>::try_from(ct_bytes)
        .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext slice"))?;
    let ss = dk.decapsulate(&ct);
    let mut ss_out = [0u8; MLKEM768_SS_LEN];
    ss_out.copy_from_slice(ss.as_slice());
    Ok(ss_out)
}

/// Derive a 32-byte hybrid session root key combining the classical Noise-protected
/// `base_root_key_32` and the ML-KEM-768 shared secret `ss_pq_32`, bound to
/// `ek_bytes`, `ct_bytes`, `handshake_hash`, and `psk_bind_32` via RFC 5869 HKDF-SHA256.
pub fn derive_hybrid_root_key(
    base_root_key_32: &[u8; 32],
    ss_pq_32: &[u8; 32],
    ek_bytes: &[u8],
    ct_bytes: &[u8],
    handshake_hash: &[u8],
    psk_bind_32: &[u8; 32],
) -> [u8; 32] {
    // 1. Transcript salt = SHA-256(len||handshake_hash || len||ek || len||ct || psk_bind_32)
    let mut salt_hasher = Sha256::new();
    salt_hasher.update((handshake_hash.len() as u32).to_le_bytes());
    salt_hasher.update(handshake_hash);
    salt_hasher.update((ek_bytes.len() as u32).to_le_bytes());
    salt_hasher.update(ek_bytes);
    salt_hasher.update((ct_bytes.len() as u32).to_le_bytes());
    salt_hasher.update(ct_bytes);
    salt_hasher.update(psk_bind_32);
    let salt = salt_hasher.finalize();

    // 2. HKDF-Extract(salt, IKM = base_root_key_32 || ss_pq_32)
    let mut extract = <HmacSha256 as Mac>::new_from_slice(&salt).expect("HMAC accepts any key");
    extract.update(base_root_key_32);
    extract.update(ss_pq_32);
    let prk = extract.finalize().into_bytes();

    // 3. HKDF-Expand(PRK, info = HYBRID_KDF_INFO, L = 32)
    let mut expand = <HmacSha256 as Mac>::new_from_slice(&prk).expect("HMAC accepts any key");
    expand.update(HYBRID_KDF_INFO);
    expand.update(&[1u8]);
    let okm = expand.finalize().into_bytes();

    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    out
}

/// Split an oversized handshake `ZCPacket` into `PacketType::HandshakeChunk` packets
/// so each chunk stays below `max_chunk_payload` (+ 4B chunk header + outer headers).
///
/// Packets whose payload is already `<= max_chunk_payload` are returned untouched
/// for zero overhead and full backward compatibility with upstream peers.
pub fn chunk_handshake_packet(pkt: ZCPacket, max_chunk_payload: usize) -> Vec<ZCPacket> {
    let max_chunk_payload = max_chunk_payload.max(64);
    if pkt.payload().len() <= max_chunk_payload {
        return vec![pkt];
    }

    let Some(orig_hdr) = pkt.peer_manager_header().cloned() else {
        return vec![pkt];
    };

    // Inner stream: [orig_packet_type: u8, orig_payload...]
    let orig_payload = pkt.payload();
    let total_inner_len = 1 + orig_payload.len();
    let chunk_count = total_inner_len.div_ceil(max_chunk_payload);
    if chunk_count > MAX_CHUNKS_PER_HANDSHAKE as usize {
        // Should not happen for ML-KEM-768 (~1.3KB -> 2 chunks). Fall back to unchunked.
        return vec![pkt];
    }

    // Balance chunk sizes evenly so e.g. 1340B -> two ~670B chunks instead of 900B + 440B.
    let balanced_chunk_size = total_inner_len.div_ceil(chunk_count);
    let total = chunk_count as u8;
    let hs_id = NEXT_HANDSHAKE_ID.fetch_add(1, Ordering::Relaxed);

    let mut inner = Vec::with_capacity(total_inner_len);
    inner.push(orig_hdr.packet_type);
    inner.extend_from_slice(orig_payload);

    let from_peer_id = orig_hdr.from_peer_id.get();
    let to_peer_id = orig_hdr.to_peer_id.get();
    let orig_flags = orig_hdr.flags;

    let mut chunks = Vec::with_capacity(chunk_count);
    for (idx, slice) in inner.chunks(balanced_chunk_size).enumerate() {
        let mut chunk_payload = Vec::with_capacity(HANDSHAKE_CHUNK_HEADER_LEN + slice.len());
        chunk_payload.extend_from_slice(&hs_id.to_le_bytes());
        chunk_payload.push(idx as u8);
        chunk_payload.push(total);
        chunk_payload.extend_from_slice(slice);

        let mut chunk_pkt = ZCPacket::new_with_payload(&chunk_payload);
        chunk_pkt.fill_peer_manager_hdr(from_peer_id, to_peer_id, PacketType::HandshakeChunk as u8);
        if let Some(hdr) = chunk_pkt.mut_peer_manager_header() {
            hdr.flags = orig_flags;
        }
        chunks.push(chunk_pkt);
    }

    chunks
}

struct PendingHandshakeChunks {
    created_at: Instant,
    total: u8,
    received: u8,
    total_bytes: usize,
    parts: Vec<Option<Vec<u8>>>,
}

/// Bounded, TTL-evicting reassembler for `PacketType::HandshakeChunk` packets.
pub struct HandshakeChunkAssembler {
    pending: HashMap<(PeerId, u16), PendingHandshakeChunks>,
    ttl: Duration,
    max_pending: usize,
}

impl Default for HandshakeChunkAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakeChunkAssembler {
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_ASSEMBLER_TTL, MAX_PENDING_HANDSHAKES)
    }

    pub fn with_limits(ttl: Duration, max_pending: usize) -> Self {
        Self {
            pending: HashMap::new(),
            ttl,
            max_pending: max_pending.max(1),
        }
    }

    /// Feed a `PacketType::HandshakeChunk` packet. Returns `Ok(Some(reassembled_pkt))`
    /// once all chunks have arrived, `Ok(None)` while waiting for more chunks,
    /// or `Err` on malformed chunk headers.
    pub fn push(&mut self, pkt: &ZCPacket) -> Result<Option<ZCPacket>, anyhow::Error> {
        let now = Instant::now();
        self.evict_expired(now);

        let hdr = pkt
            .peer_manager_header()
            .ok_or_else(|| anyhow!("handshake chunk missing peer manager header"))?;
        ensure!(
            hdr.packet_type == PacketType::HandshakeChunk as u8,
            "expected HandshakeChunk packet type, got {}",
            hdr.packet_type
        );

        let payload = pkt.payload();
        ensure!(
            payload.len() > HANDSHAKE_CHUNK_HEADER_LEN,
            "handshake chunk payload too short: {}",
            payload.len()
        );

        let hs_id = u16::from_le_bytes([payload[0], payload[1]]);
        let idx = payload[2];
        let total = payload[3];
        let data = &payload[HANDSHAKE_CHUNK_HEADER_LEN..];

        ensure!(
            total >= 1 && total <= MAX_CHUNKS_PER_HANDSHAKE,
            "invalid handshake chunk total: {}",
            total
        );
        ensure!(
            idx < total,
            "invalid handshake chunk idx {} >= total {}",
            idx,
            total
        );

        let from_peer_id = hdr.from_peer_id.get();
        let to_peer_id = hdr.to_peer_id.get();
        let orig_flags = hdr.flags;
        let orig_forward_counter = hdr.forward_counter;
        let key = (from_peer_id, hs_id);

        if !self.pending.contains_key(&key) {
            if self.pending.len() >= self.max_pending {
                // Evict the oldest pending entry to stay strictly bounded.
                if let Some(oldest_key) = self
                    .pending
                    .iter()
                    .min_by_key(|(_, v)| v.created_at)
                    .map(|(k, _)| *k)
                {
                    self.pending.remove(&oldest_key);
                }
            }
            self.pending.insert(
                key,
                PendingHandshakeChunks {
                    created_at: now,
                    total,
                    received: 0,
                    total_bytes: 0,
                    parts: vec![None; total as usize],
                },
            );
        }

        let entry = self.pending.get_mut(&key).unwrap();
        if entry.total != total {
            let expected_total = entry.total;
            self.pending.remove(&key);
            return Err(anyhow!(
                "handshake chunk total mismatch: expected {}, got {}",
                expected_total,
                total
            ));
        }

        if entry.parts[idx as usize].is_none() {
            let new_total_bytes = entry.total_bytes.saturating_add(data.len());
            if new_total_bytes > MAX_REASSEMBLED_BYTES {
                self.pending.remove(&key);
                return Err(anyhow!(
                    "reassembled handshake exceeds max size: {}",
                    new_total_bytes
                ));
            }
            entry.parts[idx as usize] = Some(data.to_vec());
            entry.received += 1;
            entry.total_bytes = new_total_bytes;
        }

        if entry.received < entry.total {
            return Ok(None);
        }

        let completed = self.pending.remove(&key).unwrap();
        let mut inner = Vec::with_capacity(completed.total_bytes);
        for part in completed.parts {
            if let Some(bytes) = part {
                inner.extend_from_slice(&bytes);
            }
        }
        ensure!(!inner.is_empty(), "empty reassembled handshake payload");

        let orig_packet_type = inner[0];
        let is_allowed_handshake_type = orig_packet_type == PacketType::NoiseHandshakeMsg1 as u8
            || orig_packet_type == PacketType::NoiseHandshakeMsg2 as u8
            || orig_packet_type == PacketType::NoiseHandshakeMsg3 as u8
            || orig_packet_type == PacketType::RelayHandshake as u8
            || orig_packet_type == PacketType::RelayHandshakeAck as u8;
        ensure!(
            is_allowed_handshake_type,
            "disallowed reassembled handshake packet type: {}",
            orig_packet_type
        );
        let mut rebuilt = ZCPacket::new_with_payload(&inner[1..]);
        rebuilt.fill_peer_manager_hdr(from_peer_id, to_peer_id, orig_packet_type);
        if let Some(rebuilt_hdr) = rebuilt.mut_peer_manager_header() {
            rebuilt_hdr.flags = orig_flags;
            rebuilt_hdr.forward_counter = orig_forward_counter;
        }
        Ok(Some(rebuilt))
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    fn evict_expired(&mut self, now: Instant) {
        self.pending
            .retain(|_, v| now.saturating_duration_since(v.created_at) < self.ttl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem768_keygen_encaps_decaps_roundtrip() {
        let kp = MlKem768Keypair::generate();
        assert_eq!(kp.encapsulation_key_bytes().len(), MLKEM768_EK_LEN);

        let (ct, ss_enc) = encapsulate(kp.encapsulation_key_bytes()).unwrap();
        assert_eq!(ct.len(), MLKEM768_CT_LEN);

        let ss_dec = kp.decapsulate(&ct).unwrap();
        assert_eq!(ss_enc, ss_dec);

        // Wrong keypair yields different shared secret (implicit rejection).
        let other = MlKem768Keypair::generate();
        let ss_other = other.decapsulate(&ct).unwrap();
        assert_ne!(ss_enc, ss_other);

        // Invalid lengths are rejected cleanly.
        assert!(encapsulate(&[0u8; 32]).is_err());
        assert!(kp.decapsulate(&[0u8; 32]).is_err());
    }

    #[test]
    fn hybrid_kdf_is_deterministic_and_rejects_mismatches() {
        let base = [0x11u8; 32];
        let ss = [0x22u8; 32];
        let ek = vec![0x33u8; MLKEM768_EK_LEN];
        let ct = vec![0x44u8; MLKEM768_CT_LEN];
        let hash = [0x55u8; 32];
        let psk = [0x66u8; 32];

        let k1 = derive_hybrid_root_key(&base, &ss, &ek, &ct, &hash, &psk);
        let k2 = derive_hybrid_root_key(&base, &ss, &ek, &ct, &hash, &psk);
        assert_eq!(k1, k2);
        assert_ne!(k1, base);
        assert_ne!(k1, ss);

        // Perturbing any input changes the derived root key.
        let mut bad_ss = ss;
        bad_ss[0] ^= 1;
        assert_ne!(
            k1,
            derive_hybrid_root_key(&base, &bad_ss, &ek, &ct, &hash, &psk)
        );

        let mut bad_base = base;
        bad_base[0] ^= 1;
        assert_ne!(
            k1,
            derive_hybrid_root_key(&bad_base, &ss, &ek, &ct, &hash, &psk)
        );

        let mut bad_hash = hash;
        bad_hash[0] ^= 1;
        assert_ne!(
            k1,
            derive_hybrid_root_key(&base, &ss, &ek, &ct, &bad_hash, &psk)
        );

        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 1;
        assert_ne!(
            k1,
            derive_hybrid_root_key(&base, &ss, &ek, &bad_ct, &hash, &psk)
        );

        let mut bad_psk = psk;
        bad_psk[0] ^= 1;
        assert_ne!(
            k1,
            derive_hybrid_root_key(&base, &ss, &ek, &ct, &hash, &bad_psk)
        );
    }

    #[test]
    fn handshake_chunking_and_out_of_order_reassembly_under_1280_mtu() {
        // Simulate a 1340B PQ Noise handshake packet.
        let payload: Vec<u8> = (0..1340).map(|i| (i % 251) as u8).collect();
        let mut pkt = ZCPacket::new_with_payload(&payload);
        pkt.fill_peer_manager_hdr(101, 202, PacketType::NoiseHandshakeMsg1 as u8);
        pkt.mut_peer_manager_header()
            .unwrap()
            .set_latency_first(true);

        let chunks = chunk_handshake_packet(pkt, DEFAULT_HANDSHAKE_CHUNK_PAYLOAD);
        assert_eq!(chunks.len(), 2);

        // Verify each chunk fits well under 1280B IPv6 UDP PMTU (40 IPv6 + 8 UDP + 8 UDPTunnel + 16 PM = 72B overhead).
        for chunk in &chunks {
            let wire_len = chunk.payload().len() + 72;
            assert!(
                wire_len < 1280,
                "chunk wire size {} exceeds 1280B IPv6 PMTU",
                wire_len
            );
            assert_eq!(
                chunk.peer_manager_header().unwrap().packet_type,
                PacketType::HandshakeChunk as u8
            );
        }

        // Reassemble out of order (chunk 1 before chunk 0).
        let mut assembler = HandshakeChunkAssembler::new();
        assert!(assembler.push(&chunks[1]).unwrap().is_none());
        assert_eq!(assembler.pending_len(), 1);
        let rebuilt = assembler.push(&chunks[0]).unwrap().unwrap();
        assert_eq!(assembler.pending_len(), 0);

        let hdr = rebuilt.peer_manager_header().unwrap();
        assert_eq!(hdr.from_peer_id.get(), 101);
        assert_eq!(hdr.to_peer_id.get(), 202);
        assert_eq!(hdr.packet_type, PacketType::NoiseHandshakeMsg1 as u8);
        assert!(hdr.is_latency_first());
        assert_eq!(rebuilt.payload(), payload.as_slice());
    }

    #[test]
    fn small_handshake_packet_is_not_chunked() {
        let mut pkt = ZCPacket::new_with_payload(&[1u8; 150]);
        pkt.fill_peer_manager_hdr(1, 2, PacketType::NoiseHandshakeMsg1 as u8);
        let chunks = chunk_handshake_packet(pkt, DEFAULT_HANDSHAKE_CHUNK_PAYLOAD);
        assert_eq!(chunks.len(), 1);
        assert_eq!(
            chunks[0].peer_manager_header().unwrap().packet_type,
            PacketType::NoiseHandshakeMsg1 as u8
        );
    }

    #[test]
    fn assembler_bounds_and_ttl_eviction() {
        let mut assembler = HandshakeChunkAssembler::with_limits(Duration::from_secs(10), 2);
        for hs_id in 1u16..=4u16 {
            let mut body = Vec::new();
            body.extend_from_slice(&hs_id.to_le_bytes());
            body.push(0); // idx
            body.push(2); // total
            body.extend_from_slice(b"abc");
            let mut pkt = ZCPacket::new_with_payload(&body);
            pkt.fill_peer_manager_hdr(10, 20, PacketType::HandshakeChunk as u8);
            assert!(assembler.push(&pkt).unwrap().is_none());
        }
        assert!(assembler.pending_len() <= 2);
    }

    #[test]
    fn assembler_rejects_non_handshake_orig_packet_type() {
        let mut assembler = HandshakeChunkAssembler::with_limits(Duration::from_secs(10), 4);
        let mut body = Vec::new();
        body.extend_from_slice(&1u16.to_le_bytes());
        body.push(0); // idx
        body.push(1); // total
        body.push(PacketType::Data as u8);
        body.extend_from_slice(b"spoofed");
        let mut pkt = ZCPacket::new_with_payload(&body);
        pkt.fill_peer_manager_hdr(10, 20, PacketType::HandshakeChunk as u8);
        assert!(assembler.push(&pkt).is_err());
    }

    #[test]
    fn require_pqc_forces_strict_and_default_preserves_policy() {
        for raw in ["off", "hybrid_prefer", "", "strict"] {
            assert!(
                PqcPolicy::parse_with_require(raw, true).is_strict(),
                "{raw}"
            );
        }
        assert_eq!(PqcPolicy::parse_with_require("off", false), PqcPolicy::Off);
        assert_eq!(
            PqcPolicy::parse_with_require("", false),
            PqcPolicy::HybridPrefer
        );
        // SAFETY: only this test touches ET_REQUIRE_PQC.
        unsafe {
            std::env::remove_var(ENV_REQUIRE_PQC);
            assert!(!PqcPolicy::require_pqc_from_env());
            std::env::set_var(ENV_REQUIRE_PQC, "true");
            assert!(PqcPolicy::require_pqc_from_env());
            std::env::remove_var(ENV_REQUIRE_PQC);
        }
    }

    #[test]
    fn untrusted_proxy_link_forces_strict_pqc_while_direct_keeps_fallback() {
        // Untrusted proxy link with require_pqc_over_proxy=true escalates every policy to Strict.
        for raw in ["off", "hybrid_prefer", "", "strict"] {
            assert_eq!(
                PqcPolicy::resolve_for_link(raw, false, true, true),
                PqcPolicy::Strict,
                "proxied link with raw={raw} must enforce Strict PQC"
            );
        }

        // Direct non-proxied link keeps existing mixed-mesh fallback when global ET_REQUIRE_PQC is false.
        assert_eq!(
            PqcPolicy::resolve_for_link("hybrid_prefer", false, false, true),
            PqcPolicy::HybridPrefer
        );
        assert_eq!(
            PqcPolicy::resolve_for_link("off", false, false, true),
            PqcPolicy::Off
        );

        // Explicit opt-out (require_pqc_over_proxy=false) allows legacy fallback over proxy.
        assert_eq!(
            PqcPolicy::resolve_for_link("hybrid_prefer", false, true, false),
            PqcPolicy::HybridPrefer
        );

        // Global ET_REQUIRE_PQC=true still forces Strict on both direct and proxied links.
        assert_eq!(
            PqcPolicy::resolve_for_link("hybrid_prefer", true, false, false),
            PqcPolicy::Strict
        );
        assert_eq!(
            PqcPolicy::resolve_for_link("off", true, true, false),
            PqcPolicy::Strict
        );
    }
}
