use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use easytier_ca::SignedRevocationTombstone;
use parking_lot::Mutex;
use thiserror::Error;

use crate::config::PeerId;
use crate::packet::{PacketType, ZCPacket};
use crate::security::trust_manager::{TrustError, TrustManager};

/// Maximum accepted payload size for a `PacketType::RevocationGossip` packet (64 KiB).
pub const MAX_GOSSIP_PAYLOAD_BYTES: usize = 64 * 1024;

/// Default per-peer rate limit window for inbound revocation gossip.
const DEFAULT_RATE_WINDOW: Duration = Duration::from_secs(10);
/// Default maximum gossip messages accepted per peer per rate window.
const DEFAULT_MAX_MSGS_PER_WINDOW: usize = 16;

/// Errors returned while processing an inbound revocation gossip packet.
#[derive(Debug, Error)]
pub enum GossipError {
    #[error("revocation gossip payload too large: {size} bytes (max {max})")]
    PayloadTooLarge { size: usize, max: usize },

    #[error("rate limit exceeded for peer {peer_id}")]
    RateLimited { peer_id: PeerId },

    #[error("failed to parse revocation tombstone JSON: {0}")]
    InvalidPayload(#[from] serde_json::Error),

    #[error("tombstone verification failed: {0}")]
    VerificationFailed(#[from] TrustError),
}

/// Rate-limiting and deduplication guard for inbound `PacketType::RevocationGossip`
/// frames processed by `PeerPacketRouter`.
pub struct RevocationGossipState {
    window: Duration,
    max_per_window: usize,
    peer_windows: Mutex<HashMap<PeerId, VecDeque<Instant>>>,
}

impl Default for RevocationGossipState {
    fn default() -> Self {
        Self::new(DEFAULT_RATE_WINDOW, DEFAULT_MAX_MSGS_PER_WINDOW)
    }
}

impl RevocationGossipState {
    pub fn new(window: Duration, max_per_window: usize) -> Self {
        Self {
            window,
            max_per_window,
            peer_windows: Mutex::new(HashMap::new()),
        }
    }

    /// Checks and records one inbound gossip packet from `from_peer_id`.
    pub fn check_rate_limit(&self, from_peer_id: PeerId) -> bool {
        let now = Instant::now();
        let mut windows = self.peer_windows.lock();
        let queue = windows.entry(from_peer_id).or_default();
        while let Some(&ts) = queue.front() {
            if now.duration_since(ts) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= self.max_per_window {
            return false;
        }
        queue.push_back(now);
        true
    }

    /// Validates, rate-limits, verifies, and applies an inbound
    /// `PacketType::RevocationGossip` payload.
    ///
    /// Returns:
    /// - `Ok(Some(tombstone))` if the tombstone was valid AND newly accepted
    ///   (caller MUST flood to other peers and synchronously evict matching peers).
    /// - `Ok(None)` if the tombstone was already seen (duplicate).
    /// - `Err(_)` if oversized, rate-limited, malformed, or failed Ed25519 verification.
    pub fn handle_inbound_gossip(
        &self,
        trust_manager: &TrustManager,
        from_peer_id: PeerId,
        payload: &[u8],
    ) -> Result<Option<SignedRevocationTombstone>, GossipError> {
        if payload.len() > MAX_GOSSIP_PAYLOAD_BYTES {
            return Err(GossipError::PayloadTooLarge {
                size: payload.len(),
                max: MAX_GOSSIP_PAYLOAD_BYTES,
            });
        }
        if !self.check_rate_limit(from_peer_id) {
            return Err(GossipError::RateLimited {
                peer_id: from_peer_id,
            });
        }

        let tombstone = parse_gossip_payload(payload)?;
        let newly_added = trust_manager.apply_tombstone(tombstone.clone())?;
        if newly_added {
            Ok(Some(tombstone))
        } else {
            Ok(None)
        }
    }
}

/// Parses a JSON-encoded [`SignedRevocationTombstone`] from a gossip payload.
pub fn parse_gossip_payload(payload: &[u8]) -> Result<SignedRevocationTombstone, GossipError> {
    if payload.len() > MAX_GOSSIP_PAYLOAD_BYTES {
        return Err(GossipError::PayloadTooLarge {
            size: payload.len(),
            max: MAX_GOSSIP_PAYLOAD_BYTES,
        });
    }
    Ok(serde_json::from_slice(payload)?)
}

/// Encodes a [`SignedRevocationTombstone`] into a `PacketType::RevocationGossip`
/// [`ZCPacket`] ready to be sent to `to_peer_id`.
pub fn build_gossip_packet(
    from_peer_id: PeerId,
    to_peer_id: PeerId,
    tombstone: &SignedRevocationTombstone,
) -> Result<ZCPacket, GossipError> {
    let payload = serde_json::to_vec(tombstone)?;
    if payload.len() > MAX_GOSSIP_PAYLOAD_BYTES {
        return Err(GossipError::PayloadTooLarge {
            size: payload.len(),
            max: MAX_GOSSIP_PAYLOAD_BYTES,
        });
    }
    let mut pkt = ZCPacket::new_with_payload(&payload);
    pkt.fill_peer_manager_hdr(
        from_peer_id,
        to_peer_id,
        PacketType::RevocationGossip as u8,
    );
    Ok(pkt)
}
