use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use easytier_ca::{
    CaError, NodeCertificate, SignedNodeCertificate, SignedPolicyBundle, SignedRevocationTombstone,
    SignedRootRotationRecord, TrustStore,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::config::{AuthMode, PeerId, SecurityConfig};

/// Domain separator for epoch-bound PQC hybrid root key PSK derivation.
const EPOCH_PSK_DOMAIN: &[u8] = b"easytier-pqc-epoch-psk-v1\0";

/// Errors returned by [`TrustManager`] operations.
#[derive(Debug, Error)]
pub enum TrustError {
    #[error("CA verification error: {0}")]
    Ca(#[from] CaError),

    #[error("JSON parse/serialize error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("certificate epoch {peer_epoch} is not accepted (active={active}, next={next:?})")]
    EpochNotAccepted {
        peer_epoch: u64,
        active: u64,
        next: Option<u64>,
    },

    #[error("peer certificate required in ca-strict mode")]
    CertificateRequired,
}

/// Callback invoked synchronously/immediately when one or more certificate
/// serials are newly revoked (or when `min_epoch` advances).
pub type EvictionCallback = Arc<dyn Fn(EvictionEvent) + Send + Sync>;

/// Event emitted to registered eviction callbacks when trust state changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvictionEvent {
    /// One or more certificate serials were newly revoked.
    RevokedSerials(Vec<u64>),
    /// Minimum accepted epoch was raised to `min_epoch`.
    MinEpochRaised(u64),
}

/// On-disk snapshot of persisted revocations, root rotations, and trust state.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRevocationState {
    trust_store: TrustStore,
    tombstones: Vec<SignedRevocationTombstone>,
    rotations: Vec<SignedRootRotationRecord>,
}

struct TrustManagerInner {
    network_id: String,
    auth_mode: AuthMode,
    trust_store: TrustStore,
    epoch: u64,
    next_epoch: Option<u64>,
    local_cert: Option<SignedNodeCertificate>,
    local_cert_json: Option<Vec<u8>>,
    revocation_store_path: Option<PathBuf>,
    seen_tombstones: HashSet<(u64, u64)>,
    persisted_tombstones: Vec<SignedRevocationTombstone>,
    persisted_rotations: Vec<SignedRootRotationRecord>,
    peer_certs: HashMap<PeerId, NodeCertificate>,
    eviction_callbacks: Vec<EvictionCallback>,
}

/// Thread-safe zero-trust certificate verifier, revocation ledger, and
/// epoch-bound PQC PSK deriver.
#[derive(Clone)]
pub struct TrustManager {
    inner: Arc<RwLock<TrustManagerInner>>,
}

impl std::fmt::Debug for TrustManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.inner.read();
        f.debug_struct("TrustManager")
            .field("network_id", &g.network_id)
            .field("auth_mode", &g.auth_mode)
            .field("epoch", &g.epoch)
            .field("next_epoch", &g.next_epoch)
            .field("min_epoch", &g.trust_store.min_epoch)
            .field("min_bundle_seq", &g.trust_store.min_bundle_seq)
            .field("revoked_count", &g.trust_store.revoked_serials.len())
            .finish()
    }
}

impl TrustManager {
    /// Creates a new in-memory [`TrustManager`] backed by `trust_store`.
    pub fn new(
        network_id: impl Into<String>,
        auth_mode: AuthMode,
        trust_store: TrustStore,
        revocation_store_path: Option<PathBuf>,
    ) -> Result<Self, TrustError> {
        let mut inner = TrustManagerInner {
            network_id: network_id.into(),
            auth_mode,
            trust_store,
            epoch: 0,
            next_epoch: None,
            local_cert: None,
            local_cert_json: None,
            revocation_store_path,
            seen_tombstones: HashSet::new(),
            persisted_tombstones: Vec::new(),
            persisted_rotations: Vec::new(),
            peer_certs: HashMap::new(),
            eviction_callbacks: Vec::new(),
        };

        if let Some(path) = inner.revocation_store_path.clone() {
            Self::load_persisted_state_locked(&mut inner, &path)?;
        }

        Ok(Self {
            inner: Arc::new(RwLock::new(inner)),
        })
    }

    /// Builds a [`TrustManager`] from a [`SecurityConfig`] by loading the
    /// configured trust store, local certificate, and persisted revocation state.
    pub fn from_config(
        network_id: impl Into<String>,
        config: &SecurityConfig,
    ) -> Result<Option<Self>, TrustError> {
        let network_id = network_id.into();
        let Some(trust_store_path) = &config.trust_store_path else {
            return Ok(None);
        };

        let raw_trust = std::fs::read_to_string(trust_store_path)?;
        let trust_store: TrustStore = serde_json::from_str(&raw_trust)?;

        let mgr = Self::new(
            network_id,
            config.auth_mode,
            trust_store,
            config.revocation_store_path.clone(),
        )?;

        {
            let mut g = mgr.inner.write();
            g.epoch = config.epoch;
            g.next_epoch = config.next_epoch;
        }

        if let Some(cert_path) = &config.cert_path {
            let cert_bytes = std::fs::read(cert_path)?;
            mgr.set_local_cert_json(cert_bytes)?;
        }

        Ok(Some(mgr))
    }

    /// Configures the local node's signed certificate JSON bytes.
    pub fn set_local_cert_json(&self, cert_json: Vec<u8>) -> Result<(), TrustError> {
        let parsed: SignedNodeCertificate = serde_json::from_slice(&cert_json)?;
        let mut g = self.inner.write();
        g.local_cert = Some(parsed);
        g.local_cert_json = Some(cert_json);
        Ok(())
    }

    /// Returns the local node's signed certificate JSON bytes, if configured.
    pub fn local_cert_json(&self) -> Option<Vec<u8>> {
        self.inner.read().local_cert_json.clone()
    }

    /// Returns the local node's parsed certificate, if configured.
    pub fn local_cert(&self) -> Option<SignedNodeCertificate> {
        self.inner.read().local_cert.clone()
    }

    /// Sets the active epoch and optional next-epoch grace window.
    pub fn set_epochs(&self, epoch: u64, next_epoch: Option<u64>) {
        let mut g = self.inner.write();
        g.epoch = epoch;
        g.next_epoch = next_epoch;
    }

    /// Returns the configured authentication mode.
    pub fn auth_mode(&self) -> AuthMode {
        self.inner.read().auth_mode
    }

    /// Returns the configured network ID.
    pub fn network_id(&self) -> String {
        self.inner.read().network_id.clone()
    }

    /// Returns the active PQC/cert epoch (`0` = legacy mode).
    pub fn epoch(&self) -> u64 {
        self.inner.read().epoch
    }

    /// Returns the optional next epoch for dual-epoch grace windows.
    pub fn next_epoch(&self) -> Option<u64> {
        self.inner.read().next_epoch
    }

    /// Returns the minimum accepted epoch from the trust store.
    pub fn min_epoch(&self) -> u64 {
        self.inner.read().trust_store.min_epoch
    }

    /// Returns the current minimum bundle sequence number.
    pub fn min_bundle_seq(&self) -> u64 {
        self.inner.read().trust_store.min_bundle_seq
    }

    /// Returns a snapshot copy of the underlying [`TrustStore`].
    pub fn trust_store_snapshot(&self) -> TrustStore {
        self.inner.read().trust_store.clone()
    }

    /// Returns `true` if `serial` is currently revoked.
    pub fn is_revoked(&self, serial: u64) -> bool {
        self.inner.read().trust_store.is_revoked(serial)
    }

    /// Registers a callback invoked whenever new revocations or epoch bumps are accepted.
    pub fn register_eviction_callback(&self, cb: EvictionCallback) {
        self.inner.write().eviction_callbacks.push(cb);
    }

    /// Returns the list of epochs accepted during PQC handshake key derivation
    /// (supports dual-epoch grace window `[epoch, next_epoch]`).
    pub fn accepted_epochs(&self) -> Vec<u64> {
        let g = self.inner.read();
        let mut epochs = vec![g.epoch];
        if let Some(next) = g.next_epoch
            && next != g.epoch
        {
            epochs.push(next);
        }
        epochs
    }

    /// Selects the active epoch for a Noise/PQC handshake given the peer's
    /// advertised `cert_epoch`.
    ///
    /// - When local `epoch == 0` and `next_epoch` is `None` (legacy mode),
    ///   returns `Ok(0)` so `derive_epoch_psk` yields `[0u8; 32]`.
    /// - When `epoch > 0` (or `next_epoch` is configured), accepts any peer
    ///   epoch in `[epoch, next_epoch]` that is `>= trust_store.min_epoch`.
    ///   If the peer omitted `cert_epoch`, falls back to local `epoch`.
    pub fn select_handshake_epoch(&self, peer_cert_epoch: Option<u64>) -> Result<u64, TrustError> {
        let g = self.inner.read();
        if g.epoch == 0 && g.next_epoch.is_none() {
            return Ok(0);
        }
        let chosen = peer_cert_epoch.unwrap_or(g.epoch);
        if chosen < g.trust_store.min_epoch {
            return Err(TrustError::Ca(CaError::EpochTooLow {
                cert_epoch: chosen,
                min_epoch: g.trust_store.min_epoch,
            }));
        }
        let allowed = chosen == g.epoch || g.next_epoch == Some(chosen);
        if !allowed {
            return Err(TrustError::EpochNotAccepted {
                peer_epoch: chosen,
                active: g.epoch,
                next: g.next_epoch,
            });
        }
        Ok(chosen)
    }

    /// Derives the 32-byte domain-separated PSK fed into
    /// `derive_hybrid_root_key`'s `psk_bind_32` parameter.
    ///
    /// When `epoch == 0` (legacy mode), returns `[0u8; 32]` to preserve 100%
    /// wire compatibility with existing PQC peers.
    pub fn derive_epoch_psk(network_id: &str, epoch: u64) -> [u8; 32] {
        if epoch == 0 {
            return [0u8; 32];
        }
        let mut hasher = Sha256::new();
        hasher.update(EPOCH_PSK_DOMAIN);
        hasher.update(network_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(epoch.to_le_bytes());
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Fail-closed verification of a peer's JSON-encoded [`SignedNodeCertificate`].
    ///
    /// Enforces signature validity against `root_pubkey`, `network_id` match,
    /// Noise `remote_static_pubkey` binding, `epoch >= min_epoch`, not revoked,
    /// and `not_before <= now_unix <= not_after`.
    pub fn verify_peer_cert(
        &self,
        cert_json: &[u8],
        expected_network_id: &str,
        remote_static_pubkey: &[u8; 32],
        now_unix: u64,
    ) -> Result<SignedNodeCertificate, TrustError> {
        let signed: SignedNodeCertificate = serde_json::from_slice(cert_json)?;
        let g = self.inner.read();
        signed.verify(
            &g.trust_store,
            expected_network_id,
            remote_static_pubkey,
            now_unix,
        )?;
        Ok(signed)
    }

    /// Verifies a [`SignedRevocationTombstone`] against `root_pubkey` or
    /// `revocation_ops_pubkeys`, deduplicates by `(serial, seq)`, persists
    /// atomically to `revocation_store_path`, and returns `Ok(true)` if newly
    /// added so the caller can flood & synchronously evict the peer.
    pub fn apply_tombstone(&self, tombstone: SignedRevocationTombstone) -> Result<bool, TrustError> {
        let (callbacks, serial) = {
            let mut g = self.inner.write();
            let key = (tombstone.tombstone.serial, tombstone.tombstone.seq);
            if g.seen_tombstones.contains(&key) {
                return Ok(false);
            }

            let network_id = g.network_id.clone();
            g.trust_store.apply_revocation(&tombstone, &network_id)?;

            g.seen_tombstones.insert(key);
            g.persisted_tombstones.push(tombstone.clone());
            Self::persist_state_locked(&g)?;
            (g.eviction_callbacks.clone(), tombstone.tombstone.serial)
        };

        for cb in callbacks {
            cb(EvictionEvent::RevokedSerials(vec![serial]));
        }

        Ok(true)
    }

    /// Verifies a [`SignedRootRotationRecord`] signed by `standby_root_pubkey`,
    /// atomically rotates `root_pubkey` and `revocation_ops_pubkeys`, persists
    /// to disk, and returns `Ok(true)` when newly applied.
    pub fn apply_root_rotation(
        &self,
        rotation: SignedRootRotationRecord,
    ) -> Result<bool, TrustError> {
        let mut g = self.inner.write();
        if rotation.record.seq <= g.trust_store.min_rotation_seq {
            return Err(TrustError::Ca(CaError::SequenceRollback {
                seq: rotation.record.seq,
                current_min: g.trust_store.min_rotation_seq,
            }));
        }

        let network_id = g.network_id.clone();
        g.trust_store.apply_root_rotation(&rotation, &network_id)?;
        g.persisted_rotations.push(rotation);
        Self::persist_state_locked(&g)?;
        Ok(true)
    }

    /// Verifies a [`SignedPolicyBundle`] (signature + monotonic `seq` +
    /// `not_after`), updates `min_epoch`, applies all embedded revocations,
    /// persists atomically, and returns the list of newly revoked serials.
    pub fn apply_bundle(
        &self,
        bundle: SignedPolicyBundle,
        now_unix: u64,
    ) -> Result<Vec<u64>, TrustError> {
        let (callbacks, newly_revoked, min_epoch_raised) = {
            let mut g = self.inner.write();
            let network_id = g.network_id.clone();
            let prev_min_epoch = g.trust_store.min_epoch;
            let prev_revoked = g.trust_store.revoked_serials.clone();

            g.trust_store.apply_bundle(&bundle, &network_id, now_unix)?;

            let mut newly_revoked = Vec::new();
            for rev in &bundle.bundle.revocations {
                let key = (rev.tombstone.serial, rev.tombstone.seq);
                if g.seen_tombstones.insert(key) {
                    g.persisted_tombstones.push(rev.clone());
                }
                if !prev_revoked.contains(&rev.tombstone.serial)
                    && !newly_revoked.contains(&rev.tombstone.serial)
                {
                    newly_revoked.push(rev.tombstone.serial);
                }
            }

            Self::persist_state_locked(&g)?;

            let raised = (g.trust_store.min_epoch > prev_min_epoch)
                .then_some(g.trust_store.min_epoch);
            (g.eviction_callbacks.clone(), newly_revoked, raised)
        };

        if !newly_revoked.is_empty() {
            for cb in &callbacks {
                cb(EvictionEvent::RevokedSerials(newly_revoked.clone()));
            }
        }
        if let Some(new_min_epoch) = min_epoch_raised {
            for cb in &callbacks {
                cb(EvictionEvent::MinEpochRaised(new_min_epoch));
            }
        }

        Ok(newly_revoked)
    }

    /// Monotonically raises `min_epoch` (e.g., from a DNS TXT epoch bump).
    /// Returns `Ok(true)` if `min_epoch` increased.
    pub fn apply_dns_epoch_bump(&self, dns_epoch: u64) -> Result<bool, TrustError> {
        let callbacks = {
            let mut g = self.inner.write();
            if dns_epoch <= g.trust_store.min_epoch {
                return Ok(false);
            }
            g.trust_store.min_epoch = dns_epoch;
            Self::persist_state_locked(&g)?;
            g.eviction_callbacks.clone()
        };

        for cb in callbacks {
            cb(EvictionEvent::MinEpochRaised(dns_epoch));
        }
        Ok(true)
    }

    /// Records the verified certificate for a connected `peer_id`.
    pub fn register_peer_cert(&self, peer_id: PeerId, cert: NodeCertificate) {
        self.inner.write().peer_certs.insert(peer_id, cert);
    }

    /// Removes any tracked certificate for `peer_id`.
    pub fn unregister_peer(&self, peer_id: PeerId) {
        self.inner.write().peer_certs.remove(&peer_id);
    }

    /// Returns the verified certificate for `peer_id`, if present.
    pub fn peer_cert(&self, peer_id: PeerId) -> Option<NodeCertificate> {
        self.inner.read().peer_certs.get(&peer_id).cloned()
    }

    /// Returns all currently tracked `PeerId`s presenting `serial`.
    pub fn peers_for_serial(&self, serial: u64) -> Vec<PeerId> {
        self.inner
            .read()
            .peer_certs
            .iter()
            .filter_map(|(peer_id, cert)| (cert.serial == serial).then_some(*peer_id))
            .collect()
    }

    /// Returns all currently tracked `PeerId`s whose certificate epoch is `< min_epoch`.
    pub fn peers_below_epoch(&self, min_epoch: u64) -> Vec<PeerId> {
        self.inner
            .read()
            .peer_certs
            .iter()
            .filter_map(|(peer_id, cert)| (cert.epoch < min_epoch).then_some(*peer_id))
            .collect()
    }

    fn load_persisted_state_locked(
        inner: &mut TrustManagerInner,
        path: &Path,
    ) -> Result<(), TrustError> {
        if !path.exists() {
            return Ok(());
        }
        let raw = std::fs::read_to_string(path)?;
        if raw.trim().is_empty() {
            return Ok(());
        }
        let persisted: PersistedRevocationState = serde_json::from_str(&raw)?;
        let network_id = inner.network_id.clone();

        // Replay persisted root rotations in order (verified against standby root).
        for rot in persisted.rotations {
            if rot.record.seq > inner.trust_store.min_rotation_seq
                && inner.trust_store.apply_root_rotation(&rot, &network_id).is_ok()
            {
                inner.persisted_rotations.push(rot);
            }
        }

        // Replay persisted revocations (verified against active root or revocation-ops keys).
        for tomb in persisted.tombstones {
            let key = (tomb.tombstone.serial, tomb.tombstone.seq);
            if !inner.seen_tombstones.contains(&key)
                && inner.trust_store.apply_revocation(&tomb, &network_id).is_ok()
            {
                inner.seen_tombstones.insert(key);
                inner.persisted_tombstones.push(tomb);
            }
        }

        // Preserve monotonic anti-rollback watermarks from persisted trust store.
        if persisted.trust_store.min_epoch > inner.trust_store.min_epoch {
            inner.trust_store.min_epoch = persisted.trust_store.min_epoch;
        }
        if persisted.trust_store.min_bundle_seq > inner.trust_store.min_bundle_seq {
            inner.trust_store.min_bundle_seq = persisted.trust_store.min_bundle_seq;
        }
        for serial in persisted.trust_store.revoked_serials {
            inner.trust_store.revoked_serials.insert(serial);
        }

        Ok(())
    }

    fn persist_state_locked(inner: &TrustManagerInner) -> Result<(), TrustError> {
        let Some(path) = &inner.revocation_store_path else {
            return Ok(());
        };

        let snapshot = PersistedRevocationState {
            trust_store: inner.trust_store.clone(),
            tombstones: inner.persisted_tombstones.clone(),
            rotations: inner.persisted_rotations.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&snapshot)?;
        write_file_atomic_0600(path, &bytes)?;
        Ok(())
    }
}

/// Returns the current UNIX timestamp in seconds.
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(not(target_family = "wasm"))]
fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }

    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(target_family = "wasm")]
fn write_file_atomic_0600(_path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
    Ok(())
}
