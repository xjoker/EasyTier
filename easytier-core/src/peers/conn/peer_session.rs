use std::sync::{
    Arc, RwLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use crossbeam_utils::atomic::AtomicCell;
use dashmap::DashMap;

use crate::peers::util::shrink_dashmap;
use crate::tunnel::secure_datagram::{SecureDatagramDirection, SecureDatagramSession};
use crate::{config::PeerId, packet::ZCPacket};

const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct UpsertResponderSessionReturn {
    pub session: Arc<PeerSession>,
    pub action: PeerSessionAction,
    pub session_generation: u32,
    pub root_key: Option<[u8; 32]>,
    pub initial_epoch: u32,
}

enum PendingResponderSessionKind {
    Create {
        root_key: [u8; 32],
        send_algorithm: String,
        recv_algorithm: String,
        is_pqc: bool,
    },
    UpgradeOrSyncExisting {
        session: Arc<PeerSession>,
        new_root_key: [u8; 32],
        is_pqc: bool,
    },
    Existing(Arc<PeerSession>),
}

pub struct PendingResponderSession {
    key: SessionKey,
    kind: PendingResponderSessionKind,
    pub action: PeerSessionAction,
    pub session_generation: u32,
    pub root_key: Option<[u8; 32]>,
    pub initial_epoch: u32,
    pub is_pqc: bool,
}

impl PendingResponderSession {
    /// Replace the committed session root key with the hybrid PQ-derived root key
    /// while leaving `self.root_key` (the wire base root key for Msg2) untouched.
    pub fn apply_hybrid_root_key(&mut self, hybrid_root_key: [u8; 32]) {
        match &mut self.kind {
            PendingResponderSessionKind::Create {
                root_key, is_pqc, ..
            } => {
                *root_key = hybrid_root_key;
                *is_pqc = true;
                self.is_pqc = true;
            }
            PendingResponderSessionKind::UpgradeOrSyncExisting {
                new_root_key,
                is_pqc,
                ..
            } => {
                *new_root_key = hybrid_root_key;
                *is_pqc = true;
                self.is_pqc = true;
            }
            PendingResponderSessionKind::Existing(_) => {}
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerSessionAction {
    Join,
    Sync,
    Create,
}

#[derive(PartialEq, Clone, Eq, Hash, Debug)]
pub struct SessionKey {
    network_name: String,
    peer_id: PeerId,
}

impl SessionKey {
    pub fn new(network_name: String, peer_id: PeerId) -> Self {
        Self {
            network_name,
            peer_id,
        }
    }
}

#[derive(Clone)]
pub struct PeerSessionStore {
    sessions: Arc<DashMap<SessionKey, PeerSessionEntry>>,
}

struct PeerSessionEntry {
    session: Arc<PeerSession>,
    last_used_at: AtomicCell<Instant>,
}

impl PeerSessionEntry {
    fn new(session: Arc<PeerSession>) -> Self {
        Self {
            session,
            last_used_at: AtomicCell::new(Instant::now()),
        }
    }

    fn touch(&self) {
        self.last_used_at.store(Instant::now());
    }
}

impl Default for PeerSessionStore {
    fn default() -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
        }
    }
}

impl PeerSessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &SessionKey) -> Option<Arc<PeerSession>> {
        let session = {
            let entry = self.sessions.get(key)?;
            entry.touch();
            entry.session.clone()
        };
        if session.is_valid() {
            Some(session)
        } else {
            self.sessions.remove(key);
            None
        }
    }

    pub fn remove(&self, key: &SessionKey) {
        self.sessions.remove(key);
    }

    pub fn evict_unused_sessions(&self) {
        self.evict_unused_sessions_idle(SESSION_IDLE_TIMEOUT);
    }

    pub fn evict_unused_sessions_idle(&self, idle: Duration) {
        let now = Instant::now();
        self.sessions.retain(|_key, entry| {
            entry.session.is_valid()
                && (Arc::strong_count(&entry.session) > 1
                    || now.saturating_duration_since(entry.last_used_at.load()) < idle)
        });
        shrink_dashmap(&self.sessions, None);
    }

    #[tracing::instrument(skip(self))]
    pub fn prepare_responder_session(
        &self,
        key: &SessionKey,
        a_session_generation: Option<u32>,
        send_algorithm: String,
        recv_algorithm: String,
    ) -> Result<PendingResponderSession, anyhow::Error> {
        self.prepare_responder_session_with_pqc(
            key,
            a_session_generation,
            send_algorithm,
            recv_algorithm,
            false,
        )
    }

    #[tracing::instrument(skip(self))]
    pub fn prepare_responder_session_with_pqc(
        &self,
        key: &SessionKey,
        a_session_generation: Option<u32>,
        send_algorithm: String,
        recv_algorithm: String,
        handshake_is_pqc: bool,
    ) -> Result<PendingResponderSession, anyhow::Error> {
        tracing::event!(
            tracing::Level::INFO,
            ?key,
            handshake_is_pqc,
            "prepare_responder_session"
        );
        let existing = self
            .sessions
            .get(key)
            .map(|v| v.session.clone())
            .filter(|s| s.is_valid());
        match existing {
            None => {
                let root_key = PeerSession::new_root_key();
                let session_generation = 1u32;
                let initial_epoch = 0u32;
                Ok(PendingResponderSession {
                    key: key.clone(),
                    kind: PendingResponderSessionKind::Create {
                        root_key,
                        send_algorithm,
                        recv_algorithm,
                        is_pqc: handshake_is_pqc,
                    },
                    action: PeerSessionAction::Create,
                    session_generation,
                    root_key: Some(root_key),
                    initial_epoch,
                    is_pqc: handshake_is_pqc,
                })
            }
            Some(session) => {
                session.check_encrypt_algo_same(&send_algorithm, &recv_algorithm)?;
                let existing_is_pqc = session.is_pqc();
                if existing_is_pqc && !handshake_is_pqc {
                    return Err(anyhow!(
                        "rejecting classical handshake against existing PQC session"
                    ));
                }
                let local_gen = session.session_generation();
                if !existing_is_pqc && handshake_is_pqc {
                    // Upgrade classical session to PQC via Sync using SyncRxGrace.
                    let initial_epoch = session.next_sync_epoch();
                    let base_root_key = PeerSession::new_root_key();
                    return Ok(PendingResponderSession {
                        key: key.clone(),
                        kind: PendingResponderSessionKind::UpgradeOrSyncExisting {
                            session,
                            new_root_key: base_root_key,
                            is_pqc: true,
                        },
                        action: PeerSessionAction::Sync,
                        session_generation: local_gen,
                        root_key: Some(base_root_key),
                        initial_epoch,
                        is_pqc: true,
                    });
                }
                if a_session_generation.is_some_and(|g| g == local_gen) {
                    Ok(PendingResponderSession {
                        key: key.clone(),
                        kind: PendingResponderSessionKind::Existing(session),
                        action: PeerSessionAction::Join,
                        session_generation: local_gen,
                        root_key: None,
                        initial_epoch: 0,
                        is_pqc: handshake_is_pqc,
                    })
                } else {
                    let initial_epoch = session.next_sync_epoch();
                    if handshake_is_pqc {
                        let base_root_key = PeerSession::new_root_key();
                        Ok(PendingResponderSession {
                            key: key.clone(),
                            kind: PendingResponderSessionKind::UpgradeOrSyncExisting {
                                session,
                                new_root_key: base_root_key,
                                is_pqc: true,
                            },
                            action: PeerSessionAction::Sync,
                            session_generation: local_gen,
                            root_key: Some(base_root_key),
                            initial_epoch,
                            is_pqc: true,
                        })
                    } else {
                        let root_key = session.root_key();
                        Ok(PendingResponderSession {
                            key: key.clone(),
                            kind: PendingResponderSessionKind::Existing(session),
                            action: PeerSessionAction::Sync,
                            session_generation: local_gen,
                            root_key: Some(root_key),
                            initial_epoch,
                            is_pqc: false,
                        })
                    }
                }
            }
        }
    }

    #[tracing::instrument(skip(self, pending))]
    pub fn commit_responder_session(
        &self,
        pending: PendingResponderSession,
        peer_static_pubkey: Option<[u8; 32]>,
    ) -> Result<Arc<PeerSession>, anyhow::Error> {
        let key = pending.key;
        match pending.kind {
            PendingResponderSessionKind::Create {
                root_key,
                send_algorithm,
                recv_algorithm,
                is_pqc,
            } => {
                if let Some(existing) = self.sessions.get(&key)
                    && !existing.session.is_valid()
                {
                    drop(existing);
                    self.sessions.remove(&key);
                }
                if let Some(existing) = self.sessions.get(&key)
                    && existing.session.is_pqc()
                    && !is_pqc
                {
                    return Err(anyhow!(
                        "rejecting classical session commit against existing PQC session"
                    ));
                }
                let (session, existed) = {
                    let mut existed = true;
                    let entry = self.sessions.entry(key.clone()).or_insert_with(|| {
                        existed = false;
                        PeerSessionEntry::new(Arc::new(PeerSession::new_with_pqc(
                            key.peer_id,
                            root_key,
                            pending.session_generation,
                            pending.initial_epoch,
                            send_algorithm.clone(),
                            recv_algorithm.clone(),
                            peer_static_pubkey,
                            is_pqc,
                        )))
                    });
                    entry.touch();
                    (entry.session.clone(), existed)
                };
                if existed {
                    if session.is_pqc() && !is_pqc {
                        return Err(anyhow!(
                            "rejecting classical session commit against existing PQC session"
                        ));
                    }
                    session.check_encrypt_algo_same(&send_algorithm, &recv_algorithm)?;
                    session.check_or_set_peer_static_pubkey(peer_static_pubkey)?;
                    if is_pqc {
                        session.mark_pqc();
                    }
                    session.sync_root_key(
                        root_key,
                        pending.session_generation,
                        pending.initial_epoch,
                        true,
                    );
                }
                Ok(session)
            }
            PendingResponderSessionKind::UpgradeOrSyncExisting {
                session,
                new_root_key,
                is_pqc,
            } => {
                if !session.is_valid() {
                    return Err(anyhow!("responder session invalidated during handshake"));
                }
                if session.is_pqc() && !is_pqc {
                    return Err(anyhow!(
                        "rejecting classical sync against existing PQC session"
                    ));
                }
                session.check_or_set_peer_static_pubkey(peer_static_pubkey)?;
                if is_pqc {
                    session.mark_pqc();
                }
                session.sync_root_key(
                    new_root_key,
                    pending.session_generation,
                    pending.initial_epoch,
                    true,
                );
                if let Some(entry) = self.sessions.get(&key) {
                    if Arc::ptr_eq(&entry.session, &session) {
                        entry.touch();
                    }
                } else {
                    self.sessions
                        .insert(key, PeerSessionEntry::new(session.clone()));
                }
                Ok(session)
            }
            PendingResponderSessionKind::Existing(session) => {
                if !session.is_valid() {
                    return Err(anyhow!("responder session invalidated during handshake"));
                }
                if session.is_pqc() && !pending.is_pqc {
                    return Err(anyhow!(
                        "rejecting classical join/sync against existing PQC session"
                    ));
                }
                session.check_or_set_peer_static_pubkey(peer_static_pubkey)?;
                if let Some(entry) = self.sessions.get(&key) {
                    if Arc::ptr_eq(&entry.session, &session) {
                        entry.touch();
                    }
                } else {
                    self.sessions
                        .insert(key, PeerSessionEntry::new(session.clone()));
                }
                Ok(session)
            }
        }
    }

    #[tracing::instrument(skip(self))]
    pub fn upsert_responder_session(
        &self,
        key: &SessionKey,
        a_session_generation: Option<u32>,
        send_algorithm: String,
        recv_algorithm: String,
        peer_static_pubkey: Option<[u8; 32]>,
    ) -> Result<UpsertResponderSessionReturn, anyhow::Error> {
        tracing::event!(tracing::Level::INFO, ?key, "upsert_responder_session");
        let pending = self.prepare_responder_session(
            key,
            a_session_generation,
            send_algorithm,
            recv_algorithm,
        )?;
        let action = pending.action;
        let session_generation = pending.session_generation;
        let root_key = pending.root_key;
        let initial_epoch = pending.initial_epoch;
        let session = self.commit_responder_session(pending, peer_static_pubkey)?;
        Ok(UpsertResponderSessionReturn {
            session,
            action,
            session_generation,
            root_key,
            initial_epoch,
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip(self, root_key_32))]
    pub fn apply_initiator_action(
        &self,
        key: &SessionKey,
        action: PeerSessionAction,
        b_session_generation: u32,
        root_key_32: Option<[u8; 32]>,
        initial_epoch: u32,
        send_algorithm: String,
        recv_algorithm: String,
        peer_static_pubkey: Option<[u8; 32]>,
    ) -> Result<Arc<PeerSession>, anyhow::Error> {
        self.apply_initiator_action_with_pqc(
            key,
            action,
            b_session_generation,
            root_key_32,
            initial_epoch,
            send_algorithm,
            recv_algorithm,
            peer_static_pubkey,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip(self, root_key_32))]
    pub fn apply_initiator_action_with_pqc(
        &self,
        key: &SessionKey,
        action: PeerSessionAction,
        b_session_generation: u32,
        root_key_32: Option<[u8; 32]>,
        initial_epoch: u32,
        send_algorithm: String,
        recv_algorithm: String,
        peer_static_pubkey: Option<[u8; 32]>,
        is_pqc: bool,
    ) -> Result<Arc<PeerSession>, anyhow::Error> {
        tracing::event!(
            tracing::Level::INFO,
            is_pqc,
            "apply_initiator_action {:?}",
            key
        );
        match action {
            PeerSessionAction::Join => {
                let Some(session) = self.get(key) else {
                    return Err(anyhow!("no local session for JOIN"));
                };
                if session.is_pqc() && !is_pqc {
                    return Err(anyhow!(
                        "rejecting classical JOIN against existing PQC session"
                    ));
                }
                if !session.is_pqc() && is_pqc {
                    return Err(anyhow!(
                        "cannot JOIN classical session with PQC handshake"
                    ));
                }
                session.check_encrypt_algo_same(&send_algorithm, &recv_algorithm)?;
                session.check_or_set_peer_static_pubkey(peer_static_pubkey)?;
                if session.session_generation() != b_session_generation {
                    return Err(anyhow!("JOIN generation mismatch"));
                }
                Ok(session)
            }
            PeerSessionAction::Sync | PeerSessionAction::Create => {
                let root_key = root_key_32.ok_or_else(|| anyhow!("missing root_key"))?;
                if let Some(existing) = self.sessions.get(key)
                    && !existing.session.is_valid()
                {
                    drop(existing);
                    self.sessions.remove(key);
                }
                if let Some(existing) = self.sessions.get(key)
                    && existing.session.is_pqc()
                    && !is_pqc
                {
                    return Err(anyhow!(
                        "rejecting classical Sync/Create against existing PQC session"
                    ));
                }
                let (session, existed) = {
                    let mut existed = true;
                    let entry = self.sessions.entry(key.clone()).or_insert_with(|| {
                        existed = false;
                        PeerSessionEntry::new(Arc::new(PeerSession::new_with_pqc(
                            key.peer_id,
                            root_key,
                            b_session_generation,
                            initial_epoch,
                            send_algorithm.clone(),
                            recv_algorithm.clone(),
                            peer_static_pubkey,
                            is_pqc,
                        )))
                    });
                    entry.touch();
                    (entry.session.clone(), existed)
                };
                if existed {
                    if session.is_pqc() && !is_pqc {
                        return Err(anyhow!(
                            "rejecting classical Sync/Create against existing PQC session"
                        ));
                    }
                    session.check_encrypt_algo_same(&send_algorithm, &recv_algorithm)?;
                    session.check_or_set_peer_static_pubkey(peer_static_pubkey)?;
                    if is_pqc {
                        session.mark_pqc();
                    }
                    session.sync_root_key(
                        root_key,
                        b_session_generation,
                        initial_epoch,
                        matches!(action, PeerSessionAction::Sync) || existed,
                    );
                }
                Ok(session)
            }
        }
    }
}

pub struct PeerSession {
    peer_id: PeerId,
    peer_static_pubkey: RwLock<Option<[u8; 32]>>,
    datagram: SecureDatagramSession,
    invalidated: AtomicBool,
    is_pqc: AtomicBool,
}

impl std::fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSession")
            .field("peer_id", &self.peer_id)
            .field("peer_static_pubkey", &self.peer_static_pubkey)
            .field("is_pqc", &self.is_pqc.load(Ordering::Acquire))
            .field("datagram", &self.datagram)
            .finish()
    }
}

impl PeerSession {
    pub fn new(
        peer_id: PeerId,
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        send_cipher_algorithm: String,
        recv_cipher_algorithm: String,
        peer_static_pubkey: Option<[u8; 32]>,
    ) -> Self {
        Self::new_with_pqc(
            peer_id,
            root_key,
            session_generation,
            initial_epoch,
            send_cipher_algorithm,
            recv_cipher_algorithm,
            peer_static_pubkey,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_pqc(
        peer_id: PeerId,
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        send_cipher_algorithm: String,
        recv_cipher_algorithm: String,
        peer_static_pubkey: Option<[u8; 32]>,
        is_pqc: bool,
    ) -> Self {
        Self {
            peer_id,
            peer_static_pubkey: RwLock::new(peer_static_pubkey),
            datagram: SecureDatagramSession::new(
                root_key,
                session_generation,
                initial_epoch,
                send_cipher_algorithm,
                recv_cipher_algorithm,
            ),
            invalidated: AtomicBool::new(false),
            is_pqc: AtomicBool::new(is_pqc),
        }
    }

    pub fn is_pqc(&self) -> bool {
        self.is_pqc.load(Ordering::Acquire)
    }

    pub fn mark_pqc(&self) {
        self.is_pqc.store(true, Ordering::Release);
    }

    pub fn is_multipath_seq_enabled(&self) -> bool {
        self.datagram.is_multipath_seq_enabled()
    }

    pub fn set_multipath_seq(&self, enabled: bool) {
        self.datagram.set_multipath_seq(enabled);
    }

    pub fn allocate_subflow_id(&self) -> u16 {
        self.datagram.allocate_subflow_id()
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn invalidate(&self) {
        self.invalidated.store(true, Ordering::Relaxed);
        self.datagram.invalidate();
    }

    pub fn is_valid(&self) -> bool {
        !self.invalidated.load(Ordering::Relaxed) && self.datagram.is_valid()
    }

    pub fn session_generation(&self) -> u32 {
        self.datagram.session_generation()
    }

    pub fn root_key(&self) -> [u8; 32] {
        self.datagram.root_key()
    }

    pub fn new_root_key() -> [u8; 32] {
        SecureDatagramSession::new_root_key()
    }

    pub fn next_sync_epoch(&self) -> u32 {
        self.datagram.next_sync_epoch()
    }

    pub fn check_encrypt_algo_same(
        &self,
        send_algorithm: &str,
        recv_algorithm: &str,
    ) -> Result<(), anyhow::Error> {
        self.datagram
            .check_encrypt_algo_same(send_algorithm, recv_algorithm)
    }

    pub fn check_or_set_peer_static_pubkey(
        &self,
        peer_static_pubkey: Option<[u8; 32]>,
    ) -> Result<(), anyhow::Error> {
        let Some(peer_static_pubkey) = peer_static_pubkey else {
            return Ok(());
        };
        let mut guard = self.peer_static_pubkey.write().unwrap();
        if let Some(existing) = *guard {
            if existing != peer_static_pubkey {
                return Err(anyhow!("peer static pubkey mismatch"));
            }
            return Ok(());
        }
        *guard = Some(peer_static_pubkey);
        Ok(())
    }

    pub fn sync_root_key(
        &self,
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        preserve_rx_grace: bool,
    ) {
        self.datagram.sync_root_key(
            root_key,
            session_generation,
            initial_epoch,
            preserve_rx_grace,
        );
    }

    pub fn dir_for_sender(
        sender_peer_id: PeerId,
        receiver_peer_id: PeerId,
    ) -> SecureDatagramDirection {
        if sender_peer_id < receiver_peer_id {
            SecureDatagramDirection::AToB
        } else {
            SecureDatagramDirection::BToA
        }
    }

    pub fn encrypt_payload(
        &self,
        sender_peer_id: PeerId,
        receiver_peer_id: PeerId,
        pkt: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        self.encrypt_payload_for_subflow(sender_peer_id, receiver_peer_id, 0, pkt)
    }

    pub fn encrypt_payload_for_subflow(
        &self,
        sender_peer_id: PeerId,
        receiver_peer_id: PeerId,
        subflow_id: u16,
        pkt: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        if !self.is_valid() {
            return Err(anyhow!("session invalidated"));
        }
        self.datagram.encrypt_payload_for_subflow(
            Self::dir_for_sender(sender_peer_id, receiver_peer_id),
            subflow_id,
            pkt,
        )
    }

    pub fn decrypt_payload(
        &self,
        sender_peer_id: PeerId,
        receiver_peer_id: PeerId,
        ciphertext_with_tail: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        if !self.is_valid() {
            return Err(anyhow!("session invalidated"));
        }
        self.datagram.decrypt_payload(
            Self::dir_for_sender(sender_peer_id, receiver_peer_id),
            ciphertext_with_tail,
        )
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils {
    use super::*;

    impl PeerSessionStore {
        #[doc(hidden)]
        pub(crate) fn contains_valid(&self, key: &SessionKey) -> bool {
            self.sessions
                .get(key)
                .is_some_and(|entry| entry.session.is_valid())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl PeerSessionStore {
        fn insert_session(&self, key: SessionKey, session: Arc<PeerSession>) {
            self.sessions.insert(key, PeerSessionEntry::new(session));
        }
    }

    #[test]
    #[cfg(all(
        any(
            feature = "aes-gcm",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        ),
        any(
            feature = "chacha20",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        )
    ))]
    fn peer_session_supports_asymmetric_algorithms() {
        let a: PeerId = 10;
        let b: PeerId = 20;
        let root_key = PeerSession::new_root_key();
        let generation = 1u32;
        let initial_epoch = 0u32;

        let sa = PeerSession::new(
            b,
            root_key,
            generation,
            initial_epoch,
            "aes-256-gcm".to_string(),
            "chacha20-poly1305".to_string(),
            None,
        );
        let sb = PeerSession::new(
            a,
            root_key,
            generation,
            initial_epoch,
            "chacha20-poly1305".to_string(),
            "aes-256-gcm".to_string(),
            None,
        );

        let plaintext1 = b"hello from a";
        let mut pkt1 = ZCPacket::new_with_payload(plaintext1);
        pkt1.fill_peer_manager_hdr(a as u32, b as u32, 0);
        sa.encrypt_payload(a, b, &mut pkt1).unwrap();
        sb.decrypt_payload(a, b, &mut pkt1).unwrap();
        assert_eq!(pkt1.payload(), plaintext1);

        let plaintext2 = b"hello from b";
        let mut pkt2 = ZCPacket::new_with_payload(plaintext2);
        pkt2.fill_peer_manager_hdr(b as u32, a as u32, 0);
        sb.encrypt_payload(b, a, &mut pkt2).unwrap();
        sa.decrypt_payload(b, a, &mut pkt2).unwrap();
        assert_eq!(pkt2.payload(), plaintext2);
    }

    #[test]
    fn peer_session_store_keeps_recent_session_without_external_refs() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);

        assert!(store.get(&key).is_some());
        store.evict_unused_sessions();

        assert!(
            store.get(&key).is_some(),
            "recent relay sessions should survive the periodic GC"
        );
    }

    #[test]
    fn peer_session_store_evicts_idle_session_without_external_refs() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);

        store.evict_unused_sessions_idle(Duration::from_millis(0));

        assert!(
            store.get(&key).is_none(),
            "idle sessions without external users should still be collected"
        );
    }

    #[test]
    fn peer_session_store_evicts_invalid_recent_session() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);

        let session = store.get(&key).unwrap();
        session.invalidate();
        drop(session);
        store.evict_unused_sessions();

        assert!(
            !store.sessions.contains_key(&key),
            "invalid sessions should not be kept by recent activity"
        );
    }

    #[cfg(feature = "test-utils")]
    #[test]
    fn contains_valid_does_not_refresh_session_activity() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);
        let session = Arc::new(PeerSession::new(
            20,
            PeerSession::new_root_key(),
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        ));
        store.insert_session(key.clone(), session);
        let last_used_at = store.sessions.get(&key).unwrap().last_used_at.load();

        assert!(store.contains_valid(&key));

        assert_eq!(
            store.sessions.get(&key).unwrap().last_used_at.load(),
            last_used_at
        );
    }

    #[test]
    fn prepare_responder_session_does_not_mutate_store_before_commit() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);

        let pending = store
            .prepare_responder_session(
                &key,
                None,
                "aes-gcm".to_string(),
                "aes-gcm".to_string(),
            )
            .unwrap();
        assert_eq!(pending.action, PeerSessionAction::Create);
        assert!(pending.root_key.is_some());
        assert!(
            !store.sessions.contains_key(&key),
            "prepare must not publish session before commit"
        );

        let committed = store
            .commit_responder_session(pending, Some([1u8; 32]))
            .unwrap();
        assert!(store.contains_valid(&key));
        assert_eq!(store.get(&key).unwrap().root_key(), committed.root_key());
    }

    #[test]
    fn concurrent_prepare_and_commit_reconciles_safely() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);

        let pending1 = store
            .prepare_responder_session(
                &key,
                None,
                "aes-gcm".to_string(),
                "aes-gcm".to_string(),
            )
            .unwrap();
        let pending2 = store
            .prepare_responder_session(
                &key,
                None,
                "aes-gcm".to_string(),
                "aes-gcm".to_string(),
            )
            .unwrap();
        let rk2 = pending2.root_key.unwrap();

        let s1 = store
            .commit_responder_session(pending1, Some([7u8; 32]))
            .unwrap();
        let s2 = store
            .commit_responder_session(pending2, Some([7u8; 32]))
            .unwrap();

        assert!(Arc::ptr_eq(&s1, &s2));
        assert_eq!(s2.root_key(), rk2);
        assert_eq!(store.get(&key).unwrap().root_key(), rk2);
    }

    #[test]
    fn sticky_is_pqc_rejects_classical_downgrade_and_preserves_rx_grace_on_upgrade() {
        let store = PeerSessionStore::new();
        let key = SessionKey::new("net".to_string(), 20);

        // 1. Establish a classical session first.
        let classical_pending = store
            .prepare_responder_session_with_pqc(
                &key,
                None,
                "aes-gcm".to_string(),
                "aes-gcm".to_string(),
                false,
            )
            .unwrap();
        let classical_rk = classical_pending.root_key.unwrap();
        let s_classical = store
            .commit_responder_session(classical_pending, Some([1u8; 32]))
            .unwrap();
        assert!(!s_classical.is_pqc());

        // Establish initial rx_slot on epoch 0, then encrypt an in-flight packet under classical.
        let peer_sender = PeerSession::new(
            10,
            classical_rk,
            1,
            0,
            "aes-gcm".to_string(),
            "aes-gcm".to_string(),
            None,
        );
        let mut init_pkt = ZCPacket::new_with_payload(b"init-classical");
        init_pkt.fill_peer_manager_hdr(20, 10, 1);
        peer_sender.encrypt_payload(20, 10, &mut init_pkt).unwrap();
        s_classical.decrypt_payload(20, 10, &mut init_pkt).unwrap();

        let mut inflight = ZCPacket::new_with_payload(b"inflight-before-pqc-upgrade");
        inflight.fill_peer_manager_hdr(20, 10, 1);
        peer_sender.encrypt_payload(20, 10, &mut inflight).unwrap();

        // 2. Upgrade classical -> PQC via Sync even when generation matches!
        let mut upgrade_pending = store
            .prepare_responder_session_with_pqc(
                &key,
                Some(1),
                "aes-gcm".to_string(),
                "aes-gcm".to_string(),
                true,
            )
            .unwrap();
        assert_eq!(upgrade_pending.action, PeerSessionAction::Sync);
        let pq_rk = [0x99u8; 32];
        upgrade_pending.apply_hybrid_root_key(pq_rk);
        let s_pqc = store
            .commit_responder_session(upgrade_pending, Some([1u8; 32]))
            .unwrap();
        assert!(Arc::ptr_eq(&s_classical, &s_pqc));
        assert!(s_pqc.is_pqc());
        assert_eq!(s_pqc.root_key(), pq_rk);

        // In-flight classical packet still decrypts via Phase 0 SyncRxGrace!
        s_pqc.decrypt_payload(20, 10, &mut inflight).unwrap();
        assert_eq!(inflight.payload(), b"inflight-before-pqc-upgrade");

        // 3. Sticky is_pqc: classical Join and classical Sync must both be rejected!
        assert!(
            store
                .prepare_responder_session_with_pqc(
                    &key,
                    Some(1),
                    "aes-gcm".to_string(),
                    "aes-gcm".to_string(),
                    false,
                )
                .is_err(),
            "classical Join against existing PQC session must be rejected"
        );
        assert!(
            store
                .prepare_responder_session_with_pqc(
                    &key,
                    None,
                    "aes-gcm".to_string(),
                    "aes-gcm".to_string(),
                    false,
                )
                .is_err(),
            "classical Sync against existing PQC session must be rejected"
        );
        assert!(
            store
                .apply_initiator_action_with_pqc(
                    &key,
                    PeerSessionAction::Join,
                    1,
                    None,
                    0,
                    "aes-gcm".to_string(),
                    "aes-gcm".to_string(),
                    Some([1u8; 32]),
                    false,
                )
                .is_err(),
            "initiator classical Join against existing PQC session must be rejected"
        );
        assert!(
            store
                .apply_initiator_action_with_pqc(
                    &key,
                    PeerSessionAction::Sync,
                    1,
                    Some([0x11u8; 32]),
                    2,
                    "aes-gcm".to_string(),
                    "aes-gcm".to_string(),
                    Some([1u8; 32]),
                    false,
                )
                .is_err(),
            "initiator classical Sync against existing PQC session must be rejected"
        );
    }
}
