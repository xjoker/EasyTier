use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::anyhow;
use arc_swap::ArcSwap;
use atomic_shim::AtomicU64;
use dashmap::DashMap;
use hmac::{Hmac, Mac as _};
use rand::RngCore as _;
use sha2::Sha256;
use zerocopy::FromBytes;

use crate::{
    packet::{StandardAeadTail, ZCPacket},
    tunnel::encrypt::{Encryptor, create_encryptor},
};

/// Feature advertised in `PeerConnNoiseMsg1Pb.features` / `PeerConnNoiseMsg2Pb.features`
/// to negotiate per-subflow AEAD nonce partitioning (`[epoch_u16 | subflow_id_u16 | seq_u64]`).
pub const MULTIPATH_SEQ_FEATURE: &str = "pqc-multipath-seq-v1";

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureDatagramDirection {
    AToB,
    BToA,
}

impl SecureDatagramDirection {
    fn idx(self) -> usize {
        match self {
            Self::AToB => 0,
            Self::BToA => 1,
        }
    }
}

#[derive(Clone, Default)]
struct EpochKeySlot {
    epoch: u32,
    generation: u32,
    valid: bool,
    send_cipher: Option<Arc<dyn Encryptor>>,
    recv_cipher: Option<Arc<dyn Encryptor>>,
}

impl std::fmt::Debug for EpochKeySlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpochKeySlot")
            .field("epoch", &self.epoch)
            .field("generation", &self.generation)
            .field("valid", &self.valid)
            .finish()
    }
}

impl EpochKeySlot {
    fn get_encryptor(&self, is_send: bool) -> Arc<dyn Encryptor> {
        if is_send {
            self.send_cipher.as_ref().unwrap().clone()
        } else {
            self.recv_cipher.as_ref().unwrap().clone()
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ReplayWindow4096 {
    max_seq: u64,
    words: [u64; 64],
    valid: bool,
}

impl Default for ReplayWindow4096 {
    fn default() -> Self {
        Self {
            max_seq: 0,
            words: [0u64; 64],
            valid: false,
        }
    }
}

impl ReplayWindow4096 {
    const WINDOW_BITS: usize = 4096;

    fn clear(&mut self) {
        self.max_seq = 0;
        self.words.fill(0);
        self.valid = false;
    }

    #[inline]
    fn test_bit(&self, idx: usize) -> bool {
        let word = idx / 64;
        let bit = idx % 64;
        (self.words[word] >> bit) & 1 == 1
    }

    #[inline]
    fn set_bit(&mut self, idx: usize) {
        let word = idx / 64;
        let bit = idx % 64;
        self.words[word] |= 1u64 << bit;
    }

    fn shift_right(&mut self, shift: usize) {
        if shift == 0 {
            return;
        }
        if shift >= Self::WINDOW_BITS {
            self.words.fill(0);
            return;
        }

        let word_shift = shift / 64;
        let bit_shift = shift % 64;

        if word_shift > 0 {
            for i in (0..self.words.len()).rev() {
                self.words[i] = if i >= word_shift {
                    self.words[i - word_shift]
                } else {
                    0
                };
            }
        }

        if bit_shift > 0 {
            let mut carry = 0u64;
            for w in self.words.iter_mut() {
                let new_carry = *w >> (64 - bit_shift);
                *w = (*w << bit_shift) | carry;
                carry = new_carry;
            }
        }
    }

    fn accept(&mut self, seq: u64) -> bool {
        if !self.valid {
            self.valid = true;
            self.max_seq = seq;
            self.set_bit(0);
            return true;
        }

        if seq > self.max_seq {
            let shift = (seq - self.max_seq) as usize;
            self.shift_right(shift);
            self.max_seq = seq;
            self.set_bit(0);
            return true;
        }

        let delta = (self.max_seq - seq) as usize;
        if delta >= Self::WINDOW_BITS {
            return false;
        }
        if self.test_bit(delta) {
            return false;
        }
        self.set_bit(delta);
        true
    }

    fn can_accept(&self, seq: u64) -> bool {
        if !self.valid || seq > self.max_seq {
            return true;
        }

        let delta = (self.max_seq - seq) as usize;
        delta < Self::WINDOW_BITS && !self.test_bit(delta)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct EpochRxSlot {
    epoch: u32,
    window: ReplayWindow4096,
    last_rx_ms: u64,
    valid: bool,
}

impl EpochRxSlot {
    fn clear(&mut self) {
        self.epoch = 0;
        self.window.clear();
        self.last_rx_ms = 0;
        self.valid = false;
    }
}

#[derive(Debug, Clone, Default)]
struct RxReplayState {
    default_slots: [[EpochRxSlot; 2]; 2],
    subflow_slots: HashMap<(u8, u16), [EpochRxSlot; 2]>,
}

impl RxReplayState {
    const MAX_ACTIVE_SUBFLOWS: usize = 64;

    fn clear(&mut self) {
        for dir in 0..2 {
            self.default_slots[dir][0].clear();
            self.default_slots[dir][1].clear();
        }
        self.subflow_slots.clear();
    }

    fn get_slots(&self, dir_idx: usize, subflow_id: u16) -> Option<&[EpochRxSlot; 2]> {
        if subflow_id == 0 {
            Some(&self.default_slots[dir_idx])
        } else {
            self.subflow_slots.get(&(dir_idx as u8, subflow_id))
        }
    }

    fn get_or_insert_slots_mut(&mut self, dir_idx: usize, subflow_id: u16) -> &mut [EpochRxSlot; 2] {
        if subflow_id == 0 {
            return &mut self.default_slots[dir_idx];
        }
        let key = (dir_idx as u8, subflow_id);
        if !self.subflow_slots.contains_key(&key)
            && self.subflow_slots.len() >= Self::MAX_ACTIVE_SUBFLOWS
        {
            if let Some(oldest_key) = self
                .subflow_slots
                .iter()
                .min_by_key(|(_, slots)| slots[0].last_rx_ms.max(slots[1].last_rx_ms))
                .map(|(k, _)| *k)
            {
                self.subflow_slots.remove(&oldest_key);
            }
        }
        self.subflow_slots
            .entry(key)
            .or_insert_with(|| [EpochRxSlot::default(), EpochRxSlot::default()])
    }

    fn get_slots_mut(&mut self, dir_idx: usize, subflow_id: u16) -> Option<&mut [EpochRxSlot; 2]> {
        if subflow_id == 0 {
            Some(&mut self.default_slots[dir_idx])
        } else {
            self.subflow_slots.get_mut(&(dir_idx as u8, subflow_id))
        }
    }

    fn evict_old(&mut self, now_ms: u64, evict_idle_after_ms: u64) {
        for dir_slots in self.default_slots.iter_mut() {
            for slot in dir_slots.iter_mut() {
                if !slot.valid {
                    continue;
                }
                let last = slot.last_rx_ms;
                if last != 0 && now_ms.saturating_sub(last) > evict_idle_after_ms {
                    slot.clear();
                }
            }
        }
        self.subflow_slots.retain(|_, slots| {
            for slot in slots.iter_mut() {
                if !slot.valid {
                    continue;
                }
                let last = slot.last_rx_ms;
                if last != 0 && now_ms.saturating_sub(last) > evict_idle_after_ms {
                    slot.clear();
                }
            }
            slots[0].valid || slots[1].valid
        });
    }

    fn max_epoch(&self, mut max_epoch: u32) -> u32 {
        for dir in 0..2 {
            for slot in &self.default_slots[dir] {
                if slot.valid {
                    max_epoch = max_epoch.max(slot.epoch);
                }
            }
        }
        for slots in self.subflow_slots.values() {
            for slot in slots {
                if slot.valid {
                    max_epoch = max_epoch.max(slot.epoch);
                }
            }
        }
        max_epoch
    }

    fn epoch_in_dir(&self, dir_idx: usize, epoch: u32) -> bool {
        let default = &self.default_slots[dir_idx];
        if (default[0].valid && default[0].epoch == epoch)
            || (default[1].valid && default[1].epoch == epoch)
        {
            return true;
        }
        self.subflow_slots.iter().any(|(&(d, _), slots)| {
            d as usize == dir_idx
                && ((slots[0].valid && slots[0].epoch == epoch)
                    || (slots[1].valid && slots[1].epoch == epoch))
        })
    }
}

#[derive(Clone, Default)]
struct SyncRxGrace {
    rx_state: RxReplayState,
    root_key: [u8; 32],
    generation: u32,
    key_cache: [[EpochKeySlot; 2]; 2],
    expires_at_ms: u64,
    valid: bool,
}

impl std::fmt::Debug for SyncRxGrace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncRxGrace")
            .field("rx_state", &self.rx_state)
            .field("root_key", &"[REDACTED]")
            .field("generation", &self.generation)
            .field("key_cache", &self.key_cache)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("valid", &self.valid)
            .finish()
    }
}

impl SyncRxGrace {
    fn clear(&mut self) {
        self.rx_state.clear();
        self.root_key.fill(0);
        self.generation = 0;
        self.key_cache = [
            [EpochKeySlot::default(), EpochKeySlot::default()],
            [EpochKeySlot::default(), EpochKeySlot::default()],
        ];
        self.expires_at_ms = 0;
        self.valid = false;
    }

    fn refresh(
        &mut self,
        rx_state: RxReplayState,
        root_key: [u8; 32],
        generation: u32,
        key_cache: [[EpochKeySlot; 2]; 2],
        expires_at_ms: u64,
    ) {
        self.rx_state = rx_state;
        self.root_key = root_key;
        self.generation = generation;
        self.key_cache = key_cache;
        self.expires_at_ms = expires_at_ms;
        self.valid = true;
    }

    fn maybe_expire(&mut self, now_ms: u64) {
        if self.valid && now_ms >= self.expires_at_ms {
            self.clear();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplayCheck {
    Rejected,
    Current,
    Grace,
    CurrentOrGrace,
}

pub struct SecureDatagramSession {
    root_key: RwLock<[u8; 32]>,
    session_generation: AtomicU32,

    send_epoch: AtomicU32,
    send_seq: [AtomicU64; 2],
    subflow_send_seq: DashMap<(u8, u16), AtomicU64>,
    send_epoch_started_ms: AtomicU64,
    send_packets_since_epoch: AtomicU64,

    multipath_seq: AtomicBool,
    next_subflow_id: AtomicU16,

    rx_slots: Mutex<RxReplayState>,
    key_cache: ArcSwap<[[EpochKeySlot; 2]; 2]>,
    key_cache_write_lock: Mutex<()>,
    sync_rx_grace: Mutex<SyncRxGrace>,
    sync_rx_grace_expires_at_ms: AtomicU64,

    send_cipher_algorithm: String,
    recv_cipher_algorithm: String,

    invalidated: AtomicBool,
    decrypt_fail_count: AtomicU32,
}

impl std::fmt::Debug for SecureDatagramSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureDatagramSession")
            .field("root_key", &"[REDACTED]")
            .field("session_generation", &self.session_generation)
            .field("send_epoch", &self.send_epoch)
            .field("send_seq", &self.send_seq)
            .field("send_epoch_started_ms", &self.send_epoch_started_ms)
            .field("send_packets_since_epoch", &self.send_packets_since_epoch)
            .field("multipath_seq", &self.multipath_seq.load(Ordering::Relaxed))
            .field("rx_slots", &self.rx_slots)
            .field("key_cache", &self.key_cache.load())
            .field("sync_rx_grace", &self.sync_rx_grace)
            .field(
                "sync_rx_grace_expires_at_ms",
                &self.sync_rx_grace_expires_at_ms,
            )
            .field("send_cipher_algorithm", &self.send_cipher_algorithm)
            .field("recv_cipher_algorithm", &self.recv_cipher_algorithm)
            .finish()
    }
}

impl SecureDatagramSession {
    const EVICT_IDLE_AFTER_MS: u64 = 30_000;
    pub(crate) const SYNC_RX_GRACE_AFTER_MS: u64 = 5_000;
    const ROTATE_AFTER_PACKETS: u64 = 1_000_000;
    const ROTATE_AFTER_MS: u64 = 10 * 60 * 1000;
    const MAX_ACCEPTED_RX_EPOCH_AHEAD: u32 = 3;
    const DECRYPT_FAIL_THRESHOLD: u32 = 10;

    pub fn new(
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        send_cipher_algorithm: String,
        recv_cipher_algorithm: String,
    ) -> Self {
        let key_cache = [
            [EpochKeySlot::default(), EpochKeySlot::default()],
            [EpochKeySlot::default(), EpochKeySlot::default()],
        ];
        let now_ms = now_ms();
        Self {
            root_key: RwLock::new(root_key),
            session_generation: AtomicU32::new(session_generation),
            send_epoch: AtomicU32::new(initial_epoch),
            send_seq: [AtomicU64::new(0), AtomicU64::new(0)],
            subflow_send_seq: DashMap::new(),
            send_epoch_started_ms: AtomicU64::new(now_ms),
            send_packets_since_epoch: AtomicU64::new(0),
            multipath_seq: AtomicBool::new(false),
            next_subflow_id: AtomicU16::new(1),
            rx_slots: Mutex::new(RxReplayState::default()),
            key_cache: ArcSwap::from_pointee(key_cache),
            key_cache_write_lock: Mutex::new(()),
            sync_rx_grace: Mutex::new(SyncRxGrace::default()),
            sync_rx_grace_expires_at_ms: AtomicU64::new(0),
            send_cipher_algorithm,
            recv_cipher_algorithm,
            invalidated: AtomicBool::new(false),
            decrypt_fail_count: AtomicU32::new(0),
        }
    }

    pub fn is_multipath_seq_enabled(&self) -> bool {
        self.multipath_seq.load(Ordering::Acquire)
    }

    pub fn set_multipath_seq(&self, enabled: bool) {
        self.multipath_seq.store(enabled, Ordering::Release);
    }

    /// Monotonically allocates a non-zero `subflow_id` (1..=65535) for a `PeerConn`.
    /// `subflow_id = 0` is reserved for classical / `RelayPeerMap` traffic.
    pub fn allocate_subflow_id(&self) -> u16 {
        loop {
            let cur = self.next_subflow_id.fetch_add(1, Ordering::Relaxed);
            if cur != 0 {
                return cur;
            }
        }
    }

    pub fn invalidate(&self) {
        self.invalidated.store(true, Ordering::Relaxed);
    }

    pub fn is_valid(&self) -> bool {
        !self.invalidated.load(Ordering::Relaxed)
    }

    pub fn session_generation(&self) -> u32 {
        self.session_generation.load(Ordering::Relaxed)
    }

    pub fn root_key(&self) -> [u8; 32] {
        *self.root_key.read().unwrap()
    }

    pub fn new_root_key() -> [u8; 32] {
        let mut out = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut out);
        out
    }

    pub fn next_sync_epoch(&self) -> u32 {
        let send_epoch = self.send_epoch.load(Ordering::Relaxed);
        let rx = self.rx_slots.lock().unwrap();
        let max_epoch = rx.max_epoch(send_epoch);
        max_epoch.wrapping_add(1)
    }

    pub fn check_encrypt_algo_same(
        &self,
        send_algorithm: &str,
        recv_algorithm: &str,
    ) -> Result<(), anyhow::Error> {
        if self.send_cipher_algorithm != send_algorithm
            || self.recv_cipher_algorithm != recv_algorithm
        {
            return Err(anyhow!("encrypt algorithm not same"));
        }
        Ok(())
    }

    pub fn sync_root_key(
        &self,
        root_key: [u8; 32],
        session_generation: u32,
        initial_epoch: u32,
        preserve_rx_grace: bool,
    ) {
        let old_root_key = self.root_key();
        let old_generation = self.session_generation();
        {
            let mut g = self.root_key.write().unwrap();
            *g = root_key;
        }
        self.session_generation
            .store(session_generation, Ordering::Relaxed);

        self.send_epoch.store(initial_epoch, Ordering::Relaxed);
        self.send_seq[0].store(0, Ordering::Relaxed);
        self.send_seq[1].store(0, Ordering::Relaxed);
        self.subflow_send_seq.clear();
        self.send_epoch_started_ms
            .store(now_ms(), Ordering::Relaxed);
        self.send_packets_since_epoch.store(0, Ordering::Relaxed);

        {
            let mut rx = self.rx_slots.lock().unwrap();
            let mut sync_rx_grace = self.sync_rx_grace.lock().unwrap();
            let _kc_guard = self.key_cache_write_lock.lock().unwrap();
            let current_kc = (**self.key_cache.load()).clone();
            if preserve_rx_grace {
                let expires_at_ms = now_ms().saturating_add(Self::SYNC_RX_GRACE_AFTER_MS);
                sync_rx_grace.refresh(
                    rx.clone(),
                    old_root_key,
                    old_generation,
                    current_kc,
                    expires_at_ms,
                );
                self.sync_rx_grace_expires_at_ms
                    .store(expires_at_ms, Ordering::Relaxed);
            } else {
                sync_rx_grace.clear();
                self.sync_rx_grace_expires_at_ms.store(0, Ordering::Relaxed);
            }
            rx.clear();
            self.key_cache.store(Arc::new([
                [EpochKeySlot::default(), EpochKeySlot::default()],
                [EpochKeySlot::default(), EpochKeySlot::default()],
            ]));
        }
    }

    fn hkdf_traffic_key_for_root_key(
        root_key: &[u8; 32],
        epoch: u32,
        dir: SecureDatagramDirection,
    ) -> [u8; 32] {
        let salt = [0u8; 32];
        let mut extract = HmacSha256::new_from_slice(&salt).unwrap();
        extract.update(root_key);
        let prk = extract.finalize().into_bytes();

        let mut info = Vec::with_capacity(9 + 4 + 1);
        info.extend_from_slice(b"et-traffic");
        info.extend_from_slice(&epoch.to_be_bytes());
        info.push(dir.idx() as u8);

        let mut expand = HmacSha256::new_from_slice(&prk).unwrap();
        expand.update(&info);
        expand.update(&[1u8]);
        let okm = expand.finalize().into_bytes();
        let mut key = [0u8; 32];
        key.copy_from_slice(&okm[..32]);
        key
    }

    fn hkdf_traffic_key(&self, epoch: u32, dir: SecureDatagramDirection) -> [u8; 32] {
        let root_key = self.root_key();
        Self::hkdf_traffic_key_for_root_key(&root_key, epoch, dir)
    }

    fn get_or_create_grace_decryptor(
        &self,
        epoch: u32,
        dir: SecureDatagramDirection,
        now_ms: u64,
    ) -> Option<Arc<dyn Encryptor>> {
        let dir_idx = dir.idx();
        let mut grace = self.sync_rx_grace.lock().unwrap();
        grace.maybe_expire(now_ms);
        if !grace.valid {
            self.sync_rx_grace_expires_at_ms.store(0, Ordering::Relaxed);
            return None;
        }
        let generation = grace.generation;
        for slot in grace.key_cache[dir_idx].iter() {
            if slot.valid && slot.epoch == epoch && slot.generation == generation {
                return Some(slot.get_encryptor(false));
            }
        }

        let key = Self::hkdf_traffic_key_for_root_key(&grace.root_key, epoch, dir);
        let mut key_128 = [0u8; 16];
        key_128.copy_from_slice(&key[..16]);
        let recv_cipher = create_encryptor(&self.recv_cipher_algorithm, key_128, key);
        let slot = EpochKeySlot {
            epoch,
            generation,
            valid: true,
            send_cipher: None,
            recv_cipher: Some(recv_cipher.clone()),
        };

        if !grace.key_cache[dir_idx][0].valid || grace.key_cache[dir_idx][0].epoch == epoch {
            grace.key_cache[dir_idx][0] = slot;
        } else {
            grace.key_cache[dir_idx][1] = slot;
        }

        Some(recv_cipher)
    }

    fn get_or_create_encryptor(
        &self,
        epoch: u32,
        dir: SecureDatagramDirection,
        generation: u32,
        is_send: bool,
    ) -> Arc<dyn Encryptor> {
        let dir_idx = dir.idx();
        // Lock-free hot-path lookup via ArcSwap.
        let cached = self.key_cache.load();
        for slot in cached[dir_idx].iter() {
            if slot.valid && slot.epoch == epoch && slot.generation == generation {
                return slot.get_encryptor(is_send);
            }
        }
        drop(cached);

        let _write_guard = self.key_cache_write_lock.lock().unwrap();
        let mut next_cache = (**self.key_cache.load()).clone();
        for slot in next_cache[dir_idx].iter() {
            if slot.valid && slot.epoch == epoch && slot.generation == generation {
                return slot.get_encryptor(is_send);
            }
        }

        let key = self.hkdf_traffic_key(epoch, dir);
        let mut key_128 = [0u8; 16];
        key_128.copy_from_slice(&key[..16]);

        let slot = EpochKeySlot {
            epoch,
            generation,
            valid: true,
            send_cipher: Some(create_encryptor(&self.send_cipher_algorithm, key_128, key)),
            recv_cipher: Some(create_encryptor(&self.recv_cipher_algorithm, key_128, key)),
        };
        let ret = slot.get_encryptor(is_send);

        if !next_cache[dir_idx][0].valid || next_cache[dir_idx][0].epoch == epoch {
            next_cache[dir_idx][0] = slot;
        } else {
            next_cache[dir_idx][1] = slot;
        }
        self.key_cache.store(Arc::new(next_cache));

        ret
    }

    fn maybe_rotate_epoch(&self, now_ms: u64) {
        let packets = self
            .send_packets_since_epoch
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        let started = self.send_epoch_started_ms.load(Ordering::Relaxed);
        if packets < Self::ROTATE_AFTER_PACKETS
            && now_ms.saturating_sub(started) < Self::ROTATE_AFTER_MS
        {
            return;
        }

        let cur = self.send_epoch.load(Ordering::Relaxed);
        let next = cur.wrapping_add(1);
        if self
            .send_epoch
            .compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            self.send_epoch_started_ms.store(now_ms, Ordering::Relaxed);
            self.send_packets_since_epoch.store(0, Ordering::Relaxed);
        }
    }

    fn next_nonce(&self, dir: SecureDatagramDirection, subflow_id: u16) -> (u32, u64, [u8; 12]) {
        let now_ms = now_ms();
        self.maybe_rotate_epoch(now_ms);
        let raw_epoch = self.send_epoch.load(Ordering::Relaxed);
        let multipath = self.is_multipath_seq_enabled();
        let effective_subflow = if multipath { subflow_id } else { 0 };
        let seq = if effective_subflow == 0 {
            self.send_seq[dir.idx()].fetch_add(1, Ordering::Relaxed)
        } else {
            let key = (dir.idx() as u8, effective_subflow);
            if let Some(counter) = self.subflow_send_seq.get(&key) {
                counter.fetch_add(1, Ordering::Relaxed)
            } else {
                let entry = self
                    .subflow_send_seq
                    .entry(key)
                    .or_insert_with(|| AtomicU64::new(0));
                entry.fetch_add(1, Ordering::Relaxed)
            }
        };
        let mut nonce = [0u8; 12];
        let epoch = if multipath {
            let epoch_u16 = (raw_epoch & 0xFFFF) as u16;
            nonce[..2].copy_from_slice(&epoch_u16.to_be_bytes());
            nonce[2..4].copy_from_slice(&effective_subflow.to_be_bytes());
            u32::from(epoch_u16)
        } else {
            nonce[..4].copy_from_slice(&raw_epoch.to_be_bytes());
            raw_epoch
        };
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        (epoch, seq, nonce)
    }

    fn parse_tail(payload: &[u8]) -> Option<[u8; 12]> {
        let tail = StandardAeadTail::ref_from_suffix(payload)?;
        Some(tail.nonce)
    }

    fn sync_rx_grace_active(&self, now_ms: u64) -> bool {
        let expires_at_ms = self.sync_rx_grace_expires_at_ms.load(Ordering::Relaxed);
        if expires_at_ms == 0 {
            return false;
        }
        if now_ms < expires_at_ms {
            return true;
        }
        self.sync_rx_grace_expires_at_ms.store(0, Ordering::Relaxed);
        false
    }

    fn prune_key_cache(&self, rx: &RxReplayState, sync_rx_grace: Option<&SyncRxGrace>) {
        let send_epoch = self.send_epoch.load(Ordering::Relaxed);
        let send_epoch_key = if self.is_multipath_seq_enabled() {
            send_epoch & 0xFFFF
        } else {
            send_epoch
        };
        // Fast check without taking write lock if nothing needs pruning.
        let current = self.key_cache.load();
        let mut needs_prune = false;
        for d in 0..2 {
            for s in 0..2 {
                if !current[d][s].valid {
                    continue;
                }
                let e = current[d][s].epoch;
                let allowed = e == send_epoch_key
                    || rx.epoch_in_dir(d, e)
                    || sync_rx_grace.is_some_and(|g| g.rx_state.epoch_in_dir(d, e));
                if !allowed {
                    needs_prune = true;
                    break;
                }
            }
            if needs_prune {
                break;
            }
        }
        if !needs_prune {
            return;
        }
        drop(current);

        let _write_guard = self.key_cache_write_lock.lock().unwrap();
        let mut next_cache = (**self.key_cache.load()).clone();
        let mut changed = false;
        for d in 0..2 {
            for s in 0..2 {
                if !next_cache[d][s].valid {
                    continue;
                }
                let e = next_cache[d][s].epoch;
                let allowed = e == send_epoch_key
                    || rx.epoch_in_dir(d, e)
                    || sync_rx_grace.is_some_and(|g| g.rx_state.epoch_in_dir(d, e));
                if !allowed {
                    next_cache[d][s].valid = false;
                    changed = true;
                }
            }
        }
        if changed {
            self.key_cache.store(Arc::new(next_cache));
        }
    }

    fn precheck_current_rx(
        &self,
        rx: &RxReplayState,
        epoch: u32,
        subflow_id: u16,
        seq: u64,
        dir_idx: usize,
    ) -> bool {
        let Some(slots) = rx.get_slots(dir_idx, subflow_id) else {
            return true;
        };
        if !slots[0].valid {
            return true;
        }

        if slots[0].valid && epoch == slots[0].epoch {
            return slots[0].window.can_accept(seq);
        }

        if slots[1].valid && epoch == slots[1].epoch {
            return slots[1].window.can_accept(seq);
        }

        if slots[0].valid && epoch > slots[0].epoch {
            let mut baseline_epoch = self.send_epoch.load(Ordering::Relaxed);
            if slots[0].valid {
                baseline_epoch = baseline_epoch.max(slots[0].epoch);
            }
            if slots[1].valid {
                baseline_epoch = baseline_epoch.max(slots[1].epoch);
            }
            let max_allowed_epoch =
                baseline_epoch.saturating_add(Self::MAX_ACCEPTED_RX_EPOCH_AHEAD);
            if epoch > max_allowed_epoch {
                return false;
            }

            return true;
        }

        false
    }

    fn precheck_replay(
        &self,
        epoch: u32,
        subflow_id: u16,
        seq: u64,
        dir: SecureDatagramDirection,
        now_ms: u64,
    ) -> ReplayCheck {
        let dir_idx = dir.idx();
        let mut rx = self.rx_slots.lock().unwrap();
        rx.evict_old(now_ms, Self::EVICT_IDLE_AFTER_MS);
        let sync_rx_grace = if self.sync_rx_grace_active(now_ms) {
            let mut sync_rx_grace = self.sync_rx_grace.lock().unwrap();
            sync_rx_grace.maybe_expire(now_ms);
            if sync_rx_grace.valid {
                sync_rx_grace
                    .rx_state
                    .evict_old(now_ms, Self::EVICT_IDLE_AFTER_MS);
                Some(sync_rx_grace)
            } else {
                self.sync_rx_grace_expires_at_ms.store(0, Ordering::Relaxed);
                None
            }
        } else {
            None
        };

        let grace_can_accept = sync_rx_grace
            .as_ref()
            .and_then(|g| g.rx_state.get_slots(dir_idx, subflow_id))
            .and_then(|slots| slots.iter().find(|slot| slot.valid && slot.epoch == epoch))
            .is_some_and(|slot| slot.window.can_accept(seq));

        let current_can_accept = self.precheck_current_rx(&rx, epoch, subflow_id, seq, dir_idx);

        match (current_can_accept, grace_can_accept) {
            (true, true) => ReplayCheck::CurrentOrGrace,
            (true, false) => ReplayCheck::Current,
            (false, true) => ReplayCheck::Grace,
            (false, false) => ReplayCheck::Rejected,
        }
    }

    fn commit_replay(
        &self,
        epoch: u32,
        subflow_id: u16,
        seq: u64,
        dir: SecureDatagramDirection,
        now_ms: u64,
        use_grace: bool,
    ) -> bool {
        let dir_idx = dir.idx();
        let mut rx = self.rx_slots.lock().unwrap();
        rx.evict_old(now_ms, Self::EVICT_IDLE_AFTER_MS);
        let mut sync_rx_grace = if self.sync_rx_grace_active(now_ms) {
            let mut sync_rx_grace = self.sync_rx_grace.lock().unwrap();
            sync_rx_grace.maybe_expire(now_ms);
            if sync_rx_grace.valid {
                sync_rx_grace
                    .rx_state
                    .evict_old(now_ms, Self::EVICT_IDLE_AFTER_MS);
                Some(sync_rx_grace)
            } else {
                self.sync_rx_grace_expires_at_ms.store(0, Ordering::Relaxed);
                None
            }
        } else {
            None
        };

        let accepted = if use_grace {
            if let Some(grace) = sync_rx_grace.as_mut() {
                let mut accepted = false;
                if let Some(slots) = grace.rx_state.get_slots_mut(dir_idx, subflow_id) {
                    for slot in slots.iter_mut() {
                        if slot.valid && slot.epoch == epoch {
                            slot.last_rx_ms = now_ms;
                            accepted = slot.window.accept(seq);
                            break;
                        }
                    }
                }
                accepted
            } else {
                false
            }
        } else {
            let slots = rx.get_or_insert_slots_mut(dir_idx, subflow_id);
            if !slots[0].valid {
                slots[0] = EpochRxSlot {
                    epoch,
                    window: ReplayWindow4096::default(),
                    last_rx_ms: now_ms,
                    valid: true,
                };
            }

            if slots[0].valid && epoch == slots[0].epoch {
                slots[0].last_rx_ms = now_ms;
                slots[0].window.accept(seq)
            } else if slots[1].valid && epoch == slots[1].epoch {
                slots[1].last_rx_ms = now_ms;
                slots[1].window.accept(seq)
            } else if slots[0].valid && epoch > slots[0].epoch {
                let mut baseline_epoch = self.send_epoch.load(Ordering::Relaxed);
                if slots[0].valid {
                    baseline_epoch = baseline_epoch.max(slots[0].epoch);
                }
                if slots[1].valid {
                    baseline_epoch = baseline_epoch.max(slots[1].epoch);
                }
                let max_allowed_epoch =
                    baseline_epoch.saturating_add(Self::MAX_ACCEPTED_RX_EPOCH_AHEAD);
                if epoch > max_allowed_epoch {
                    false
                } else {
                    slots[1] = slots[0];
                    slots[0] = EpochRxSlot {
                        epoch,
                        window: ReplayWindow4096::default(),
                        last_rx_ms: now_ms,
                        valid: true,
                    };
                    slots[0].window.accept(seq)
                }
            } else {
                false
            }
        };

        self.prune_key_cache(&rx, sync_rx_grace.as_deref());
        accepted
    }

    fn record_decrypt_failure(&self) {
        let count = self.decrypt_fail_count.fetch_add(1, Ordering::Relaxed) + 1;
        if count == Self::DECRYPT_FAIL_THRESHOLD || count.is_multiple_of(100) {
            tracing::warn!(
                count,
                "secure datagram session observed repeated unauthenticated decrypt failures; dropping without invalidating session"
            );
        }
    }

    pub fn encrypt_payload(
        &self,
        dir: SecureDatagramDirection,
        pkt: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        self.encrypt_payload_for_subflow(dir, 0, pkt)
    }

    pub fn encrypt_payload_for_subflow(
        &self,
        dir: SecureDatagramDirection,
        subflow_id: u16,
        pkt: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        if !self.is_valid() {
            return Err(anyhow!("session invalidated"));
        }
        let (epoch, _seq, nonce_bytes) = self.next_nonce(dir, subflow_id);
        let encryptor = self.get_or_create_encryptor(epoch, dir, self.session_generation(), true);
        if let Err(e) = encryptor.encrypt_with_nonce(pkt, Some(nonce_bytes.as_slice())) {
            tracing::warn!(?e, "secure datagram session encrypt failed, invalidating");
            self.invalidate();
            return Err(e.into());
        }
        Ok(())
    }

    pub fn decrypt_payload(
        &self,
        dir: SecureDatagramDirection,
        ciphertext_with_tail: &mut ZCPacket,
    ) -> Result<(), anyhow::Error> {
        if !self.is_valid() {
            return Err(anyhow!("session invalidated"));
        }
        let nonce_bytes =
            Self::parse_tail(ciphertext_with_tail.payload()).ok_or_else(|| anyhow!("no tail"))?;
        let (epoch, subflow_id) = if self.is_multipath_seq_enabled() {
            (
                u32::from(u16::from_be_bytes(nonce_bytes[..2].try_into().unwrap())),
                u16::from_be_bytes(nonce_bytes[2..4].try_into().unwrap()),
            )
        } else {
            (
                u32::from_be_bytes(nonce_bytes[..4].try_into().unwrap()),
                0u16,
            )
        };
        let seq = u64::from_be_bytes(nonce_bytes[4..].try_into().unwrap());

        let now_ms = now_ms();
        let replay_check = self.precheck_replay(epoch, subflow_id, seq, dir, now_ms);
        let used_grace = match replay_check {
            ReplayCheck::Rejected => return Err(anyhow!("replay rejected")),
            ReplayCheck::Current => {
                let encryptor =
                    self.get_or_create_encryptor(epoch, dir, self.session_generation(), false);
                if let Err(e) = encryptor.decrypt(ciphertext_with_tail) {
                    self.record_decrypt_failure();
                    return Err(e.into());
                }
                false
            }
            ReplayCheck::Grace => {
                let Some(encryptor) = self.get_or_create_grace_decryptor(epoch, dir, now_ms) else {
                    return Err(anyhow!("replay rejected"));
                };
                if let Err(e) = encryptor.decrypt(ciphertext_with_tail) {
                    self.record_decrypt_failure();
                    return Err(e.into());
                }
                true
            }
            ReplayCheck::CurrentOrGrace => {
                let current_encryptor =
                    self.get_or_create_encryptor(epoch, dir, self.session_generation(), false);
                let mut candidate = ciphertext_with_tail.clone();
                if current_encryptor.decrypt(&mut candidate).is_ok() {
                    *ciphertext_with_tail = candidate;
                    false
                } else if let Some(grace_encryptor) =
                    self.get_or_create_grace_decryptor(epoch, dir, now_ms)
                {
                    if let Err(e) = grace_encryptor.decrypt(ciphertext_with_tail) {
                        self.record_decrypt_failure();
                        return Err(e.into());
                    }
                    true
                } else {
                    self.record_decrypt_failure();
                    return Err(anyhow!("decrypt failed"));
                }
            }
        };
        self.decrypt_fail_count.store(0, Ordering::Relaxed);

        if !self.commit_replay(epoch, subflow_id, seq, dir, now_ms, used_grace) {
            return Err(anyhow!("replay rejected"));
        }

        Ok(())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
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
    use crate::packet::PacketType;

    impl SecureDatagramSession {
        fn check_replay_for_test(
            &self,
            epoch: u32,
            seq: u64,
            dir: SecureDatagramDirection,
            now_ms: u64,
        ) -> bool {
            match self.precheck_replay(epoch, 0, seq, dir, now_ms) {
                ReplayCheck::Rejected => false,
                ReplayCheck::Current => self.commit_replay(epoch, 0, seq, dir, now_ms, false),
                ReplayCheck::Grace | ReplayCheck::CurrentOrGrace => {
                    self.commit_replay(epoch, 0, seq, dir, now_ms, true)
                }
            }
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
    fn secure_datagram_supports_asymmetric_algorithms() {
        let root_key = SecureDatagramSession::new_root_key();
        let generation = 1u32;
        let initial_epoch = 0u32;

        let ab = SecureDatagramSession::new(
            root_key,
            generation,
            initial_epoch,
            "aes-256-gcm".to_string(),
            "chacha20-poly1305".to_string(),
        );
        let ba = SecureDatagramSession::new(
            root_key,
            generation,
            initial_epoch,
            "chacha20-poly1305".to_string(),
            "aes-256-gcm".to_string(),
        );

        let plaintext1 = b"hello from a";
        let mut pkt1 = ZCPacket::new_with_payload(plaintext1);
        pkt1.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        ab.encrypt_payload(SecureDatagramDirection::AToB, &mut pkt1)
            .unwrap();
        ba.decrypt_payload(SecureDatagramDirection::AToB, &mut pkt1)
            .unwrap();
        assert_eq!(pkt1.payload(), plaintext1);

        let plaintext2 = b"hello from b";
        let mut pkt2 = ZCPacket::new_with_payload(plaintext2);
        pkt2.fill_peer_manager_hdr(20, 10, PacketType::Data as u8);
        ba.encrypt_payload(SecureDatagramDirection::BToA, &mut pkt2)
            .unwrap();
        ab.decrypt_payload(SecureDatagramDirection::BToA, &mut pkt2)
            .unwrap();
        assert_eq!(pkt2.payload(), plaintext2);
    }

    #[test]
    fn replay_rejects_far_future_epoch_without_poisoning_window() {
        let s = SecureDatagramSession::new(
            SecureDatagramSession::new_root_key(),
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );

        let now = now_ms();

        assert!(s.check_replay_for_test(0, 1, SecureDatagramDirection::AToB, now));
        assert!(s.check_replay_for_test(0, 2, SecureDatagramDirection::AToB, now));

        assert!(!s.check_replay_for_test(1000, 1, SecureDatagramDirection::AToB, now));

        assert!(s.check_replay_for_test(1, 1, SecureDatagramDirection::AToB, now + 1));
        assert!(s.check_replay_for_test(1, 2, SecureDatagramDirection::AToB, now + 2));
    }

    #[test]
    #[cfg(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    fn failed_decrypt_does_not_poison_replay_window() {
        use crate::packet::PacketType;

        let root_key = SecureDatagramSession::new_root_key();
        let sender = SecureDatagramSession::new(
            root_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );
        let receiver = SecureDatagramSession::new(
            root_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );

        let mut pkt0 = ZCPacket::new_with_payload(b"pkt0");
        pkt0.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        sender
            .encrypt_payload(SecureDatagramDirection::AToB, &mut pkt0)
            .unwrap();
        receiver
            .decrypt_payload(SecureDatagramDirection::AToB, &mut pkt0)
            .unwrap();

        let mut forged = ZCPacket::new_with_payload(b"forged");
        forged.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        sender
            .encrypt_payload(SecureDatagramDirection::AToB, &mut forged)
            .unwrap();

        let mut poisoned_nonce = [0u8; StandardAeadTail::NONCE_SIZE];
        poisoned_nonce[..4].copy_from_slice(&0u32.to_be_bytes());
        poisoned_nonce[4..].copy_from_slice(&500u64.to_be_bytes());

        let payload = forged.mut_payload();
        let nonce_offset = payload.len() - StandardAeadTail::NONCE_SIZE;
        payload[nonce_offset..].copy_from_slice(&poisoned_nonce);

        assert!(
            receiver
                .decrypt_payload(SecureDatagramDirection::AToB, &mut forged)
                .is_err()
        );

        let plaintext = b"pkt2";
        let mut pkt2 = ZCPacket::new_with_payload(plaintext);
        pkt2.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        sender
            .encrypt_payload(SecureDatagramDirection::AToB, &mut pkt2)
            .unwrap();
        receiver
            .decrypt_payload(SecureDatagramDirection::AToB, &mut pkt2)
            .unwrap();
        assert_eq!(pkt2.payload(), plaintext);
    }

    #[test]
    fn replay_window_shift_preserves_bits() {
        let mut w = ReplayWindow4096::default();
        for i in 0..10u64 {
            assert!(w.accept(i), "seq {i} should be accepted");
        }
        assert_eq!(w.max_seq, 9);

        for i in 0..10u64 {
            assert!(!w.accept(i), "seq {i} should be rejected as replay");
        }

        assert!(w.accept(10));
    }

    #[test]
    fn replay_window_out_of_order_within_window() {
        let mut w = ReplayWindow4096::default();
        for i in (0..=20u64).step_by(2) {
            assert!(w.accept(i), "seq {i} should be accepted");
        }
        for i in (1..=19u64).step_by(2) {
            assert!(w.accept(i), "seq {i} should be accepted (out of order)");
        }
        for i in 0..=20u64 {
            assert!(!w.accept(i), "seq {i} should be rejected as replay");
        }
        // Verify 4096-bit span: accept 4095 ahead, then seq 1..4094 out of order.
        let mut w2 = ReplayWindow4096::default();
        assert!(w2.accept(4095));
        assert!(w2.accept(0));
        assert!(!w2.accept(0));
        assert!(w2.accept(4096));
        assert!(!w2.accept(0), "seq 0 fell outside 4096-bit window");
        assert!(w2.accept(1), "seq 1 still inside 4096-bit window");
    }

    #[test]
    #[cfg(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    fn multipath_subflow_nonce_zero_replay_rejects_under_50ms_rtt_skew_10k_packets() {
        use crate::packet::PacketType;
        use std::collections::VecDeque;

        let root_key = SecureDatagramSession::new_root_key();
        let sender = SecureDatagramSession::new(
            root_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );
        let receiver = SecureDatagramSession::new(
            root_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );
        sender.set_multipath_seq(true);
        receiver.set_multipath_seq(true);

        let subflow_fast = sender.allocate_subflow_id();
        let subflow_slow = sender.allocate_subflow_id();
        assert_ne!(subflow_fast, 0);
        assert_ne!(subflow_slow, 0);
        assert_ne!(subflow_fast, subflow_slow);

        // Simulate 10,000 packets split across 2 parallel subflows where subflow_slow
        // has a 50ms RTT skew (~5,000 packets behind at 100k pps, far exceeding even 4096).
        const TOTAL_PACKETS: usize = 10_000;
        const SKEW_PACKETS: usize = 5_000;
        let mut slow_queue: VecDeque<(Vec<u8>, ZCPacket)> = VecDeque::with_capacity(SKEW_PACKETS);
        let mut rejects = 0usize;

        for i in 0..TOTAL_PACKETS {
            let payload = format!("pkt-{i}").into_bytes();
            let mut pkt = ZCPacket::new_with_payload(&payload);
            pkt.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);

            if i % 2 == 0 {
                sender
                    .encrypt_payload_for_subflow(
                        SecureDatagramDirection::AToB,
                        subflow_fast,
                        &mut pkt,
                    )
                    .unwrap();
                if receiver
                    .decrypt_payload(SecureDatagramDirection::AToB, &mut pkt)
                    .is_err()
                {
                    rejects += 1;
                } else {
                    assert_eq!(pkt.payload(), payload.as_slice());
                }
            } else {
                sender
                    .encrypt_payload_for_subflow(
                        SecureDatagramDirection::AToB,
                        subflow_slow,
                        &mut pkt,
                    )
                    .unwrap();
                slow_queue.push_back((payload, pkt));
            }

            if slow_queue.len() >= SKEW_PACKETS / 2 {
                let (expected, mut delayed) = slow_queue.pop_front().unwrap();
                if receiver
                    .decrypt_payload(SecureDatagramDirection::AToB, &mut delayed)
                    .is_err()
                {
                    rejects += 1;
                } else {
                    assert_eq!(delayed.payload(), expected.as_slice());
                }
            }
        }

        while let Some((expected, mut delayed)) = slow_queue.pop_front() {
            if receiver
                .decrypt_payload(SecureDatagramDirection::AToB, &mut delayed)
                .is_err()
            {
                rejects += 1;
            } else {
                assert_eq!(delayed.payload(), expected.as_slice());
            }
        }

        assert_eq!(
            rejects, 0,
            "per-subflow nonce partitioning must have 0 replay rejections under 50ms RTT skew"
        );
    }

    #[test]
    fn subflow_rx_map_is_bounded_at_64_with_oldest_eviction() {
        let s = SecureDatagramSession::new(
            SecureDatagramSession::new_root_key(),
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );
        s.set_multipath_seq(true);

        let base_ms = now_ms();
        for sf in 1..=80u16 {
            let t = base_ms + u64::from(sf);
            assert!(s.commit_replay(0, sf, 1, SecureDatagramDirection::AToB, t, false));
        }
        let rx = s.rx_slots.lock().unwrap();
        assert_eq!(rx.subflow_slots.len(), RxReplayState::MAX_ACTIVE_SUBFLOWS);
        // Oldest subflows (1..=16) should have been evicted; newest (17..=80) retained.
        assert!(!rx.subflow_slots.contains_key(&(0, 1)));
        assert!(rx.subflow_slots.contains_key(&(0, 80)));
    }

    #[test]
    fn sync_root_key_allows_any_epoch_from_remote() {
        let s = SecureDatagramSession::new(
            SecureDatagramSession::new_root_key(),
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );

        let root_key = s.root_key();
        let now = now_ms();
        assert!(s.check_replay_for_test(0, 0, SecureDatagramDirection::AToB, now));
        assert!(s.check_replay_for_test(0, 1, SecureDatagramDirection::AToB, now));

        s.sync_root_key(root_key, 2, 2, true);

        assert!(s.check_replay_for_test(0, 10, SecureDatagramDirection::AToB, now + 1));
    }

    #[test]
    fn sync_root_key_keeps_previous_epochs_during_grace_window() {
        let s = SecureDatagramSession::new(
            SecureDatagramSession::new_root_key(),
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );

        let root_key = s.root_key();
        let now = now_ms();
        assert!(s.check_replay_for_test(0, 0, SecureDatagramDirection::AToB, now));
        assert!(s.check_replay_for_test(1, 0, SecureDatagramDirection::AToB, now + 1));

        s.sync_root_key(root_key, 2, 2, true);

        assert!(s.check_replay_for_test(2, 0, SecureDatagramDirection::AToB, now + 2));
        assert!(s.check_replay_for_test(1, 1, SecureDatagramDirection::AToB, now + 3));
        assert!(s.check_replay_for_test(0, 1, SecureDatagramDirection::AToB, now + 4));
    }

    #[test]
    fn sync_root_key_expires_previous_epochs_after_grace_window() {
        let s = SecureDatagramSession::new(
            SecureDatagramSession::new_root_key(),
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );

        let root_key = s.root_key();
        let now = now_ms();
        assert!(s.check_replay_for_test(0, 0, SecureDatagramDirection::AToB, now));
        assert!(s.check_replay_for_test(1, 0, SecureDatagramDirection::AToB, now + 1));

        s.sync_root_key(root_key, 2, 2, true);
        // Use the actual deadline so scheduling delays before sync do not affect the test.
        let expires_at_ms = s.sync_rx_grace_expires_at_ms.load(Ordering::Relaxed);
        assert!(s.check_replay_for_test(2, 0, SecureDatagramDirection::AToB, expires_at_ms - 1));
        assert!(s.check_replay_for_test(0, 1, SecureDatagramDirection::AToB, expires_at_ms - 1));

        assert!(!s.check_replay_for_test(0, 2, SecureDatagramDirection::AToB, expires_at_ms));
    }

    #[test]
    fn sync_root_key_does_not_preserve_previous_epochs_when_grace_disabled() {
        let s = SecureDatagramSession::new(
            SecureDatagramSession::new_root_key(),
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );

        let now = now_ms();
        assert!(s.check_replay_for_test(0, 0, SecureDatagramDirection::AToB, now));
        assert!(s.check_replay_for_test(1, 0, SecureDatagramDirection::AToB, now + 1));

        s.sync_root_key(SecureDatagramSession::new_root_key(), 2, 2, false);
        assert!(s.check_replay_for_test(2, 0, SecureDatagramDirection::AToB, now + 2));
        assert!(!s.check_replay_for_test(1, 1, SecureDatagramDirection::AToB, now + 3));
    }

    #[test]
    #[cfg(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    fn sync_root_key_preserves_old_key_decryptors_in_grace_window_across_root_key_rotation() {
        use crate::packet::PacketType;

        let old_root_key = [0x11u8; 32];
        let new_root_key = [0x22u8; 32];

        let old_sender = SecureDatagramSession::new(
            old_root_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );
        let receiver = SecureDatagramSession::new(
            old_root_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );

        // Establish initial rx_slot on epoch 0 under old_root_key.
        let mut init_pkt = ZCPacket::new_with_payload(b"init");
        init_pkt.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        old_sender
            .encrypt_payload(SecureDatagramDirection::AToB, &mut init_pkt)
            .unwrap();
        receiver
            .decrypt_payload(SecureDatagramDirection::AToB, &mut init_pkt)
            .unwrap();
        assert_eq!(init_pkt.payload(), b"init");

        // Encrypt 20 in-flight packets under old_root_key before rotation.
        let mut in_flight = Vec::with_capacity(20);
        for i in 0..20u32 {
            let payload = format!("inflight-{i}");
            let mut pkt = ZCPacket::new_with_payload(payload.as_bytes());
            pkt.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
            old_sender
                .encrypt_payload(SecureDatagramDirection::AToB, &mut pkt)
                .unwrap();
            in_flight.push((payload, pkt));
        }

        // Rotate receiver to a brand new root_key with preserve_rx_grace = true.
        receiver.sync_root_key(new_root_key, 2, 2, true);
        let new_sender = SecureDatagramSession::new(
            new_root_key,
            2,
            2,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );

        // All 20 in-flight old-key packets decrypt cleanly within the 5s grace window.
        for (expected, mut pkt) in in_flight {
            receiver
                .decrypt_payload(SecureDatagramDirection::AToB, &mut pkt)
                .unwrap();
            assert_eq!(pkt.payload(), expected.as_bytes());
        }
        assert!(receiver.is_valid());
        assert_eq!(receiver.decrypt_fail_count.load(Ordering::Relaxed), 0);

        // New-key packets also decrypt cleanly.
        let mut new_pkt = ZCPacket::new_with_payload(b"after-rotation");
        new_pkt.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        new_sender
            .encrypt_payload(SecureDatagramDirection::AToB, &mut new_pkt)
            .unwrap();
        receiver
            .decrypt_payload(SecureDatagramDirection::AToB, &mut new_pkt)
            .unwrap();
        assert_eq!(new_pkt.payload(), b"after-rotation");
        assert!(receiver.is_valid());

        // Debug output must not leak either root_key (including the snapshotted grace root_key).
        let debug_output = format!("{receiver:?}");
        assert!(!debug_output.contains("17, 17, 17, 17"));
        assert!(!debug_output.contains("34, 34, 34, 34"));
    }

    #[test]
    fn debug_redacts_root_key() {
        let root_key = [
            0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x12, 0x34, 0x56, 0x78, 0x9a,
            0xbc, 0xde, 0xf0, 0x42,
        ];
        let s = SecureDatagramSession::new(
            root_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );

        let debug_output = format!("{s:?}");
        assert!(debug_output.contains("[REDACTED]"));
        assert!(!debug_output.contains("222, 173, 190, 239"));
        assert!(!debug_output.contains("deadbeef"));
        assert!(!debug_output.contains("DEADBEEF"));
        assert!(!debug_output.contains(&format!("{root_key:?}")));
    }

    #[cfg(all(
        any(
            feature = "aes-gcm",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        ),
        any(feature = "chacha20", feature = "ring-crypto")
    ))]
    #[test]
    fn unauthenticated_decrypt_failures_do_not_invalidate_session() {
        let root_key = [0x42u8; 32];
        let attacker_key = [0x99u8; 32];
        let sender = SecureDatagramSession::new(
            root_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );
        let receiver = SecureDatagramSession::new(
            root_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );
        let attacker = SecureDatagramSession::new(
            attacker_key,
            1,
            0,
            "aes-256-gcm".to_string(),
            "aes-256-gcm".to_string(),
        );

        for i in 0..25u32 {
            let mut forged = ZCPacket::new_with_payload(format!("forged-{i}").as_bytes());
            forged.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
            attacker
                .encrypt_payload(SecureDatagramDirection::AToB, &mut forged)
                .unwrap();
            assert!(
                receiver
                    .decrypt_payload(SecureDatagramDirection::AToB, &mut forged)
                    .is_err()
            );
            assert!(
                receiver.is_valid(),
                "session must remain valid after {i} forged packets"
            );
        }

        let mut legitimate = ZCPacket::new_with_payload(b"still-alive");
        legitimate.fill_peer_manager_hdr(10, 20, PacketType::Data as u8);
        sender
            .encrypt_payload(SecureDatagramDirection::AToB, &mut legitimate)
            .unwrap();
        receiver
            .decrypt_payload(SecureDatagramDirection::AToB, &mut legitimate)
            .unwrap();
        assert_eq!(legitimate.payload(), b"still-alive");
        assert!(receiver.is_valid());
        assert_eq!(receiver.decrypt_fail_count.load(Ordering::Relaxed), 0);
    }
}
