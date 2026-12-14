use std::fmt;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes_gcm::aes::{Aes128, Aes256};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::{Buf, BufMut, BytesMut};
use lru::LruCache;
use parking_lot::Mutex;
use rand::Rng;
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::dialer::{BoxStream, ProxyConnector};
use crate::error::{ProxyError, ProxyResult};
use crate::target::ProxyTarget;

const SIP022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const SIP022_IDENTITY_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";
const MAX_SALT_LEN: usize = 32;
const KEY_LEN: usize = 32;
const EIH_BLOCK_LEN: usize = 16;
const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;

const STREAM_TYPE_CLIENT: u8 = 0x00;
const STREAM_TYPE_SERVER: u8 = 0x01;

const CLIENT_FIXED_HEADER_LEN: usize = 1 + 8 + 2; // 11 bytes
const SERVER_FIXED_HEADER_BASE_LEN: usize = 1 + 8 + 2;

const MAX_PADDING_LEN: usize = 900;
const MAX_CHUNK_LEN: usize = 0x3FFF; // 16383 bytes
const MAX_TIMESTAMP_DIFF: Duration = Duration::from_secs(30);
const REPLAY_RETENTION: Duration = Duration::from_secs(2 * MAX_TIMESTAMP_DIFF.as_secs());
const DEFAULT_REPLAY_CACHE_CAP: usize = 65_536;
const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Supported Shadowsocks-2022 (SIP022) AEAD ciphers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ss2022Cipher {
    #[serde(rename = "2022-blake3-aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "2022-blake3-aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "2022-blake3-chacha20-poly1305")]
    ChaCha20Poly1305,
}

impl Ss2022Cipher {
    fn key_salt_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
        }
    }
}

impl fmt::Display for Ss2022Cipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Decode a base64-encoded 32-byte PSK.
pub fn decode_psk(b64: &str) -> ProxyResult<[u8; KEY_LEN]> {
    decode_psk_with_len(b64, KEY_LEN)
}

fn decode_psk_with_len(b64: &str, len: usize) -> ProxyResult<[u8; KEY_LEN]> {
    let raw = BASE64_STANDARD
        .decode(b64.trim())
        .map_err(|e| ProxyError::Config(format!("invalid base64 PSK: {e}")))?;
    if raw.len() != len {
        return Err(ProxyError::Config(format!(
            "SIP022 PSK must be {len} bytes, got {}",
            raw.len()
        )));
    }
    let mut psk = [0u8; KEY_LEN];
    psk[..len].copy_from_slice(&raw);
    Ok(psk)
}

/// Decode a single PSK or colon-separated SIP022 multi-user PSK chain (`iPSK_0:...:uPSK`).
///
/// Returns `(identity_psks, user_psk)` where `user_psk` is the last key in the chain.
pub fn decode_psk_chain(
    cipher: Ss2022Cipher,
    psk_spec: &str,
) -> ProxyResult<(Vec<[u8; KEY_LEN]>, [u8; KEY_LEN])> {
    let key_len = cipher.key_salt_len();
    let parts: Vec<&str> = psk_spec.split(':').collect();
    if parts.is_empty() || parts.iter().any(|p| p.trim().is_empty()) {
        return Err(ProxyError::Config("empty SIP022 PSK component".into()));
    }
    if parts.len() > 1 && matches!(cipher, Ss2022Cipher::ChaCha20Poly1305) {
        return Err(ProxyError::Config(
            "SIP022 multi-user EIH is only supported for AES-GCM ciphers".into(),
        ));
    }
    let mut keys = Vec::with_capacity(parts.len());
    for part in parts {
        keys.push(decode_psk_with_len(part, key_len)?);
    }
    let user_psk = keys.pop().expect("non-empty PSK list");
    Ok((keys, user_psk))
}

/// Derive a SIP022 session subkey:
/// `blake3::derive_key("shadowsocks 2022 session subkey", &[psk, salt])`.
pub fn derive_session_subkey(psk: &[u8; KEY_LEN], salt: &[u8; MAX_SALT_LEN]) -> [u8; KEY_LEN] {
    derive_sized_subkey(psk, salt)
}

fn derive_sized_subkey(psk: &[u8], salt: &[u8]) -> [u8; KEY_LEN] {
    derive_context_subkey(SIP022_SUBKEY_CONTEXT, psk, salt)
}

/// Derive a SIP022 identity subkey:
/// `blake3::derive_key("shadowsocks 2022 identity subkey", &[ipsk, salt])`.
pub fn derive_identity_subkey(ipsk: &[u8], salt: &[u8]) -> [u8; KEY_LEN] {
    derive_context_subkey(SIP022_IDENTITY_SUBKEY_CONTEXT, ipsk, salt)
}

fn derive_context_subkey(context: &str, psk: &[u8], salt: &[u8]) -> [u8; KEY_LEN] {
    let mut material = [0u8; KEY_LEN + MAX_SALT_LEN];
    let len = psk.len() + salt.len();
    material[..psk.len()].copy_from_slice(psk);
    material[psk.len()..len].copy_from_slice(salt);
    blake3_derive_key(context, &material[..len])
}

/// Compute a single 16-byte SIP022 Extensible Identity Header (EIH) block:
/// `AES-ECB-Encrypt(identity_subkey(ipsk, salt), blake3(next_psk)[0..16])`.
pub fn encrypt_eih_block(
    cipher: Ss2022Cipher,
    ipsk: &[u8],
    next_psk: &[u8],
    salt: &[u8],
) -> ProxyResult<[u8; EIH_BLOCK_LEN]> {
    let key_len = cipher.key_salt_len();
    let subkey = derive_identity_subkey(&ipsk[..key_len], salt);
    let next_hash = blake3_hash(&next_psk[..key_len]);
    let mut block = [0u8; EIH_BLOCK_LEN];
    block.copy_from_slice(&next_hash[..EIH_BLOCK_LEN]);

    match cipher {
        Ss2022Cipher::Aes128Gcm => {
            let aes = Aes128::new_from_slice(&subkey[..16])
                .map_err(|_| ProxyError::Crypto("invalid AES-128 EIH key".into()))?;
            aes.encrypt_block((&mut block).into());
        }
        Ss2022Cipher::Aes256Gcm => {
            let aes = Aes256::new_from_slice(&subkey[..32])
                .map_err(|_| ProxyError::Crypto("invalid AES-256 EIH key".into()))?;
            aes.encrypt_block((&mut block).into());
        }
        Ss2022Cipher::ChaCha20Poly1305 => {
            return Err(ProxyError::Config(
                "SIP022 EIH is not supported for ChaCha20-Poly1305".into(),
            ));
        }
    }
    Ok(block)
}

fn decrypt_eih_block(
    cipher: Ss2022Cipher,
    ipsk: &[u8],
    salt: &[u8],
    encrypted: &[u8; EIH_BLOCK_LEN],
) -> ProxyResult<[u8; EIH_BLOCK_LEN]> {
    let key_len = cipher.key_salt_len();
    let subkey = derive_identity_subkey(&ipsk[..key_len], salt);
    let mut block = *encrypted;
    match cipher {
        Ss2022Cipher::Aes128Gcm => {
            let aes = Aes128::new_from_slice(&subkey[..16])
                .map_err(|_| ProxyError::Crypto("invalid AES-128 EIH key".into()))?;
            aes.decrypt_block((&mut block).into());
        }
        Ss2022Cipher::Aes256Gcm => {
            let aes = Aes256::new_from_slice(&subkey[..32])
                .map_err(|_| ProxyError::Crypto("invalid AES-256 EIH key".into()))?;
            aes.decrypt_block((&mut block).into());
        }
        Ss2022Cipher::ChaCha20Poly1305 => {
            return Err(ProxyError::Config(
                "SIP022 EIH is not supported for ChaCha20-Poly1305".into(),
            ));
        }
    }
    Ok(block)
}

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn unix_time() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

fn check_timestamp(peer_ts: u64, now: Duration) -> ProxyResult<()> {
    let peer = Duration::from_secs(peer_ts);
    let diff = peer.abs_diff(now);
    // Expire the past endpoint when a salt accepted at the future endpoint can be evicted.
    if diff > MAX_TIMESTAMP_DIFF || now == peer.saturating_add(MAX_TIMESTAMP_DIFF) {
        return Err(ProxyError::TimestampExpired {
            diff_secs: diff.as_secs().min(i64::MAX as u64) as i64,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Hardware-accelerated ring AEAD wrapper with SIP022 12-byte LE nonce counter
// ---------------------------------------------------------------------------

struct SessionCipher {
    key: LessSafeKey,
    kind: Ss2022Cipher,
    nonce_counter: u64,
}

impl SessionCipher {
    fn new(kind: Ss2022Cipher, psk: &[u8; KEY_LEN], salt: &[u8]) -> Self {
        let algo = match kind {
            Ss2022Cipher::Aes128Gcm => &AES_128_GCM,
            Ss2022Cipher::Aes256Gcm => &AES_256_GCM,
            Ss2022Cipher::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        };
        let key_len = kind.key_salt_len();
        let subkey = derive_sized_subkey(&psk[..key_len], salt);
        let unbound = UnboundKey::new(algo, &subkey[..key_len]).expect("valid SIP022 key length");
        Self {
            key: LessSafeKey::new(unbound),
            kind,
            nonce_counter: 0,
        }
    }

    #[inline]
    fn next_nonce(&mut self) -> ProxyResult<Nonce> {
        let current = self.nonce_counter;
        self.nonce_counter = current.checked_add(1).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ss2022 AEAD nonce exhausted",
            )
        })?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..8].copy_from_slice(&current.to_le_bytes());
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    #[inline]
    fn seal_in_place_separate_tag(&mut self, in_out: &mut [u8]) -> ProxyResult<[u8; TAG_LEN]> {
        let nonce = self.next_nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), in_out)
            .map_err(|_| ProxyError::Crypto(format!("{} encryption failed", self.kind)))?;
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Encrypts `buf[start..]` in-place and appends the 16-byte AEAD tag directly
    /// onto `buf`, avoiding any temporary heap allocation.
    #[inline]
    fn seal_tail_in_place(&mut self, buf: &mut BytesMut, start: usize) -> ProxyResult<()> {
        let tag = self.seal_in_place_separate_tag(&mut buf[start..])?;
        buf.extend_from_slice(&tag);
        Ok(())
    }

    fn encrypt_in_place(&mut self, buf: &mut Vec<u8>) -> ProxyResult<()> {
        let tag = self.seal_in_place_separate_tag(buf.as_mut_slice())?;
        buf.extend_from_slice(&tag);
        Ok(())
    }

    #[inline]
    fn decrypt_in_place_slice<'a>(&mut self, in_out: &'a mut [u8]) -> ProxyResult<&'a [u8]> {
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::empty(), in_out)
            .map_err(|_| ProxyError::Crypto(format!("{} authentication failed", self.kind)))?;
        Ok(&*plain)
    }

    fn decrypt_in_place(&mut self, buf: &mut Vec<u8>) -> ProxyResult<()> {
        let plain_len = self.decrypt_in_place_slice(buf.as_mut_slice())?.len();
        buf.truncate(plain_len);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Client connector
// ---------------------------------------------------------------------------

/// Outbound Shadowsocks-2022 (SIP022) client connector.
#[derive(Clone)]
pub struct Ss2022Connector {
    cipher: Ss2022Cipher,
    /// Optional SIP022 Extensible Identity Header (EIH) identity PSKs (`iPSK_0 .. iPSK_{k-1}`).
    identity_psks: Vec<[u8; KEY_LEN]>,
    /// User PSK (`uPSK`), used for deriving session subkeys.
    psk: [u8; KEY_LEN],
    /// Optional timestamp override (for testing expired timestamp rejection).
    timestamp_override: Option<u64>,
    /// Optional salt override (for testing replay detection).
    salt_override: Option<[u8; MAX_SALT_LEN]>,
}

impl Ss2022Connector {
    /// Construct a connector from a raw key. AES-128 uses the first 16 bytes.
    pub fn new(cipher: Ss2022Cipher, psk: [u8; KEY_LEN]) -> Self {
        Self {
            cipher,
            identity_psks: Vec::new(),
            psk,
            timestamp_override: None,
            salt_override: None,
        }
    }

    /// Construct a connector with SIP022 Extensible Identity Header (EIH) identity PSKs
    /// (`iPSK_0 .. iPSK_{k-1}`) and the final user PSK (`uPSK`).
    pub fn new_with_identity_psks(
        cipher: Ss2022Cipher,
        identity_psks: Vec<[u8; KEY_LEN]>,
        psk: [u8; KEY_LEN],
    ) -> ProxyResult<Self> {
        if !identity_psks.is_empty() && matches!(cipher, Ss2022Cipher::ChaCha20Poly1305) {
            return Err(ProxyError::Config(
                "SIP022 multi-user EIH is only supported for AES-GCM ciphers".into(),
            ));
        }
        Ok(Self {
            cipher,
            identity_psks,
            psk,
            timestamp_override: None,
            salt_override: None,
        })
    }

    /// Construct a connector from a base64 PSK or colon-separated SIP022 multi-user PSK
    /// chain (`iPSK_0:iPSK_1:...:uPSK`).
    pub fn from_base64(cipher: Ss2022Cipher, psk_b64: &str) -> ProxyResult<Self> {
        let (identity_psks, user_psk) = decode_psk_chain(cipher, psk_b64)?;
        Self::new_with_identity_psks(cipher, identity_psks, user_psk)
    }

    /// Number of SIP022 EIH identity PSKs configured on this connector.
    pub fn identity_psk_count(&self) -> usize {
        self.identity_psks.len()
    }

    /// Override the client request timestamp (primarily for negative tests).
    pub fn with_timestamp_override(mut self, ts: u64) -> Self {
        self.timestamp_override = Some(ts);
        self
    }

    /// Override the client salt (primarily for replay-detection tests).
    pub fn with_salt_override(mut self, salt: [u8; MAX_SALT_LEN]) -> Self {
        self.salt_override = Some(salt);
        self
    }
}

impl fmt::Debug for Ss2022Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ss2022Connector")
            .field("cipher", &self.cipher)
            .field("eih_count", &self.identity_psks.len())
            .field("psk", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
impl ProxyConnector for Ss2022Connector {
    async fn connect(&self, mut stream: BoxStream, target: &ProxyTarget) -> ProxyResult<BoxStream> {
        let (client_salt, write_cipher, handshake) = {
            let mut rng = rand::thread_rng();
            let salt_len = self.cipher.key_salt_len();
            let client_salt = self.salt_override.unwrap_or_else(|| rng.r#gen());
            let salt = &client_salt[..salt_len];
            let mut write_cipher = SessionCipher::new(self.cipher, &self.psk, salt);

            // Build variable-length request header: [ATYP+ADDR+PORT | padding_len(2B) | random_padding]
            // SIP022 requires nonzero random-length padding when initial payload is empty.
            let padding_len: u16 = rng.gen_range(1..=(MAX_PADDING_LEN as u16));
            let mut var_buf = BytesMut::with_capacity(64 + padding_len as usize);
            target.write_socks_addr(&mut var_buf)?;
            var_buf.put_u16(padding_len);
            let pad_start = var_buf.len();
            var_buf.resize(pad_start + padding_len as usize, 0);
            rng.fill(&mut var_buf[pad_start..]);

            let var_len = u16::try_from(var_buf.len())
                .map_err(|_| ProxyError::Protocol("variable header exceeds u16".into()))?;

            // Build fixed-length request header: [type=0x00 | timestamp(u64 BE) | var_len(u16 BE)]
            let ts = self
                .timestamp_override
                .unwrap_or_else(|| unix_time().as_secs());
            let mut fixed_hdr = Vec::with_capacity(CLIENT_FIXED_HEADER_LEN + TAG_LEN);
            fixed_hdr.push(STREAM_TYPE_CLIENT);
            fixed_hdr.extend_from_slice(&ts.to_be_bytes());
            fixed_hdr.extend_from_slice(&var_len.to_be_bytes());
            write_cipher.encrypt_in_place(&mut fixed_hdr)?;

            let mut var_hdr = var_buf.to_vec();
            var_hdr.reserve(TAG_LEN);
            write_cipher.encrypt_in_place(&mut var_hdr)?;

            // Send [salt | eih_0..eih_{k-1} | enc_fixed_hdr | enc_var_hdr] in one write
            let eih_total_len = self.identity_psks.len() * EIH_BLOCK_LEN;
            let mut handshake =
                Vec::with_capacity(salt_len + eih_total_len + fixed_hdr.len() + var_hdr.len());
            handshake.extend_from_slice(salt);
            for (i, ipsk) in self.identity_psks.iter().enumerate() {
                let next_key = if i + 1 < self.identity_psks.len() {
                    &self.identity_psks[i + 1]
                } else {
                    &self.psk
                };
                let eih = encrypt_eih_block(self.cipher, ipsk, next_key, salt)?;
                handshake.extend_from_slice(&eih);
            }
            handshake.extend_from_slice(&fixed_hdr);
            handshake.extend_from_slice(&var_hdr);
            (client_salt, write_cipher, handshake)
        };
        stream.write_all(&handshake).await?;
        stream.flush().await?;

        Ok(Box::new(Ss2022Stream::new_client(
            stream,
            self.cipher,
            self.psk,
            client_salt,
            write_cipher,
        )))
    }
}

// ---------------------------------------------------------------------------
// Server acceptor with time-bounded replay protection & drain-on-auth-failure
// ---------------------------------------------------------------------------

struct ReplayFilter(LruCache<[u8; MAX_SALT_LEN], Instant>);

impl ReplayFilter {
    fn new(capacity: usize) -> Self {
        Self(LruCache::new(capacity.max(1)))
    }

    fn admit(&mut self, salt: [u8; MAX_SALT_LEN], now: Instant) -> ProxyResult<()> {
        // Lookups never promote entries, so least recently used means oldest insertion.
        while self
            .0
            .peek_lru()
            .is_some_and(|(_, &inserted)| now - inserted >= REPLAY_RETENTION)
        {
            self.0.pop_lru();
        }
        if self.0.contains(&salt) {
            return Err(ProxyError::ReplayDetected);
        }
        if self.0.len() == self.0.cap() {
            return Err(ProxyError::Protocol("SIP022 replay cache is full".into()));
        }
        self.0.put(salt, now);
        Ok(())
    }
}

/// Inbound Shadowsocks-2022 (SIP022) server with time-bounded salt replay protection
/// and silent drain-on-auth-failure (no immediate TCP RST oracle).
#[derive(Clone)]
pub struct Ss2022Server {
    cipher: Ss2022Cipher,
    identity_psks: Vec<[u8; KEY_LEN]>,
    psk: [u8; KEY_LEN],
    replay_filter: Arc<Mutex<ReplayFilter>>,
    drain_timeout: Duration,
}

impl Ss2022Server {
    /// Construct a server from a raw key. AES-128 uses the first 16 bytes.
    pub fn new(cipher: Ss2022Cipher, psk: [u8; KEY_LEN]) -> Self {
        Self {
            cipher,
            identity_psks: Vec::new(),
            psk,
            replay_filter: Arc::new(Mutex::new(ReplayFilter::new(DEFAULT_REPLAY_CACHE_CAP))),
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
        }
    }

    /// Construct a server expecting SIP022 EIH identity PSKs (`iPSK_0 .. iPSK_{k-1}`)
    /// followed by user PSK (`uPSK`).
    pub fn new_with_identity_psks(
        cipher: Ss2022Cipher,
        identity_psks: Vec<[u8; KEY_LEN]>,
        psk: [u8; KEY_LEN],
    ) -> ProxyResult<Self> {
        if !identity_psks.is_empty() && matches!(cipher, Ss2022Cipher::ChaCha20Poly1305) {
            return Err(ProxyError::Config(
                "SIP022 multi-user EIH is only supported for AES-GCM ciphers".into(),
            ));
        }
        Ok(Self {
            cipher,
            identity_psks,
            psk,
            replay_filter: Arc::new(Mutex::new(ReplayFilter::new(DEFAULT_REPLAY_CACHE_CAP))),
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
        })
    }

    /// Construct a server from a base64 PSK or colon-separated SIP022 multi-user PSK
    /// chain (`iPSK_0:iPSK_1:...:uPSK`).
    pub fn from_base64(cipher: Ss2022Cipher, psk_b64: &str) -> ProxyResult<Self> {
        let (identity_psks, user_psk) = decode_psk_chain(cipher, psk_b64)?;
        Self::new_with_identity_psks(cipher, identity_psks, user_psk)
    }

    pub fn with_replay_cache_capacity(mut self, cap: usize) -> Self {
        self.replay_filter = Arc::new(Mutex::new(ReplayFilter::new(cap)));
        self
    }

    pub fn with_drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout = timeout;
        self
    }

    /// Accept and authenticate a client SIP022 stream, returning `(target, decrypted_stream)`.
    ///
    /// On authentication, replay, or timestamp failure, silently drains the incoming
    /// stream until EOF (bounded by `drain_timeout`) before returning the error,
    /// avoiding immediate TCP RST active-probing oracles.
    pub async fn accept(&self, mut stream: BoxStream) -> ProxyResult<(ProxyTarget, BoxStream)> {
        match self.accept_inner(&mut stream).await {
            Ok((target, client_salt, read_cipher, initial_payload)) => Ok((
                target,
                Box::new(Ss2022Stream::new_server(
                    stream,
                    self.cipher,
                    self.psk,
                    client_salt,
                    read_cipher,
                    initial_payload,
                )),
            )),
            Err(err) => {
                // Drain-on-auth-failure: never RST immediately.
                drain_silently(&mut stream, self.drain_timeout).await;
                Err(err)
            }
        }
    }

    async fn accept_inner(
        &self,
        stream: &mut BoxStream,
    ) -> ProxyResult<(ProxyTarget, [u8; MAX_SALT_LEN], SessionCipher, Vec<u8>)> {
        let salt_len = self.cipher.key_salt_len();
        let eih_len = self.identity_psks.len() * EIH_BLOCK_LEN;
        let total_hdr_len = salt_len + eih_len + CLIENT_FIXED_HEADER_LEN + TAG_LEN;
        let mut header = vec![0u8; total_hdr_len];
        read_full(stream, &mut header, "truncated SIP022 request header").await?;
        let (salt, rest) = header.split_at_mut(salt_len);
        let (eih_bytes, enc_fixed) = rest.split_at_mut(eih_len);
        let mut client_salt = [0; MAX_SALT_LEN];
        client_salt[..salt_len].copy_from_slice(salt);

        // Verify each SIP022 EIH block before decrypting the fixed header.
        for (i, ipsk) in self.identity_psks.iter().enumerate() {
            let block: &[u8; EIH_BLOCK_LEN] = eih_bytes
                [i * EIH_BLOCK_LEN..(i + 1) * EIH_BLOCK_LEN]
                .try_into()
                .expect("16-byte EIH block");
            let decrypted = decrypt_eih_block(self.cipher, ipsk, salt, block)?;
            let next_key = if i + 1 < self.identity_psks.len() {
                &self.identity_psks[i + 1]
            } else {
                &self.psk
            };
            let expected_hash = blake3_hash(&next_key[..salt_len]);
            let expected: &[u8; EIH_BLOCK_LEN] = expected_hash[..EIH_BLOCK_LEN]
                .try_into()
                .expect("16-byte BLAKE3 prefix");
            if !ct_eq_16(&decrypted, expected) {
                return Err(ProxyError::Crypto(
                    "SIP022 EIH identity verification failed".into(),
                ));
            }
        }

        let mut read_cipher = SessionCipher::new(self.cipher, &self.psk, salt);
        let enc_fixed = read_cipher.decrypt_in_place_slice(enc_fixed)?;

        if enc_fixed[0] != STREAM_TYPE_CLIENT {
            return Err(ProxyError::Protocol(format!(
                "invalid SIP022 client header type: 0x{:02x}",
                enc_fixed[0]
            )));
        }

        let client_ts = u64::from_be_bytes(enc_fixed[1..9].try_into().unwrap());
        check_timestamp(client_ts, unix_time())?;

        let var_len = u16::from_be_bytes([enc_fixed[9], enc_fixed[10]]) as usize;
        if var_len == 0 {
            return Err(ProxyError::Protocol("empty SIP022 variable header".into()));
        }

        let mut enc_var = vec![0u8; var_len + TAG_LEN];
        stream.read_exact(&mut enc_var).await?;
        read_cipher.decrypt_in_place(&mut enc_var)?;

        // Parse [ATYP+ADDR+PORT | padding_len(2B) | padding | initial_payload]
        let (target, addr_consumed) = ProxyTarget::read_socks_addr_slice(&enc_var)?;
        if enc_var.len() < addr_consumed + 2 {
            return Err(ProxyError::Protocol(
                "truncated SIP022 padding length".into(),
            ));
        }
        let padding_len =
            u16::from_be_bytes([enc_var[addr_consumed], enc_var[addr_consumed + 1]]) as usize;
        if padding_len > MAX_PADDING_LEN {
            return Err(ProxyError::Protocol(format!(
                "SIP022 padding length {padding_len} exceeds {MAX_PADDING_LEN}"
            )));
        }
        let payload_offset = addr_consumed + 2 + padding_len;
        if enc_var.len() < payload_offset {
            return Err(ProxyError::Protocol("truncated SIP022 padding".into()));
        }
        if padding_len == 0 && enc_var.len() == payload_offset {
            return Err(ProxyError::Protocol(
                "SIP022 request has no padding or payload".into(),
            ));
        }
        {
            let mut cache = self.replay_filter.lock();
            check_timestamp(client_ts, unix_time())?;
            cache.admit(client_salt, Instant::now())?;
        }
        let initial_payload = enc_var[payload_offset..].to_vec();

        Ok((target, client_salt, read_cipher, initial_payload))
    }
}

impl fmt::Debug for Ss2022Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ss2022Server")
            .field("cipher", &self.cipher)
            .field("psk", &"[REDACTED]")
            .field("drain_timeout", &self.drain_timeout)
            .finish()
    }
}

async fn read_full(stream: &mut BoxStream, buf: &mut [u8], eof_msg: &str) -> ProxyResult<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = stream.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(ProxyError::Protocol(eof_msg.into()));
        }
        filled += n;
    }
    Ok(())
}

async fn drain_silently(stream: &mut BoxStream, timeout: Duration) {
    let mut discard = [0u8; 2048];
    let _ = tokio::time::timeout(timeout, async {
        loop {
            match stream.read(&mut discard).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// Bidirectional SIP022 AsyncRead / AsyncWrite stream
// ---------------------------------------------------------------------------

enum ReadState {
    AwaitingServerHeader {
        expected_client_salt: [u8; MAX_SALT_LEN],
        buf: [u8; 2 * MAX_SALT_LEN + SERVER_FIXED_HEADER_BASE_LEN + TAG_LEN],
        filled: usize,
    },
    /// Reading `[enc_chunk_len(2 + 16)]`.
    ReadingChunkLen {
        buf: [u8; 2 + TAG_LEN],
        filled: usize,
    },
    /// Reading `[enc_chunk(chunk_len + 16)]` directly into `Ss2022Stream::read_scratch`.
    ReadingChunkBody {
        target_len: usize,
        filled: usize,
    },
    Eof,
}

enum ServerWriteInit {
    /// Client already sent its request header in `connect()`.
    Ready,
    /// Server defers its response header until the first write so `first_chunk`
    /// is bundled per SIP022.
    PendingResponseHeader { client_salt: [u8; MAX_SALT_LEN] },
}

struct Ss2022Stream {
    inner: BoxStream,
    cipher_kind: Ss2022Cipher,
    psk: [u8; KEY_LEN],
    read_cipher: Option<SessionCipher>,
    write_cipher: Option<SessionCipher>,
    read_state: ReadState,
    read_scratch: BytesMut,
    plain_read_buf: BytesMut,
    write_init: ServerWriteInit,
    enc_write_buf: BytesMut,
}

impl Ss2022Stream {
    fn new_client(
        inner: BoxStream,
        cipher_kind: Ss2022Cipher,
        psk: [u8; KEY_LEN],
        client_salt: [u8; MAX_SALT_LEN],
        write_cipher: SessionCipher,
    ) -> Self {
        Self {
            inner,
            cipher_kind,
            psk,
            read_cipher: None,
            write_cipher: Some(write_cipher),
            read_state: ReadState::AwaitingServerHeader {
                expected_client_salt: client_salt,
                buf: [0u8; 2 * MAX_SALT_LEN + SERVER_FIXED_HEADER_BASE_LEN + TAG_LEN],
                filled: 0,
            },
            read_scratch: BytesMut::with_capacity(MAX_CHUNK_LEN + TAG_LEN),
            plain_read_buf: BytesMut::new(),
            write_init: ServerWriteInit::Ready,
            enc_write_buf: BytesMut::with_capacity(MAX_CHUNK_LEN + 2 + 2 * TAG_LEN),
        }
    }

    fn new_server(
        inner: BoxStream,
        cipher_kind: Ss2022Cipher,
        psk: [u8; KEY_LEN],
        client_salt: [u8; MAX_SALT_LEN],
        read_cipher: SessionCipher,
        initial_payload: Vec<u8>,
    ) -> Self {
        let mut plain_read_buf = BytesMut::new();
        plain_read_buf.extend_from_slice(&initial_payload);
        Self {
            inner,
            cipher_kind,
            psk,
            read_cipher: Some(read_cipher),
            write_cipher: None,
            read_state: ReadState::ReadingChunkLen {
                buf: [0u8; 2 + TAG_LEN],
                filled: 0,
            },
            read_scratch: BytesMut::with_capacity(MAX_CHUNK_LEN + TAG_LEN),
            plain_read_buf,
            write_init: ServerWriteInit::PendingResponseHeader { client_salt },
            enc_write_buf: BytesMut::with_capacity(MAX_CHUNK_LEN + 2 + 2 * TAG_LEN),
        }
    }

    fn flush_enc_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.enc_write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.enc_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on SIP022 stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.enc_write_buf.advance(n);
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn buffer_response_header(
        &mut self,
        client_salt: &[u8; MAX_SALT_LEN],
        chunk_len: usize,
    ) -> io::Result<()> {
        let salt_len = self.cipher_kind.key_salt_len();
        let server_salt: [u8; MAX_SALT_LEN] = rand::thread_rng().r#gen();
        let server_salt = &server_salt[..salt_len];
        let mut cipher = SessionCipher::new(self.cipher_kind, &self.psk, server_salt);

        self.enc_write_buf
            .reserve(2 * salt_len + SERVER_FIXED_HEADER_BASE_LEN + 2 * TAG_LEN + chunk_len);
        self.enc_write_buf.extend_from_slice(server_salt);
        let hdr_start = self.enc_write_buf.len();
        self.enc_write_buf.put_u8(STREAM_TYPE_SERVER);
        self.enc_write_buf.put_u64(unix_time().as_secs());
        self.enc_write_buf
            .extend_from_slice(&client_salt[..salt_len]);
        self.enc_write_buf.put_u16(chunk_len as u16);
        cipher
            .seal_tail_in_place(&mut self.enc_write_buf, hdr_start)
            .map_err(io::Error::other)?;
        self.write_cipher = Some(cipher);
        self.write_init = ServerWriteInit::Ready;
        Ok(())
    }

    /// Coalesces up to `MAX_CHUNK_LEN` bytes from `bufs` into a single SIP022
    /// AEAD chunk encrypted in-place inside `self.enc_write_buf` (zero per-write heap alloc).
    fn poll_write_slices(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if let Poll::Pending = self.flush_enc_write_buf(cx)? {
            return Poll::Pending;
        }

        let mut chunk_len = 0usize;
        for slice in bufs {
            if chunk_len >= MAX_CHUNK_LEN {
                break;
            }
            let take = slice.len().min(MAX_CHUNK_LEN - chunk_len);
            chunk_len += take;
        }
        if chunk_len == 0 {
            return Poll::Ready(Ok(0));
        }

        // Reuse enc_write_buf storage in-place (now empty after flush).
        self.enc_write_buf.clear();

        if let ServerWriteInit::PendingResponseHeader { client_salt } = self.write_init {
            self.buffer_response_header(&client_salt, chunk_len)?;
        } else {
            self.enc_write_buf
                .reserve(2 + TAG_LEN + chunk_len + TAG_LEN);
            self.enc_write_buf.put_u16(chunk_len as u16);
            self.write_cipher
                .as_mut()
                .expect("write cipher initialized")
                .seal_tail_in_place(&mut self.enc_write_buf, 0)
                .map_err(io::Error::other)?;
        }

        let body_start = self.enc_write_buf.len();
        let mut remaining = chunk_len;
        for slice in bufs {
            if remaining == 0 {
                break;
            }
            let take = slice.len().min(remaining);
            self.enc_write_buf.extend_from_slice(&slice[..take]);
            remaining -= take;
        }
        self.write_cipher
            .as_mut()
            .expect("write cipher initialized")
            .seal_tail_in_place(&mut self.enc_write_buf, body_start)
            .map_err(io::Error::other)?;

        // Best-effort push immediately; remaining bytes will be flushed on next write/flush.
        let _ = self.flush_enc_write_buf(cx)?;
        Poll::Ready(Ok(chunk_len))
    }
}

impl AsyncRead for Ss2022Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.plain_read_buf.is_empty() {
                let to_copy = this.plain_read_buf.len().min(out.remaining());
                out.put_slice(&this.plain_read_buf[..to_copy]);
                this.plain_read_buf.advance(to_copy);
                return Poll::Ready(Ok(()));
            }

            match &mut this.read_state {
                ReadState::Eof => return Poll::Ready(Ok(())),

                ReadState::AwaitingServerHeader {
                    expected_client_salt,
                    buf,
                    filled,
                } => {
                    let salt_len = this.cipher_kind.key_salt_len();
                    let header_len = 2 * salt_len + SERVER_FIXED_HEADER_BASE_LEN + TAG_LEN;
                    while *filled < header_len {
                        let mut rb = ReadBuf::new(&mut buf[*filled..header_len]);
                        std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            this.read_state = ReadState::Eof;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated SIP022 response header",
                            )));
                        }
                        *filled += n;
                    }
                    let expected_client_salt = *expected_client_salt;
                    let mut header = *buf;
                    this.read_state = ReadState::Eof;

                    let (salt, enc_hdr) = header[..header_len].split_at_mut(salt_len);
                    let mut rc = SessionCipher::new(this.cipher_kind, &this.psk, salt);

                    let enc_hdr = rc
                        .decrypt_in_place_slice(enc_hdr)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

                    if enc_hdr[0] != STREAM_TYPE_SERVER {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid SIP022 server response header",
                        )));
                    }

                    let server_ts = u64::from_be_bytes(enc_hdr[1..9].try_into().unwrap());
                    check_timestamp(server_ts, unix_time())
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

                    let len_offset = 9 + salt_len;
                    if enc_hdr[9..len_offset] != expected_client_salt[..salt_len] {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SIP022 response request_salt mismatch",
                        )));
                    }

                    let first_chunk_len =
                        u16::from_be_bytes([enc_hdr[len_offset], enc_hdr[len_offset + 1]]) as usize;
                    this.read_cipher = Some(rc);
                    if first_chunk_len == 0 {
                        this.read_state = ReadState::ReadingChunkLen {
                            buf: [0u8; 2 + TAG_LEN],
                            filled: 0,
                        };
                    } else {
                        let target_len = first_chunk_len + TAG_LEN;
                        this.read_scratch.clear();
                        this.read_scratch.resize(target_len, 0);
                        this.read_state = ReadState::ReadingChunkBody {
                            target_len,
                            filled: 0,
                        };
                    }
                }

                ReadState::ReadingChunkLen { buf, filled } => {
                    while *filled < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *filled == 0 {
                                        this.read_state = ReadState::Eof;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated SIP022 chunk length",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }

                    let rc = this.read_cipher.as_mut().expect("read cipher initialized");
                    let len_plain = rc
                        .decrypt_in_place_slice(buf)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    let chunk_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                    if chunk_len == 0 {
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "empty SIP022 payload chunk",
                        )));
                    }
                    let target_len = chunk_len + TAG_LEN;
                    this.read_scratch.clear();
                    this.read_scratch.resize(target_len, 0);
                    this.read_state = ReadState::ReadingChunkBody {
                        target_len,
                        filled: 0,
                    };
                }

                ReadState::ReadingChunkBody { target_len, filled } => {
                    let target = *target_len;
                    while *filled < target {
                        let mut rb = ReadBuf::new(&mut this.read_scratch[*filled..target]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated SIP022 chunk payload",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }

                    let rc = this.read_cipher.as_mut().expect("read cipher initialized");
                    let plain_len = rc
                        .decrypt_in_place_slice(&mut this.read_scratch[..target])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                        .len();
                    this.read_scratch.truncate(plain_len);
                    // plain_read_buf is guaranteed empty here; swap avoids copying the decrypted payload.
                    std::mem::swap(&mut this.plain_read_buf, &mut this.read_scratch);
                    this.read_state = ReadState::ReadingChunkLen {
                        buf: [0u8; 2 + TAG_LEN],
                        filled: 0,
                    };
                }
            }
        }
    }
}

impl AsyncWrite for Ss2022Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_slices(cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_slices(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Poll::Pending = this.flush_enc_write_buf(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let ServerWriteInit::PendingResponseHeader { client_salt } = this.write_init {
            this.buffer_response_header(&client_salt, 0)?;
        }
        if let Poll::Pending = this.flush_enc_write_buf(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust BLAKE3 derive_key (conforms 100% to the official BLAKE3 spec)
// ---------------------------------------------------------------------------

const BLAKE3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const FLAG_CHUNK_START: u32 = 1 << 0;
const FLAG_CHUNK_END: u32 = 1 << 1;
const FLAG_PARENT: u32 = 1 << 2;
const FLAG_ROOT: u32 = 1 << 3;
const FLAG_DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const FLAG_DERIVE_KEY_MATERIAL: u32 = 1 << 6;

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    // Columns
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    // Diagonals
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        round(&mut state, &m);
        if r < 6 {
            permute(&mut m);
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn words_from_le_bytes(block: &[u8; 64]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        words[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    words
}

fn blake3_hash_words(key_words: [u32; 8], input: &[u8], base_flags: u32) -> [u32; 8] {
    const CHUNK_LEN: usize = 1024;
    const BLOCK_LEN: usize = 64;

    if input.len() <= CHUNK_LEN {
        let mut cv = key_words;
        let num_blocks = if input.is_empty() {
            1
        } else {
            input.len().div_ceil(BLOCK_LEN)
        };
        for block_idx in 0..num_blocks {
            let start = block_idx * BLOCK_LEN;
            let end = (start + BLOCK_LEN).min(input.len());
            let mut block = [0u8; BLOCK_LEN];
            block[..end - start].copy_from_slice(&input[start..end]);
            let mut flags = base_flags;
            if block_idx == 0 {
                flags |= FLAG_CHUNK_START;
            }
            if block_idx + 1 == num_blocks {
                flags |= FLAG_CHUNK_END | FLAG_ROOT;
            }
            let out = compress(
                &cv,
                &words_from_le_bytes(&block),
                0,
                (end - start) as u32,
                flags,
            );
            cv.copy_from_slice(&out[..8]);
        }
        return cv;
    }

    // Multi-chunk Merkle tree for inputs > 1024 bytes
    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let total_chunks = input.len().div_ceil(CHUNK_LEN);
    for (chunk_idx, chunk) in input.chunks(CHUNK_LEN).enumerate() {
        let mut cv = key_words;
        let num_blocks = chunk.len().div_ceil(BLOCK_LEN);
        for block_idx in 0..num_blocks {
            let start = block_idx * BLOCK_LEN;
            let end = (start + BLOCK_LEN).min(chunk.len());
            let mut block = [0u8; BLOCK_LEN];
            block[..end - start].copy_from_slice(&chunk[start..end]);
            let mut flags = base_flags;
            if block_idx == 0 {
                flags |= FLAG_CHUNK_START;
            }
            if block_idx + 1 == num_blocks {
                flags |= FLAG_CHUNK_END;
            }
            let out = compress(
                &cv,
                &words_from_le_bytes(&block),
                chunk_idx as u64,
                (end - start) as u32,
                flags,
            );
            cv.copy_from_slice(&out[..8]);
        }

        let mut total = (chunk_idx + 1) as u64;
        if chunk_idx + 1 < total_chunks {
            while total & 1 == 0 {
                let left = cv_stack.pop().unwrap();
                let mut parent_words = [0u32; 16];
                parent_words[..8].copy_from_slice(&left);
                parent_words[8..].copy_from_slice(&cv);
                let out = compress(
                    &key_words,
                    &parent_words,
                    0,
                    BLOCK_LEN as u32,
                    base_flags | FLAG_PARENT,
                );
                cv.copy_from_slice(&out[..8]);
                total >>= 1;
            }
            cv_stack.push(cv);
        } else {
            while let Some(left) = cv_stack.pop() {
                let mut parent_words = [0u32; 16];
                parent_words[..8].copy_from_slice(&left);
                parent_words[8..].copy_from_slice(&cv);
                let flags = if cv_stack.is_empty() {
                    base_flags | FLAG_PARENT | FLAG_ROOT
                } else {
                    base_flags | FLAG_PARENT
                };
                let out = compress(&key_words, &parent_words, 0, BLOCK_LEN as u32, flags);
                cv.copy_from_slice(&out[..8]);
            }
            return cv;
        }
    }
    unreachable!()
}

/// Official BLAKE3 unkeyed hash returning a 32-byte digest.
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    let words = blake3_hash_words(BLAKE3_IV, input, 0);
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Official BLAKE3 `derive_key` mode returning a 32-byte derived key.
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> [u8; 32] {
    let context_key = blake3_hash_words(BLAKE3_IV, context.as_bytes(), FLAG_DERIVE_KEY_CONTEXT);
    let key_words = blake3_hash_words(context_key, key_material, FLAG_DERIVE_KEY_MATERIAL);
    let mut out = [0u8; 32];
    for (i, w) in key_words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLAY_TEST_KEY: [u8; KEY_LEN] = [0x42; KEY_LEN];
    const REPLAY_TEST_CIPHER: Ss2022Cipher = Ss2022Cipher::Aes256Gcm;

    async fn request_with_salt(salt: [u8; MAX_SALT_LEN]) -> Vec<u8> {
        let (client, mut wire) = tokio::io::duplex(2048);
        let connector =
            Ss2022Connector::new(REPLAY_TEST_CIPHER, REPLAY_TEST_KEY).with_salt_override(salt);
        let target = ProxyTarget::domain("localhost", 80).unwrap();
        drop(connector.connect(Box::new(client), &target).await.unwrap());
        let mut request = Vec::new();
        wire.read_to_end(&mut request).await.unwrap();
        request
    }

    async fn accept_request(server: &Ss2022Server, request: &[u8]) -> ProxyResult<ProxyTarget> {
        let (mut wire, stream) = tokio::io::duplex(2048);
        wire.write_all(request).await.unwrap();
        drop(wire);
        server
            .accept(Box::new(stream))
            .await
            .map(|(target, _)| target)
    }

    #[tokio::test]
    async fn unauthenticated_headers_cannot_poison_a_client_salt() {
        let server = Ss2022Server::new(REPLAY_TEST_CIPHER, REPLAY_TEST_KEY);
        for (value, corrupt_at) in [
            (1, MAX_SALT_LEN),
            (2, MAX_SALT_LEN + CLIENT_FIXED_HEADER_LEN + TAG_LEN),
        ] {
            let request = request_with_salt([value; MAX_SALT_LEN]).await;
            let mut garbage = request.clone();
            garbage[corrupt_at] ^= 1;
            assert!(matches!(
                accept_request(&server, &garbage).await,
                Err(ProxyError::Crypto(_))
            ));
            assert_eq!(
                accept_request(&server, &request).await.unwrap(),
                ProxyTarget::domain("localhost", 80).unwrap(),
            );
        }
    }

    #[tokio::test]
    async fn unauthenticated_garbage_cannot_evict_a_live_client_salt() {
        let server =
            Ss2022Server::new(REPLAY_TEST_CIPHER, REPLAY_TEST_KEY).with_replay_cache_capacity(1);
        let request = request_with_salt([1; MAX_SALT_LEN]).await;
        accept_request(&server, &request).await.unwrap();
        let garbage = [2; MAX_SALT_LEN + CLIENT_FIXED_HEADER_LEN + TAG_LEN];
        assert!(matches!(
            accept_request(&server, &garbage).await,
            Err(ProxyError::Crypto(_))
        ));
        assert!(matches!(
            accept_request(&server, &request).await,
            Err(ProxyError::ReplayDetected)
        ));
    }

    #[tokio::test]
    async fn full_replay_filter_rejects_new_sessions_without_evicting_live_salts() {
        let server =
            Ss2022Server::new(REPLAY_TEST_CIPHER, REPLAY_TEST_KEY).with_replay_cache_capacity(1);
        let first = request_with_salt([1; MAX_SALT_LEN]).await;
        let second = request_with_salt([2; MAX_SALT_LEN]).await;
        accept_request(&server, &first).await.unwrap();
        assert!(matches!(
            accept_request(&server, &second).await,
            Err(ProxyError::Protocol(_))
        ));
        assert!(matches!(
            accept_request(&server, &first).await,
            Err(ProxyError::ReplayDetected)
        ));
    }

    #[test]
    fn replay_filter_retains_salts_through_the_timestamp_window() {
        let mut filter = ReplayFilter::new(1);
        let first = [1; MAX_SALT_LEN];
        let second = [2; MAX_SALT_LEN];
        let start = Instant::now();
        filter.admit(first, start).unwrap();
        let within_window = start + Duration::from_millis(59_999);
        assert!(matches!(
            filter.admit(second, within_window),
            Err(ProxyError::Protocol(_))
        ));
        assert!(matches!(
            filter.admit(first, within_window),
            Err(ProxyError::ReplayDetected)
        ));
        filter
            .admit(second, start + Duration::from_secs(60))
            .unwrap();
    }

    #[test]
    fn request_timestamp_expires_by_the_end_of_the_salt_retention_window() {
        let first_accepted = Duration::from_secs(100);
        let timestamp = 130;
        check_timestamp(timestamp, first_accepted).unwrap();
        check_timestamp(timestamp, first_accepted + Duration::from_millis(59_999)).unwrap();
        assert!(matches!(
            check_timestamp(timestamp, first_accepted + Duration::from_secs(60)),
            Err(ProxyError::TimestampExpired { .. })
        ));
    }

    #[tokio::test]
    async fn server_shutdown_without_payload_sends_a_response_header() {
        let cipher = Ss2022Cipher::Aes128Gcm;
        let key = [0x42; KEY_LEN];
        let connector = Ss2022Connector::new(cipher, key);
        let server = Ss2022Server::new(cipher, key);
        let (client_stream, server_stream) = tokio::io::duplex(2048);
        let client = async {
            let target = ProxyTarget::domain("localhost", 80).unwrap();
            let mut stream = connector
                .connect(Box::new(client_stream), &target)
                .await
                .unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        let server = async {
            let (_, mut stream) = server.accept(Box::new(server_stream)).await.unwrap();
            stream.shutdown().await.unwrap();
        };
        tokio::join!(client, server);
    }

    #[test]
    fn blake3_core_and_derive_key_match_official_test_vectors() {
        // Official BLAKE3 hash("") = af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
        let empty_words = blake3_hash_words(BLAKE3_IV, b"", 0);
        let mut empty_hash = [0u8; 32];
        for (i, w) in empty_words.iter().enumerate() {
            empty_hash[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        let empty_hex: String = empty_hash.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            empty_hex,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );

        // Official BLAKE3 derive_key("BLAKE3 2019-12-27 16:29:52 test vectors context", b"")
        // = 2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d
        let ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context";
        let derived = blake3_derive_key(ctx, &[]);
        let got_hex: String = derived.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            got_hex,
            "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"
        );
    }

    #[tokio::test]
    async fn ss2022_aes256_two_level_eih_wire_block_and_tcp_roundtrip() {
        let ipsk = [0x11u8; 32];
        let upsk = [0x22u8; 32];
        let salt = [0x33u8; 32];
        let psk_chain = format!(
            "{}:{}",
            BASE64_STANDARD.encode(ipsk),
            BASE64_STANDARD.encode(upsk)
        );

        // 1. Verify exact AES-256-ECB(identity_subkey(iPSK, salt), blake3(uPSK)[..16]) on wire
        let connector = Ss2022Connector::from_base64(Ss2022Cipher::Aes256Gcm, &psk_chain)
            .unwrap()
            .with_salt_override(salt);
        assert_eq!(connector.identity_psk_count(), 1);

        let (client_io, mut wire) = tokio::io::duplex(2048);
        let target = ProxyTarget::domain("api.example.com", 443).unwrap();
        drop(connector.connect(Box::new(client_io), &target).await.unwrap());
        let mut on_wire = Vec::new();
        wire.read_to_end(&mut on_wire).await.unwrap();

        assert_eq!(&on_wire[..32], &salt);
        let expected_subkey = derive_identity_subkey(&ipsk, &salt);
        let upsk_hash = blake3_hash(&upsk);
        let mut expected_eih = [0u8; 16];
        expected_eih.copy_from_slice(&upsk_hash[..16]);
        let aes = Aes256::new_from_slice(&expected_subkey).unwrap();
        aes.encrypt_block((&mut expected_eih).into());
        assert_eq!(&on_wire[32..48], &expected_eih);

        // 2. Full TCP client <-> server roundtrip with 2-level EIH
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Ss2022Server::from_base64(Ss2022Cipher::Aes256Gcm, &psk_chain).unwrap();
        let client_conn =
            Ss2022Connector::from_base64(Ss2022Cipher::Aes256Gcm, &psk_chain).unwrap();

        let client_payload: Vec<u8> = (0..70_000).map(|i| ((i * 7 + 1) % 251) as u8).collect();
        let server_payload: Vec<u8> = (0..68_000).map(|i| ((i * 11 + 5) % 251) as u8).collect();
        let expected_target = target.clone();
        let s_payload = server_payload.clone();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let (got_target, stream) = server.accept(Box::new(tcp)).await.unwrap();
            assert_eq!(got_target, expected_target);
            let (mut rd, mut wr) = tokio::io::split(stream);
            let r = tokio::spawn(async move {
                let mut buf = Vec::new();
                rd.read_to_end(&mut buf).await.unwrap();
                buf
            });
            let w = tokio::spawn(async move {
                wr.write_all(&s_payload).await.unwrap();
                wr.shutdown().await.unwrap();
            });
            let (got, _) = tokio::join!(r, w);
            got.unwrap()
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let stream = client_conn.connect(Box::new(tcp), &target).await.unwrap();
        let (mut rd, mut wr) = tokio::io::split(stream);
        let c_payload = client_payload.clone();
        let cw = tokio::spawn(async move {
            wr.write_all(&c_payload).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let cr = tokio::spawn(async move {
            let mut buf = Vec::new();
            rd.read_to_end(&mut buf).await.unwrap();
            buf
        });

        let (cw_res, cr_res, sr_res) = tokio::join!(cw, cr, server_task);
        cw_res.unwrap();
        assert_eq!(sr_res.unwrap(), client_payload);
        assert_eq!(cr_res.unwrap(), server_payload);

        // 3. Corrupted EIH block is rejected with Crypto error
        let mut corrupted = on_wire.clone();
        corrupted[32] ^= 0xff;
        let strict_server = Ss2022Server::from_base64(Ss2022Cipher::Aes256Gcm, &psk_chain)
            .unwrap()
            .with_drain_timeout(Duration::from_millis(50));
        assert!(matches!(
            accept_request(&strict_server, &corrupted).await,
            Err(ProxyError::Crypto(_))
        ));
    }

    #[tokio::test]
    async fn ss2022_aes128_eih_and_chacha_rejection() {
        let ipsk = BASE64_STANDARD.encode([0x41u8; 16]);
        let upsk = BASE64_STANDARD.encode([0x42u8; 16]);
        let chain = format!("{ipsk}:{upsk}");

        let client = Ss2022Connector::from_base64(Ss2022Cipher::Aes128Gcm, &chain).unwrap();
        let server = Ss2022Server::from_base64(Ss2022Cipher::Aes128Gcm, &chain).unwrap();
        let (c_io, s_io) = tokio::io::duplex(4096);
        let target = ProxyTarget::domain("aes128.example.com", 80).unwrap();

        let (c_res, s_res) = tokio::join!(
            client.connect(Box::new(c_io), &target),
            server.accept(Box::new(s_io))
        );
        let mut c_stream = c_res.unwrap();
        let (got_target, mut s_stream) = s_res.unwrap();
        assert_eq!(got_target, target);

        c_stream.write_all(b"ping-eih-128").await.unwrap();
        c_stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        s_stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"ping-eih-128");

        // ChaCha20-Poly1305 does not support EIH
        let k32 = BASE64_STANDARD.encode([0x55u8; 32]);
        assert!(matches!(
            Ss2022Connector::from_base64(Ss2022Cipher::ChaCha20Poly1305, &format!("{k32}:{k32}")),
            Err(ProxyError::Config(_))
        ));
    }

    #[test]
    fn ss2022_session_cipher_rejects_nonce_exhaustion_without_wrapping() {
        let psk = [0x11u8; KEY_LEN];
        let salt = [0x22u8; KEY_LEN];
        let mut cipher = SessionCipher::new(Ss2022Cipher::Aes256Gcm, &psk, &salt);
        cipher.nonce_counter = u64::MAX;

        let mut buf = b"payload".to_vec();
        let err = cipher.encrypt_in_place(&mut buf).unwrap_err();
        match err {
            ProxyError::Io(io_err) => {
                assert_eq!(io_err.kind(), std::io::ErrorKind::InvalidData);
                assert!(
                    io_err.to_string().contains("ss2022 AEAD nonce exhausted"),
                    "unexpected error message: {io_err}"
                );
            }
            other => panic!("expected ProxyError::Io(InvalidData), got {other:?}"),
        }
        assert_eq!(
            cipher.nonce_counter,
            u64::MAX,
            "nonce counter must never wrap to 0 on exhaustion"
        );

        let mut decrypt_buf = vec![0u8; TAG_LEN + 4];
        let decrypt_err = cipher.decrypt_in_place(&mut decrypt_buf).unwrap_err();
        assert!(matches!(
            decrypt_err,
            ProxyError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidData
        ));
        assert_eq!(cipher.nonce_counter, u64::MAX);
    }
}
