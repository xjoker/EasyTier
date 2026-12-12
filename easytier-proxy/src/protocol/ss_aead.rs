//! Legacy Shadowsocks AEAD-2017 (SIP004) client connector and server acceptor.
//!
//! Wire format (per direction): `[salt][len(2B BE)+tag][payload+tag]...` where each AEAD
//! operation uses a little-endian counter nonce starting at 0. The session subkey is
//! `HKDF-SHA1(salt = salt, ikm = master_key, info = "ss-subkey")` and the master key is derived
//! from the password with OpenSSL's `EVP_BytesToKey` (MD5, no salt, one iteration).
//! The client's first plaintext bytes are the SOCKS5-style target address.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use async_trait::async_trait;
use bytes::BytesMut;
use lru::LruCache;
use parking_lot::Mutex;
use rand::RngCore;
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use ring::hkdf;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::dialer::{BoxStream, ProxyConnector};
use crate::error::{ProxyError, ProxyResult};
use crate::target::ProxyTarget;

const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const MAX_CHUNK_LEN: usize = 0x3FFF;
const SUBKEY_INFO: &[u8] = b"ss-subkey";
const DEFAULT_REPLAY_CACHE_CAP: usize = 65_536;

/// Supported legacy Shadowsocks AEAD ciphers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SsAeadCipher {
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "chacha20-ietf-poly1305")]
    ChaCha20Poly1305,
}

impl SsAeadCipher {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::ChaCha20Poly1305 => "chacha20-ietf-poly1305",
        }
    }

    /// Key length in bytes; the per-session salt has the same length.
    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    fn algorithm(&self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes256Gcm => &AES_256_GCM,
            Self::Aes128Gcm => &AES_128_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

impl fmt::Display for SsAeadCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// OpenSSL `EVP_BytesToKey(MD5, no salt, count = 1)` as used by Shadowsocks.
fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut input = Vec::with_capacity(16 + password.len());
        if let Some(p) = prev {
            input.extend_from_slice(&p);
        }
        input.extend_from_slice(password);
        let digest = md5::compute(&input).0;
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

struct OutLen(usize);

impl hkdf::KeyType for OutLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// `HKDF-SHA1(salt, master_key, "ss-subkey")` session subkey.
fn derive_subkey(master_key: &[u8], salt: &[u8]) -> Vec<u8> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(master_key);
    let mut out = vec![0u8; master_key.len()];
    prk.expand(&[SUBKEY_INFO], OutLen(master_key.len()))
        .and_then(|okm| okm.fill(&mut out))
        .expect("HKDF-SHA1 output length is within bounds");
    out
}

struct Direction {
    key: LessSafeKey,
    counter: [u8; NONCE_LEN],
}

impl Direction {
    fn new(cipher: SsAeadCipher, master_key: &[u8], salt: &[u8]) -> Self {
        let subkey = derive_subkey(master_key, salt);
        let unbound = UnboundKey::new(cipher.algorithm(), &subkey)
            .expect("subkey length matches the cipher key length");
        Self {
            key: LessSafeKey::new(unbound),
            counter: [0; NONCE_LEN],
        }
    }

    fn next_nonce(&mut self) -> Nonce {
        let nonce = Nonce::assume_unique_for_key(self.counter);
        for byte in &mut self.counter {
            let (next, carry) = byte.overflowing_add(1);
            *byte = next;
            if !carry {
                break;
            }
        }
        nonce
    }

    fn seal_into(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(plain);
        let nonce = self.next_nonce();
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut out[start..])
            .expect("AEAD seal cannot fail for in-bounds chunk sizes");
        out.extend_from_slice(tag.as_ref());
    }

    fn open(&mut self, ct_and_tag: &mut [u8]) -> io::Result<()> {
        let nonce = self.next_nonce();
        self.key
            .open_in_place(nonce, Aad::empty(), ct_and_tag)
            .map(|_| ())
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "ss aead: authentication failed")
            })
    }
}

#[derive(Clone, Copy)]
enum ReadStage {
    Salt,
    Len,
    Payload(usize),
}

struct SsAeadStream {
    inner: BoxStream,
    cipher: SsAeadCipher,
    master_key: Vec<u8>,
    peer_salt: Option<Vec<u8>>,
    read_dir: Option<Direction>,
    stage: ReadStage,
    raw: Vec<u8>,
    raw_filled: usize,
    plain: Vec<u8>,
    plain_pos: usize,
    write_dir: Direction,
    /// Encrypted bytes not yet written to `inner`; starts with our salt.
    pending: Vec<u8>,
    pending_pos: usize,
    salt_unsent: bool,
    write_error: Option<io::ErrorKind>,
}

impl SsAeadStream {
    fn new(inner: BoxStream, cipher: SsAeadCipher, master_key: Vec<u8>) -> Self {
        let mut salt = vec![0u8; cipher.key_len()];
        rand::thread_rng().fill_bytes(&mut salt);
        let write_dir = Direction::new(cipher, &master_key, &salt);
        Self {
            inner,
            cipher,
            master_key,
            peer_salt: None,
            read_dir: None,
            stage: ReadStage::Salt,
            raw: Vec::new(),
            raw_filled: 0,
            plain: Vec::new(),
            plain_pos: 0,
            write_dir,
            pending: salt,
            pending_pos: 0,
            salt_unsent: true,
            write_error: None,
        }
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(kind) = self.write_error {
            return Poll::Ready(Err(kind.into()));
        }
        while self.pending_pos < self.pending.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending_pos += n;
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SsAeadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.plain_pos < this.plain.len() {
                let n = (this.plain.len() - this.plain_pos).min(buf.remaining());
                buf.put_slice(&this.plain[this.plain_pos..this.plain_pos + n]);
                this.plain_pos += n;
                return Poll::Ready(Ok(()));
            }

            let need = match this.stage {
                ReadStage::Salt => this.cipher.key_len(),
                ReadStage::Len => 2 + TAG_LEN,
                ReadStage::Payload(n) => n + TAG_LEN,
            };
            if this.raw.len() != need {
                this.raw.resize(need, 0);
            }
            while this.raw_filled < need {
                let mut rb = ReadBuf::new(&mut this.raw[this.raw_filled..]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                let n = rb.filled().len();
                if n == 0 {
                    let clean = this.raw_filled == 0 && matches!(this.stage, ReadStage::Len);
                    return Poll::Ready(if clean {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                this.raw_filled += n;
            }
            this.raw_filled = 0;

            match this.stage {
                ReadStage::Salt => {
                    this.read_dir = Some(Direction::new(this.cipher, &this.master_key, &this.raw));
                    this.peer_salt = Some(this.raw.clone());
                    this.stage = ReadStage::Len;
                }
                ReadStage::Len => {
                    let dir = this.read_dir.as_mut().expect("salt read before length");
                    dir.open(&mut this.raw)?;
                    let len = u16::from_be_bytes([this.raw[0], this.raw[1]]) as usize;
                    if len > MAX_CHUNK_LEN {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ss aead: invalid chunk length",
                        )));
                    }
                    this.stage = ReadStage::Payload(len);
                }
                ReadStage::Payload(len) => {
                    let dir = this.read_dir.as_mut().expect("salt read before payload");
                    dir.open(&mut this.raw)?;
                    this.plain.clear();
                    this.plain.extend_from_slice(&this.raw[..len]);
                    this.plain_pos = 0;
                    this.stage = ReadStage::Len;
                }
            }
        }
    }
}

impl AsyncWrite for SsAeadStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.salt_unsent {
            ready!(this.poll_drain_pending(cx))?;
        }
        let n = buf.len().min(MAX_CHUNK_LEN);
        this.write_dir
            .seal_into(&(n as u16).to_be_bytes(), &mut this.pending);
        this.write_dir.seal_into(&buf[..n], &mut this.pending);
        this.salt_unsent = false;
        // The plaintext is committed. Surface transport errors on the next write or flush.
        if let Poll::Ready(Err(error)) = this.poll_drain_pending(cx) {
            this.write_error = Some(error.kind());
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.salt_unsent {
            ready!(this.poll_drain_pending(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.salt_unsent {
            ready!(this.poll_drain_pending(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Outbound legacy Shadowsocks AEAD client connector.
#[derive(Clone)]
pub struct SsAeadConnector {
    cipher: SsAeadCipher,
    master_key: Vec<u8>,
}

impl SsAeadConnector {
    pub fn new(cipher: SsAeadCipher, password: &str) -> Self {
        Self {
            cipher,
            master_key: evp_bytes_to_key(password.as_bytes(), cipher.key_len()),
        }
    }
}

impl fmt::Debug for SsAeadConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsAeadConnector")
            .field("cipher", &self.cipher)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
impl ProxyConnector for SsAeadConnector {
    async fn connect(&self, stream: BoxStream, target: &ProxyTarget) -> ProxyResult<BoxStream> {
        let mut ss = SsAeadStream::new(stream, self.cipher, self.master_key.clone());
        let mut addr = BytesMut::with_capacity(64);
        target.write_socks_addr(&mut addr)?;
        ss.write_all(&addr).await?;
        ss.flush().await?;
        Ok(Box::new(ss))
    }
}

/// Inbound legacy Shadowsocks AEAD server with an LRU salt replay filter.
#[derive(Clone)]
pub struct SsAeadServer {
    cipher: SsAeadCipher,
    master_key: Vec<u8>,
    replay_filter: Arc<Mutex<LruCache<Vec<u8>, ()>>>,
}

impl SsAeadServer {
    pub fn new(cipher: SsAeadCipher, password: &str) -> Self {
        Self {
            cipher,
            master_key: evp_bytes_to_key(password.as_bytes(), cipher.key_len()),
            replay_filter: Arc::new(Mutex::new(LruCache::new(DEFAULT_REPLAY_CACHE_CAP))),
        }
    }

    /// Read the client's target address and return it with the decrypted stream.
    pub async fn accept(&self, stream: BoxStream) -> ProxyResult<(ProxyTarget, BoxStream)> {
        let mut ss = SsAeadStream::new(stream, self.cipher, self.master_key.clone());
        let auth = |e: io::Error| match e.kind() {
            io::ErrorKind::InvalidData => ProxyError::AuthFailed(e.to_string()),
            _ => ProxyError::Io(e),
        };

        let mut addr = vec![0u8; 1];
        ss.read_exact(&mut addr).await.map_err(auth)?;
        let salt = ss.peer_salt.take().expect("salt read with first chunk");
        if self.replay_filter.lock().put(salt, ()).is_some() {
            return Err(ProxyError::ReplayDetected);
        }
        let rest = match addr[0] {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => {
                let mut l = [0u8; 1];
                ss.read_exact(&mut l).await.map_err(auth)?;
                addr.push(l[0]);
                l[0] as usize + 2
            }
            other => {
                return Err(ProxyError::Protocol(format!("unknown ATYP {other:#x}")));
            }
        };
        let start = addr.len();
        addr.resize(start + rest, 0);
        ss.read_exact(&mut addr[start..]).await.map_err(auth)?;
        let (target, _) = ProxyTarget::read_socks_addr_slice(&addr)?;
        Ok((target, Box::new(ss)))
    }
}

impl fmt::Debug for SsAeadServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsAeadServer")
            .field("cipher", &self.cipher)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_bytes_to_key_matches_openssl() {
        let key = evp_bytes_to_key(b"foobar", 32);
        let hex: String = key.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(
            hex,
            "3858f62230ac3c915f300c664312c63f568378529614d22ddb49237d2f60bfdf"
        );
        assert_eq!(evp_bytes_to_key(b"foobar", 16), key[..16]);
    }
}
