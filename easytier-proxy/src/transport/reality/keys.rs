use std::io;

use aes_gcm::aead::{AeadInPlace, KeyInit, consts::U12};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroizing;

use super::{invalid, record::Record};

pub(super) const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;

// RFC 8446 section 5.5 permits about 2^24.5 full-sized AES-GCM records per key.
pub(super) const RECORD_LIMIT: u64 = 1 << 24;

pub(super) type Secret = Zeroizing<Vec<u8>>;

#[derive(Clone, Copy)]
pub(super) enum Suite {
    Aes128,
    Aes256,
    ChaCha20,
}

impl Suite {
    pub(super) fn from_wire(id: u16) -> io::Result<Self> {
        match id {
            0x1301 => Ok(Self::Aes128),
            0x1302 => Ok(Self::Aes256),
            0x1303 => Ok(Self::ChaCha20),
            _ => Err(invalid("unsupported REALITY TLS cipher suite")),
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256 => 48,
            _ => 32,
        }
    }

    pub(super) fn transcript(self) -> Transcript {
        match self {
            Self::Aes256 => Transcript::Sha384(Sha384::new()),
            _ => Transcript::Sha256(Sha256::new()),
        }
    }

    pub(super) fn extract(self, salt: Option<&[u8]>, input: &[u8]) -> Secret {
        match self {
            Self::Aes256 => Zeroizing::new(Hkdf::<Sha384>::extract(salt, input).0.to_vec()),
            _ => Zeroizing::new(Hkdf::<Sha256>::extract(salt, input).0.to_vec()),
        }
    }

    fn expand(self, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Secret {
        let mut info = Vec::with_capacity(10 + label.len() + context.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        let mut out = Zeroizing::new(vec![0; len]);
        match self {
            Self::Aes256 => Hkdf::<Sha384>::from_prk(secret)
                .expect("TLS PRK has the hash length")
                .expand(&info, &mut out),
            _ => Hkdf::<Sha256>::from_prk(secret)
                .expect("TLS PRK has the hash length")
                .expand(&info, &mut out),
        }
        .expect("TLS label output fits HKDF");
        out
    }

    pub(super) fn derive(self, secret: &[u8], label: &[u8], transcript: &Transcript) -> Secret {
        self.expand(secret, label, &transcript.digest(), self.hash_len())
    }

    pub(super) fn handshake_secret(self, shared_secret: &[u8]) -> Secret {
        let zeros = [0; 48];
        let early = self.extract(None, &zeros[..self.hash_len()]);
        let derived = self.derive(&early, b"derived", &self.transcript());
        self.extract(Some(&derived), shared_secret)
    }

    pub(super) fn master_secret(self, handshake_secret: &[u8]) -> Secret {
        let derived = self.derive(handshake_secret, b"derived", &self.transcript());
        self.extract(Some(&derived), &[0; 48][..self.hash_len()])
    }

    fn finished(self, secret: &[u8], transcript: &Transcript) -> FinishedMac {
        let key = self.expand(secret, b"finished", &[], self.hash_len());
        let digest = transcript.digest();
        match self {
            Self::Aes256 => {
                let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&key).expect("HMAC key");
                mac.update(&digest);
                FinishedMac::Sha384(mac)
            }
            _ => {
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC key");
                mac.update(&digest);
                FinishedMac::Sha256(mac)
            }
        }
    }
}

pub(super) enum FinishedMac {
    Sha256(Hmac<Sha256>),
    Sha384(Hmac<Sha384>),
}

impl FinishedMac {
    pub(super) fn verify(self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Sha256(mac) => mac.verify_slice(data),
            Self::Sha384(mac) => mac.verify_slice(data),
        }
        .map_err(|_| invalid("invalid REALITY TLS Finished"))
    }

    pub(super) fn bytes(self) -> Vec<u8> {
        match self {
            Self::Sha256(mac) => mac.finalize().into_bytes().to_vec(),
            Self::Sha384(mac) => mac.finalize().into_bytes().to_vec(),
        }
    }
}

pub(super) enum Transcript {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    pub(super) fn update(&mut self, message: &[u8]) {
        match self {
            Self::Sha256(hash) => hash.update(message),
            Self::Sha384(hash) => hash.update(message),
        }
    }

    pub(super) fn digest(&self) -> Vec<u8> {
        match self {
            Self::Sha256(hash) => hash.clone().finalize().to_vec(),
            Self::Sha384(hash) => hash.clone().finalize().to_vec(),
        }
    }
}

enum Cipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(ChaCha20Poly1305),
}

pub(super) struct TrafficKey {
    suite: Suite,
    secret: Secret,
    cipher: Cipher,
    iv: [u8; NONCE_LEN],
    sequence: u64,
}

impl TrafficKey {
    pub(super) fn new(suite: Suite, secret: Secret) -> Self {
        let key_len = if matches!(suite, Suite::Aes128) {
            16
        } else {
            32
        };
        let key = suite.expand(&secret, b"key", &[], key_len);
        let cipher = match suite {
            Suite::Aes128 => Cipher::Aes128(Box::new(Aes128Gcm::new_from_slice(&key).unwrap())),
            Suite::Aes256 => Cipher::Aes256(Box::new(Aes256Gcm::new_from_slice(&key).unwrap())),
            Suite::ChaCha20 => Cipher::ChaCha20(ChaCha20Poly1305::new_from_slice(&key).unwrap()),
        };
        let mut iv = [0; NONCE_LEN];
        iv.copy_from_slice(&suite.expand(&secret, b"iv", &[], NONCE_LEN));
        Self {
            suite,
            secret,
            cipher,
            iv,
            sequence: 0,
        }
    }

    fn nonce(&mut self) -> io::Result<Nonce<U12>> {
        if self.sequence == RECORD_LIMIT {
            return Err(invalid("REALITY TLS record key exhausted"));
        }
        let mut nonce = self.iv;
        for (byte, seq) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= seq;
        }
        self.sequence += 1;
        Ok(nonce.into())
    }

    pub(super) fn needs_update(&self) -> bool {
        self.sequence == RECORD_LIMIT - 1
    }

    pub(super) fn finished(&self, transcript: &Transcript) -> FinishedMac {
        self.suite.finished(&self.secret, transcript)
    }

    pub(super) fn update(&mut self) {
        *self = Self::new(
            self.suite,
            self.suite
                .expand(&self.secret, b"traffic upd", &[], self.suite.hash_len()),
        );
    }

    pub(super) fn open(&mut self, record: &mut Record) -> io::Result<()> {
        let size = record
            .body
            .len()
            .checked_sub(TAG_LEN)
            .ok_or_else(|| invalid("short REALITY TLS ciphertext"))?;
        let nonce = self.nonce()?;
        let (body, tag) = record.body.split_at_mut(size);
        let tag = Tag::from_slice(tag);
        match &self.cipher {
            Cipher::Aes128(cipher) => {
                cipher.decrypt_in_place_detached(&nonce, &record.header, body, tag)
            }
            Cipher::Aes256(cipher) => {
                cipher.decrypt_in_place_detached(&nonce, &record.header, body, tag)
            }
            Cipher::ChaCha20(cipher) => {
                cipher.decrypt_in_place_detached(&nonce, &record.header, body, tag)
            }
        }
        .map_err(|_| invalid("invalid REALITY TLS record authentication tag"))?;
        record.body.truncate(size);
        Ok(())
    }

    pub(super) fn seal(
        &mut self,
        record: &mut [u8],
        header: &[u8; 5],
    ) -> io::Result<[u8; TAG_LEN]> {
        let nonce = self.nonce()?;
        let tag = match &self.cipher {
            Cipher::Aes128(cipher) => cipher.encrypt_in_place_detached(&nonce, header, record),
            Cipher::Aes256(cipher) => cipher.encrypt_in_place_detached(&nonce, header, record),
            Cipher::ChaCha20(cipher) => cipher.encrypt_in_place_detached(&nonce, header, record),
        }
        .map_err(|_| invalid("could not encrypt REALITY TLS record"))?;
        Ok(tag.into())
    }
}
