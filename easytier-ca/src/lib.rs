//! Zero-trust offline Ed25519 PKI, delegated revocation, standby root recovery,
//! and signed immutable policy bundles for EasyTier.
//!
//! # Canonical Deterministic Signing Format (Rust & WebCrypto Interop)
//!
//! Every signed artifact in `easytier-ca` is signed with **pure Ed25519**
//! (RFC 8032, verified with strict signature checks to prevent malleability)
//! over a domain-separated, deterministically encoded UTF-8 JSON payload:
//!
//! ```text
//! signing_input = domain_prefix || canonical_json_utf8(payload)
//! ```
//!
//! ## 1. Domain Prefixes
//!
//! Each artifact type uses a unique ASCII domain prefix terminated by a single
//! NUL byte (`0x00`), preventing cross-protocol or cross-type signature replay:
//!
//! | Artifact | Domain Prefix |
//! |---|---|
//! | [`NodeCertificate`] | `b"et-ca/cert/v1\0"` |
//! | [`RevocationTombstone`] | `b"et-ca/revoke/v1\0"` |
//! | [`PolicyBundle`] | `b"et-ca/bundle/v1\0"` |
//! | [`RootRotationRecord`] | `b"et-ca/root-rotate/v1\0"` |
//!
//! ## 2. Canonical JSON Rules
//!
//! 1. All fields of the payload struct are serialized (no omitted `null` fields).
//! 2. Every JSON object (including nested objects inside arrays) has its keys
//!    sorted recursively in lexicographical UTF-8 / Unicode code-point order
//!    (identical to JavaScript `Object.keys(obj).sort()` for ASCII `snake_case`
//!    field names).
//! 3. Encoded as compact UTF-8 JSON with no insignificant whitespace.
//! 4. Fixed-size binary fields (`[u8; 32]` public keys and `[u8; 64]`
//!    signatures) are encoded as lowercase hexadecimal strings (64 and 128 hex
//!    characters respectively).
//! 5. No floating-point numbers are used in any signed payload; all numeric
//!    fields are unsigned 64-bit integers (`u64`).
//!
//! ## 3. Browser WebCrypto Verification Recipe (JavaScript)
//!
//! ```js
//! function canonicalize(value) {
//!   if (Array.isArray(value)) return value.map(canonicalize);
//!   if (value !== null && typeof value === "object") {
//!     const sorted = {};
//!     for (const k of Object.keys(value).sort()) {
//!       sorted[k] = canonicalize(value[k]);
//!     }
//!     return sorted;
//!   }
//!   return value;
//! }
//!
//! function signingBytes(domainPrefix, payloadObj) {
//!   const enc = new TextEncoder();
//!   const prefix = enc.encode(domainPrefix); // e.g. "et-ca/cert/v1\0"
//!   const body = enc.encode(JSON.stringify(canonicalize(payloadObj)));
//!   const out = new Uint8Array(prefix.length + body.length);
//!   out.set(prefix, 0);
//!   out.set(body, prefix.length);
//!   return out;
//! }
//!
//! // Verify with WebCrypto:
//! // const ok = await crypto.subtle.verify("Ed25519", pubKey, sigBytes, signingBytes("et-ca/cert/v1\0", cert));
//! ```

pub mod bundle;
pub mod cert;
pub mod revocation;
pub mod trust;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use rand::RngCore as _;
use serde::Serialize;
use serde_json::{Map, Value};
use thiserror::Error;

pub use bundle::{PolicyBundle, SignedPolicyBundle};
pub use cert::{NodeCertificate, NodeRole, SignedNodeCertificate};
pub use revocation::{RevocationTombstone, SignedRevocationTombstone};
pub use trust::{RootRotationRecord, SignedRootRotationRecord, TrustStore};

/// Domain prefix for [`NodeCertificate`] signatures.
pub const DOMAIN_CERT: &[u8] = b"et-ca/cert/v1\0";
/// Domain prefix for [`RevocationTombstone`] signatures.
pub const DOMAIN_REVOKE: &[u8] = b"et-ca/revoke/v1\0";
/// Domain prefix for [`PolicyBundle`] signatures.
pub const DOMAIN_BUNDLE: &[u8] = b"et-ca/bundle/v1\0";
/// Domain prefix for [`RootRotationRecord`] signatures.
pub const DOMAIN_ROOT_ROTATE: &[u8] = b"et-ca/root-rotate/v1\0";

/// Errors returned by `easytier-ca` signing, verification, and key operations.
#[derive(Debug, Error)]
pub enum CaError {
    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("invalid key material: {0}")]
    InvalidKey(String),

    #[error("invalid signature format")]
    InvalidSignatureFormat,

    #[error("signature verification failed")]
    SignatureVerificationFailed,

    #[error("unauthorized signer: {0}")]
    UnauthorizedSigner(String),

    #[error("network_id mismatch: expected '{expected}', got '{actual}'")]
    NetworkMismatch { expected: String, actual: String },

    #[error("static public key mismatch")]
    StaticPubkeyMismatch,

    #[error("certificate epoch {cert_epoch} is below minimum required epoch {min_epoch}")]
    EpochTooLow { cert_epoch: u64, min_epoch: u64 },

    #[error("certificate serial {serial} has been revoked")]
    CertificateRevoked { serial: u64 },

    #[error("certificate validity window is inverted: not_before ({not_before}) > not_after ({not_after})")]
    InvalidValidityWindow { not_before: u64, not_after: u64 },

    #[error("certificate is not yet valid: now ({now}) < not_before ({not_before})")]
    NotYetValid { now: u64, not_before: u64 },

    #[error("artifact has expired: now ({now}) > not_after ({not_after})")]
    Expired { now: u64, not_after: u64 },

    #[error("sequence rollback detected: seq ({seq}) must be strictly greater than current ({current_min})")]
    SequenceRollback { seq: u64, current_min: u64 },

    #[error("min_epoch rollback detected: bundle min_epoch ({bundle_min_epoch}) < current ({current_min_epoch})")]
    MinEpochRollback {
        bundle_min_epoch: u64,
        current_min_epoch: u64,
    },

    #[error("no standby root public key is configured in the trust store")]
    NoStandbyRootConfigured,

    #[error("embedded revocation #{index} failed verification: {source}")]
    InvalidEmbeddedRevocation {
        index: usize,
        #[source]
        source: Box<CaError>,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Recursively sorts all JSON object keys in lexicographical order.
pub fn canonicalize_json_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json_value(v));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_json_value).collect()),
        other => other,
    }
}

/// Serializes `payload` to compact canonical UTF-8 JSON bytes with recursively
/// sorted object keys.
pub fn canonical_json_bytes<T: Serialize>(payload: &T) -> Result<Vec<u8>, CaError> {
    let raw = serde_json::to_value(payload).map_err(|e| CaError::Serialization(e.to_string()))?;
    let canonical = canonicalize_json_value(raw);
    serde_json::to_vec(&canonical).map_err(|e| CaError::Serialization(e.to_string()))
}

/// Builds the exact domain-separated byte sequence signed by Ed25519:
/// `domain_prefix || canonical_json_utf8(payload)`.
pub fn canonical_signing_bytes<T: Serialize>(
    domain_prefix: &[u8],
    payload: &T,
) -> Result<Vec<u8>, CaError> {
    let json = canonical_json_bytes(payload)?;
    let mut out = Vec::with_capacity(domain_prefix.len() + json.len());
    out.extend_from_slice(domain_prefix);
    out.extend_from_slice(&json);
    Ok(out)
}

/// Signs `payload` under `domain_prefix` using `signing_key`.
pub fn sign_canonical<T: Serialize>(
    domain_prefix: &[u8],
    payload: &T,
    signing_key: &SigningKey,
) -> Result<[u8; 64], CaError> {
    let msg = canonical_signing_bytes(domain_prefix, payload)?;
    let sig = signing_key.sign(&msg);
    Ok(sig.to_bytes())
}

/// Strictly verifies an Ed25519 signature over `domain_prefix || canonical_json_utf8(payload)`.
pub fn verify_canonical<T: Serialize>(
    domain_prefix: &[u8],
    payload: &T,
    pubkey_bytes: &[u8; 32],
    signature_bytes: &[u8; 64],
) -> Result<(), CaError> {
    let verifying_key = VerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|e| CaError::InvalidKey(e.to_string()))?;
    let signature = Signature::from_bytes(signature_bytes);
    let msg = canonical_signing_bytes(domain_prefix, payload)?;
    verifying_key
        .verify_strict(&msg, &signature)
        .map_err(|_| CaError::SignatureVerificationFailed)
}

/// Generates a fresh Ed25519 keypair using OS cryptographic randomness.
pub fn generate_keypair() -> (SigningKey, [u8; 32]) {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey = signing_key.verifying_key().to_bytes();
    (signing_key, pubkey)
}

/// Writes an Ed25519 32-byte secret key seed as lowercase hex with `0600`
/// permissions on Unix systems.
pub fn write_secret_key_file(path: &Path, key: &SigningKey) -> Result<(), CaError> {
    let content = format!("{}\n", hex::encode(key.to_bytes()));
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(content.as_bytes())?;
        // Ensure permissions are 0600 even if the file already existed.
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)?;
    }
    Ok(())
}

/// Reads an Ed25519 32-byte secret key seed from a hex or base64 encoded file.
pub fn read_secret_key_file(path: &Path) -> Result<SigningKey, CaError> {
    let raw = fs::read_to_string(path)?;
    let bytes = parse_32_bytes_str(&raw)?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Writes an Ed25519 32-byte public key as lowercase hex.
pub fn write_public_key_file(path: &Path, pubkey: &[u8; 32]) -> Result<(), CaError> {
    let content = format!("{}\n", hex::encode(pubkey));
    fs::write(path, content)?;
    Ok(())
}

/// Reads an Ed25519 32-byte public key from a hex or base64 encoded file.
pub fn read_public_key_file(path: &Path) -> Result<[u8; 32], CaError> {
    let raw = fs::read_to_string(path)?;
    parse_pubkey_str(&raw)
}

/// Parses a 32-byte public key from either 64-char hex or standard/URL-safe base64.
pub fn parse_pubkey_str(input: &str) -> Result<[u8; 32], CaError> {
    parse_32_bytes_str(input)
}

fn parse_32_bytes_str(input: &str) -> Result<[u8; 32], CaError> {
    let s = input.trim();
    if s.len() == 64 {
        if let Ok(decoded) = hex::decode(s) {
            if decoded.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&decoded);
                return Ok(out);
            }
        }
    }
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(decoded) = engine.decode(s) {
            if decoded.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&decoded);
                return Ok(out);
            }
        }
    }
    Err(CaError::InvalidKey(format!(
        "expected 32-byte key in 64-char hex or base64, got {} chars",
        s.len()
    )))
}

/// Serde helpers for encoding fixed-size byte arrays as lowercase hex strings.
pub(crate) mod hex_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub mod bytes32 {
        use super::*;

        pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&hex::encode(bytes))
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
            let s = String::deserialize(deserializer)?;
            decode_fixed::<32, D::Error>(&s)
        }
    }

    pub mod opt_bytes32 {
        use super::*;

        pub fn serialize<S: Serializer>(
            bytes: &Option<[u8; 32]>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match bytes {
                Some(b) => serializer.serialize_some(&hex::encode(b)),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<[u8; 32]>, D::Error> {
            let opt = Option::<String>::deserialize(deserializer)?;
            match opt {
                Some(s) => Ok(Some(decode_fixed::<32, D::Error>(&s)?)),
                None => Ok(None),
            }
        }
    }

    pub mod vec_bytes32 {
        use super::*;

        pub fn serialize<S: Serializer>(
            items: &Vec<[u8; 32]>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let hexes: Vec<String> = items.iter().map(hex::encode).collect();
            serde::Serialize::serialize(&hexes, serializer)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<[u8; 32]>, D::Error> {
            let hexes = Vec::<String>::deserialize(deserializer)?;
            hexes
                .into_iter()
                .map(|s| decode_fixed::<32, D::Error>(&s))
                .collect()
        }
    }

    pub mod bytes64 {
        use super::*;

        pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&hex::encode(bytes))
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
            let s = String::deserialize(deserializer)?;
            decode_fixed::<64, D::Error>(&s)
        }
    }

    fn decode_fixed<const N: usize, E: serde::de::Error>(s: &str) -> Result<[u8; N], E> {
        let decoded = hex::decode(s).map_err(|e| E::custom(format!("invalid hex: {e}")))?;
        if decoded.len() != N {
            return Err(E::custom(format!(
                "expected {N} bytes ({} hex chars), got {} bytes",
                N * 2,
                decoded.len()
            )));
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&decoded);
        Ok(out)
    }
}
