use std::fmt;
use std::str::FromStr;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    CaError, DOMAIN_CERT, TrustStore, canonical_signing_bytes, hex_serde, sign_canonical,
    verify_canonical,
};

/// Operational role assigned to an EasyTier node by the offline CA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    Admin,
    Exit,
    Relay,
    Client,
}

impl fmt::Display for NodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            NodeRole::Admin => "admin",
            NodeRole::Exit => "exit",
            NodeRole::Relay => "relay",
            NodeRole::Client => "client",
        };
        f.write_str(s)
    }
}

impl FromStr for NodeRole {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "admin" => Ok(NodeRole::Admin),
            "exit" => Ok(NodeRole::Exit),
            "relay" => Ok(NodeRole::Relay),
            "client" => Ok(NodeRole::Client),
            other => Err(format!(
                "invalid node role '{other}'; expected one of: admin, exit, relay, client"
            )),
        }
    }
}

/// Unsigned node identity and authorization certificate issued by the offline Root CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCertificate {
    pub serial: u64,
    pub node_id: String,
    #[serde(with = "hex_serde::bytes32")]
    pub static_pubkey: [u8; 32],
    pub network_id: String,
    pub virtual_ips: Vec<String>,
    pub groups: Vec<String>,
    pub allowed_proxy_cidrs: Vec<String>,
    pub node_zone: String,
    pub role: NodeRole,
    pub epoch: u64,
    pub not_before: u64,
    pub not_after: u64,
}

impl NodeCertificate {
    /// Returns the deterministic lowercase hex SHA-256 fingerprint of this
    /// certificate's canonical signing payload (`DOMAIN_CERT || canonical_json`).
    pub fn fingerprint(&self) -> Result<String, CaError> {
        let bytes = canonical_signing_bytes(DOMAIN_CERT, self)?;
        let digest = Sha256::digest(&bytes);
        Ok(hex::encode(digest))
    }
}

/// Root-CA-signed node certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNodeCertificate {
    pub cert: NodeCertificate,
    #[serde(with = "hex_serde::bytes64")]
    pub signature: [u8; 64],
    #[serde(with = "hex_serde::bytes32")]
    pub signer_pubkey: [u8; 32],
}

impl SignedNodeCertificate {
    /// Signs a [`NodeCertificate`] with the Root CA Ed25519 signing key.
    pub fn sign(cert: NodeCertificate, root_signing_key: &SigningKey) -> Result<Self, CaError> {
        let signature = sign_canonical(DOMAIN_CERT, &cert, root_signing_key)?;
        let signer_pubkey = root_signing_key.verifying_key().to_bytes();
        Ok(Self {
            cert,
            signature,
            signer_pubkey,
        })
    }

    /// Fail-closed verification of a signed node certificate.
    ///
    /// Security invariants enforced:
    /// 1. `signer_pubkey` MUST equal `trust_store.root_pubkey` (delegated
    ///    revocation-ops keys and standby root keys are strictly rejected).
    /// 2. Ed25519 signature MUST strictly verify over `DOMAIN_CERT || canonical_json(cert)`.
    /// 3. `cert.network_id` MUST match `expected_network_id`.
    /// 4. `cert.static_pubkey` MUST match `remote_static_pubkey`.
    /// 5. `cert.epoch >= trust_store.min_epoch`.
    /// 6. `cert.serial` MUST NOT be in `trust_store.revoked_serials`.
    /// 7. `cert.not_before <= now_unix <= cert.not_after`.
    pub fn verify(
        &self,
        trust_store: &TrustStore,
        expected_network_id: &str,
        remote_static_pubkey: &[u8; 32],
        now_unix: u64,
    ) -> Result<(), CaError> {
        if self.signer_pubkey != trust_store.root_pubkey {
            return Err(CaError::UnauthorizedSigner(
                "node certificates must be signed by the active root CA key".to_string(),
            ));
        }

        verify_canonical(
            DOMAIN_CERT,
            &self.cert,
            &trust_store.root_pubkey,
            &self.signature,
        )?;

        if self.cert.network_id != expected_network_id {
            return Err(CaError::NetworkMismatch {
                expected: expected_network_id.to_string(),
                actual: self.cert.network_id.clone(),
            });
        }

        if self.cert.static_pubkey != *remote_static_pubkey {
            return Err(CaError::StaticPubkeyMismatch);
        }

        if self.cert.epoch < trust_store.min_epoch {
            return Err(CaError::EpochTooLow {
                cert_epoch: self.cert.epoch,
                min_epoch: trust_store.min_epoch,
            });
        }

        if trust_store.is_revoked(self.cert.serial) {
            return Err(CaError::CertificateRevoked {
                serial: self.cert.serial,
            });
        }

        if self.cert.not_before > self.cert.not_after {
            return Err(CaError::InvalidValidityWindow {
                not_before: self.cert.not_before,
                not_after: self.cert.not_after,
            });
        }

        if now_unix < self.cert.not_before {
            return Err(CaError::NotYetValid {
                now: now_unix,
                not_before: self.cert.not_before,
            });
        }

        if now_unix > self.cert.not_after {
            return Err(CaError::Expired {
                now: now_unix,
                not_after: self.cert.not_after,
            });
        }

        Ok(())
    }
}
