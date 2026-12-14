use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::{CaError, DOMAIN_REVOKE, TrustStore, hex_serde, sign_canonical, verify_canonical};

/// Unsigned revocation tombstone identifying a revoked node certificate serial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationTombstone {
    pub network_id: String,
    pub serial: u64,
    pub cert_fingerprint: String,
    pub epoch: u64,
    pub seq: u64,
    pub issued_at: u64,
    pub reason: String,
}

/// Signed revocation tombstone verifiable against EITHER `root_pubkey` OR any
/// delegated key in `trust_store.revocation_ops_pubkeys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRevocationTombstone {
    pub tombstone: RevocationTombstone,
    #[serde(with = "hex_serde::bytes64")]
    pub signature: [u8; 64],
    #[serde(with = "hex_serde::bytes32")]
    pub signer_pubkey: [u8; 32],
}

impl SignedRevocationTombstone {
    /// Signs a [`RevocationTombstone`] with either the Root CA key or a
    /// delegated revocation-ops key.
    pub fn sign(tombstone: RevocationTombstone, signing_key: &SigningKey) -> Result<Self, CaError> {
        let signature = sign_canonical(DOMAIN_REVOKE, &tombstone, signing_key)?;
        let signer_pubkey = signing_key.verifying_key().to_bytes();
        Ok(Self {
            tombstone,
            signature,
            signer_pubkey,
        })
    }

    /// Fail-closed verification of a signed revocation tombstone.
    ///
    /// Allowed signers: `trust_store.root_pubkey` OR any key in
    /// `trust_store.revocation_ops_pubkeys`.
    pub fn verify(
        &self,
        trust_store: &TrustStore,
        expected_network_id: &str,
    ) -> Result<(), CaError> {
        let is_authorized = self.signer_pubkey == trust_store.root_pubkey
            || trust_store
                .revocation_ops_pubkeys
                .iter()
                .any(|k| *k == self.signer_pubkey);

        if !is_authorized {
            return Err(CaError::UnauthorizedSigner(
                "revocation tombstones must be signed by the active root CA or an authorized revocation-ops key"
                    .to_string(),
            ));
        }

        verify_canonical(
            DOMAIN_REVOKE,
            &self.tombstone,
            &self.signer_pubkey,
            &self.signature,
        )?;

        if self.tombstone.network_id != expected_network_id {
            return Err(CaError::NetworkMismatch {
                expected: expected_network_id.to_string(),
                actual: self.tombstone.network_id.clone(),
            });
        }

        Ok(())
    }
}
