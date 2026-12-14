use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::{
    CaError, DOMAIN_BUNDLE, SignedRevocationTombstone, TrustStore, hex_serde, sign_canonical,
    verify_canonical,
};

/// Immutable policy bundle containing revocations, ACLs, routes, and DNS seeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundle {
    pub network_id: String,
    pub seq: u64,
    pub epoch: u64,
    pub min_epoch: u64,
    pub not_after: u64,
    pub revocations: Vec<SignedRevocationTombstone>,
    pub acls_toml: Option<String>,
    pub routes_toml: Option<String>,
    pub dns_seeds: Vec<String>,
}

/// Root-CA-signed policy bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyBundle {
    pub bundle: PolicyBundle,
    #[serde(with = "hex_serde::bytes64")]
    pub signature: [u8; 64],
    #[serde(with = "hex_serde::bytes32")]
    pub signer_pubkey: [u8; 32],
}

impl SignedPolicyBundle {
    /// Signs a [`PolicyBundle`] with the Root CA Ed25519 signing key.
    pub fn sign(bundle: PolicyBundle, root_signing_key: &SigningKey) -> Result<Self, CaError> {
        let signature = sign_canonical(DOMAIN_BUNDLE, &bundle, root_signing_key)?;
        let signer_pubkey = root_signing_key.verifying_key().to_bytes();
        Ok(Self {
            bundle,
            signature,
            signer_pubkey,
        })
    }

    /// Fail-closed verification of a signed policy bundle.
    ///
    /// Security invariants enforced:
    /// 1. `signer_pubkey` MUST equal `trust_store.root_pubkey` (delegated
    ///    revocation-ops keys and standby root keys are strictly rejected).
    /// 2. Ed25519 signature MUST strictly verify over `DOMAIN_BUNDLE || canonical_json(bundle)`.
    /// 3. `bundle.network_id` MUST match `expected_network_id`.
    /// 4. `bundle.seq > trust_store.min_bundle_seq` (strict anti-rollback).
    /// 5. `now_unix <= bundle.not_after`.
    /// 6. `bundle.min_epoch >= trust_store.min_epoch` (no epoch rollback).
    /// 7. Every embedded [`SignedRevocationTombstone`] MUST also verify against
    ///    `trust_store` and `expected_network_id`.
    pub fn verify(
        &self,
        trust_store: &TrustStore,
        expected_network_id: &str,
        now_unix: u64,
    ) -> Result<(), CaError> {
        if self.signer_pubkey != trust_store.root_pubkey {
            return Err(CaError::UnauthorizedSigner(
                "policy bundles must be signed by the active root CA key".to_string(),
            ));
        }

        verify_canonical(
            DOMAIN_BUNDLE,
            &self.bundle,
            &trust_store.root_pubkey,
            &self.signature,
        )?;

        if self.bundle.network_id != expected_network_id {
            return Err(CaError::NetworkMismatch {
                expected: expected_network_id.to_string(),
                actual: self.bundle.network_id.clone(),
            });
        }

        if self.bundle.seq <= trust_store.min_bundle_seq {
            return Err(CaError::SequenceRollback {
                seq: self.bundle.seq,
                current_min: trust_store.min_bundle_seq,
            });
        }

        if now_unix > self.bundle.not_after {
            return Err(CaError::Expired {
                now: now_unix,
                not_after: self.bundle.not_after,
            });
        }

        if self.bundle.min_epoch < trust_store.min_epoch {
            return Err(CaError::MinEpochRollback {
                bundle_min_epoch: self.bundle.min_epoch,
                current_min_epoch: trust_store.min_epoch,
            });
        }

        for (index, revocation) in self.bundle.revocations.iter().enumerate() {
            revocation
                .verify(trust_store, expected_network_id)
                .map_err(|e| CaError::InvalidEmbeddedRevocation {
                    index,
                    source: Box::new(e),
                })?;
        }

        Ok(())
    }
}
