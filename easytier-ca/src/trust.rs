use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::{
    CaError, DOMAIN_ROOT_ROTATE, SignedPolicyBundle, SignedRevocationTombstone, hex_serde,
    sign_canonical, verify_canonical,
};

/// Persistent trust anchor and anti-rollback state maintained by each node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustStore {
    #[serde(with = "hex_serde::bytes32")]
    pub root_pubkey: [u8; 32],
    #[serde(with = "hex_serde::opt_bytes32")]
    pub standby_root_pubkey: Option<[u8; 32]>,
    #[serde(with = "hex_serde::vec_bytes32")]
    pub revocation_ops_pubkeys: Vec<[u8; 32]>,
    pub min_epoch: u64,
    pub min_bundle_seq: u64,
    pub revoked_serials: BTreeSet<u64>,
    #[serde(default)]
    pub min_rotation_seq: u64,
}

impl TrustStore {
    /// Creates a new [`TrustStore`] anchored at `root_pubkey`.
    pub fn new(root_pubkey: [u8; 32]) -> Self {
        Self {
            root_pubkey,
            standby_root_pubkey: None,
            revocation_ops_pubkeys: Vec::new(),
            min_epoch: 0,
            min_bundle_seq: 0,
            revoked_serials: BTreeSet::new(),
            min_rotation_seq: 0,
        }
    }

    /// Returns `true` if `serial` has been revoked.
    pub fn is_revoked(&self, serial: u64) -> bool {
        self.revoked_serials.contains(&serial)
    }

    /// Verifies a [`SignedRevocationTombstone`] and inserts its serial into
    /// `revoked_serials`.
    pub fn apply_revocation(
        &mut self,
        signed: &SignedRevocationTombstone,
        expected_network_id: &str,
    ) -> Result<(), CaError> {
        signed.verify(self, expected_network_id)?;
        self.revoked_serials.insert(signed.tombstone.serial);
        Ok(())
    }

    /// Verifies a [`SignedPolicyBundle`] and atomically updates `min_bundle_seq`,
    /// `min_epoch`, and `revoked_serials`.
    pub fn apply_bundle(
        &mut self,
        signed: &SignedPolicyBundle,
        expected_network_id: &str,
        now_unix: u64,
    ) -> Result<(), CaError> {
        signed.verify(self, expected_network_id, now_unix)?;
        self.min_bundle_seq = signed.bundle.seq;
        if signed.bundle.min_epoch > self.min_epoch {
            self.min_epoch = signed.bundle.min_epoch;
        }
        for rev in &signed.bundle.revocations {
            self.revoked_serials.insert(rev.tombstone.serial);
        }
        Ok(())
    }

    /// Verifies a [`SignedRootRotationRecord`] signed by `standby_root_pubkey`
    /// and atomically rotates `root_pubkey`, `revocation_ops_pubkeys`, and
    /// optionally `standby_root_pubkey`.
    pub fn apply_root_rotation(
        &mut self,
        signed: &SignedRootRotationRecord,
        expected_network_id: &str,
    ) -> Result<(), CaError> {
        signed.verify(self, expected_network_id)?;
        self.root_pubkey = signed.record.new_root_pubkey;
        self.revocation_ops_pubkeys = signed.record.new_revocation_ops_pubkeys.clone();
        if let Some(new_standby) = signed.record.new_standby_root_pubkey {
            self.standby_root_pubkey = Some(new_standby);
        }
        self.min_rotation_seq = signed.record.seq;
        Ok(())
    }
}

/// Emergency root rotation record signed by the offline standby recovery root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootRotationRecord {
    pub network_id: String,
    pub seq: u64,
    #[serde(with = "hex_serde::bytes32")]
    pub new_root_pubkey: [u8; 32],
    #[serde(with = "hex_serde::vec_bytes32")]
    pub new_revocation_ops_pubkeys: Vec<[u8; 32]>,
    #[serde(with = "hex_serde::opt_bytes32")]
    pub new_standby_root_pubkey: Option<[u8; 32]>,
    pub issued_at: u64,
    pub reason: String,
}

/// Standby-root-signed emergency root rotation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRootRotationRecord {
    pub record: RootRotationRecord,
    #[serde(with = "hex_serde::bytes64")]
    pub signature: [u8; 64],
    #[serde(with = "hex_serde::bytes32")]
    pub signer_pubkey: [u8; 32],
}

impl SignedRootRotationRecord {
    /// Signs a [`RootRotationRecord`] with the standby recovery root Ed25519 key.
    pub fn sign(
        record: RootRotationRecord,
        standby_signing_key: &SigningKey,
    ) -> Result<Self, CaError> {
        let signature = sign_canonical(DOMAIN_ROOT_ROTATE, &record, standby_signing_key)?;
        let signer_pubkey = standby_signing_key.verifying_key().to_bytes();
        Ok(Self {
            record,
            signature,
            signer_pubkey,
        })
    }

    /// Fail-closed verification of a signed root rotation record.
    ///
    /// Security invariants enforced:
    /// 1. `trust_store.standby_root_pubkey` MUST be configured (`Some`).
    /// 2. `signer_pubkey` MUST equal `standby_root_pubkey` (neither the active
    ///    root key nor any revocation-ops key may sign a root rotation).
    /// 3. Ed25519 signature MUST strictly verify over `DOMAIN_ROOT_ROTATE || canonical_json(record)`.
    /// 4. If `expected_network_id` or `record.network_id` is non-empty, they MUST match.
    /// 5. `record.seq > trust_store.min_rotation_seq` (strict anti-rollback).
    pub fn verify(
        &self,
        trust_store: &TrustStore,
        expected_network_id: &str,
    ) -> Result<(), CaError> {
        let standby = trust_store
            .standby_root_pubkey
            .ok_or(CaError::NoStandbyRootConfigured)?;

        if self.signer_pubkey != standby {
            return Err(CaError::UnauthorizedSigner(
                "root rotation records must be signed by the configured standby root key"
                    .to_string(),
            ));
        }

        verify_canonical(DOMAIN_ROOT_ROTATE, &self.record, &standby, &self.signature)?;

        if (!expected_network_id.is_empty() || !self.record.network_id.is_empty())
            && self.record.network_id != expected_network_id
        {
            return Err(CaError::NetworkMismatch {
                expected: expected_network_id.to_string(),
                actual: self.record.network_id.clone(),
            });
        }

        if self.record.seq <= trust_store.min_rotation_seq {
            return Err(CaError::SequenceRollback {
                seq: self.record.seq,
                current_min: trust_store.min_rotation_seq,
            });
        }

        Ok(())
    }
}
