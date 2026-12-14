use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Authentication mode for zero-trust Ed25519 certificate verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMode {
    /// Legacy authentication only (default). Zero-trust CA verification is disabled.
    #[default]
    Legacy,
    /// Accept peers with valid Ed25519 CA certificates OR legacy authentication.
    /// Peers presenting an invalid/revoked/expired certificate are still rejected.
    Hybrid,
    /// Require a valid, non-revoked Ed25519 CA certificate bound to the Noise static key.
    CaStrict,
}

impl AuthMode {
    pub fn is_legacy(self) -> bool {
        matches!(self, Self::Legacy)
    }

    pub fn is_hybrid(self) -> bool {
        matches!(self, Self::Hybrid)
    }

    pub fn is_ca_strict(self) -> bool {
        matches!(self, Self::CaStrict)
    }

    pub fn enforces_ca(self) -> bool {
        matches!(self, Self::Hybrid | Self::CaStrict)
    }
}

fn default_bundle_poll_secs() -> u64 {
    60
}

/// Optional `[security]` configuration block for zero-trust Ed25519 PKI,
/// instant revocation gossip, epoch-bound PQC key rotation, and pull-only
/// offline-signed policy bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Authentication mode: `"legacy"` (default), `"hybrid"`, or `"ca-strict"`.
    #[serde(default)]
    pub auth_mode: AuthMode,
    /// Path to the JSON-encoded `easytier_ca::TrustStore` anchor file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_store_path: Option<PathBuf>,
    /// Path to this node's JSON-encoded `easytier_ca::SignedNodeCertificate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_path: Option<PathBuf>,
    /// Path to the atomic local persistence file for accepted revocations and root rotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_store_path: Option<PathBuf>,
    /// Optional HTTPS URL for pull-only offline-signed policy bundles. OFF when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_url: Option<String>,
    /// Poll interval in seconds for `bundle_url` (defaults to 60).
    #[serde(default = "default_bundle_poll_secs")]
    pub bundle_poll_secs: u64,
    /// Active epoch for epoch-bound PQC root key derivation (`0` = legacy compatibility).
    #[serde(default)]
    pub epoch: u64,
    /// Optional next epoch accepted during dual-epoch grace windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_epoch: Option<u64>,
    /// Optional DNS TXT domain used for out-of-band minimum epoch announcements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_epoch_txt_domain: Option<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            auth_mode: AuthMode::Legacy,
            trust_store_path: None,
            cert_path: None,
            revocation_store_path: None,
            bundle_url: None,
            bundle_poll_secs: default_bundle_poll_secs(),
            epoch: 0,
            next_epoch: None,
            dns_epoch_txt_domain: None,
        }
    }
}
