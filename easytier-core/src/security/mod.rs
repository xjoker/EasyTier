//! Zero-trust Ed25519 PKI integration, instant revocation gossip,
//! epoch-bound PQC root key rotation, and pull-only offline-signed policy bundles.

pub mod bundle_pull;
pub mod revocation_gossip;
pub mod trust_manager;

use std::sync::{Arc, OnceLock};

use dashmap::DashMap;

pub use bundle_pull::{
    AsyncEvictionHandler, BundleApplyOutcome, BundlePoller, BundlePullError, MAX_BUNDLE_BYTES,
    apply_dns_epoch_txt, inject_tombstone_json, parse_and_apply_bundle_bytes, parse_dns_epoch_txt,
};
pub use revocation_gossip::{
    GossipError, MAX_GOSSIP_PAYLOAD_BYTES, RevocationGossipState, build_gossip_packet,
    parse_gossip_payload,
};
pub use trust_manager::{
    EvictionCallback, EvictionEvent, TrustError, TrustManager, current_unix_secs,
};

/// Process-wide registry mapping `network_id` -> active [`TrustManager`].
///
/// Keeps `easytier-core` security wiring upstream-sync safe without adding
/// invasive constructor parameters to `PeerManagerContext`.
pub struct SecurityRegistry {
    managers: DashMap<String, Arc<TrustManager>>,
}

impl SecurityRegistry {
    pub fn global() -> &'static Self {
        static REGISTRY: OnceLock<SecurityRegistry> = OnceLock::new();
        REGISTRY.get_or_init(|| Self {
            managers: DashMap::new(),
        })
    }

    /// Registers a [`TrustManager`] for its configured `network_id`.
    pub fn register(&self, manager: Arc<TrustManager>) {
        self.managers.insert(manager.network_id(), manager);
    }

    /// Removes the [`TrustManager`] for `network_id`.
    pub fn unregister(&self, network_id: &str) {
        self.managers.remove(network_id);
    }

    /// Looks up the active [`TrustManager`] for `network_id`, if any.
    pub fn get(&self, network_id: &str) -> Option<Arc<TrustManager>> {
        self.managers.get(network_id).map(|entry| entry.clone())
    }
}

#[cfg(test)]
mod tests;
