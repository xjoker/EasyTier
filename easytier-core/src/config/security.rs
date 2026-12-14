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

fn default_true() -> bool {
    true
}

/// Environment variable overriding [`SecurityConfig::require_pqc_over_proxy`].
///
/// Defaults to `true` (ML-KEM-768 + X25519 hybrid PQC mandatory over untrusted
/// proxy links). Set to `0` or `false` to explicitly opt out for legacy non-PQC
/// remote peers.
pub const ENV_REQUIRE_PQC_OVER_PROXY: &str = "ET_REQUIRE_PQC_OVER_PROXY";

/// Parses an optional boolean override from `ET_REQUIRE_PQC_OVER_PROXY`.
pub fn require_pqc_over_proxy_env_override() -> Option<bool> {
    parse_env_bool_override(std::env::var(ENV_REQUIRE_PQC_OVER_PROXY).ok().as_deref())
}

fn parse_env_bool_override(raw: Option<&str>) -> Option<bool> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "0" | "false" | "no" | "off" => Some(false),
        "1" | "true" | "yes" | "on" => Some(true),
        _ => None,
    }
}

/// Resolves whether ML-KEM-768 hybrid PQC is required over untrusted proxy links,
/// applying `ET_REQUIRE_PQC_OVER_PROXY` if set and falling back to `configured`.
pub fn effective_require_pqc_over_proxy(configured: bool) -> bool {
    require_pqc_over_proxy_env_override().unwrap_or(configured)
}

/// Returns `true` when the tunnel traverses an untrusted / third-party proxy
/// (e.g. `tcp+proxy`, `?proxy=...`, `ss://`, `ss2022://`, `vless://`, `socks5://`).
///
/// Direct non-proxied P2P links (`tcp://`, `udp://`, `wg://`, `quic://`, `ring`)
/// return `false`.
pub fn is_untrusted_proxy_tunnel(tunnel_type: &str, remote_addr: Option<&str>) -> bool {
    let tt = tunnel_type.trim().to_ascii_lowercase();
    if tt.contains("proxy")
        || matches!(tt.as_str(), "ss" | "ss2022" | "vless" | "socks5" | "socks5h")
    {
        return true;
    }

    if let Some(addr) = remote_addr
        && let Ok(parsed) = url::Url::parse(addr.trim())
    {
        if matches!(
            parsed.scheme(),
            "ss" | "ss2022" | "vless" | "socks5" | "socks5h"
        ) {
            return true;
        }
        for (k, v) in parsed.query_pairs() {
            if k.eq_ignore_ascii_case("proxy") {
                let val = v.trim();
                if !val.is_empty()
                    && val.parse::<std::net::SocketAddr>().is_err()
                    && val.parse::<std::net::IpAddr>().is_err()
                {
                    return true;
                }
            }
        }
    }

    false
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
    /// Require NIST FIPS 203 ML-KEM-768 + X25519 hybrid PQC on all untrusted/proxied
    /// links (default: `true`). Can be overridden via `ET_REQUIRE_PQC_OVER_PROXY=0|false`.
    #[serde(default = "default_true")]
    pub require_pqc_over_proxy: bool,
    /// Require inner EasyTier encryption on all untrusted/proxied links even when
    /// global `enable_encryption` is `false` (default: `true`).
    #[serde(default = "default_true")]
    pub require_encryption_over_proxy: bool,
}

impl SecurityConfig {
    /// Returns whether PQC is required on untrusted/proxied links after applying
    /// the `ET_REQUIRE_PQC_OVER_PROXY` environment variable override.
    pub fn effective_require_pqc_over_proxy(&self) -> bool {
        effective_require_pqc_over_proxy(self.require_pqc_over_proxy)
    }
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
            require_pqc_over_proxy: true,
            require_encryption_over_proxy: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_config_defaults_require_pqc_and_encryption_over_proxy() {
        let cfg = SecurityConfig::default();
        assert!(cfg.require_pqc_over_proxy);
        assert!(cfg.require_encryption_over_proxy);

        // Deserializing an empty `[security]` table preserves secure-by-default true values.
        let from_toml: SecurityConfig = toml::from_str("").unwrap();
        assert!(from_toml.require_pqc_over_proxy);
        assert!(from_toml.require_encryption_over_proxy);

        // Explicit opt-out in TOML is respected.
        let opted_out: SecurityConfig = toml::from_str(
            "require_pqc_over_proxy = false\nrequire_encryption_over_proxy = false\n",
        )
        .unwrap();
        assert!(!opted_out.require_pqc_over_proxy);
        assert!(!opted_out.require_encryption_over_proxy);
    }

    #[test]
    fn env_override_parses_opt_out_and_opt_in() {
        assert_eq!(parse_env_bool_override(None), None);
        assert_eq!(parse_env_bool_override(Some("")), None);
        assert_eq!(parse_env_bool_override(Some("0")), Some(false));
        assert_eq!(parse_env_bool_override(Some("false")), Some(false));
        assert_eq!(parse_env_bool_override(Some("FALSE")), Some(false));
        assert_eq!(parse_env_bool_override(Some("1")), Some(true));
        assert_eq!(parse_env_bool_override(Some("true")), Some(true));

        // SAFETY: only this test mutates ET_REQUIRE_PQC_OVER_PROXY.
        unsafe {
            std::env::remove_var(ENV_REQUIRE_PQC_OVER_PROXY);
            assert!(effective_require_pqc_over_proxy(true));
            std::env::set_var(ENV_REQUIRE_PQC_OVER_PROXY, "0");
            assert!(!effective_require_pqc_over_proxy(true));
            std::env::set_var(ENV_REQUIRE_PQC_OVER_PROXY, "false");
            assert!(!effective_require_pqc_over_proxy(true));
            std::env::set_var(ENV_REQUIRE_PQC_OVER_PROXY, "true");
            assert!(effective_require_pqc_over_proxy(false));
            std::env::remove_var(ENV_REQUIRE_PQC_OVER_PROXY);
        }
    }

    #[test]
    fn is_untrusted_proxy_tunnel_matches_proxied_and_excludes_direct() {
        // Proxied tunnel types and remote addresses -> true
        assert!(is_untrusted_proxy_tunnel("tcp+proxy", None));
        assert!(is_untrusted_proxy_tunnel(
            "tcp+proxy",
            Some("tcp://203.0.113.10:11010")
        ));
        assert!(is_untrusted_proxy_tunnel(
            "tcp",
            Some("tcp://203.0.113.10:11010?proxy=zone:hk")
        ));
        assert!(is_untrusted_proxy_tunnel(
            "tcp",
            Some("tcp://203.0.113.10:11010?foo=bar&proxy=zone:hk")
        ));
        assert!(is_untrusted_proxy_tunnel(
            "ss2022",
            Some("ss2022://redacted@203.0.113.10:8388")
        ));
        assert!(is_untrusted_proxy_tunnel(
            "tcp",
            Some("ss2022://redacted@203.0.113.10:8388")
        ));
        assert!(is_untrusted_proxy_tunnel(
            "tcp",
            Some("ss://redacted@203.0.113.10:8388")
        ));
        assert!(is_untrusted_proxy_tunnel(
            "tcp",
            Some("vless://redacted@203.0.113.10:443")
        ));
        assert!(is_untrusted_proxy_tunnel(
            "tcp",
            Some("socks5://203.0.113.10:1080")
        ));

        assert!(is_untrusted_proxy_tunnel(
            "tcp+proxy",
            Some("tcp://198.51.100.2:14010")
        ));
        assert!(is_untrusted_proxy_tunnel(
            "tcp",
            Some("tcp://198.51.100.2:14010?proxy=zone:hk")
        ));
        assert!(is_untrusted_proxy_tunnel(
            "ss",
            Some("ss://example.com:8388")
        ));
        assert!(is_untrusted_proxy_tunnel(
            "tcp",
            Some("socks5h://203.0.113.10:1080")
        ));

        // Direct non-proxied P2P links & wss/ws XFF -> false
        assert!(!is_untrusted_proxy_tunnel(
            "wss",
            Some("wss://example.com:443")
        ));
        assert!(!is_untrusted_proxy_tunnel(
            "ws",
            Some("ws://example.com:80?proxy=198.51.100.1:12345")
        ));
        assert!(!is_untrusted_proxy_tunnel(
            "ws",
            Some("ws://example.com:80?proxy=198.51.100.1")
        ));
        assert!(!is_untrusted_proxy_tunnel(
            "tcp",
            Some("tcp://203.0.113.10:11010")
        ));
        assert!(!is_untrusted_proxy_tunnel(
            "udp",
            Some("udp://203.0.113.10:11010")
        ));
        assert!(!is_untrusted_proxy_tunnel("tcp", None));
        assert!(!is_untrusted_proxy_tunnel("udp", None));
        assert!(!is_untrusted_proxy_tunnel("wg", None));
        assert!(!is_untrusted_proxy_tunnel("ring", None));
    }
}
