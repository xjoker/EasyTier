//! Single-mesh `NodeZone` cross-zone hard gate policy.
//!
//! Enforces that auto-P2P and auto-direct-connect only fire within the same
//! zone, across explicitly allowed zones, or toward explicit border gateways.
//! Cross-zone peers (e.g. `cn` <-> `jp`) must traverse explicit border gateway
//! peers or explicit proxy-dialed manual peers.

use std::collections::HashSet;

use crate::config::PeerId;

/// Environment variable configuring the local node's zone (e.g. `cn`, `hk`, `jp`, `border-hk`).
pub const ENV_NODE_ZONE: &str = "ET_NODE_ZONE";
/// Environment variable configuring comma-separated zones allowed for auto-P2P/direct connect.
pub const ENV_P2P_ALLOWED_ZONES: &str = "ET_P2P_ALLOWED_ZONES";
/// Environment variable controlling whether peers with unknown zone are blocked (`true`/`1`).
pub const ENV_ZONE_FAIL_CLOSED: &str = "ET_ZONE_FAIL_CLOSED";

/// Policy controlling cross-zone auto-P2P and auto-direct-connect eligibility.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZonePolicy {
    /// Local node zone tag (normalized lowercase), or `None` if zone gating is disabled.
    pub zone: Option<String>,
    /// Zones explicitly permitted to establish auto-P2P/direct links with this node.
    pub p2p_allowed_zones: Vec<String>,
    /// When `true` and `zone` is `Some(_)`, peers with unknown/missing zone are denied auto-P2P.
    pub fail_closed: bool,
    /// Whether peers tagged with a border-gateway zone (`border-*`) are allowed for auto-P2P.
    pub allow_border_gateways: bool,
    /// Specific peer IDs explicitly designated as border gateways allowed for auto-P2P.
    pub explicit_border_peers: HashSet<PeerId>,
}

impl ZonePolicy {
    /// Creates a new `ZonePolicy` with the given local zone, allowed zones, and fail-closed mode.
    /// By default, explicit border gateways (`border-*` zones) are permitted.
    pub fn new(
        zone: Option<impl Into<String>>,
        p2p_allowed_zones: impl IntoIterator<Item = impl Into<String>>,
        fail_closed: bool,
    ) -> Self {
        let zone = zone.and_then(|z| normalize_zone(&z.into()));
        let p2p_allowed_zones = p2p_allowed_zones
            .into_iter()
            .filter_map(|z| normalize_zone(&z.into()))
            .collect();
        Self {
            zone,
            p2p_allowed_zones,
            fail_closed,
            allow_border_gateways: true,
            explicit_border_peers: HashSet::new(),
        }
    }

    /// Loads `ZonePolicy` from environment variables:
    /// - `ET_NODE_ZONE`
    /// - `ET_P2P_ALLOWED_ZONES` (comma-separated)
    /// - `ET_ZONE_FAIL_CLOSED` (`1`, `true`, `yes`, `on`)
    pub fn from_env() -> Self {
        let zone = std::env::var(ENV_NODE_ZONE)
            .ok()
            .and_then(|v| normalize_zone(&v));
        let p2p_allowed_zones = std::env::var(ENV_P2P_ALLOWED_ZONES)
            .ok()
            .map(|v| {
                v.split(',')
                    .filter_map(normalize_zone)
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default();
        let fail_closed = std::env::var(ENV_ZONE_FAIL_CLOSED)
            .ok()
            .map(|v| parse_bool_env(&v))
            .unwrap_or(false);
        Self {
            zone,
            p2p_allowed_zones,
            fail_closed,
            allow_border_gateways: true,
            explicit_border_peers: HashSet::new(),
        }
    }

    /// Adds an explicitly permitted border gateway peer ID.
    pub fn with_border_peer(mut self, peer_id: PeerId) -> Self {
        self.explicit_border_peers.insert(peer_id);
        self
    }

    /// Returns `true` when zone gating is active (i.e. a local zone is configured).
    pub fn is_enabled(&self) -> bool {
        self.zone.is_some()
    }

    /// Returns the normalized local node zone if configured.
    pub fn local_zone(&self) -> Option<&str> {
        self.zone.as_deref()
    }

    /// Returns `true` if `zone` represents a border gateway zone (e.g. `border-hk`, `border-jp`).
    pub fn is_border_zone(zone: &str) -> bool {
        let Some(norm) = normalize_zone(zone) else {
            return false;
        };
        norm == "border" || norm.starts_with("border-")
    }

    /// Evaluates whether auto-P2P / auto-direct-connect is permitted to a remote peer.
    ///
    /// Rules:
    /// 1. If local `zone` is `None`, gating is disabled -> allow.
    /// 2. If `peer_id` is in `explicit_border_peers` -> allow.
    /// 3. If `remote_zone` is missing/empty -> allow only when `!fail_closed`.
    /// 4. If `remote_zone == local_zone` -> allow (same zone).
    /// 5. If `allow_border_gateways` and either local or remote is a `border-*` zone -> allow.
    /// 6. If `p2p_allowed_zones` contains `"*"` or `remote_zone` -> allow.
    /// 7. Otherwise -> deny (cross-zone hard gate).
    pub fn can_auto_p2p(&self, peer_id: Option<PeerId>, remote_zone: Option<&str>) -> bool {
        let Some(local_zone) = self.zone.as_deref() else {
            return true;
        };

        if let Some(pid) = peer_id
            && self.explicit_border_peers.contains(&pid)
        {
            return true;
        }

        let Some(remote_norm) = remote_zone.and_then(normalize_zone) else {
            return !self.fail_closed;
        };

        if remote_norm == local_zone {
            return true;
        }

        if self.allow_border_gateways
            && (Self::is_border_zone(&remote_norm) || Self::is_border_zone(local_zone))
        {
            return true;
        }

        self.p2p_allowed_zones
            .iter()
            .any(|allowed| allowed == "*" || allowed == &remote_norm)
    }
}

/// Normalizes a zone label by trimming whitespace and lowercasing.
pub fn normalize_zone(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Extracts an optional zone tag embedded in a peer hostname, if present.
///
/// Supported conventions:
/// - `[zone:jp]` or `[zone=jp]`
/// - `zone:jp` or `zone=jp` as a whitespace/comma/semicolon-delimited token
pub fn extract_zone_from_hostname(hostname: &str) -> Option<String> {
    for raw_token in hostname.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '[' | ']'))
    {
        let token = raw_token.trim();
        let rest = token
            .strip_prefix("zone:")
            .or_else(|| token.strip_prefix("zone="))
            .or_else(|| token.strip_prefix("ZONE:"))
            .or_else(|| token.strip_prefix("ZONE="));
        if let Some(val) = rest.and_then(normalize_zone) {
            return Some(val);
        }
    }
    None
}

fn parse_bool_env(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_policy_blocks_cross_zone_and_allows_same_allowed_and_border() {
        let cn_policy = ZonePolicy::new(Some("cn"), Vec::<&str>::new(), true);
        assert!(cn_policy.can_auto_p2p(None, Some("cn")));
        assert!(cn_policy.can_auto_p2p(None, Some("CN")));
        assert!(!cn_policy.can_auto_p2p(None, Some("jp")));
        assert!(!cn_policy.can_auto_p2p(None, Some("hk")));
        // Fail-closed denies unknown zone
        assert!(!cn_policy.can_auto_p2p(None, None));
        // Border gateways are explicitly allowed
        assert!(cn_policy.can_auto_p2p(None, Some("border-hk")));
        assert!(cn_policy.can_auto_p2p(None, Some("border-jp")));

        let cn_with_border_id = cn_policy.with_border_peer(42);
        assert!(cn_with_border_id.can_auto_p2p(Some(42), Some("jp")));
        assert!(!cn_with_border_id.can_auto_p2p(Some(43), Some("jp")));

        // jp <-> hk explicitly allowed
        let jp_policy = ZonePolicy::new(Some("jp"), ["hk"], true);
        assert!(jp_policy.can_auto_p2p(None, Some("jp")));
        assert!(jp_policy.can_auto_p2p(None, Some("hk")));
        assert!(!jp_policy.can_auto_p2p(None, Some("cn")));
        assert!(jp_policy.can_auto_p2p(None, Some("border-hk")));
    }

    #[test]
    fn unconfigured_zone_policy_is_backward_compatible() {
        let default_policy = ZonePolicy::default();
        assert!(!default_policy.is_enabled());
        assert!(default_policy.can_auto_p2p(None, None));
        assert!(default_policy.can_auto_p2p(None, Some("jp")));
    }

    #[test]
    fn fail_open_allows_unknown_remote_zone() {
        let policy = ZonePolicy::new(Some("cn"), Vec::<&str>::new(), false);
        assert!(policy.can_auto_p2p(None, None));
        assert!(!policy.can_auto_p2p(None, Some("jp")));
    }

    #[test]
    fn extracts_zone_from_hostname_tags() {
        assert_eq!(
            extract_zone_from_hostname("edge-tokyo [zone:jp]"),
            Some("jp".to_owned())
        );
        assert_eq!(
            extract_zone_from_hostname("gw-1 zone=border-hk"),
            Some("border-hk".to_owned())
        );
        assert_eq!(extract_zone_from_hostname("plain-host"), None);
    }
}
