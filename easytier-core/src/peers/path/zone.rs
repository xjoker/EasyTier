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
/// Environment variable (default `true`) permitting direct auto-P2P to border/ix gateways.
/// Set to `false` on edge nodes to force multi-hop traffic through same-zone relays.
pub const ENV_ALLOW_BORDER_P2P: &str = "ET_ALLOW_BORDER_P2P";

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
            allow_border_gateways: std::env::var(ENV_ALLOW_BORDER_P2P)
                .map(|v| parse_bool_env(&v))
                .unwrap_or(true),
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

    /// Returns `true` if `zone` represents a border gateway zone (`border`, `border-*`, `ix`, `ix-*`).
    pub fn is_border_zone(zone: &str) -> bool {
        let Some(norm) = normalize_zone(zone) else {
            return false;
        };
        norm == "border" || norm.starts_with("border-") || norm == "ix" || norm.starts_with("ix-")
    }

    /// `true` when this node advertises that border gateways must not auto-dial it.
    pub fn refuses_border_dials(&self) -> bool {
        self.is_enabled() && !self.allow_border_gateways
    }

    /// `true` when a remote that refuses border dials would be refusing ours.
    /// Gating by the dialer alone is not enough: a border node passes its own
    /// policy toward any zone and would dial straight into the refusing node.
    pub fn is_refused_by_remote(
        &self,
        remote_zone: Option<&str>,
        remote_no_border_p2p: bool,
    ) -> bool {
        let Some(local) = self.zone.as_deref() else {
            return false;
        };
        remote_no_border_p2p
            && Self::is_border_zone(local)
            && remote_zone.and_then(normalize_zone).as_deref() != Some(local)
    }

    /// Evaluates whether auto-P2P / auto-direct-connect is permitted to a remote peer.
    ///
    /// Rules:
    /// 1. If local `zone` is `None`, gating is disabled -> allow.
    /// 2. If `peer_id` is in `explicit_border_peers` -> allow.
    /// 3. If `remote_zone` is missing/empty -> allow only when `!fail_closed`.
    /// 4. If `remote_zone == local_zone` -> allow (same zone).
    /// 5. If `allow_border_gateways` and either local or remote is a border/`ix-*` zone -> allow.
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
    for raw_token in
        hostname.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '[' | ']'))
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

    /// Tiny latency graph: same-zone links always exist; cross-zone links exist only
    /// where `can_auto_p2p` allows the (src policy -> dst zone) direction.
    fn shortest(
        nodes: &[(&'static str, &'static str, ZonePolicy)],
        wan: &[(&str, &str, u32)],
        from: &str,
        to: &str,
    ) -> Option<(u32, Vec<String>)> {
        let zone_of = |n: &str| nodes.iter().find(|x| x.0 == n).unwrap().1;
        let policy_of = |n: &str| &nodes.iter().find(|x| x.0 == n).unwrap().2;
        let mut dist: std::collections::HashMap<String, (u32, Vec<String>)> = Default::default();
        dist.insert(from.to_owned(), (0, vec![from.to_owned()]));
        let mut done: HashSet<String> = HashSet::new();
        loop {
            let cur = dist
                .iter()
                .filter(|(k, _)| !done.contains(*k))
                .min_by_key(|(_, v)| v.0)
                .map(|(k, v)| (k.clone(), v.clone()));
            let Some((u, (d, path))) = cur else { break };
            done.insert(u.clone());
            for (a, b, c) in wan {
                let v = if *a == u {
                    b
                } else if *b == u {
                    a
                } else {
                    continue;
                };
                let ok = policy_of(&u).can_auto_p2p(None, Some(zone_of(v)))
                    && policy_of(v).can_auto_p2p(None, Some(zone_of(&u)));
                if !ok {
                    continue;
                }
                if dist.get(*v).is_none_or(|(old, _)| d + c < *old) {
                    let mut p = path.clone();
                    p.push((*v).to_owned());
                    dist.insert((*v).to_owned(), (d + c, p));
                }
            }
        }
        dist.remove(to)
    }

    #[test]
    fn ix_zones_are_border_zones() {
        for z in ["ix", "ix-jp", "IX-HK", "border", "border-hk"] {
            assert!(ZonePolicy::is_border_zone(z), "{z}");
        }
        for z in ["cn", "jp", "ixx", "hk-ix", ""] {
            assert!(!ZonePolicy::is_border_zone(z), "{z}");
        }
        let cn = ZonePolicy::new(Some("cn"), Vec::<&str>::new(), true);
        assert!(cn.can_auto_p2p(None, Some("ix-jp")));
        assert!(cn.can_auto_p2p(None, Some("ix-hk")));
    }

    #[test]
    fn allow_border_p2p_false_blocks_direct_ix_but_not_default() {
        let mut edge = ZonePolicy::new(Some("cn"), Vec::<&str>::new(), true);
        edge.allow_border_gateways = false;
        assert!(!edge.can_auto_p2p(None, Some("ix-jp")));
        assert!(!edge.can_auto_p2p(None, Some("border-hk")));
        assert!(edge.can_auto_p2p(None, Some("cn")));
        assert!(!edge.can_auto_p2p(None, Some("jp")));
    }

    #[test]
    fn env_allow_border_p2p_parsing() {
        // SAFETY: only this test touches ET_ALLOW_BORDER_P2P / ET_NODE_ZONE.
        unsafe {
            std::env::set_var(ENV_NODE_ZONE, "cn");
            std::env::remove_var(ENV_ALLOW_BORDER_P2P);
            assert!(ZonePolicy::from_env().allow_border_gateways);
            std::env::set_var(ENV_ALLOW_BORDER_P2P, "false");
            assert!(!ZonePolicy::from_env().allow_border_gateways);
            std::env::remove_var(ENV_ALLOW_BORDER_P2P);
            std::env::remove_var(ENV_NODE_ZONE);
        }
    }

    #[test]
    fn border_dialer_honors_remote_refusal() {
        let ix = ZonePolicy::new(Some("ix-jp"), Vec::<&str>::new(), false);
        assert!(ix.is_refused_by_remote(Some("cn"), true));
        assert!(!ix.is_refused_by_remote(Some("cn"), false));
        assert!(!ix.is_refused_by_remote(Some("ix-jp"), true));
        let cn = ZonePolicy::new(Some("cn"), Vec::<&str>::new(), false);
        assert!(!cn.is_refused_by_remote(Some("jp"), true));

        let mut edge = ZonePolicy::new(Some("cn"), Vec::<&str>::new(), true);
        assert!(!edge.refuses_border_dials());
        edge.allow_border_gateways = false;
        assert!(edge.refuses_border_dials());
    }

    fn ix_topology(me_allows_border: bool) -> Vec<(&'static str, &'static str, ZonePolicy)> {
        let mut me = ZonePolicy::new(Some("cn"), Vec::<&str>::new(), true);
        me.allow_border_gateways = me_allows_border;
        let p = |z| ZonePolicy::new(Some(z), Vec::<&str>::new(), true);
        vec![
            ("me", "cn", me),
            ("tencent", "cn", p("cn")),
            ("ix-jp", "ix-jp", p("ix-jp")),
            ("ix-hk", "ix-hk", p("ix-hk")),
            ("jp-node", "jp", p("jp")),
            ("hk-node", "hk", p("hk")),
        ]
    }

    // me--ix-jp direct is the tempting shortcut (10ms) vs tencent relay (5+20).
    const WAN: &[(&str, &str, u32)] = &[
        ("me", "tencent", 5),
        ("me", "ix-jp", 10),
        ("tencent", "ix-jp", 20),
        ("tencent", "ix-hk", 15),
        ("ix-jp", "jp-node", 3),
        ("ix-hk", "hk-node", 3),
        ("ix-jp", "ix-hk", 40),
    ];

    #[test]
    fn border_p2p_disabled_forces_multihop_via_same_zone_relay() {
        let direct = shortest(&ix_topology(true), WAN, "me", "jp-node").unwrap();
        assert_eq!(direct.1, ["me", "ix-jp", "jp-node"]);

        let (cost, path) = shortest(&ix_topology(false), WAN, "me", "jp-node").unwrap();
        assert_eq!(path, ["me", "tencent", "ix-jp", "jp-node"]);
        assert_eq!(cost, 5 + 20 + 3);
        assert!(!path.windows(2).any(|w| w == ["me", "ix-jp"]));
    }

    #[test]
    fn jp_node_prefers_ix_jp_and_hk_node_prefers_ix_hk() {
        let topo = ix_topology(false);
        let (jp_cost, jp_path) = shortest(&topo, WAN, "me", "jp-node").unwrap();
        let (hk_cost, hk_path) = shortest(&topo, WAN, "me", "hk-node").unwrap();
        assert!(jp_path.contains(&"ix-jp".to_owned()) && !jp_path.contains(&"ix-hk".to_owned()));
        assert!(hk_path.contains(&"ix-hk".to_owned()) && !hk_path.contains(&"ix-jp".to_owned()));
        // Alternative via the other IX is strictly more expensive for each node.
        assert_eq!(jp_cost, 28);
        assert_eq!(hk_cost, 5 + 15 + 3);
        assert!(jp_cost < 5 + 15 + 40 + 3);
        assert!(hk_cost < 5 + 20 + 40 + 3);
    }
}
