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
/// Environment variable configuring comma-separated P2P affinity groups (e.g. `home-office,lab`).
pub const ENV_P2P_GROUPS: &str = "ET_P2P_GROUPS";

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
    /// Optional scoped P2P affinity groups (normalized lowercase, deduplicated).
    /// When either local or remote has non-empty `p2p_groups`, auto-P2P requires
    /// at least one common group in addition to `node_zone` eligibility.
    pub p2p_groups: Vec<String>,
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
            p2p_groups: Vec::new(),
        }
    }

    /// Loads `ZonePolicy` from environment variables:
    /// - `ET_NODE_ZONE`
    /// - `ET_P2P_ALLOWED_ZONES` (comma-separated)
    /// - `ET_ZONE_FAIL_CLOSED` (`1`, `true`, `yes`, `on`)
    /// - `ET_ALLOW_BORDER_P2P` (`1`, `true`, `yes`, `on`; default `true`)
    /// - `ET_P2P_GROUPS` (comma-separated)
    pub fn from_env() -> Self {
        Self::from_env_with_p2p_groups::<&str>(&[])
    }

    /// Loads `ZonePolicy` from environment variables, falling back to
    /// `config_p2p_groups` when `ET_P2P_GROUPS` is not set in the environment.
    pub fn from_env_with_p2p_groups<S: AsRef<str>>(config_p2p_groups: &[S]) -> Self {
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
        let p2p_groups = p2p_groups_from_env()
            .unwrap_or_else(|| normalize_p2p_groups(config_p2p_groups));
        Self {
            zone,
            p2p_allowed_zones,
            fail_closed,
            allow_border_gateways: std::env::var(ENV_ALLOW_BORDER_P2P)
                .map(|v| parse_bool_env(&v))
                .unwrap_or(true),
            explicit_border_peers: HashSet::new(),
            p2p_groups,
        }
    }

    /// Adds an explicitly permitted border gateway peer ID.
    pub fn with_border_peer(mut self, peer_id: PeerId) -> Self {
        self.explicit_border_peers.insert(peer_id);
        self
    }

    /// Sets normalized scoped P2P affinity groups on this policy.
    pub fn with_p2p_groups<I, S>(mut self, groups: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.p2p_groups = normalize_p2p_groups(groups);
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

    /// Returns the normalized local P2P affinity groups.
    pub fn local_p2p_groups(&self) -> Vec<String> {
        normalize_p2p_groups(&self.p2p_groups)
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

    /// Evaluates whether scoped P2P affinity groups permit auto-P2P with a remote peer.
    ///
    /// Rules:
    /// - Both local and remote `p2p_groups` empty -> allow (unchanged default behavior).
    /// - Either local or remote `p2p_groups` non-empty -> allow ONLY if they share
    ///   at least one normalized group (fail-closed otherwise).
    pub fn p2p_groups_allow<S: AsRef<str>>(&self, remote_p2p_groups: &[S]) -> bool {
        let local = normalize_p2p_groups(&self.p2p_groups);
        let remote = normalize_p2p_groups(remote_p2p_groups);
        if local.is_empty() && remote.is_empty() {
            return true;
        }
        if local.is_empty() || remote.is_empty() {
            return false;
        }
        let remote_set: HashSet<&str> = remote.iter().map(String::as_str).collect();
        local.iter().any(|g| remote_set.contains(g.as_str()))
    }

    /// Unified auto-P2P gate combining scoped `p2p_groups` affinity and `node_zone` policy.
    ///
    /// Both `p2p_groups_allow(remote_p2p_groups)` AND `can_auto_p2p(peer_id, remote_zone)`
    /// must allow the peer.
    pub fn can_auto_p2p_with_groups<S: AsRef<str>>(
        &self,
        peer_id: Option<PeerId>,
        remote_zone: Option<&str>,
        remote_p2p_groups: &[S],
    ) -> bool {
        self.p2p_groups_allow(remote_p2p_groups) && self.can_auto_p2p(peer_id, remote_zone)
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

/// Maximum number of P2P affinity groups retained per peer.
pub const MAX_P2P_GROUPS: usize = 16;
/// Maximum length (in ASCII chars) of a single P2P affinity group label.
pub const MAX_P2P_GROUP_LEN: usize = 64;

/// Normalizes a single P2P affinity group label by trimming whitespace and lowercasing.
/// Rejects empty, non-ASCII, or labels exceeding `MAX_P2P_GROUP_LEN` ASCII chars.
pub fn normalize_p2p_group(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_P2P_GROUP_LEN || !trimmed.is_ascii() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Normalizes a list of P2P affinity group labels: trims whitespace, lowercases,
/// ignores empty/invalid entries, deduplicates while preserving first-seen order,
/// and caps the result at `MAX_P2P_GROUPS`.
pub fn normalize_p2p_groups<I, S>(groups: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in groups {
        if out.len() >= MAX_P2P_GROUPS {
            break;
        }
        if let Some(norm) = normalize_p2p_group(raw.as_ref())
            && seen.insert(norm.clone())
        {
            out.push(norm);
        }
    }
    out
}

/// Parses a comma-separated `ET_P2P_GROUPS` value into normalized group labels.
pub fn parse_p2p_groups_env_value(val: &str) -> Vec<String> {
    normalize_p2p_groups(val.split(','))
}

/// Reads `ET_P2P_GROUPS` from the environment if set.
/// Returns `Some(groups)` when set (even if empty), or `None` when unset.
pub fn p2p_groups_from_env() -> Option<Vec<String>> {
    std::env::var(ENV_P2P_GROUPS)
        .ok()
        .map(|v| parse_p2p_groups_env_value(&v))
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

    #[test]
    fn p2p_groups_normalization_trims_lowercases_dedups_and_drops_empty() {
        assert_eq!(
            normalize_p2p_groups([" Home-Office ", "LAB", "", "   ", "home-office", "lab"]),
            vec!["home-office".to_owned(), "lab".to_owned()]
        );
        assert_eq!(
            parse_p2p_groups_env_value(" Home-Office, , LAB , home-office "),
            vec!["home-office".to_owned(), "lab".to_owned()]
        );
    }

    #[test]
    fn p2p_groups_gate_semantics_and_zone_orthogonality() {
        let empty: [&str; 0] = [];

        // 1. Both empty -> allowed (100% backward compatible).
        let ungrouped = ZonePolicy::default();
        assert!(ungrouped.p2p_groups_allow(&empty));
        assert!(ungrouped.can_auto_p2p_with_groups(None, None, &empty));

        // 2. One side set, other empty -> blocked (fail-closed, stays on relay).
        let local_only = ZonePolicy::default().with_p2p_groups(["home-office"]);
        assert!(!local_only.p2p_groups_allow(&empty));
        assert!(!local_only.can_auto_p2p_with_groups(None, None, &empty));
        assert!(!ungrouped.p2p_groups_allow(&["home-office"]));
        assert!(!ungrouped.can_auto_p2p_with_groups(None, None, &["home-office"]));

        // 3. Disjoint groups -> blocked.
        assert!(!local_only.p2p_groups_allow(&["lab"]));
        assert!(!local_only.can_auto_p2p_with_groups(None, None, &["lab"]));

        // 4. Overlapping groups -> allowed (case/whitespace normalized, subject to node_zone).
        let multi = ZonePolicy::new(Some("cn"), Vec::<&str>::new(), true)
            .with_p2p_groups(["home-office", "lab"]);
        assert!(multi.p2p_groups_allow(&[" LAB "]));
        assert!(multi.can_auto_p2p_with_groups(None, Some("cn"), &["lab"]));

        // 5. Overlapping p2p_groups across blocked node_zone (cn vs us) -> still blocked by node_zone!
        assert!(!multi.can_auto_p2p_with_groups(None, Some("us"), &["lab"]));
        assert!(!multi.can_auto_p2p_with_groups(None, Some("us"), &["home-office", "lab"]));
    }

    #[test]
    fn env_p2p_groups_overrides_config_fallback() {
        let _guard = P2P_GROUPS_ENV_LOCK.lock().unwrap();
        // SAFETY: serialized via P2P_GROUPS_ENV_LOCK.
        unsafe {
            std::env::remove_var(ENV_P2P_GROUPS);
            let from_cfg = ZonePolicy::from_env_with_p2p_groups(&["Home-Office".to_owned()]);
            assert_eq!(from_cfg.local_p2p_groups(), vec!["home-office".to_owned()]);

            std::env::set_var(ENV_P2P_GROUPS, "home-office, lab , LAB");
            let from_env = ZonePolicy::from_env_with_p2p_groups(&["ignored".to_owned()]);
            assert_eq!(
                from_env.local_p2p_groups(),
                vec!["home-office".to_owned(), "lab".to_owned()]
            );

            std::env::remove_var(ENV_P2P_GROUPS);
        }
    }

    #[test]
    fn p2p_groups_enforces_max_count_and_ascii_len_cap() {
        let too_long = "a".repeat(MAX_P2P_GROUP_LEN + 1);
        let exact_max = "b".repeat(MAX_P2P_GROUP_LEN);
        assert_eq!(normalize_p2p_group(&too_long), None);
        assert_eq!(normalize_p2p_group("非ascii-group"), None);
        assert_eq!(normalize_p2p_group(&exact_max), Some(exact_max.clone()));

        let mut many: Vec<String> = (0..32).map(|i| format!("grp-{i}")).collect();
        many.insert(0, too_long);
        many.insert(1, "中文组".to_owned());
        let normalized = normalize_p2p_groups(&many);
        assert_eq!(normalized.len(), MAX_P2P_GROUPS);
        assert_eq!(normalized[0], "grp-0");
        assert_eq!(normalized[MAX_P2P_GROUPS - 1], "grp-15");
    }
}

#[cfg(test)]
pub(crate) static P2P_GROUPS_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
