//! Directional stateful ACL for the in-process multi-network bridge.

use std::{
    fmt,
    net::Ipv4Addr,
    str::FromStr,
    time::{Duration, Instant},
};

use cidr::Ipv4Cidr;
use ordered_hash_map::OrderedHashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

pub const DEFAULT_BRIDGE_MAX_FLOWS: usize = 16_384;
pub const DEFAULT_BRIDGE_FLOW_TTL_SECS: u64 = 120;

pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Action taken when a bridge ACL rule matches (or as default policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BridgeAction {
    #[default]
    Allow,
    Deny,
}

/// L4 protocol selector for a bridge ACL rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BridgeProto {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
}

impl BridgeProto {
    pub fn matches(self, proto: u8) -> bool {
        match self {
            Self::Any => true,
            Self::Tcp => proto == IP_PROTO_TCP,
            Self::Udp => proto == IP_PROTO_UDP,
            Self::Icmp => proto == IP_PROTO_ICMP,
        }
    }
}

/// Inclusive port range (single port `start == end` or `start-end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub const fn range(start: u16, end: u16) -> Self {
        if start <= end {
            Self { start, end }
        } else {
            Self {
                start: end,
                end: start,
            }
        }
    }

    pub const fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl FromStr for PortRange {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if let Some((a, b)) = trimmed.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range start: {trimmed:?}"))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range end: {trimmed:?}"))?;
            if start > end {
                return Err(format!("port range start > end: {trimmed:?}"));
            }
            Ok(Self { start, end })
        } else {
            let port: u16 = trimmed
                .parse()
                .map_err(|_| format!("invalid port: {trimmed:?}"))?;
            Ok(Self::single(port))
        }
    }
}

impl Serialize for PortRange {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.start == self.end {
            serializer.serialize_u16(self.start)
        } else {
            serializer.serialize_str(&self.to_string())
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PortRangeVisitor;

        impl<'de> de::Visitor<'de> for PortRangeVisitor {
            type Value = PortRange;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a u16 port or a \"start-end\" port range string")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                u16::try_from(v)
                    .map(PortRange::single)
                    .map_err(|_| E::custom(format!("port out of range: {v}")))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u16::try_from(v)
                    .map(PortRange::single)
                    .map_err(|_| E::custom(format!("port out of range: {v}")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                PortRange::from_str(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(PortRangeVisitor)
    }
}

fn default_true() -> bool {
    true
}

fn default_max_flows() -> usize {
    DEFAULT_BRIDGE_MAX_FLOWS
}

fn default_flow_ttl_secs() -> u64 {
    DEFAULT_BRIDGE_FLOW_TTL_SECS
}

/// Optional `[bridge]` configuration table in TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeConfig {
    /// Whether in-process zero-TUN bridging is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional explicit default action when no `[[bridge_acl]]` rule matches.
    /// When omitted, defaults to `Deny` if any `[[bridge_acl]]` rule is defined,
    /// or `Allow` if no `[[bridge_acl]]` rules are defined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_action: Option<BridgeAction>,
    /// Maximum number of tracked stateful flows (bounded LRU eviction).
    #[serde(default = "default_max_flows")]
    pub max_flows: usize,
    /// Idle TTL (seconds) for tracked stateful flows.
    #[serde(default = "default_flow_ttl_secs")]
    pub flow_ttl_secs: u64,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_action: None,
            max_flows: DEFAULT_BRIDGE_MAX_FLOWS,
            flow_ttl_secs: DEFAULT_BRIDGE_FLOW_TTL_SECS,
        }
    }
}

/// Single `[[bridge_acl]]` rule entry in TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeAclRuleConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_cidr: Option<Ipv4Cidr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_cidr: Option<Ipv4Cidr>,
    #[serde(default)]
    pub proto: BridgeProto,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_ports: Vec<PortRange>,
    #[serde(default)]
    pub action: BridgeAction,
    #[serde(default = "default_true")]
    pub stateful: bool,
}

impl BridgeAclRuleConfig {
    fn matches(&self, src_network: &str, dst_network: &str, meta: &BridgePacketMeta) -> bool {
        if let Some(rule_src_net) = self.src_network.as_deref()
            && rule_src_net != "*"
            && rule_src_net != src_network
        {
            return false;
        }
        if let Some(rule_dst_net) = self.dst_network.as_deref()
            && rule_dst_net != "*"
            && rule_dst_net != dst_network
        {
            return false;
        }
        if let Some(src_cidr) = self.src_cidr
            && !src_cidr.contains(&meta.src_ip)
        {
            return false;
        }
        if let Some(dst_cidr) = self.dst_cidr
            && !dst_cidr.contains(&meta.dst_ip)
        {
            return false;
        }
        if !self.proto.matches(meta.proto) {
            return false;
        }
        if !self.dst_ports.is_empty() {
            if meta.proto != IP_PROTO_TCP && meta.proto != IP_PROTO_UDP {
                return false;
            }
            if !self.dst_ports.iter().any(|r| r.contains(meta.dst_port)) {
                return false;
            }
        }
        true
    }
}

/// Parsed IPv4 + L4 metadata used for bridge routing and ACL evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgePacketMeta {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub ttl: u8,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
}

impl BridgePacketMeta {
    pub fn flow_key(&self) -> FlowKey {
        FlowKey {
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            proto: self.proto,
            src_port: self.src_port,
            dst_port: self.dst_port,
        }
    }

    /// True if this is a TCP SYN packet without ACK (initiating a new connection).
    pub fn is_tcp_syn_only(&self) -> bool {
        self.proto == IP_PROTO_TCP
            && (self.tcp_flags & TCP_FLAG_SYN) != 0
            && (self.tcp_flags & TCP_FLAG_ACK) == 0
    }
}

/// 5-tuple identifying a unidirectional flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
}

impl FlowKey {
    pub fn reverse(&self) -> Self {
        Self {
            src_ip: self.dst_ip,
            dst_ip: self.src_ip,
            proto: self.proto,
            src_port: self.dst_port,
            dst_port: self.src_port,
        }
    }
}

#[derive(Debug, Clone)]
struct FlowEntry {
    src_network: String,
    dst_network: String,
    last_seen: Instant,
}

/// Bounded LRU + idle-TTL stateful flow table.
struct FlowTable {
    entries: OrderedHashMap<FlowKey, FlowEntry>,
    max_flows: usize,
    flow_ttl: Duration,
    evictions: u64,
}

impl FlowTable {
    fn new(max_flows: usize, flow_ttl: Duration) -> Self {
        Self {
            entries: OrderedHashMap::new(),
            max_flows: max_flows.max(1),
            flow_ttl,
            evictions: 0,
        }
    }

    fn purge_expired(&mut self, now: Instant) {
        while let Some(oldest) = self.entries.front() {
            if now.saturating_duration_since(oldest.last_seen) > self.flow_ttl {
                self.entries.pop_front();
                self.evictions += 1;
            } else {
                break;
            }
        }
    }

    /// Checks whether `key` exists, matches the expected `(src_net, dst_net)`,
    /// and is not expired. If so, refreshes `last_seen` and moves it to MRU.
    fn touch_matching(
        &mut self,
        key: &FlowKey,
        expected_src_net: &str,
        expected_dst_net: &str,
        now: Instant,
    ) -> bool {
        let Some(entry) = self.entries.get(key) else {
            return false;
        };
        if now.saturating_duration_since(entry.last_seen) > self.flow_ttl {
            self.entries.remove(key);
            self.evictions += 1;
            return false;
        }
        if entry.src_network != expected_src_net || entry.dst_network != expected_dst_net {
            return false;
        }
        if let Some(mut entry) = self.entries.remove(key) {
            entry.last_seen = now;
            self.entries.insert(*key, entry);
        }
        true
    }

    fn insert_or_refresh(
        &mut self,
        key: FlowKey,
        src_network: &str,
        dst_network: &str,
        now: Instant,
    ) {
        self.purge_expired(now);
        if self.entries.remove(&key).is_none() {
            while self.entries.len() >= self.max_flows {
                if self.entries.pop_front().is_some() {
                    self.evictions += 1;
                } else {
                    break;
                }
            }
        }
        self.entries.insert(
            key,
            FlowEntry {
                src_network: src_network.to_owned(),
                dst_network: dst_network.to_owned(),
                last_seen: now,
            },
        );
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Directional stateful bridge ACL engine.
pub struct BridgeAcl {
    rules: Vec<BridgeAclRuleConfig>,
    default_action: BridgeAction,
    flows: Mutex<FlowTable>,
}

impl BridgeAcl {
    /// Creates an allow-all bridge ACL (used when no explicit `[[bridge_acl]]` rules are configured).
    pub fn allow_all() -> Self {
        Self::with_config(
            Vec::new(),
            BridgeAction::Allow,
            DEFAULT_BRIDGE_MAX_FLOWS,
            Duration::from_secs(DEFAULT_BRIDGE_FLOW_TTL_SECS),
        )
    }

    /// Creates a fail-closed (`default_action = Deny`) bridge ACL with the given explicit rules.
    pub fn new(rules: Vec<BridgeAclRuleConfig>) -> Self {
        Self::with_config(
            rules,
            BridgeAction::Deny,
            DEFAULT_BRIDGE_MAX_FLOWS,
            Duration::from_secs(DEFAULT_BRIDGE_FLOW_TTL_SECS),
        )
    }

    /// Creates a bridge ACL from optional `[bridge]` config and `[[bridge_acl]]` rules.
    ///
    /// When `rules` is non-empty and `config.default_action` is not set, defaults to
    /// `BridgeAction::Deny` (fail-closed).
    pub fn from_config(config: Option<&BridgeConfig>, rules: Vec<BridgeAclRuleConfig>) -> Self {
        let default_action = config
            .and_then(|c| c.default_action)
            .unwrap_or_else(|| {
                if rules.is_empty() {
                    BridgeAction::Allow
                } else {
                    BridgeAction::Deny
                }
            });
        let max_flows = config.map(|c| c.max_flows).unwrap_or(DEFAULT_BRIDGE_MAX_FLOWS);
        let flow_ttl = Duration::from_secs(
            config
                .map(|c| c.flow_ttl_secs)
                .unwrap_or(DEFAULT_BRIDGE_FLOW_TTL_SECS),
        );
        Self::with_config(rules, default_action, max_flows, flow_ttl)
    }

    pub fn with_config(
        rules: Vec<BridgeAclRuleConfig>,
        default_action: BridgeAction,
        max_flows: usize,
        flow_ttl: Duration,
    ) -> Self {
        Self {
            rules,
            default_action,
            flows: Mutex::new(FlowTable::new(max_flows, flow_ttl)),
        }
    }

    /// Evaluates whether a packet from `src_network` to `dst_network` is allowed.
    pub fn check(&self, src_network: &str, dst_network: &str, meta: &BridgePacketMeta) -> bool {
        self.check_at(src_network, dst_network, meta, Instant::now())
    }

    /// Deterministic timestamp variant of `check` (also useful for unit tests).
    pub fn check_at(
        &self,
        src_network: &str,
        dst_network: &str,
        meta: &BridgePacketMeta,
        now: Instant,
    ) -> bool {
        let key = meta.flow_key();
        let reverse_key = key.reverse();

        // 1. Check stateful flow table for return traffic or established forward flow.
        {
            let mut flows = self.flows.lock();
            flows.purge_expired(now);

            // Return traffic: must NOT be an unsolicited TCP SYN (without ACK).
            if !meta.is_tcp_syn_only()
                && flows.touch_matching(&reverse_key, dst_network, src_network, now)
            {
                return true;
            }

            // Continuation of an already-admitted forward flow.
            if flows.touch_matching(&key, src_network, dst_network, now) {
                return true;
            }
        }

        // 2. Evaluate explicit directional rules in order (first match wins).
        for rule in &self.rules {
            if rule.matches(src_network, dst_network, meta) {
                return match rule.action {
                    BridgeAction::Deny => false,
                    BridgeAction::Allow => {
                        if rule.stateful {
                            self.flows.lock().insert_or_refresh(
                                key,
                                src_network,
                                dst_network,
                                now,
                            );
                        }
                        true
                    }
                };
            }
        }

        // 3. Fallback to default policy (fail-closed when rules are configured).
        matches!(self.default_action, BridgeAction::Allow)
    }

    pub fn active_flow_count(&self) -> usize {
        self.flows.lock().len()
    }

    pub fn flow_evictions(&self) -> u64 {
        self.flows.lock().evictions
    }

    pub fn rules(&self) -> &[BridgeAclRuleConfig] {
        &self.rules
    }

    pub fn default_action(&self) -> BridgeAction {
        self.default_action
    }
}
