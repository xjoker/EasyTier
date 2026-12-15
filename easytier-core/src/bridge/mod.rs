//! In-process zero-TUN multi-network IPv4 bridge with directional stateful ACL.
//!
//! When a single `easytier-core` process hosts multiple virtual networks (e.g.
//! `-c cn.toml -c overseas.toml`), [`InProcessBridge`] forwards cross-network
//! IPv4 packets directly in memory between `PeerManager` instances without
//! traversing Linux TUN devices or requiring `net.ipv4.ip_forward=1`.

pub mod acl;

#[cfg(test)]
mod tests;

use std::{
    net::Ipv4Addr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use arc_swap::{ArcSwap, ArcSwapOption};
use atomic_shim::AtomicU64;
use cidr::Ipv4Cidr;
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::packet::ZCPacket;

pub use acl::{
    BridgeAcl, BridgeAclRuleConfig, BridgeAction, BridgeConfig, BridgePacketMeta, BridgeProto,
    DEFAULT_BRIDGE_FLOW_TTL_SECS, DEFAULT_BRIDGE_MAX_FLOWS, FlowKey, IP_PROTO_ICMP, IP_PROTO_TCP,
    IP_PROTO_UDP, PortRange, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
};

/// Default bounded per-network injection channel capacity.
pub const DEFAULT_BRIDGE_CHANNEL_CAPACITY: usize = 2048;

/// Registered network instance participating in the in-process bridge.
#[derive(Clone)]
pub struct BridgeEndpoint {
    pub network_name: String,
    pub instance_id: uuid::Uuid,
    pub local_cidr: Option<Ipv4Cidr>,
    pub exposed_proxy_cidrs: Vec<Ipv4Cidr>,
    pub inject_tx: mpsc::Sender<ZCPacket>,
    pub kcp_enabled: bool,
    pub quic_enabled: bool,
}

#[derive(Default, Clone)]
pub struct BridgeTable {
    endpoints: Vec<BridgeEndpoint>,
}

impl BridgeTable {
    pub fn endpoints(&self) -> &[BridgeEndpoint] {
        &self.endpoints
    }

    fn find_by_network(&self, network_name: &str) -> Option<&BridgeEndpoint> {
        self.endpoints
            .iter()
            .find(|ep| ep.network_name == network_name)
    }

    fn find_route(
        &self,
        src_network: &str,
        dst_ip: Ipv4Addr,
    ) -> Option<(&BridgeEndpoint, &BridgeEndpoint)> {
        let src_ep = self.find_by_network(src_network)?;
        if !src_ep
            .exposed_proxy_cidrs
            .iter()
            .any(|cidr| cidr.contains(&dst_ip))
        {
            return None;
        }
        let dst_ep = self.endpoints.iter().find(|ep| {
            ep.network_name != src_network
                && ep.local_cidr.is_some_and(|cidr| cidr.contains(&dst_ip))
        })?;
        Some((src_ep, dst_ep))
    }

    fn find_target(&self, src_network: &str, dst_ip: Ipv4Addr) -> Option<&BridgeEndpoint> {
        self.find_route(src_network, dst_ip).map(|(_, dst)| dst)
    }
}

/// Returns `true` if two IPv4 CIDRs overlap.
pub fn cidrs_overlap(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(&b.first_address()) || b.contains(&a.first_address())
}

fn filter_non_overlapping_proxy_cidrs(
    network_name: &str,
    local_cidr: Option<Ipv4Cidr>,
    exposed_proxy_cidrs: Vec<Ipv4Cidr>,
) -> Vec<Ipv4Cidr> {
    let Some(local) = local_cidr else {
        return exposed_proxy_cidrs;
    };
    exposed_proxy_cidrs
        .into_iter()
        .filter(|proxy_cidr| {
            if cidrs_overlap(local, *proxy_cidr) {
                tracing::warn!(
                    network = network_name,
                    local_cidr = %local,
                    proxy_cidr = %proxy_cidr,
                    "rejecting bridge exposed_proxy_cidr that overlaps local_cidr"
                );
                false
            } else {
                true
            }
        })
        .collect()
}

fn is_invalid_bridge_src_ip(src_ip: Ipv4Addr) -> bool {
    src_ip.is_unspecified()
        || src_ip.is_multicast()
        || src_ip.is_link_local()
        || src_ip.is_broadcast()
        || src_ip.is_loopback()
}

/// Result of attempting to bridge an IPv4 packet in-process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeOutcome {
    Forwarded { dst_network: String },
    DroppedAcl { dst_network: String },
    DroppedFragment { dst_network: String },
    DroppedTtlExpired { dst_network: String },
    DroppedQueueFull { dst_network: String },
}

/// Snapshot of bridge traffic & drop counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BridgeStats {
    pub forwarded_packets: u64,
    pub acl_drops: u64,
    pub ttl_expired_drops: u64,
    pub queue_full_drops: u64,
    pub mss_clamped_packets: u64,
}

#[derive(Default)]
struct BridgeCounters {
    forwarded_packets: AtomicU64,
    acl_drops: AtomicU64,
    ttl_expired_drops: AtomicU64,
    queue_full_drops: AtomicU64,
    mss_clamped_packets: AtomicU64,
}

#[derive(Default)]
struct MergedAclState {
    sources: Vec<(String, Option<BridgeConfig>, Vec<BridgeAclRuleConfig>)>,
    sticky_disabled: bool,
}

/// Lock-free in-process multi-network IPv4 bridge.
pub struct InProcessBridge {
    enabled: AtomicBool,
    mss_clamp: AtomicBool,
    table: ArcSwap<BridgeTable>,
    acl: ArcSwap<BridgeAcl>,
    acl_merge_state: Mutex<MergedAclState>,
    counters: BridgeCounters,
}

impl Default for InProcessBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl InProcessBridge {
    /// Creates an enabled bridge with a default allow-all ACL (until explicit
    /// `[[bridge_acl]]` rules are installed).
    pub fn new() -> Self {
        Self::with_acl(BridgeAcl::allow_all())
    }

    /// Creates an enabled bridge with a specific [`BridgeAcl`].
    pub fn with_acl(acl: BridgeAcl) -> Self {
        Self {
            enabled: AtomicBool::new(true),
            mss_clamp: AtomicBool::new(true),
            table: ArcSwap::from_pointee(BridgeTable::default()),
            acl: ArcSwap::from_pointee(acl),
            acl_merge_state: Mutex::new(MergedAclState::default()),
            counters: BridgeCounters::default(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn is_mss_clamp_enabled(&self) -> bool {
        self.mss_clamp.load(Ordering::Relaxed)
    }

    pub fn set_mss_clamp_enabled(&self, enabled: bool) {
        self.mss_clamp.store(enabled, Ordering::Relaxed);
    }

    /// Replaces the active [`BridgeAcl`].
    pub fn set_acl(&self, acl: BridgeAcl) {
        self.acl.store(Arc::new(acl));
    }

    /// Returns a reference to the current [`BridgeAcl`] snapshot.
    pub fn acl(&self) -> Arc<BridgeAcl> {
        self.acl.load_full()
    }

    /// Merges `[bridge]` settings and `[[bridge_acl]]` rules from a loaded config.
    ///
    /// Multiple `-c` configs in the same process can each contribute `[[bridge_acl]]`
    /// rules; they are accumulated in load order and compiled into a single
    /// fail-closed [`BridgeAcl`]. `[bridge] enabled = false` is sticky (logical AND).
    pub fn apply_config(&self, config: Option<&BridgeConfig>, rules: &[BridgeAclRuleConfig]) {
        self.apply_config_for_source("", config, rules);
    }

    /// Merges `[bridge]` settings and `[[bridge_acl]]` rules keyed by `source_key`.
    ///
    /// Reloading the same `source_key` replaces its config and rules in-place instead
    /// of appending duplicates. Reloading a previously registered `source_key` with no
    /// `[bridge]` config and no `[[bridge_acl]]` rules removes that source's previously
    /// registered config and rules. `[bridge] enabled = false` is sticky (logical AND
    /// across configs).
    pub fn apply_config_for_source(
        &self,
        source_key: &str,
        config: Option<&BridgeConfig>,
        rules: &[BridgeAclRuleConfig],
    ) {
        let mut state = self.acl_merge_state.lock();
        if config.is_none() && rules.is_empty() {
            let prev_len = state.sources.len();
            state.sources.retain(|(k, _, _)| k != source_key);
            if state.sources.len() == prev_len {
                return;
            }
        } else {
            if let Some(cfg) = config
                && !cfg.enabled
            {
                state.sticky_disabled = true;
            }

            let entry_cfg = config.cloned();
            let entry_rules = rules.to_vec();
            if let Some(existing) = state.sources.iter_mut().find(|(k, _, _)| k == source_key) {
                existing.1 = entry_cfg;
                existing.2 = entry_rules;
            } else {
                state
                    .sources
                    .push((source_key.to_owned(), entry_cfg, entry_rules));
            }
        }

        let effective_enabled = !state.sticky_disabled
            && state
                .sources
                .iter()
                .all(|(_, cfg, _)| cfg.as_ref().is_none_or(|c| c.enabled));
        self.enabled.store(effective_enabled, Ordering::Relaxed);

        let mut merged_cfg: Option<BridgeConfig> = None;
        let mut merged_rules = Vec::new();
        for (_, cfg, src_rules) in &state.sources {
            if let Some(c) = cfg {
                match &mut merged_cfg {
                    Some(acc) => {
                        acc.enabled = acc.enabled && c.enabled;
                        if c.default_action.is_some() {
                            acc.default_action = c.default_action;
                        }
                        acc.max_flows = c.max_flows;
                        acc.flow_ttl_secs = c.flow_ttl_secs;
                    }
                    None => {
                        merged_cfg = Some(c.clone());
                    }
                }
            }
            for rule in src_rules {
                if !merged_rules.contains(rule) {
                    merged_rules.push(rule.clone());
                }
            }
        }
        if let Some(acc) = &mut merged_cfg {
            acc.enabled = effective_enabled;
        }

        let compiled = BridgeAcl::from_config(merged_cfg.as_ref(), merged_rules);
        self.acl.store(Arc::new(compiled));
    }

    /// Registers or updates a network instance endpoint in the lock-free bridge table.
    ///
    /// Any `exposed_proxy_cidrs` overlapping `local_cidr` are rejected to prevent
    /// cross-bridge routing loops.
    pub fn register_endpoint(&self, mut endpoint: BridgeEndpoint) {
        endpoint.exposed_proxy_cidrs = filter_non_overlapping_proxy_cidrs(
            &endpoint.network_name,
            endpoint.local_cidr,
            endpoint.exposed_proxy_cidrs,
        );
        self.table.rcu(|current| {
            let mut next = Vec::with_capacity(current.endpoints.len() + 1);
            for existing in &current.endpoints {
                if existing.instance_id != endpoint.instance_id
                    && existing.network_name != endpoint.network_name
                {
                    next.push(existing.clone());
                }
            }
            next.push(endpoint.clone());
            Arc::new(BridgeTable { endpoints: next })
        });
    }

    /// Updates the CIDR metadata of an already-registered instance without replacing its channel.
    ///
    /// Any `exposed_proxy_cidrs` overlapping `local_cidr` are rejected.
    pub fn update_endpoint_routes(
        &self,
        instance_id: uuid::Uuid,
        local_cidr: Option<Ipv4Cidr>,
        exposed_proxy_cidrs: Vec<Ipv4Cidr>,
        kcp_enabled: bool,
        quic_enabled: bool,
    ) {
        self.table.rcu(|current| {
            let mut next = current.endpoints.clone();
            for ep in &mut next {
                if ep.instance_id == instance_id {
                    ep.local_cidr = local_cidr;
                    ep.exposed_proxy_cidrs = filter_non_overlapping_proxy_cidrs(
                        &ep.network_name,
                        local_cidr,
                        exposed_proxy_cidrs.clone(),
                    );
                    ep.kcp_enabled = kcp_enabled;
                    ep.quic_enabled = quic_enabled;
                }
            }
            Arc::new(BridgeTable { endpoints: next })
        });
    }

    /// Unregisters a network instance endpoint by its `instance_id`.
    pub fn unregister_endpoint(&self, instance_id: uuid::Uuid) {
        self.table.rcu(|current| {
            let next: Vec<BridgeEndpoint> = current
                .endpoints
                .iter()
                .filter(|ep| ep.instance_id != instance_id)
                .cloned()
                .collect();
            Arc::new(BridgeTable { endpoints: next })
        });
    }

    /// Number of currently registered network endpoints.
    pub fn endpoint_count(&self) -> usize {
        self.table.load().endpoints.len()
    }

    /// Returns a snapshot of forwarding and drop counters.
    pub fn stats(&self) -> BridgeStats {
        BridgeStats {
            forwarded_packets: self.counters.forwarded_packets.load(Ordering::Relaxed),
            acl_drops: self.counters.acl_drops.load(Ordering::Relaxed),
            ttl_expired_drops: self.counters.ttl_expired_drops.load(Ordering::Relaxed),
            queue_full_drops: self.counters.queue_full_drops.load(Ordering::Relaxed),
            mss_clamped_packets: self.counters.mss_clamped_packets.load(Ordering::Relaxed),
        }
    }

    /// Returns `true` if `dst_ip` is reachable from `src_network` via the in-process bridge
    /// and the target network endpoint has KCP input enabled.
    pub fn check_allow_kcp_to_dst(&self, src_network: &str, dst_ip: Ipv4Addr) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let table = self.table.load();
        table
            .find_target(src_network, dst_ip)
            .is_some_and(|dst_ep| dst_ep.kcp_enabled)
    }

    /// Returns `true` if `dst_ip` is reachable from `src_network` via the in-process bridge
    /// and the target network endpoint has QUIC input enabled.
    pub fn check_allow_quic_to_dst(&self, src_network: &str, dst_ip: Ipv4Addr) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let table = self.table.load();
        table
            .find_target(src_network, dst_ip)
            .is_some_and(|dst_ep| dst_ep.quic_enabled)
    }

    /// Returns the target network name if `dst_ip` belongs to another registered
    /// network endpoint in the bridge table.
    pub fn find_target_network(&self, src_network: &str, dst_ip: Ipv4Addr) -> Option<String> {
        let table = self.table.load();
        table
            .find_target(src_network, dst_ip)
            .or_else(|| {
                table.endpoints.iter().find(|ep| {
                    ep.network_name != src_network
                        && ep.local_cidr.is_some_and(|cidr| cidr.contains(&dst_ip))
                })
            })
            .map(|ep| ep.network_name.clone())
    }

    /// Clamps TCP MSS downward for IPv4 (`version == 4`) and IPv6 (`version == 6`)
    /// SYN / SYN-ACK packets when MSS clamping is enabled, incrementing
    /// `mss_clamped_packets` on modification.
    pub fn clamp_tcp_mss_in_place(&self, packet: &mut ZCPacket) -> bool {
        if !self.is_mss_clamp_enabled() {
            return false;
        }
        let payload = packet.mut_payload();
        let Some(&first) = payload.first() else {
            return false;
        };
        let clamped = match first >> 4 {
            4 => crate::packet::mss::clamp_ipv4_tcp_mss(
                payload,
                crate::packet::mss::DEFAULT_IPV4_MAX_MSS,
            ),
            6 => crate::packet::mss::clamp_ipv6_tcp_mss(
                payload,
                crate::packet::mss::DEFAULT_IPV6_MAX_MSS,
            ),
            _ => false,
        };
        if clamped {
            self.counters
                .mss_clamped_packets
                .fetch_add(1, Ordering::Relaxed);
        }
        clamped
    }

    /// Attempts to forward an IPv4 packet from `src_network` directly to a registered
    /// target network in memory.
    ///
    /// For IPv6 (`version == 6`) TCP SYN / SYN-ACK packets, applies TCP MSS clamping
    /// in-place before returning `Err(packet)` so normal forwarding continues with the
    /// clamped MSS.
    ///
    /// Returns:
    /// - `Err(packet)` if bridging is disabled, the payload is not IPv4, or no registered
    ///   target network matches `dst_ip` (caller should continue normal processing).
    /// - `Ok(BridgeOutcome::Forwarded { dst_network })` when forwarded into target's channel.
    /// - `Ok(BridgeOutcome::DroppedAcl { dst_network })` when denied by uRPF or directional Bridge ACL.
    /// - `Ok(BridgeOutcome::DroppedFragment { dst_network })` when dropped as a non-first or tiny first IPv4 fragment.
    /// - `Ok(BridgeOutcome::DroppedTtlExpired { dst_network })` when IPv4 `ttl <= 1`.
    /// - `Ok(BridgeOutcome::DroppedQueueFull { dst_network })` when target's channel is full/closed.
    pub fn try_forward_ipv4(
        &self,
        src_network: &str,
        mut packet: ZCPacket,
    ) -> Result<BridgeOutcome, ZCPacket> {
        if !self.is_enabled() {
            return Err(packet);
        }

        let payload = packet.payload();
        let table = self.table.load();

        let Some(meta) = parse_ipv4_meta(payload) else {
            if payload.first().is_some_and(|b| (b >> 4) == 6) {
                self.clamp_tcp_mss_in_place(&mut packet);
                return Err(packet);
            }
            // If this is a fragmented IPv4 packet destined for a bridged target,
            // actively drop it at the bridge so it cannot fall through or poison FlowTable.
            if let Some(dst_ip) = parse_ipv4_dst_if_fragment(payload)
                && let Some((_, dst_ep)) = table.find_route(src_network, dst_ip)
            {
                self.counters.acl_drops.fetch_add(1, Ordering::Relaxed);
                return Ok(BridgeOutcome::DroppedFragment {
                    dst_network: dst_ep.network_name.clone(),
                });
            }
            return Err(packet);
        };

        let Some((src_ep, dst_ep)) = table.find_route(src_network, meta.dst_ip) else {
            return Err(packet);
        };
        let dst_network = dst_ep.network_name.clone();

        // Enforce ingress/egress uRPF anti-spoofing before ACL evaluation.
        let src_ip_valid = !is_invalid_bridge_src_ip(meta.src_ip)
            && src_ep
                .local_cidr
                .is_some_and(|cidr| cidr.contains(&meta.src_ip))
            && !dst_ep
                .local_cidr
                .is_some_and(|cidr| cidr.contains(&meta.src_ip));
        if !src_ip_valid {
            self.counters.acl_drops.fetch_add(1, Ordering::Relaxed);
            return Ok(BridgeOutcome::DroppedAcl { dst_network });
        }

        // Enforce directional stateful Bridge ACL before modifying or forwarding.
        if !self.acl.load().check(src_network, &dst_network, &meta) {
            self.counters.acl_drops.fetch_add(1, Ordering::Relaxed);
            return Ok(BridgeOutcome::DroppedAcl { dst_network });
        }

        // Decrement IPv4 TTL (drop if TTL <= 1 to prevent routing loops) and
        // incrementally recompute IPv4 header checksum.
        if !decrement_ipv4_ttl_and_update_checksum(packet.mut_payload()) {
            self.counters
                .ttl_expired_drops
                .fetch_add(1, Ordering::Relaxed);
            return Ok(BridgeOutcome::DroppedTtlExpired { dst_network });
        }

        // Bidirectional TCP MSS clamping on SYN / SYN-ACK to prevent PMTUD blackholes
        // across encapsulated paths (SS2022 / PQC / obfs / OpenWrt).
        if self.is_mss_clamp_enabled()
            && meta.proto == IP_PROTO_TCP
            && (meta.tcp_flags & TCP_FLAG_SYN) != 0
        {
            self.clamp_tcp_mss_in_place(&mut packet);
        }

        // Non-blocking send into target network instance's injection queue.
        match dst_ep.inject_tx.try_send(packet) {
            Ok(()) => {
                self.counters
                    .forwarded_packets
                    .fetch_add(1, Ordering::Relaxed);
                Ok(BridgeOutcome::Forwarded { dst_network })
            }
            Err(_) => {
                self.counters
                    .queue_full_drops
                    .fetch_add(1, Ordering::Relaxed);
                Ok(BridgeOutcome::DroppedQueueFull { dst_network })
            }
        }
    }
}

/// Extracts the IPv4 destination address if `payload` is a valid IPv4 header carrying
/// a non-first fragment or tiny first fragment rejected by [`parse_ipv4_meta`].
fn parse_ipv4_dst_if_fragment(payload: &[u8]) -> Option<Ipv4Addr> {
    if payload.len() < 20 || (payload[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(payload[0] & 0x0f) * 4;
    if ihl < 20 || payload.len() < ihl {
        return None;
    }
    let frag_field = u16::from_be_bytes([payload[6], payload[7]]);
    let mf = (frag_field & 0x2000) != 0;
    let frag_offset = frag_field & 0x1fff;
    if frag_offset != 0 || mf {
        Some(Ipv4Addr::new(
            payload[16],
            payload[17],
            payload[18],
            payload[19],
        ))
    } else {
        None
    }
}

/// Parses IPv4 + L4 (TCP/UDP/ICMP) metadata from a raw IPv4 packet slice.
///
/// Rejects non-first fragments (`frag_offset != 0`) and tiny first fragments
/// (`frag_offset == 0 && MF` with truncated TCP/UDP/ICMP headers) so payload bytes
/// can never poison `FlowTable` ports.
pub fn parse_ipv4_meta(payload: &[u8]) -> Option<BridgePacketMeta> {
    if payload.len() < 20 {
        return None;
    }
    if (payload[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(payload[0] & 0x0f) * 4;
    if ihl < 20 || payload.len() < ihl {
        return None;
    }

    let frag_field = u16::from_be_bytes([payload[6], payload[7]]);
    let mf = (frag_field & 0x2000) != 0;
    let frag_offset = frag_field & 0x1fff;
    if frag_offset != 0 {
        return None;
    }

    let ttl = payload[8];
    let proto = payload[9];
    let src_ip = Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]);
    let dst_ip = Ipv4Addr::new(payload[16], payload[17], payload[18], payload[19]);

    let l4 = &payload[ihl..];
    if mf {
        match proto {
            IP_PROTO_TCP if l4.len() < 20 => return None,
            IP_PROTO_UDP | IP_PROTO_ICMP if l4.len() < 8 => return None,
            _ => {}
        }
    }

    let (src_port, dst_port, tcp_flags) = match proto {
        IP_PROTO_TCP if l4.len() >= 14 => (
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
            l4[13],
        ),
        IP_PROTO_UDP if l4.len() >= 8 => (
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
            0,
        ),
        IP_PROTO_ICMP if l4.len() >= 8 && (l4[0] == 0 || l4[0] == 8) => {
            let echo_id = u16::from_be_bytes([l4[4], l4[5]]);
            (echo_id, echo_id, 0)
        }
        _ => (0, 0, 0),
    };

    Some(BridgePacketMeta {
        src_ip,
        dst_ip,
        ttl,
        proto,
        src_port,
        dst_port,
        tcp_flags,
    })
}

/// Decrements IPv4 TTL by 1 and incrementally updates the IPv4 header checksum (RFC 1624).
///
/// Returns `false` (without modifying the packet) if the header is invalid or `ttl <= 1`.
pub fn decrement_ipv4_ttl_and_update_checksum(payload: &mut [u8]) -> bool {
    if payload.len() < 20 || (payload[0] >> 4) != 4 {
        return false;
    }
    let ihl = usize::from(payload[0] & 0x0f) * 4;
    if ihl < 20 || payload.len() < ihl {
        return false;
    }
    let ttl = payload[8];
    if ttl <= 1 {
        return false;
    }

    payload[8] = ttl - 1;

    // TTL is the high byte of the 16-bit word at offset 8 ([ttl, proto]).
    // Decrementing TTL by 1 subtracts 0x0100 from the header sum, which adds 0x0100
    // to the one's-complement checksum (RFC 1624).
    let old_csum = u16::from_be_bytes([payload[10], payload[11]]);
    let sum = u32::from(old_csum) + 0x0100;
    let mut new_csum = ((sum & 0xffff) + (sum >> 16)) as u16;
    if new_csum == 0xffff {
        new_csum = 0x0000;
    }
    payload[10..12].copy_from_slice(&new_csum.to_be_bytes());
    true
}

/// Computes the standard RFC 1071 IPv4 header checksum over the header bytes.
pub fn compute_ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        if i != 10 {
            sum += u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
        }
        i += 2;
    }
    if i < header.len() {
        sum += u32::from(header[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

static GLOBAL_BRIDGE: OnceLock<ArcSwapOption<InProcessBridge>> = OnceLock::new();

fn global_bridge_slot() -> &'static ArcSwapOption<InProcessBridge> {
    GLOBAL_BRIDGE.get_or_init(ArcSwapOption::empty)
}

/// Initializes (or returns the existing) process-wide shared [`InProcessBridge`].
///
/// Called by `easytier-core` at startup so all `NetworkInstance`s started in the same
/// process share a single zero-TUN bridge.
pub fn init_global_bridge() -> Arc<InProcessBridge> {
    let slot = global_bridge_slot();
    if let Some(existing) = slot.load_full() {
        return existing;
    }
    let bridge = Arc::new(InProcessBridge::new());
    slot.store(Some(bridge.clone()));
    bridge
}

/// Returns the active process-wide [`InProcessBridge`], if initialized.
pub fn global_bridge() -> Option<Arc<InProcessBridge>> {
    global_bridge_slot().load_full()
}

/// Applies TOML `[bridge]` / `[[bridge_acl]]` configuration to the active global bridge, if any.
pub fn apply_global_bridge_config(config: Option<&BridgeConfig>, rules: &[BridgeAclRuleConfig]) {
    if let Some(bridge) = global_bridge() {
        bridge.apply_config(config, rules);
    }
}

/// Applies TOML `[bridge]` / `[[bridge_acl]]` configuration keyed by `source_key` to the active global bridge.
pub fn apply_global_bridge_config_for_source(
    source_key: &str,
    config: Option<&BridgeConfig>,
    rules: &[BridgeAclRuleConfig],
) {
    if let Some(bridge) = global_bridge() {
        bridge.apply_config_for_source(source_key, config, rules);
    }
}
