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
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use arc_swap::{ArcSwap, ArcSwapOption};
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

    fn find_target(&self, src_network: &str, dst_ip: Ipv4Addr) -> Option<&BridgeEndpoint> {
        let src_ep = self.find_by_network(src_network)?;
        if !src_ep
            .exposed_proxy_cidrs
            .iter()
            .any(|cidr| cidr.contains(&dst_ip))
        {
            return None;
        }
        self.endpoints.iter().find(|ep| {
            ep.network_name != src_network
                && ep.local_cidr.is_some_and(|cidr| cidr.contains(&dst_ip))
        })
    }
}

/// Result of attempting to bridge an IPv4 packet in-process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeOutcome {
    Forwarded { dst_network: String },
    DroppedAcl { dst_network: String },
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
}

#[derive(Default)]
struct BridgeCounters {
    forwarded_packets: AtomicU64,
    acl_drops: AtomicU64,
    ttl_expired_drops: AtomicU64,
    queue_full_drops: AtomicU64,
}

#[derive(Default)]
struct MergedAclState {
    config: Option<BridgeConfig>,
    rules: Vec<BridgeAclRuleConfig>,
}

/// Lock-free in-process multi-network IPv4 bridge.
pub struct InProcessBridge {
    enabled: AtomicBool,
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
    /// fail-closed [`BridgeAcl`].
    pub fn apply_config(&self, config: Option<&BridgeConfig>, rules: &[BridgeAclRuleConfig]) {
        if config.is_none() && rules.is_empty() {
            return;
        }
        let mut state = self.acl_merge_state.lock();
        if let Some(cfg) = config {
            self.enabled.store(cfg.enabled, Ordering::Relaxed);
            state.config = Some(cfg.clone());
        }
        if !rules.is_empty() {
            state.rules.extend(rules.iter().cloned());
        }
        let compiled = BridgeAcl::from_config(state.config.as_ref(), state.rules.clone());
        self.acl.store(Arc::new(compiled));
    }

    /// Registers or updates a network instance endpoint in the lock-free bridge table.
    pub fn register_endpoint(&self, endpoint: BridgeEndpoint) {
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
                    ep.exposed_proxy_cidrs = exposed_proxy_cidrs.clone();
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

    /// Attempts to forward an IPv4 packet from `src_network` directly to a registered
    /// target network in memory.
    ///
    /// Returns:
    /// - `Err(packet)` if bridging is disabled, the payload is not IPv4, or no registered
    ///   target network matches `dst_ip` (caller should continue normal processing).
    /// - `Ok(BridgeOutcome::Forwarded { dst_network })` when forwarded into target's channel.
    /// - `Ok(BridgeOutcome::DroppedAcl { dst_network })` when denied by directional Bridge ACL.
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

        let Some(meta) = parse_ipv4_meta(packet.payload()) else {
            return Err(packet);
        };

        let table = self.table.load();
        let Some(dst_ep) = table.find_target(src_network, meta.dst_ip) else {
            return Err(packet);
        };
        let dst_network = dst_ep.network_name.clone();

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

/// Parses IPv4 + L4 (TCP/UDP/ICMP) metadata from a raw IPv4 packet slice.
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

    let ttl = payload[8];
    let proto = payload[9];
    let src_ip = Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]);
    let dst_ip = Ipv4Addr::new(payload[16], payload[17], payload[18], payload[19]);

    let l4 = &payload[ihl..];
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
