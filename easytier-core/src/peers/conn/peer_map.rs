use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use anyhow::Context;
use dashmap::{DashMap, DashSet};
use parking_lot::Mutex;
use tokio::sync::RwLock;

use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    packet::ZCPacket,
    peers::{
        context::{ArcPeerContext, NetworkIdentity, PeerEvent},
        error::Error,
        util::shrink_dashmap,
    },
    proto::{
        core_peer::peer::{PeerConnInfo, Route as CoreRoute},
        peer_rpc::{
            DirectConnectedPeerInfo, PeerIdentityType, PeerInfoForGlobalMap, RoutePeerInfo,
        },
    },
    tunnel::TunnelError,
};

use super::{
    peer::Peer,
    peer_conn::{PeerConn, PeerConnId},
};
use crate::peers::{
    PacketRecvChan,
    route::{ArcRoute, NextHopPolicy},
};

struct PendingAdmissionGuard {
    peer: Arc<Peer>,
}

impl PendingAdmissionGuard {
    fn new(peer: Arc<Peer>) -> Self {
        peer.begin_admission();
        Self { peer }
    }
}

impl Drop for PendingAdmissionGuard {
    fn drop(&mut self) {
        self.peer.end_admission();
    }
}

const PEER_LIFECYCLE_LOCK_SHARDS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerConnBudget {
    /// Aggregate direct (non-hole-punched) connection cap for a peer.
    Direct { target: usize },
    /// Multi-TCP direct connection cap (checks both direct TCP and aggregate direct counts).
    DirectTcp { target: usize, min_total: usize },
    /// Direct UDP connection cap (allows adding a UDP direct tunnel alongside an existing TCP one).
    DirectUdp { target: usize, min_total: usize },
    /// Outbound (`is_client`) direct connections matching a specific tunnel protocol/type.
    /// Used by manual connectors so a single-conn URL (e.g. `tcp://`) is never killed
    /// because a different protocol URL (e.g. `udp://`) or an incoming server conn exists.
    DirectClientProtocol { tunnel_type: String, target: usize },
    /// Outbound (`is_client`) direct connections matching the newly admitted `conn_id`'s
    /// tunnel protocol/type (resolved from `PeerConn` on post-admit check).
    DirectClientSameProtocol { target: usize },
}

struct PeerConnSlotState {
    locks: [Mutex<()>; PEER_LIFECYCLE_LOCK_SHARDS],
    inflight: DashMap<PeerId, usize>,
}

impl PeerConnSlotState {
    fn new() -> Self {
        Self {
            locks: std::array::from_fn(|_| Mutex::new(())),
            inflight: DashMap::with_shard_amount(small_map_shard_amount()),
        }
    }

    fn lock_peer(&self, peer_id: PeerId) -> parking_lot::MutexGuard<'_, ()> {
        self.locks[(peer_id as usize) % PEER_LIFECYCLE_LOCK_SHARDS].lock()
    }
}

pub struct PeerConnSlotGuard {
    state: Arc<PeerConnSlotState>,
    peer_id: PeerId,
    active: bool,
}

impl PeerConnSlotGuard {
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let _guard = self.state.lock_peer(self.peer_id);
        if let Some(mut entry) = self.state.inflight.get_mut(&self.peer_id) {
            *entry = entry.saturating_sub(1);
            if *entry == 0 {
                drop(entry);
                self.state.inflight.remove_if(&self.peer_id, |_, v| *v == 0);
            }
        }
    }
}

impl Drop for PeerConnSlotGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

pub struct PeerMap {
    context: ArcPeerContext,
    my_peer_id: PeerId,
    peer_map: DashMap<PeerId, Arc<Peer>>,
    packet_send: PacketRecvChan,
    routes: RwLock<Vec<ArcRoute>>,
    alive_client_urls: Arc<Mutex<HashMap<url::Url, HashSet<PeerConnId>>>>,
    peer_lifecycle_locks: [Mutex<()>; PEER_LIFECYCLE_LOCK_SHARDS],
    conn_slot_state: Arc<PeerConnSlotState>,
}

impl PeerMap {
    #[cfg(feature = "proxy-packet")]
    pub(crate) fn local_packet_sender(&self) -> PacketRecvChan {
        self.packet_send.clone()
    }

    pub(crate) fn new(
        packet_send: PacketRecvChan,
        context: ArcPeerContext,
        my_peer_id: PeerId,
    ) -> Self {
        PeerMap {
            context,
            my_peer_id,
            peer_map: DashMap::with_shard_amount(small_map_shard_amount()),
            packet_send,
            routes: RwLock::new(Vec::new()),
            alive_client_urls: Arc::new(Mutex::new(HashMap::new())),
            peer_lifecycle_locks: std::array::from_fn(|_| Mutex::new(())),
            conn_slot_state: Arc::new(PeerConnSlotState::new()),
        }
    }

    fn lock_peer_lifecycle(&self, peer_id: PeerId) -> parking_lot::MutexGuard<'_, ()> {
        self.peer_lifecycle_locks[(peer_id as usize) % PEER_LIFECYCLE_LOCK_SHARDS].lock()
    }

    /// Reserves an in-flight connection admission slot for `peer_id` if `live + inflight`
    /// is still below `budget`. Dropping the returned guard releases the in-flight reservation.
    pub fn try_reserve_conn_slot(
        &self,
        peer_id: PeerId,
        budget: &PeerConnBudget,
    ) -> Option<PeerConnSlotGuard> {
        let _guard = self.conn_slot_state.lock_peer(peer_id);
        let inflight = self
            .conn_slot_state
            .inflight
            .get(&peer_id)
            .map_or(0, |v| *v);
        let peer = self.get_peer_by_id(peer_id);
        let has_room = match budget {
            PeerConnBudget::Direct { target } => {
                let live = peer.as_ref().map_or(0, |p| p.direct_conn_count());
                live.saturating_add(inflight) < *target
            }
            PeerConnBudget::DirectTcp { target, min_total } => {
                let live_tcp = peer.as_ref().map_or(0, |p| p.direct_tcp_conn_count());
                let live_total = peer.as_ref().map_or(0, |p| p.direct_conn_count());
                live_tcp.saturating_add(inflight) < *target
                    || live_total.saturating_add(inflight) < *min_total
            }
            PeerConnBudget::DirectUdp { target, min_total } => {
                let live_udp = peer.as_ref().map_or(0, |p| p.direct_udp_conn_count());
                let live_total = peer.as_ref().map_or(0, |p| p.direct_conn_count());
                live_udp.saturating_add(inflight) < *target
                    || live_total.saturating_add(inflight) < *min_total
            }
            PeerConnBudget::DirectClientProtocol {
                tunnel_type,
                target,
            } => {
                let live = peer
                    .as_ref()
                    .map_or(0, |p| p.direct_client_conn_count_for_tunnel_type(tunnel_type));
                live.saturating_add(inflight) < *target
            }
            PeerConnBudget::DirectClientSameProtocol { target } => {
                let live = peer.as_ref().map_or(0, |p| p.direct_conn_count());
                live.saturating_add(inflight) < *target
            }
        };
        if !has_room {
            return None;
        }
        *self.conn_slot_state.inflight.entry(peer_id).or_insert(0) += 1;
        Some(PeerConnSlotGuard {
            state: self.conn_slot_state.clone(),
            peer_id,
            active: true,
        })
    }

    /// Atomically checks whether `peer_id` exceeds `budget` and, if so, synchronously
    /// removes `conn_id` from the peer so concurrent connectors cannot mutually self-kill.
    /// Returns `true` if `conn_id` was removed as excess.
    pub fn try_drop_excess_conn(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
        budget: &PeerConnBudget,
    ) -> bool {
        let _guard = self.conn_slot_state.lock_peer(peer_id);
        let Some(peer) = self.get_peer_by_id(peer_id) else {
            return false;
        };
        let exceeded = match budget {
            PeerConnBudget::Direct { target } => peer.direct_conn_count() > *target,
            PeerConnBudget::DirectTcp { target, min_total } => {
                peer.direct_tcp_conn_count() > *target && peer.direct_conn_count() > *min_total
            }
            PeerConnBudget::DirectUdp { target, min_total } => {
                peer.direct_udp_conn_count() > *target && peer.direct_conn_count() > *min_total
            }
            PeerConnBudget::DirectClientProtocol {
                tunnel_type,
                target,
            } => peer.direct_client_conn_count_for_tunnel_type(tunnel_type) > *target,
            PeerConnBudget::DirectClientSameProtocol { target } => peer
                .direct_client_conn_count_matching_conn(conn_id)
                .is_some_and(|count| count > *target),
        };
        if !exceeded {
            return false;
        }
        peer.remove_conn_immediately(conn_id)
    }

    pub fn inflight_conn_reservations(&self, peer_id: PeerId) -> usize {
        self.conn_slot_state
            .inflight
            .get(&peer_id)
            .map_or(0, |v| *v)
    }

    /// Returns `true` if `peer_id` already has live connections meeting or exceeding `budget`.
    /// Used by manual connectors to keep redundant sibling URLs (e.g. IPv4 + IPv6 for the same
    /// peer and protocol) in hot standby instead of redialing at 1 Hz.
    pub fn is_budget_satisfied(&self, peer_id: PeerId, budget: &PeerConnBudget) -> bool {
        let Some(peer) = self.get_peer_by_id(peer_id) else {
            return false;
        };
        match budget {
            PeerConnBudget::Direct { target } => peer.direct_conn_count() >= *target,
            PeerConnBudget::DirectTcp { target, min_total } => {
                peer.direct_tcp_conn_count() >= *target && peer.direct_conn_count() >= *min_total
            }
            PeerConnBudget::DirectUdp { target, min_total } => {
                peer.direct_udp_conn_count() >= *target && peer.direct_conn_count() >= *min_total
            }
            PeerConnBudget::DirectClientProtocol {
                tunnel_type,
                target,
            } => peer.direct_client_conn_count_for_tunnel_type(tunnel_type) >= *target,
            PeerConnBudget::DirectClientSameProtocol { target } => {
                peer.direct_conn_count() >= *target
            }
        }
    }

    pub async fn add_new_peer_conn(&self, peer_conn: PeerConn) -> Result<(), Error> {
        let _ = self
            .add_new_peer_conn_with_budget(peer_conn, None, None)
            .await?;
        Ok(())
    }

    /// Admits `peer_conn` into the map, optionally enforcing `budget` BEFORE inserting the
    /// connection into `Peer::conns` so `live_conns <= target` holds at every instant.
    ///
    /// When `reserved_peer_id == Some(peer_conn.get_peer_id())`, the caller already holds a
    /// `PeerConnSlotGuard` for this peer, so no additional slot is reserved here.
    /// Otherwise, if `budget` is `Some`, a slot is atomically reserved under the per-peer
    /// slot lock before `Peer::add_peer_conn` is called; if the peer is already at or above
    /// budget (counting live + in-flight), returns `Ok(false)` without publishing the
    /// connection in `Peer::conns`.
    pub async fn add_new_peer_conn_with_budget(
        &self,
        mut peer_conn: PeerConn,
        budget: Option<&PeerConnBudget>,
        reserved_peer_id: Option<PeerId>,
    ) -> Result<bool, Error> {
        let peer_id = peer_conn.get_peer_id();
        let _admit_slot_guard = if let Some(budget) = budget
            && reserved_peer_id != Some(peer_id)
        {
            let resolved_budget = match budget {
                PeerConnBudget::DirectClientSameProtocol { target } => {
                    match peer_conn
                        .get_conn_info()
                        .tunnel
                        .as_ref()
                        .map(|t| t.tunnel_type.clone())
                    {
                        Some(tunnel_type) => PeerConnBudget::DirectClientProtocol {
                            tunnel_type,
                            target: *target,
                        },
                        None => PeerConnBudget::Direct { target: *target },
                    }
                }
                other => other.clone(),
            };
            let Some(guard) = self.try_reserve_conn_slot(peer_id, &resolved_budget) else {
                return Ok(false);
            };
            Some(guard)
        } else {
            None
        };

        if let Some(slots) = self.context.send_queue_slots() {
            peer_conn.set_network_queue_slots(slots);
        }
        if let Some(counter) = self.context.send_queue_full_counter() {
            peer_conn.set_send_queue_full_counter(counter);
        }
        let _ = self.maintain_alive_client_urls(&peer_conn);
        let (peer, admission_guard) = {
            let _lifecycle_guard = self.lock_peer_lifecycle(peer_id);
            match self.peer_map.entry(peer_id) {
                dashmap::mapref::entry::Entry::Occupied(entry) => {
                    let peer = entry.get().clone();
                    let guard = PendingAdmissionGuard::new(peer.clone());
                    (peer, guard)
                }
                dashmap::mapref::entry::Entry::Vacant(entry) => {
                    let peer = Arc::new(Peer::new(
                        peer_id,
                        self.packet_send.clone(),
                        self.context.clone(),
                    ));
                    let guard = PendingAdmissionGuard::new(peer.clone());
                    entry.insert(peer.clone());
                    (peer, guard)
                }
            }
        };
        if !peer.register_conn_abort_handle(&peer_conn) {
            drop(admission_guard);
            return Err(Error::Other(anyhow::anyhow!(
                "peer {} was evicted before connection registration",
                peer_id
            )));
        }
        if let Err(err) = peer.add_peer_conn(peer_conn).await {
            {
                let _lifecycle_guard = self.lock_peer_lifecycle(peer_id);
                drop(admission_guard);
                if peer.pending_admissions() == 0 && !peer.has_live_conns() {
                    let removed = self.peer_map.remove_if(&peer_id, |_, existing| {
                        Arc::ptr_eq(existing, &peer)
                            && existing.pending_admissions() == 0
                            && !existing.has_live_conns()
                    });
                    if let Some((_, removed_peer)) = removed {
                        removed_peer.evict_and_abort_conns();
                        shrink_dashmap(&self.peer_map, None);
                        if removed_peer.is_announced() {
                            self.context.issue_event(PeerEvent::PeerRemoved(peer_id));
                        }
                    }
                }
            }
            return Err(err);
        }
        {
            let _lifecycle_guard = self.lock_peer_lifecycle(peer_id);
            if peer.is_evicted() {
                drop(admission_guard);
                return Err(Error::Other(anyhow::anyhow!(
                    "peer {} was evicted during connection admission",
                    peer_id
                )));
            }
            if peer.mark_announced_once() {
                self.context.issue_event(PeerEvent::PeerAdded(peer_id));
            }
            drop(admission_guard);
        }
        Ok(true)
    }

    fn maintain_alive_client_urls(&self, peer_conn: &PeerConn) -> Option<()> {
        let conn_info = peer_conn.get_conn_info();
        if !conn_info.is_client {
            return None;
        }

        let close_notifier = peer_conn.get_close_notifier();
        let alive_conns_weak = Arc::downgrade(&self.alive_client_urls);
        let conn_id = close_notifier.get_conn_id();
        let alive_client_url: url::Url = conn_info.tunnel?.remote_addr?.into();
        self.alive_client_urls
            .lock()
            .entry(alive_client_url.clone())
            .or_default()
            .insert(conn_id);

        tokio::spawn(async move {
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            let Some(alive_conns) = alive_conns_weak.upgrade() else {
                return;
            };
            let mut guard = alive_conns.lock();
            if let Some(conn_ids) = guard.get_mut(&alive_client_url) {
                conn_ids.retain(|id| id != &conn_id);
                if conn_ids.is_empty() {
                    guard.remove(&alive_client_url);
                }
            }
            let alive_conn_count = guard.len();
            drop(guard);
            tracing::debug!(
                ?conn_id,
                "peer conn is closed, current alive conns: {}",
                alive_conn_count
            );
        });

        Some(())
    }

    pub fn is_client_url_alive(&self, url: &url::Url) -> bool {
        self.alive_client_urls.lock().contains_key(url)
    }

    pub fn client_url_conn_count(&self, url: &url::Url) -> usize {
        self.alive_client_urls
            .lock()
            .get(url)
            .map_or(0, HashSet::len)
    }

    pub fn peer_id_for_client_url(&self, url: &url::Url) -> Option<PeerId> {
        let conn_id = self
            .alive_client_urls
            .lock()
            .get(url)
            .and_then(|ids| ids.iter().next().copied())?;
        self.peer_map
            .iter()
            .find(|entry| entry.value().get_directly_connections().contains(&conn_id))
            .map(|entry| *entry.key())
    }

    pub fn get_peer_by_id(&self, peer_id: PeerId) -> Option<Arc<Peer>> {
        self.peer_map.get(&peer_id).map(|v| v.clone())
    }

    pub fn get_directly_connections_by_peer_id(&self, peer_id: PeerId) -> DashSet<uuid::Uuid> {
        if let Some(peer) = self.get_peer_by_id(peer_id) {
            return peer.get_directly_connections();
        }

        DashSet::new()
    }

    pub fn has_peer(&self, peer_id: PeerId) -> bool {
        peer_id == self.my_peer_id || self.peer_map.contains_key(&peer_id)
    }

    pub(crate) fn has_direct_attached_peer(&self, peer_id: PeerId) -> bool {
        self.get_peer_by_id(peer_id)
            .is_some_and(|peer| peer.has_direct_attached_conn())
    }

    pub(crate) fn is_self(&self, peer_id: PeerId) -> bool {
        peer_id == self.my_peer_id
    }

    pub async fn send_msg_directly(&self, msg: ZCPacket, dst_peer_id: PeerId) -> Result<(), Error> {
        if dst_peer_id == self.my_peer_id {
            let packet_send = self.packet_send.clone();
            tokio::spawn(async move {
                let ret = packet_send
                    .send(msg)
                    .await
                    .with_context(|| "send msg to self failed");
                if ret.is_err() {
                    tracing::error!("send msg to self failed: {:?}", ret);
                }
            });
            return Ok(());
        }

        match self.get_peer_by_id(dst_peer_id) {
            Some(peer) => {
                peer.send_msg(msg).await?;
            }
            None => {
                tracing::error!("no peer for dst_peer_id: {}", dst_peer_id);
                return Err(Error::RouteError(Some(format!(
                    "peer map sengmsg directly no connected dst_peer_id: {}",
                    dst_peer_id
                ))));
            }
        }

        Ok(())
    }

    pub async fn get_gateway_peer_id(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Option<PeerId> {
        if dst_peer_id == self.my_peer_id {
            return Some(dst_peer_id);
        }

        if matches!(policy, NextHopPolicy::LeastHop)
            && self
                .get_peer_by_id(dst_peer_id)
                .is_some_and(|peer| peer.has_live_conns())
        {
            return Some(dst_peer_id);
        }

        // get route info
        for route in self.routes.read().await.iter() {
            if let Some(gateway_peer_id) = route
                .get_next_hop_with_policy(dst_peer_id, policy.clone())
                .await
            {
                // NOTIC: for foreign network, gateway_peer_id may not connect to me
                return Some(gateway_peer_id);
            }
        }

        None
    }

    pub async fn list_relay_ecmp_candidates(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Vec<crate::peers::path::ecmp::RelayEcmpCandidate> {
        if dst_peer_id == self.my_peer_id {
            return Vec::new();
        }
        for route in self.routes.read().await.iter() {
            let candidates = route
                .list_relay_ecmp_candidates(dst_peer_id, policy.clone())
                .await;
            if !candidates.is_empty() {
                return candidates;
            }
        }
        Vec::new()
    }

    pub async fn get_gateway_peer_id_for_flow(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
        flow_key: Option<crate::packet::FlowKey>,
    ) -> Option<PeerId> {
        if dst_peer_id == self.my_peer_id {
            return Some(dst_peer_id);
        }

        if matches!(policy, NextHopPolicy::LeastHop)
            && self
                .get_peer_by_id(dst_peer_id)
                .is_some_and(|peer| peer.has_live_conns())
        {
            return Some(dst_peer_id);
        }

        let mut primary_gateway = self.get_gateway_peer_id(dst_peer_id, policy.clone()).await;

        let direct_peer_live = self
            .get_peer_by_id(dst_peer_id)
            .is_some_and(|peer| peer.has_live_conns());

        // If the optimal route for this policy is a direct route with a live direct peer,
        // never override it with ECMP relay candidates (e.g. a 10ms direct route in
        // LeastCost mode must beat a 56ms LFA relay).
        if primary_gateway == Some(dst_peer_id) && direct_peer_live {
            return Some(dst_peer_id);
        }

        let mut candidates = self
            .list_relay_ecmp_candidates(dst_peer_id, policy.clone())
            .await;
        if !candidates.is_empty() {
            // If `primary_gateway` is a stale/evicted direct route while relay candidates
            // exist, invalidate it so fallback never routes to the missing direct peer.
            if primary_gateway == Some(dst_peer_id) && !direct_peer_live {
                primary_gateway = None;
            }

            for cand in &mut candidates {
                if self
                    .get_peer_by_id(cand.peer_id)
                    .is_some_and(|peer| !peer.has_live_conns())
                {
                    cand.unusable = true;
                }
            }
            if flow_key.is_some() {
                if let Some(selected) = crate::peers::path::ecmp::select_ecmp_relay_for_flow(
                    &candidates,
                    flow_key,
                    &crate::peers::path::ecmp::RelayEcmpPolicy::default(),
                ) {
                    return Some(selected);
                }
            } else {
                // Unkeyed packets (such as IP fragments) still respect relay usability:
                // keep `primary_gateway` if it is not marked ineligible, otherwise pick
                // the first eligible relay candidate, or fail closed if all relays failed.
                if let Some(gw) = primary_gateway {
                    if !candidates
                        .iter()
                        .any(|cand| cand.peer_id == gw && !cand.is_eligible())
                    {
                        return Some(gw);
                    }
                }
                if let Some(first_eligible) = candidates.iter().find(|cand| cand.is_eligible()) {
                    return Some(first_eligible.peer_id);
                }
            }
            // All relay candidates are unhealthy/ineligible: fail closed instead of
            // falling back to a failed relay or an invalidated direct peer.
            if primary_gateway.is_none()
                || primary_gateway.is_some_and(|gw| {
                    candidates
                        .iter()
                        .any(|cand| cand.peer_id == gw && !cand.is_eligible())
                })
            {
                return None;
            }
        }

        primary_gateway
    }

    pub async fn list_peers_own_foreign_network(
        &self,
        network_identity: &NetworkIdentity,
    ) -> Vec<PeerId> {
        let mut ret = Vec::new();
        for route in self.routes.read().await.iter() {
            let peers = route.list_peers_own_foreign_network(network_identity).await;
            ret.extend(peers);
        }
        ret
    }

    pub async fn send_msg(
        &self,
        msg: ZCPacket,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Result<(), Error> {
        let Some(gateway_peer_id) = self.get_gateway_peer_id(dst_peer_id, policy).await else {
            return Err(Error::RouteError(Some(format!(
                "peer map sengmsg no gateway for dst_peer_id: {}",
                dst_peer_id
            ))));
        };

        self.send_msg_directly(msg, gateway_peer_id).await?;
        Ok(())
    }

    pub async fn get_peer_id_by_ipv4(&self, ipv4: &Ipv4Addr) -> Option<PeerId> {
        for route in self.routes.read().await.iter() {
            let peer_id = route.get_peer_id_by_ipv4(ipv4).await;
            if peer_id.is_some() {
                return peer_id;
            }
        }
        None
    }

    pub async fn get_peer_id_by_ipv6(&self, ipv6: &Ipv6Addr) -> Option<PeerId> {
        for route in self.routes.read().await.iter() {
            let peer_id = route.get_peer_id_by_ipv6(ipv6).await;
            if peer_id.is_some() {
                return peer_id;
            }
        }
        None
    }

    pub async fn get_route_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
        for route in self.routes.read().await.iter() {
            if let Some(info) = route.get_peer_info(peer_id).await {
                return Some(info);
            }
        }
        None
    }

    pub async fn get_origin_my_peer_id(
        &self,
        network_name: &str,
        foreign_my_peer_id: PeerId,
    ) -> Option<PeerId> {
        for route in self.routes.read().await.iter() {
            let origin_peer_id = route
                .get_origin_my_peer_id(network_name, foreign_my_peer_id)
                .await;
            if origin_peer_id.is_some() {
                return origin_peer_id;
            }
        }
        None
    }

    pub fn is_empty(&self) -> bool {
        self.peer_map.is_empty()
    }

    pub fn list_peers(&self) -> Vec<PeerId> {
        let mut ret = Vec::new();
        for item in self.peer_map.iter() {
            let peer_id = item.key();
            ret.push(*peer_id);
        }
        ret
    }

    pub async fn list_peers_with_conn(&self) -> Vec<PeerId> {
        let mut ret = Vec::new();
        for item in self.peer_map.iter() {
            if item.value().has_live_conns() {
                ret.push(*item.key());
            }
        }
        ret
    }

    pub async fn list_peer_conns(&self, peer_id: PeerId) -> Option<Vec<PeerConnInfo>> {
        if let Some(p) = self.get_peer_by_id(peer_id) {
            Some(p.list_peer_conns().await)
        } else {
            None
        }
    }

    pub async fn get_peer_default_conn_id(&self, peer_id: PeerId) -> Option<PeerConnId> {
        self.get_peer_by_id(peer_id)
            .map(|p| p.get_default_conn_id())
    }

    pub fn get_peer_identity_type(&self, peer_id: PeerId) -> Option<PeerIdentityType> {
        self.get_peer_by_id(peer_id)
            .and_then(|p| p.get_peer_identity_type())
    }

    pub fn get_peer_public_key(&self, peer_id: PeerId) -> Option<Vec<u8>> {
        self.get_peer_by_id(peer_id)
            .and_then(|p| p.get_peer_public_key())
    }

    pub async fn close_peer_conn(
        &self,
        peer_id: PeerId,
        conn_id: &PeerConnId,
    ) -> Result<(), Error> {
        if let Some(p) = self.get_peer_by_id(peer_id) {
            p.close_peer_conn(conn_id).await
        } else {
            Err(Error::NotFound)
        }
    }

    pub async fn close_peer(&self, peer_id: PeerId) -> Result<(), TunnelError> {
        self.force_evict_peer(peer_id).await
    }

    pub async fn force_evict_peer(&self, peer_id: PeerId) -> Result<(), TunnelError> {
        let (remove_ret, aborted_conns) = {
            let _lifecycle_guard = self.lock_peer_lifecycle(peer_id);
            let remove_ret = self.peer_map.remove(&peer_id);
            let aborted_conns = if let Some((_, ref peer)) = remove_ret {
                let aborted = peer.evict_and_abort_conns();
                shrink_dashmap(&self.peer_map, None);
                if peer.is_announced() {
                    self.context.issue_event(PeerEvent::PeerRemoved(peer_id));
                }
                aborted
            } else {
                0
            };
            (remove_ret, aborted_conns)
        };
        tracing::info!(
            ?peer_id,
            has_old_value = ?remove_ret.is_some(),
            aborted_conns,
            peer_ref_counter = ?remove_ret.map(|v| Arc::strong_count(&v.1)),
            "peer is closed"
        );
        Ok(())
    }

    pub async fn add_route(&self, route: ArcRoute) {
        let mut routes = self.routes.write().await;
        routes.insert(0, route);
    }

    pub(crate) async fn clear_resources(&self) {
        for peer_id in self.list_peers() {
            let _ = self.close_peer(peer_id).await;
        }
        let routes = {
            let mut routes = self.routes.write().await;
            std::mem::take(&mut *routes)
        };
        for route in routes {
            route.close().await;
        }
        self.alive_client_urls.lock().clear();
    }

    pub async fn clean_peer_without_conn(&self) {
        let candidates: Vec<PeerId> = self
            .peer_map
            .iter()
            .filter_map(|entry| {
                let peer = entry.value();
                if peer.pending_admissions() > 0 || peer.has_live_conns() {
                    None
                } else {
                    Some(*entry.key())
                }
            })
            .collect();

        for peer_id in candidates {
            let removed = {
                let _lifecycle_guard = self.lock_peer_lifecycle(peer_id);
                let removed = self.peer_map.remove_if(&peer_id, |_, p| {
                    p.pending_admissions() == 0 && !p.has_live_conns()
                });
                if let Some((_, removed_peer)) = removed {
                    let aborted_conns = removed_peer.evict_and_abort_conns();
                    shrink_dashmap(&self.peer_map, None);
                    if removed_peer.is_announced() {
                        self.context.issue_event(PeerEvent::PeerRemoved(peer_id));
                    }
                    Some((removed_peer, aborted_conns))
                } else {
                    None
                }
            };
            if let Some((removed_peer, aborted_conns)) = removed {
                tracing::info!(
                    ?peer_id,
                    aborted_conns,
                    peer_ref_counter = Arc::strong_count(&removed_peer),
                    "cleaned peer without live connections"
                );
            }
        }
    }

    pub async fn list_routes(&self) -> DashMap<PeerId, PeerId> {
        let route_map = DashMap::new();
        for route in self.routes.read().await.iter() {
            for item in route.list_routes().await.iter() {
                route_map.insert(item.peer_id, item.next_hop_peer_id);
            }
        }
        route_map
    }

    pub async fn list_route_infos(&self) -> Vec<CoreRoute> {
        if let Some(route) = self.routes.read().await.iter().next() {
            return route.list_routes().await;
        }
        vec![]
    }

    pub async fn need_relay_by_foreign_network(&self, dst_peer_id: PeerId) -> Result<bool, Error> {
        // if gateway_peer_id is not connected to me, means need relay by foreign network
        let gateway_id = self
            .get_gateway_peer_id(dst_peer_id, NextHopPolicy::LeastHop)
            .await
            .ok_or(Error::RouteError(Some(format!(
                "peer map need_relay_by_foreign_network no gateway for dst_peer_id: {}",
                dst_peer_id
            ))))?;

        Ok(!self.has_peer(gateway_id))
    }

    pub fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }
}

impl Drop for PeerMap {
    fn drop(&mut self) {
        tracing::debug!(
            self.my_peer_id,
            network = ?self.context.network_identity(),
            "PeerMap is dropped"
        );
    }
}

/// Aggregates the directly-connected peers of several peer maps into the
/// peer-center reporting format, reporting the damped advertised `EffectiveCost` when
/// path-quality telemetry is available so multi-hop OSPF sees remote loss/QoS/capacity
/// penalties without measurement noise, falling back to the lowest observed latency.
pub(crate) async fn direct_peer_info(peer_maps: &[Arc<PeerMap>]) -> PeerInfoForGlobalMap {
    let mut peers = BTreeSet::new();
    for peer_map in peer_maps {
        peers.extend(peer_map.list_peers());
    }

    let registry = crate::peers::path::PathQualityRegistry::global();
    let mut ret = PeerInfoForGlobalMap::default();
    for peer in peers {
        let mut conns = None;
        let mut my_peer_id = None;
        for peer_map in peer_maps {
            if let Some(found) = peer_map.list_peer_conns(peer).await {
                conns = Some(found);
                my_peer_id = Some(peer_map.my_peer_id());
                break;
            }
        }
        let Some(min_lat) = min_measured_latency_us(
            conns
                .into_iter()
                .flatten()
                .map(|conn| conn.stats.as_ref().unwrap().latency_us),
        ) else {
            continue;
        };

        let reported_cost_ms = my_peer_id
            .and_then(|src| registry.advertised_link_cost(src, peer))
            .unwrap_or_else(|| std::cmp::max(1, (min_lat as u32 / 1000) as i32));

        ret.direct_peers.insert(
            peer,
            DirectConnectedPeerInfo {
                latency_ms: reported_cost_ms,
            },
        );
    }
    ret
}

/// Lowest latency among the connections that already have a latency sample.
///
/// A freshly established connection reports `latency_us == 0` until its first
/// ping completes. Treating that as a real value would advertise the peer as
/// 1 ms away to the peer center, so latency-first routing could detour through
/// a slow or lossy link until the next report. Unmeasured connections are
/// skipped instead; a peer with none measured is left out of the report and is
/// reported once its first sample arrives, because the peer list changes then.
fn min_measured_latency_us(latencies_us: impl IntoIterator<Item = u64>) -> Option<u64> {
    latencies_us.into_iter().filter(|lat| *lat > 0).min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::{FlowKey, PacketType},
        peers::{
            conn::peer_session::PeerSessionStore,
            create_packet_recv_chan,
            foreign_network::client::ForeignNetworkClient,
            peer_manager::send_msg_internal,
            recv_packet_envelope_from_chan,
            relay_peer_map::new_relay_peer_map,
            route::{Route, RouteInterfaceBox},
            test_support::NoopPeerContext,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };
    use std::time::Duration;

    struct TestRelayRoute;

    #[async_trait::async_trait]
    impl Route for TestRelayRoute {
        async fn open(&self, _interface: RouteInterfaceBox) -> Result<u8, ()> {
            Ok(0)
        }

        async fn close(&self) {}

        async fn get_next_hop(&self, peer_id: PeerId) -> Option<PeerId> {
            (peer_id == 2).then_some(3)
        }

        async fn list_routes(&self) -> Vec<CoreRoute> {
            Vec::new()
        }

        async fn list_proxy_cidrs(&self) -> BTreeSet<cidr::Ipv4Cidr> {
            BTreeSet::new()
        }

        async fn list_proxy_cidrs_v6(&self) -> BTreeSet<cidr::Ipv6Cidr> {
            BTreeSet::new()
        }

        async fn get_peer_info(&self, _peer_id: PeerId) -> Option<RoutePeerInfo> {
            None
        }

        async fn get_peer_info_last_update_time(&self) -> quanta::Instant {
            quanta::Instant::now()
        }

        fn get_peer_groups(&self, _peer_id: PeerId) -> Arc<Vec<String>> {
            Arc::new(Vec::new())
        }
    }

    #[tokio::test]
    async fn empty_peer_uses_relay_before_periodic_cleanup() {
        let context: ArcPeerContext = Arc::new(NoopPeerContext::default());
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(sender.clone(), context.clone(), 1));
        let foreign = Arc::new(ForeignNetworkClient::new(context.clone(), sender, 1));
        let sessions = Arc::new(PeerSessionStore::new());
        let relay = new_relay_peer_map(
            peers.clone(),
            Some(foreign.clone()),
            context.clone(),
            1,
            sessions.clone(),
        );
        peers.add_route(Arc::new(TestRelayRoute)).await;

        let (sender, mut receiver) = create_packet_recv_chan();
        let mut remote_conns = Vec::new();
        let mut direct_conn_ids = Vec::new();
        for peer_id in [2, 3] {
            let (left, right) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
            let mut server = PeerConn::new(peer_id, context.clone(), right, sessions.clone());
            let (left, right) = tokio::join!(
                client.do_handshake_as_client(),
                server.do_handshake_as_server_ext(|_, _| Ok(())),
            );
            left.unwrap();
            right.unwrap();
            server.start_recv_loop(sender.clone()).await;
            direct_conn_ids.push(client.get_conn_id());
            peers.add_new_peer_conn(client).await.unwrap();
            remote_conns.push(server);
        }

        for (direct, next_hop, remote_index) in [(true, 2, 0), (false, 3, 1)] {
            if !direct {
                peers.close_peer_conn(2, &direct_conn_ids[0]).await.unwrap();
                tokio::time::timeout(Duration::from_secs(1), async {
                    while peers.get_peer_by_id(2).unwrap().has_live_conns() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                // Keep the empty Peer in the map: no periodic cleanup runs here.
                assert!(peers.has_peer(2));
            }
            assert_eq!(
                peers.get_gateway_peer_id(2, NextHopPolicy::LeastHop).await,
                Some(next_hop)
            );
            for flow_key in [
                None,
                Some(FlowKey {
                    src: ([10, 0, 0, 1], 1234).into(),
                    dst: ([10, 0, 0, 2], 5000).into(),
                    protocol: 6,
                }),
            ] {
                for p2p_only in [true, false] {
                    let mut packet = ZCPacket::new_with_payload(b"business data");
                    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                    packet.flow_key = flow_key;
                    let result =
                        send_msg_internal(&peers, &foreign, &relay, None, packet, 2, p2p_only)
                            .await;
                    if !direct && p2p_only {
                        assert!(matches!(result, Err(Error::PeerNoConnectionError(2))));
                        continue;
                    }
                    result.unwrap();
                    let envelope = tokio::time::timeout(
                        Duration::from_secs(1),
                        recv_packet_envelope_from_chan(&mut receiver),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    let (packet, ingress) = envelope.into_parts();
                    assert_eq!(packet.payload(), b"business data");
                    assert_eq!(
                        ingress.peer_connection().unwrap().1,
                        remote_conns[remote_index].get_conn_id()
                    );
                }
            }
        }
    }

    #[test]
    fn unmeasured_connections_are_not_reported_as_fastest() {
        assert_eq!(min_measured_latency_us([0, 306_000]), Some(306_000));
        assert_eq!(min_measured_latency_us([306_000, 0, 93_000]), Some(93_000));
    }

    #[test]
    fn peer_without_measured_connection_is_skipped() {
        assert_eq!(min_measured_latency_us([0, 0]), None);
        assert_eq!(min_measured_latency_us([]), None);
    }

    #[test]
    fn sub_millisecond_lan_latency_is_still_reported() {
        assert_eq!(min_measured_latency_us([400]), Some(400));
    }

    #[tokio::test]
    async fn concurrent_first_admission_preserves_both_connections() {
        let context: ArcPeerContext = Arc::new(NoopPeerContext::default());
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(sender, context.clone(), 1));
        let sessions = Arc::new(PeerSessionStore::new());
        let (remote_sender, _remote_receiver) = create_packet_recv_chan();

        let mut clients = Vec::new();
        let mut servers = Vec::new();
        for _ in 0..2 {
            let (left, right) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
            let mut server = PeerConn::new(2, context.clone(), right, sessions.clone());
            let (left_res, right_res) = tokio::join!(
                client.do_handshake_as_client(),
                server.do_handshake_as_server_ext(|_, _| Ok(())),
            );
            left_res.unwrap();
            right_res.unwrap();
            server.start_recv_loop(remote_sender.clone()).await;
            clients.push(client);
            servers.push(server);
        }

        let mut iter = clients.into_iter();
        let conn_a = iter.next().unwrap();
        let conn_b = iter.next().unwrap();
        let (res_a, res_b) = tokio::join!(
            peers.add_new_peer_conn(conn_a),
            peers.add_new_peer_conn(conn_b),
        );
        res_a.unwrap();
        res_b.unwrap();

        let conns = peers.list_peer_conns(2).await.unwrap();
        assert_eq!(
            conns.len(),
            2,
            "concurrent first admission must preserve both connections"
        );
        drop(servers);
    }

    struct RecordingPeerContext {
        inner: NoopPeerContext,
        added_peers: Arc<Mutex<Vec<PeerId>>>,
        removed_peers: Arc<Mutex<Vec<PeerId>>>,
    }

    impl RecordingPeerContext {
        fn new_secure(seed: u8) -> (Self, Arc<Mutex<Vec<PeerId>>>, Arc<Mutex<Vec<PeerId>>>) {
            use base64::Engine as _;
            let private = x25519_dalek::StaticSecret::from([seed; 32]);
            let public = x25519_dalek::PublicKey::from(&private);
            let inner = NoopPeerContext::new(NetworkIdentity {
                network_name: "tlc-race-test".to_owned(),
                network_secret: Some("tlc-race-secret".to_owned()),
                network_secret_digest: None,
            })
            .with_secure_mode(easytier_proto::common::SecureModeConfig {
                enabled: true,
                local_private_key: Some(
                    base64::engine::general_purpose::STANDARD.encode(private.as_bytes()),
                ),
                local_public_key: Some(
                    base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
                ),
            });
            let added = Arc::new(Mutex::new(Vec::new()));
            let removed = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    inner,
                    added_peers: added.clone(),
                    removed_peers: removed.clone(),
                },
                added,
                removed,
            )
        }
    }

    impl crate::peers::context::PeerContext for RecordingPeerContext {
        fn network_identity(&self) -> NetworkIdentity {
            self.inner.network_identity()
        }

        fn flags(&self) -> crate::proto::common::Flags {
            self.inner.flags()
        }

        fn secure_mode(&self) -> Option<easytier_proto::common::SecureModeConfig> {
            self.inner.secure_mode()
        }

        fn secret_proof(&self, challenge: &[u8]) -> Option<hmac::Hmac<sha2::Sha256>> {
            self.inner.secret_proof(challenge)
        }

        fn issue_event(&self, event: PeerEvent) {
            match event {
                PeerEvent::PeerAdded(peer_id) => self.added_peers.lock().push(peer_id),
                PeerEvent::PeerRemoved(peer_id) => self.removed_peers.lock().push(peer_id),
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn rejected_sibling_does_not_evict_peer_while_other_admission_pending() {
        let (client_ctx, added_peers, removed_peers) = RecordingPeerContext::new_secure(11);
        let client_ctx: ArcPeerContext = Arc::new(client_ctx);
        let (server_ctx, _, _) = RecordingPeerContext::new_secure(22);
        let server_ctx: ArcPeerContext = Arc::new(server_ctx);
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(sender.clone(), client_ctx.clone(), 1));
        let client_sessions = Arc::new(PeerSessionStore::new());
        let (remote_sender, _remote_receiver) = create_packet_recv_chan();

        // Prepare two handshaked connections to peer 2.
        // Handshake and pre-consume rejected_sibling first so its pending Noise
        // session slot is released before winning_sibling handshakes.
        let (left_a, right_a) = create_ring_tunnel_pair();
        let mut rejected_sibling =
            PeerConn::new(1, client_ctx.clone(), left_a, client_sessions.clone());
        let mut server_a =
            PeerConn::new(2, server_ctx.clone(), right_a, Arc::new(PeerSessionStore::new()));
        let (left_res, right_res) = tokio::join!(
            rejected_sibling.do_handshake_as_client(),
            server_a.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        right_res.unwrap();
        left_res.unwrap();
        server_a.start_recv_loop(remote_sender.clone()).await;
        // Pre-consume rejected_sibling's Noise session so peer.add_peer_conn rejects it.
        rejected_sibling.commit_session(&client_ctx).unwrap();

        let (left_b, right_b) = create_ring_tunnel_pair();
        let mut winning_sibling =
            PeerConn::new(1, client_ctx.clone(), left_b, client_sessions.clone());
        let mut server_b =
            PeerConn::new(2, server_ctx.clone(), right_b, Arc::new(PeerSessionStore::new()));
        let (left_res, right_res) = tokio::join!(
            winning_sibling.do_handshake_as_client(),
            server_b.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        right_res.unwrap();
        left_res.unwrap();
        server_b.start_recv_loop(remote_sender.clone()).await;
        let servers = vec![server_a, server_b];

        // TLC schedule (a):
        // 1. Publish peer into peer_map with an active PendingAdmissionGuard (simulating winning_sibling in flight).
        let peer = Arc::new(Peer::new(2, sender, client_ctx.clone()));
        let in_flight_guard = PendingAdmissionGuard::new(peer.clone());
        peers.peer_map.insert(2, peer.clone());
        assert_eq!(peer.pending_admissions(), 1);

        // 2. Rejected sibling fails admission; RemoveIf MUST be skipped because pending_admissions > 0.
        let err = peers.add_new_peer_conn(rejected_sibling).await;
        assert!(err.is_err(), "pre-consumed session must fail admission");
        assert!(
            peers.get_peer_by_id(2).is_some_and(|p| Arc::ptr_eq(&p, &peer)),
            "rejected sibling must not evict peer while another admission is pending"
        );
        assert_eq!(peer.pending_admissions(), 1);
        assert!(added_peers.lock().is_empty());

        // 3. Winning sibling completes admission and releases its pending guard.
        peers.add_new_peer_conn(winning_sibling).await.unwrap();
        drop(in_flight_guard);

        assert!(
            peers.get_peer_by_id(2).is_some_and(|p| Arc::ptr_eq(&p, &peer)),
            "peer must stay mapped after winning sibling succeeds"
        );
        assert_eq!(peer.pending_admissions(), 0);
        assert_eq!(peers.list_peer_conns(2).await.unwrap().len(), 1);
        assert_eq!(*added_peers.lock(), vec![2], "PeerAdded must be emitted exactly once");
        assert!(removed_peers.lock().is_empty());
        drop(servers);
    }

    #[tokio::test]
    async fn clean_peer_without_conn_skips_peer_with_pending_admission() {
        let (client_ctx, added_peers, removed_peers) = RecordingPeerContext::new_secure(33);
        let client_ctx: ArcPeerContext = Arc::new(client_ctx);
        let (server_ctx, _, _) = RecordingPeerContext::new_secure(44);
        let server_ctx: ArcPeerContext = Arc::new(server_ctx);
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(sender.clone(), client_ctx.clone(), 1));
        let client_sessions = Arc::new(PeerSessionStore::new());
        let (remote_sender, _remote_receiver) = create_packet_recv_chan();

        let (left, right) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(1, client_ctx.clone(), left, client_sessions.clone());
        let mut server = PeerConn::new(2, server_ctx.clone(), right, Arc::new(PeerSessionStore::new()));
        let (left_res, right_res) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left_res.unwrap();
        right_res.unwrap();
        server.start_recv_loop(remote_sender).await;

        // TLC schedule (b):
        // 1. Publish peer into peer_map with pending_admissions > 0 and no live conns yet.
        let peer = Arc::new(Peer::new(2, sender, client_ctx.clone()));
        let in_flight_guard = PendingAdmissionGuard::new(peer.clone());
        peers.peer_map.insert(2, peer.clone());

        // 2. Periodic cleanup runs while admission is in flight; peer MUST NOT be evicted.
        peers.clean_peer_without_conn().await;
        assert!(
            peers.get_peer_by_id(2).is_some_and(|p| Arc::ptr_eq(&p, &peer)),
            "clean_peer_without_conn must not evict peer while pending_admissions > 0"
        );
        assert!(removed_peers.lock().is_empty());

        // 3. Admission succeeds; peer stays mapped and PeerAdded is emitted once.
        peers.add_new_peer_conn(client).await.unwrap();
        drop(in_flight_guard);

        assert!(
            peers.get_peer_by_id(2).is_some_and(|p| Arc::ptr_eq(&p, &peer)),
            "peer must stay mapped after admission completes"
        );
        assert_eq!(peer.pending_admissions(), 0);
        assert_eq!(peers.list_peer_conns(2).await.unwrap().len(), 1);
        assert_eq!(*added_peers.lock(), vec![2]);
        assert!(removed_peers.lock().is_empty());
        drop(server);
    }

    #[tokio::test]
    async fn failed_duplicate_admission_removing_announced_peer_emits_peer_removed_and_cleans_handles()
    {
        let (client_ctx, added_peers, removed_peers) = RecordingPeerContext::new_secure(55);
        let client_ctx: ArcPeerContext = Arc::new(client_ctx);
        let (server_ctx, _, _) = RecordingPeerContext::new_secure(66);
        let server_ctx: ArcPeerContext = Arc::new(server_ctx);
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(sender, client_ctx.clone(), 1));
        let client_sessions = Arc::new(PeerSessionStore::new());
        let (remote_sender, _remote_receiver) = create_packet_recv_chan();

        // 1. Admit first connection to peer 2 so it becomes announced.
        let (left_1, right_1) = create_ring_tunnel_pair();
        let mut conn_1 = PeerConn::new(1, client_ctx.clone(), left_1, client_sessions.clone());
        let mut server_1 =
            PeerConn::new(2, server_ctx.clone(), right_1, Arc::new(PeerSessionStore::new()));
        let (l1, r1) = tokio::join!(
            conn_1.do_handshake_as_client(),
            server_1.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        l1.unwrap();
        r1.unwrap();
        server_1.start_recv_loop(remote_sender.clone()).await;
        let conn_1_id = conn_1.get_conn_id();
        peers.add_new_peer_conn(conn_1).await.unwrap();
        assert_eq!(*added_peers.lock(), vec![2]);
        assert!(removed_peers.lock().is_empty());

        // 2. Close conn_1 so the announced peer stays mapped with zero live conns.
        peers.close_peer_conn(2, &conn_1_id).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while peers.get_peer_by_id(2).unwrap().has_live_conns() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(peers.has_peer(2));

        // 3. Prepare a second connection whose Noise session is pre-consumed so admission fails.
        let (left_2, right_2) = create_ring_tunnel_pair();
        let mut rejected_conn =
            PeerConn::new(1, client_ctx.clone(), left_2, client_sessions.clone());
        let mut server_2 =
            PeerConn::new(2, server_ctx.clone(), right_2, Arc::new(PeerSessionStore::new()));
        let (l2, r2) = tokio::join!(
            rejected_conn.do_handshake_as_client(),
            server_2.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        r2.unwrap();
        l2.unwrap();
        server_2.start_recv_loop(remote_sender.clone()).await;
        rejected_conn.commit_session(&client_ctx).unwrap();

        // 4. Failed duplicate admission removes the empty announced peer: must clean handles and emit PeerRemoved.
        let peer_before_remove = peers.get_peer_by_id(2).unwrap();
        let err = peers.add_new_peer_conn(rejected_conn).await;
        assert!(err.is_err());
        assert!(!peers.has_peer(2));
        assert!(!peer_before_remove.has_active_conn_handles());
        assert_eq!(
            *removed_peers.lock(),
            vec![2],
            "removing an announced peer on failed duplicate admission must emit PeerRemoved"
        );
        drop((server_1, server_2));
    }

    #[tokio::test]
    async fn clean_peer_without_conn_only_emits_peer_removed_when_announced() {
        let (client_ctx, added_peers, removed_peers) = RecordingPeerContext::new_secure(77);
        let client_ctx: ArcPeerContext = Arc::new(client_ctx);
        let (server_ctx, _, _) = RecordingPeerContext::new_secure(88);
        let server_ctx: ArcPeerContext = Arc::new(server_ctx);
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(sender.clone(), client_ctx.clone(), 1));
        let client_sessions = Arc::new(PeerSessionStore::new());
        let (remote_sender, _remote_receiver) = create_packet_recv_chan();

        // 1. Unannounced empty peer must be cleaned WITHOUT emitting PeerRemoved.
        let unannounced = Arc::new(Peer::new(2, sender, client_ctx.clone()));
        peers.peer_map.insert(2, unannounced);
        peers.clean_peer_without_conn().await;
        assert!(!peers.has_peer(2));
        assert!(added_peers.lock().is_empty());
        assert!(
            removed_peers.lock().is_empty(),
            "clean_peer_without_conn must not emit PeerRemoved for an unannounced peer"
        );

        // 2. Announced peer that later loses its connection MUST emit PeerRemoved when cleaned.
        let (left, right) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(1, client_ctx.clone(), left, client_sessions.clone());
        let mut server =
            PeerConn::new(2, server_ctx.clone(), right, Arc::new(PeerSessionStore::new()));
        let (l, r) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        l.unwrap();
        r.unwrap();
        server.start_recv_loop(remote_sender).await;
        let conn_id = client.get_conn_id();
        peers.add_new_peer_conn(client).await.unwrap();
        assert_eq!(*added_peers.lock(), vec![2]);

        peers.close_peer_conn(2, &conn_id).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while peers.get_peer_by_id(2).unwrap().has_live_conns() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        peers.clean_peer_without_conn().await;
        assert!(!peers.has_peer(2));
        assert_eq!(*removed_peers.lock(), vec![2]);
        drop(server);
    }

    #[tokio::test]
    async fn force_evict_peer_rejects_in_flight_admission_without_orphan_conn_or_stale_peer_added()
    {
        let (client_ctx, added_peers, removed_peers) = RecordingPeerContext::new_secure(99);
        let client_ctx: ArcPeerContext = Arc::new(client_ctx);
        let (server_ctx, _, _) = RecordingPeerContext::new_secure(100);
        let server_ctx: ArcPeerContext = Arc::new(server_ctx);
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(sender.clone(), client_ctx.clone(), 1));
        let client_sessions = Arc::new(PeerSessionStore::new());
        let (remote_sender, _remote_receiver) = create_packet_recv_chan();

        // Prepare a valid handshaked connection to peer 2.
        let (left, right) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(1, client_ctx.clone(), left, client_sessions.clone());
        let mut server =
            PeerConn::new(2, server_ctx.clone(), right, Arc::new(PeerSessionStore::new()));
        let (l, r) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        l.unwrap();
        r.unwrap();
        server.start_recv_loop(remote_sender.clone()).await;

        // 1. Simulate in-flight admission holding an Arc<Peer> + PendingAdmissionGuard before force_evict_peer.
        let evicted_peer = Arc::new(Peer::new(2, sender, client_ctx.clone()));
        let in_flight_guard = PendingAdmissionGuard::new(evicted_peer.clone());
        peers.peer_map.insert(2, evicted_peer.clone());

        // 2. Force-evict peer 2 while admission is in flight.
        peers.force_evict_peer(2).await.unwrap();
        assert!(evicted_peer.is_evicted());
        assert!(!peers.has_peer(2));
        assert!(
            removed_peers.lock().is_empty(),
            "force_evict_peer on unannounced peer must not emit unpaired PeerRemoved"
        );

        // 3. In-flight admission attempting to complete onto the evicted Peer MUST be rejected.
        let err = evicted_peer.add_peer_conn(client).await;
        drop(in_flight_guard);
        assert!(err.is_err(), "evicted peer must reject in-flight connection");
        assert!(
            !evicted_peer.has_live_conns(),
            "evicted peer must not retain an orphan live connection"
        );
        assert!(
            added_peers.lock().is_empty(),
            "rejected in-flight admission must not emit stale PeerAdded"
        );

        // 4. A fresh admission for peer 2 succeeds on a new Peer and later force_evict_peer emits PeerRemoved.
        let (left_2, right_2) = create_ring_tunnel_pair();
        let mut client_2 = PeerConn::new(1, client_ctx.clone(), left_2, client_sessions.clone());
        let mut server_2 =
            PeerConn::new(2, server_ctx.clone(), right_2, Arc::new(PeerSessionStore::new()));
        let (l2, r2) = tokio::join!(
            client_2.do_handshake_as_client(),
            server_2.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        l2.unwrap();
        r2.unwrap();
        server_2.start_recv_loop(remote_sender).await;

        peers.add_new_peer_conn(client_2).await.unwrap();
        assert_eq!(*added_peers.lock(), vec![2]);
        assert!(peers.has_peer(2));

        let peer_before_evict = peers.get_peer_by_id(2).unwrap();
        peers.force_evict_peer(2).await.unwrap();
        assert!(!peers.has_peer(2));
        assert!(!peer_before_evict.has_active_conn_handles());
        assert_eq!(*removed_peers.lock(), vec![2]);
        drop((server, server_2));
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum LifecycleEvent {
        Added(PeerId),
        Removed(PeerId),
    }

    struct OrderedEventPeerContext {
        inner: NoopPeerContext,
        events: Arc<Mutex<Vec<LifecycleEvent>>>,
    }

    impl OrderedEventPeerContext {
        fn new_secure(seed: u8) -> (Self, Arc<Mutex<Vec<LifecycleEvent>>>) {
            use base64::Engine as _;
            let private = x25519_dalek::StaticSecret::from([seed; 32]);
            let public = x25519_dalek::PublicKey::from(&private);
            let inner = NoopPeerContext::new(NetworkIdentity {
                network_name: "aba-order-test".to_owned(),
                network_secret: Some("aba-order-secret".to_owned()),
                network_secret_digest: None,
            })
            .with_secure_mode(easytier_proto::common::SecureModeConfig {
                enabled: true,
                local_private_key: Some(
                    base64::engine::general_purpose::STANDARD.encode(private.as_bytes()),
                ),
                local_public_key: Some(
                    base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
                ),
            });
            let events = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    inner,
                    events: events.clone(),
                },
                events,
            )
        }
    }

    impl crate::peers::context::PeerContext for OrderedEventPeerContext {
        fn network_identity(&self) -> NetworkIdentity {
            self.inner.network_identity()
        }

        fn flags(&self) -> crate::proto::common::Flags {
            self.inner.flags()
        }

        fn secure_mode(&self) -> Option<easytier_proto::common::SecureModeConfig> {
            self.inner.secure_mode()
        }

        fn secret_proof(&self, challenge: &[u8]) -> Option<hmac::Hmac<sha2::Sha256>> {
            self.inner.secret_proof(challenge)
        }

        fn issue_event(&self, event: PeerEvent) {
            match event {
                PeerEvent::PeerAdded(peer_id) => {
                    self.events.lock().push(LifecycleEvent::Added(peer_id));
                }
                PeerEvent::PeerRemoved(peer_id) => {
                    self.events.lock().push(LifecycleEvent::Removed(peer_id));
                }
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn aba_eviction_and_cleanup_strictly_serialize_lifecycle_events_and_isolate_handles() {
        let (client_ctx, events) = OrderedEventPeerContext::new_secure(111);
        let client_ctx: ArcPeerContext = Arc::new(client_ctx);
        let (server_ctx, _) = OrderedEventPeerContext::new_secure(112);
        let server_ctx: ArcPeerContext = Arc::new(server_ctx);
        let (sender, _receiver) = create_packet_recv_chan();
        let peers = Arc::new(PeerMap::new(sender.clone(), client_ctx.clone(), 1));
        let client_sessions = Arc::new(PeerSessionStore::new());
        let (remote_sender, _remote_receiver) = create_packet_recv_chan();

        let make_conn = || {
            let client_ctx = client_ctx.clone();
            let server_ctx = server_ctx.clone();
            let client_sessions = client_sessions.clone();
            let remote_sender = remote_sender.clone();
            async move {
                let (left, right) = create_ring_tunnel_pair();
                let mut client = PeerConn::new(1, client_ctx, left, client_sessions);
                let mut server =
                    PeerConn::new(2, server_ctx, right, Arc::new(PeerSessionStore::new()));
                let (l, r) = tokio::join!(
                    client.do_handshake_as_client(),
                    server.do_handshake_as_server_ext(|_, _| Ok(())),
                );
                l.unwrap();
                r.unwrap();
                server.start_recv_loop(remote_sender).await;
                (client, server)
            }
        };

        // Schedule (a) & (c): Generation 1 is evicted while Generation 2 replaces it concurrently.
        let (conn1, server1) = make_conn().await;
        let conn1_notifier = conn1.get_close_notifier();
        peers.add_new_peer_conn(conn1).await.unwrap();
        let gen1_peer = peers.get_peer_by_id(2).unwrap();
        assert!(gen1_peer.has_active_conn_handles());

        let (conn2, server2) = make_conn().await;
        let peers_evict = peers.clone();
        let peers_admit = peers.clone();
        let (evict_res, admit_res) = tokio::join!(
            peers_evict.force_evict_peer(2),
            peers_admit.add_new_peer_conn(conn2),
        );
        evict_res.unwrap();
        // Either gen2 admitted after gen1 eviction (Ok) or joined gen1 before eviction (Err);
        // in BOTH schedules gen1's own conn handle MUST be aborted and events MUST stay paired.
        assert!(gen1_peer.is_evicted());
        assert!(!gen1_peer.has_active_conn_handles());
        assert!(
            conn1_notifier.is_closed(),
            "evicted generation 1 connection must be aborted even if generation 2 replaces it"
        );
        if admit_res.is_ok() {
            let gen2_peer = peers.get_peer_by_id(2).unwrap();
            assert!(!Arc::ptr_eq(&gen1_peer, &gen2_peer));
            assert!(gen2_peer.has_live_conns());
            assert!(gen2_peer.has_active_conn_handles());
            // Clean up gen2 so we can test schedule (b) cleanly.
            peers.force_evict_peer(2).await.unwrap();
        }
        drop((server1, server2));

        // Schedule (b): Announced peer loses its conn, then clean_peer_without_conn races with
        // a replacement admission. Events MUST NEVER emit old PeerRemoved after new PeerAdded.
        let (conn3, server3) = make_conn().await;
        let conn3_id = conn3.get_conn_id();
        peers.add_new_peer_conn(conn3).await.unwrap();
        peers.close_peer_conn(2, &conn3_id).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while peers.get_peer_by_id(2).unwrap().has_live_conns() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let (conn4, server4) = make_conn().await;
        let peers_clean = peers.clone();
        let peers_replace = peers.clone();
        let ((), replace_res) = tokio::join!(
            peers_clean.clean_peer_without_conn(),
            peers_replace.add_new_peer_conn(conn4),
        );
        replace_res.unwrap();
        assert!(peers.get_peer_by_id(2).unwrap().has_live_conns());
        drop((server3, server4));

        // Verify the entire lifecycle event stream strictly alternates Added -> Removed -> Added...
        let recorded = events.lock().clone();
        assert!(!recorded.is_empty());
        let mut present = false;
        for ev in &recorded {
            match ev {
                LifecycleEvent::Added(2) => {
                    assert!(
                        !present,
                        "duplicate/stale PeerAdded observed in event stream: {recorded:?}"
                    );
                    present = true;
                }
                LifecycleEvent::Removed(2) => {
                    assert!(
                        present,
                        "unpaired/stale PeerRemoved observed in event stream: {recorded:?}"
                    );
                    present = false;
                }
                other => panic!("unexpected peer event: {other:?}"),
            }
        }
        assert!(
            present,
            "peer 2 has a live replacement connection so final event state must be Added: {recorded:?}"
        );
    }

    struct StaticEcmpTestRoute {
        next_hop: Option<PeerId>,
        candidates: Vec<crate::peers::path::ecmp::RelayEcmpCandidate>,
    }

    #[async_trait::async_trait]
    impl Route for StaticEcmpTestRoute {
        async fn open(&self, _interface: RouteInterfaceBox) -> Result<u8, ()> {
            Ok(0)
        }
        async fn close(&self) {}
        async fn get_next_hop(&self, _dst_peer_id: PeerId) -> Option<PeerId> {
            self.next_hop
        }
        async fn get_next_hop_with_policy(
            &self,
            _dst_peer_id: PeerId,
            _policy: NextHopPolicy,
        ) -> Option<PeerId> {
            self.next_hop
        }
        async fn list_relay_ecmp_candidates(
            &self,
            _dst_peer_id: PeerId,
            _policy: NextHopPolicy,
        ) -> Vec<crate::peers::path::ecmp::RelayEcmpCandidate> {
            self.candidates.clone()
        }
        async fn list_routes(&self) -> Vec<CoreRoute> {
            Vec::new()
        }
        async fn get_peer_id_by_ipv4(&self, _ipv4: &Ipv4Addr) -> Option<PeerId> {
            None
        }
        async fn get_peer_id_by_ipv6(&self, _ipv6: &Ipv6Addr) -> Option<PeerId> {
            None
        }
        async fn list_proxy_cidrs(&self) -> BTreeSet<cidr::Ipv4Cidr> {
            BTreeSet::new()
        }
        async fn list_proxy_cidrs_v6(&self) -> BTreeSet<cidr::Ipv6Cidr> {
            BTreeSet::new()
        }
        async fn get_peer_info(&self, _peer_id: PeerId) -> Option<RoutePeerInfo> {
            None
        }
        async fn get_peer_info_last_update_time(&self) -> quanta::Instant {
            quanta::Instant::now()
        }
        fn get_peer_groups(&self, _peer_id: PeerId) -> Arc<Vec<String>> {
            Arc::new(Vec::new())
        }
    }

    #[tokio::test]
    async fn ecmp_all_unusable_relays_fail_closed_without_falling_back_to_failed_relay() {
        const ME: PeerId = 1;
        const RELAY_A: PeerId = 2;
        const RELAY_B: PeerId = 3;
        const DST: PeerId = 5;

        let context: ArcPeerContext = Arc::new(NoopPeerContext::default());
        let (local_tx, _local_rx) = create_packet_recv_chan();
        let peers = PeerMap::new(local_tx, context, ME);

        peers
            .add_route(Arc::new(StaticEcmpTestRoute {
                next_hop: Some(RELAY_A),
                candidates: vec![
                    crate::peers::path::ecmp::RelayEcmpCandidate {
                        peer_id: RELAY_A,
                        effective_cost_ms: 25,
                        allow_relay: true,
                        unusable: true,
                    },
                    crate::peers::path::ecmp::RelayEcmpCandidate {
                        peer_id: RELAY_B,
                        effective_cost_ms: 25,
                        allow_relay: true,
                        unusable: true,
                    },
                ],
            }))
            .await;

        let flow_key = FlowKey {
            src: std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 40000),
            dst: std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 443),
            protocol: 6,
        };

        let selected = peers
            .get_gateway_peer_id_for_flow(DST, NextHopPolicy::LeastCost, Some(flow_key))
            .await;
        assert_eq!(
            selected, None,
            "when all ECMP relay candidates are unusable, must not fall back to a failed relay"
        );

        let selected_unkeyed = peers
            .get_gateway_peer_id_for_flow(DST, NextHopPolicy::LeastCost, None)
            .await;
        assert_eq!(
            selected_unkeyed, None,
            "unkeyed packets (e.g. IP fragments) must also fail closed when all ECMP relays are unusable"
        );
    }

    #[tokio::test]
    async fn least_cost_direct_route_beats_higher_cost_ecmp_relays_for_keyed_flows() {
        const ME: PeerId = 1;
        const RELAY_A: PeerId = 2;
        const RELAY_B: PeerId = 3;
        const DST: PeerId = 5;

        let (client_ctx, _) = OrderedEventPeerContext::new_secure(201);
        let client_ctx: ArcPeerContext = Arc::new(client_ctx);
        let (server_ctx, _) = OrderedEventPeerContext::new_secure(202);
        let server_ctx: ArcPeerContext = Arc::new(server_ctx);
        let (local_tx, _local_rx) = create_packet_recv_chan();
        let (remote_tx, _remote_rx) = create_packet_recv_chan();
        let peers = PeerMap::new(local_tx, client_ctx.clone(), ME);

        let (left, right) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(ME, client_ctx, left, Arc::new(PeerSessionStore::new()));
        let mut server = PeerConn::new(DST, server_ctx, right, Arc::new(PeerSessionStore::new()));
        let (l, r) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        l.unwrap();
        r.unwrap();
        server.start_recv_loop(remote_tx).await;
        peers.add_new_peer_conn(client).await.unwrap();

        // OSPF LeastCost chose the direct route (cost 10 -> next_hop = DST),
        // while LFA relay ECMP candidates exist at higher cost (56ms, 58ms).
        peers
            .add_route(Arc::new(StaticEcmpTestRoute {
                next_hop: Some(DST),
                candidates: vec![
                    crate::peers::path::ecmp::RelayEcmpCandidate {
                        peer_id: RELAY_A,
                        effective_cost_ms: 56,
                        allow_relay: true,
                        unusable: false,
                    },
                    crate::peers::path::ecmp::RelayEcmpCandidate {
                        peer_id: RELAY_B,
                        effective_cost_ms: 58,
                        allow_relay: true,
                        unusable: false,
                    },
                ],
            }))
            .await;

        for port in 40_000u16..40_016u16 {
            let flow_key = FlowKey {
                src: std::net::SocketAddr::new(
                    std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    port,
                ),
                dst: std::net::SocketAddr::new(
                    std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    443,
                ),
                protocol: 6,
            };
            let selected = peers
                .get_gateway_peer_id_for_flow(DST, NextHopPolicy::LeastCost, Some(flow_key))
                .await;
            assert_eq!(
                selected,
                Some(DST),
                "live direct route (cost 10) must be selected over ECMP relays (cost 56/58) in LeastCost mode"
            );
        }

        // Once the direct peer is evicted (stale OSPF still reports next_hop = DST),
        // traffic must fall through to healthy ECMP relays instead of returning missing DST.
        peers.force_evict_peer(DST).await.unwrap();
        let fallback_key = FlowKey {
            src: std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 40000),
            dst: std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 443),
            protocol: 6,
        };
        let fallback = peers
            .get_gateway_peer_id_for_flow(DST, NextHopPolicy::LeastCost, Some(fallback_key))
            .await;
        assert!(
            matches!(fallback, Some(RELAY_A) | Some(RELAY_B)),
            "evicted direct peer must fall through to a healthy ECMP relay, got {fallback:?}"
        );

        let unkeyed_fallback = peers
            .get_gateway_peer_id_for_flow(DST, NextHopPolicy::LeastCost, None)
            .await;
        assert!(
            matches!(unkeyed_fallback, Some(RELAY_A) | Some(RELAY_B)),
            "evicted direct peer with unkeyed packet must fall through to a healthy relay, got {unkeyed_fallback:?}"
        );
        drop(server);
    }

    #[tokio::test]
    async fn evicted_direct_peer_handles_singleton_relay_and_all_unusable_fail_closed() {
        const ME: PeerId = 1;
        const RELAY_A: PeerId = 2;
        const RELAY_B: PeerId = 3;
        const DST: PeerId = 5;

        let flow_key = FlowKey {
            src: std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 40000),
            dst: std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 443),
            protocol: 6,
        };

        // Case 1: evicted direct peer + singleton healthy relay -> picks singleton relay (keyed & unkeyed)
        let context: ArcPeerContext = Arc::new(NoopPeerContext::default());
        let (local_tx, _local_rx) = create_packet_recv_chan();
        let peers_single = PeerMap::new(local_tx, context.clone(), ME);
        peers_single
            .add_route(Arc::new(StaticEcmpTestRoute {
                next_hop: Some(DST),
                candidates: vec![crate::peers::path::ecmp::RelayEcmpCandidate {
                    peer_id: RELAY_A,
                    effective_cost_ms: 40,
                    allow_relay: true,
                    unusable: false,
                }],
            }))
            .await;
        assert_eq!(
            peers_single
                .get_gateway_peer_id_for_flow(DST, NextHopPolicy::LeastCost, Some(flow_key))
                .await,
            Some(RELAY_A)
        );
        assert_eq!(
            peers_single
                .get_gateway_peer_id_for_flow(DST, NextHopPolicy::LeastCost, None)
                .await,
            Some(RELAY_A)
        );

        // Case 2: evicted direct peer + all relays unusable -> fail closed (None) for keyed & unkeyed
        let (local_tx2, _local_rx2) = create_packet_recv_chan();
        let peers_dead = PeerMap::new(local_tx2, context, ME);
        peers_dead
            .add_route(Arc::new(StaticEcmpTestRoute {
                next_hop: Some(DST),
                candidates: vec![
                    crate::peers::path::ecmp::RelayEcmpCandidate {
                        peer_id: RELAY_A,
                        effective_cost_ms: 40,
                        allow_relay: true,
                        unusable: true,
                    },
                    crate::peers::path::ecmp::RelayEcmpCandidate {
                        peer_id: RELAY_B,
                        effective_cost_ms: 42,
                        allow_relay: true,
                        unusable: true,
                    },
                ],
            }))
            .await;
        assert_eq!(
            peers_dead
                .get_gateway_peer_id_for_flow(DST, NextHopPolicy::LeastCost, Some(flow_key))
                .await,
            None
        );
        assert_eq!(
            peers_dead
                .get_gateway_peer_id_for_flow(DST, NextHopPolicy::LeastCost, None)
                .await,
            None
        );
    }
}
