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
    peer_conn::{PeerConn, PeerConnAbortHandle, PeerConnId},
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

pub struct PeerMap {
    context: ArcPeerContext,
    my_peer_id: PeerId,
    peer_map: DashMap<PeerId, Arc<Peer>>,
    packet_send: PacketRecvChan,
    routes: RwLock<Vec<ArcRoute>>,
    alive_client_urls: Arc<Mutex<HashMap<url::Url, HashSet<PeerConnId>>>>,
    active_conn_handles: Arc<DashMap<PeerId, Vec<(PeerConnId, PeerConnAbortHandle)>>>,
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
            active_conn_handles: Arc::new(DashMap::with_shard_amount(small_map_shard_amount())),
        }
    }

    pub async fn add_new_peer_conn(&self, mut peer_conn: PeerConn) -> Result<(), Error> {
        if let Some(slots) = self.context.send_queue_slots() {
            peer_conn.set_network_queue_slots(slots);
        }
        if let Some(counter) = self.context.send_queue_full_counter() {
            peer_conn.set_send_queue_full_counter(counter);
        }
        let _ = self.maintain_alive_client_urls(&peer_conn);
        let peer_id = peer_conn.get_peer_id();
        let (peer, admission_guard) = match self.peer_map.entry(peer_id) {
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
        };
        if peer.is_evicted() {
            drop(admission_guard);
            return Err(Error::Other(anyhow::anyhow!(
                "peer {} was evicted before connection registration",
                peer_id
            )));
        }
        self.register_conn_abort_handle(peer_id, &peer_conn);
        if let Err(err) = peer.add_peer_conn(peer_conn).await {
            drop(admission_guard);
            if peer.pending_admissions() == 0 && !peer.has_live_conns() {
                let removed = self.peer_map.remove_if(&peer_id, |_, existing| {
                    Arc::ptr_eq(existing, &peer)
                        && existing.pending_admissions() == 0
                        && !existing.has_live_conns()
                });
                if let Some((_, removed_peer)) = removed {
                    shrink_dashmap(&self.peer_map, None);
                    if let Some((_, handles)) = self
                        .active_conn_handles
                        .remove_if(&peer_id, |_, _| !self.peer_map.contains_key(&peer_id))
                    {
                        for (_, handle) in handles {
                            handle.force_abort();
                        }
                        shrink_dashmap(&self.active_conn_handles, None);
                    }
                    if removed_peer.is_announced() && !self.peer_map.contains_key(&peer_id) {
                        self.context.issue_event(PeerEvent::PeerRemoved(peer_id));
                    }
                }
            }
            return Err(err);
        }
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
        Ok(())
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

    fn register_conn_abort_handle(&self, peer_id: PeerId, peer_conn: &PeerConn) {
        let conn_id = peer_conn.get_conn_id();
        let handle = peer_conn.abort_handle();
        let close_notifier = peer_conn.get_close_notifier();
        self.active_conn_handles
            .entry(peer_id)
            .or_default()
            .push((conn_id, handle));

        let active_handles_weak = Arc::downgrade(&self.active_conn_handles);
        tokio::spawn(async move {
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            let Some(active_handles) = active_handles_weak.upgrade() else {
                return;
            };
            let remove_peer_entry = {
                if let Some(mut entry) = active_handles.get_mut(&peer_id) {
                    entry.retain(|(id, _)| id != &conn_id);
                    entry.is_empty()
                } else {
                    false
                }
            };
            if remove_peer_entry {
                active_handles.remove_if(&peer_id, |_, handles| handles.is_empty());
            }
        });
    }

    pub async fn close_peer(&self, peer_id: PeerId) -> Result<(), TunnelError> {
        self.force_evict_peer(peer_id).await
    }

    pub async fn force_evict_peer(&self, peer_id: PeerId) -> Result<(), TunnelError> {
        let remove_ret = self.peer_map.remove(&peer_id);
        let was_announced = if let Some((_, ref peer)) = remove_ret {
            peer.mark_evicted();
            peer.is_announced()
        } else {
            false
        };
        shrink_dashmap(&self.peer_map, None);

        let aborted_conns = if let Some((_, handles)) = self
            .active_conn_handles
            .remove_if(&peer_id, |_, _| !self.peer_map.contains_key(&peer_id))
        {
            let count = handles.len();
            for (_, handle) in handles {
                handle.force_abort();
            }
            shrink_dashmap(&self.active_conn_handles, None);
            count
        } else {
            0
        };

        if was_announced && !self.peer_map.contains_key(&peer_id) {
            self.context.issue_event(PeerEvent::PeerRemoved(peer_id));
        }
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
            let removed = self.peer_map.remove_if(&peer_id, |_, p| {
                p.pending_admissions() == 0 && !p.has_live_conns()
            });
            if let Some((_, removed_peer)) = removed {
                shrink_dashmap(&self.peer_map, None);
                let aborted_conns = if let Some((_, handles)) = self
                    .active_conn_handles
                    .remove_if(&peer_id, |_, _| !self.peer_map.contains_key(&peer_id))
                {
                    let count = handles.len();
                    for (_, handle) in handles {
                        handle.force_abort();
                    }
                    shrink_dashmap(&self.active_conn_handles, None);
                    count
                } else {
                    0
                };
                if removed_peer.is_announced() && !self.peer_map.contains_key(&peer_id) {
                    self.context.issue_event(PeerEvent::PeerRemoved(peer_id));
                }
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
        let err = peers.add_new_peer_conn(rejected_conn).await;
        assert!(err.is_err());
        assert!(!peers.has_peer(2));
        assert!(!peers.active_conn_handles.contains_key(&2));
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

        peers.force_evict_peer(2).await.unwrap();
        assert!(!peers.has_peer(2));
        assert!(!peers.active_conn_handles.contains_key(&2));
        assert_eq!(*removed_peers.lock(), vec![2]);
        drop((server, server_2));
    }
}
