//! Bounded flow bindings retained until idle or their connection closes.

use std::{
    collections::{HashMap, hash_map::RandomState},
    hash::BuildHasher,
    time::{Duration, Instant},
};

use crate::packet::FlowKey;

use super::peer_conn::PeerConnId;

pub(super) struct FlowBinding {
    pub conn_id: PeerConnId,
    pub last_active: Instant,
    pub bytes: u64,
    pub interactive_udp: bool,
    pub promoted: bool,
}

#[derive(Default)]
pub(super) struct FlowBindings {
    hash: RandomState,
    pub buckets: HashMap<usize, FlowBinding>,
}

impl FlowBindings {
    pub const BUCKETS: usize = 4096;
    pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
    /// Minimum inter-packet gap before a flowlet may switch away from a degraded
    /// or overloaded connection without risking mid-window TCP reordering.
    pub const FLOWLET_GAP: Duration = Duration::from_millis(60);
    /// Maximum cumulative bytes a short flow may send over the interactive UDP fast-path
    /// before one-way promotion to healthy TCP.
    pub const INTERACTIVE_FLOW_MAX_BYTES: u64 = 64 * 1024;

    pub fn bucket(&self, key: FlowKey) -> usize {
        self.hash.hash_one(key) as usize % Self::BUCKETS
    }

    pub fn bind(
        &mut self,
        bucket: usize,
        conn_id: PeerConnId,
        now: Instant,
        bytes: u64,
        interactive_udp: bool,
    ) {
        self.buckets.insert(
            bucket,
            FlowBinding {
                conn_id,
                last_active: now,
                bytes,
                interactive_udp,
                promoted: false,
            },
        );
    }
}
