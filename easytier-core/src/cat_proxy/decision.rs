//! Priority-aware IP decision cache with TTL and active-flow keepalive.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use atomic_shim::AtomicU64;

use parking_lot::RwLock;

use super::rules::PolicyTarget;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpDecisionEntry {
    pub target: PolicyTarget,
    pub domain: Option<Box<str>>,
    pub dns_expire_at: Instant,
    pub last_flow_active_at: Instant,
}

impl IpDecisionEntry {
    fn is_alive(&self, now: Instant, route_grace: Duration, flow_idle_timeout: Duration) -> bool {
        now <= self.dns_expire_at + route_grace
            || now <= self.last_flow_active_at + flow_idle_timeout
    }
}

pub struct IpDecisionCache {
    entries: RwLock<HashMap<Ipv4Addr, IpDecisionEntry>>,
    generation: AtomicU64,
    max_entries: usize,
    route_grace: Duration,
    flow_idle_timeout: Duration,
}

impl Default for IpDecisionCache {
    fn default() -> Self {
        Self::new(4096, Duration::from_secs(300), Duration::from_secs(180))
    }
}

impl IpDecisionCache {
    pub fn new(max_entries: usize, route_grace: Duration, flow_idle_timeout: Duration) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            generation: AtomicU64::new(1),
            max_entries: max_entries.max(64),
            route_grace,
            flow_idle_timeout,
        }
    }

    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }

    /// Clear all cached IP decisions (e.g. during hot reload so stale entries do not override new rules).
    /// Returns the number of cleared entries.
    pub fn clear(&self) -> usize {
        let mut map = self.entries.write();
        let count = map.len();
        map.clear();
        count
    }

    /// Atomically increment the monotonic reload generation and clear all cached IP decisions
    /// under the write lock so any in-flight DNS response captured under an earlier generation
    /// is rejected when it attempts to insert.
    ///
    /// Returns `(new_generation, cleared_entries)`.
    pub fn advance_generation_and_clear(&self) -> (u64, usize) {
        let mut map = self.entries.write();
        let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let count = map.len();
        map.clear();
        (next_gen, count)
    }

    /// Record a DNS-derived policy decision for `ip`.
    ///
    /// Enforces priority ordering: `REJECT > dedicated exit group > default > DIRECT`.
    /// A live higher-priority entry is never downgraded by a lower-priority write.
    /// Returns `true` if the entry was inserted or updated.
    pub fn record(
        &self,
        ip: Ipv4Addr,
        target: PolicyTarget,
        domain: Option<&str>,
        ttl: Duration,
        now: Instant,
    ) -> bool {
        let mut map = self.entries.write();
        self.record_locked(&mut map, ip, target, domain, ttl, now)
    }

    /// Record a DNS-derived policy decision for `ip` ONLY if `current_generation() == expected_generation`.
    ///
    /// If a hot reload has advanced the cache generation since the DNS query began, the stale
    /// decision is silently dropped and `false` is returned so it can never override reloaded rules.
    pub fn record_if_generation(
        &self,
        ip: Ipv4Addr,
        target: PolicyTarget,
        domain: Option<&str>,
        ttl: Duration,
        now: Instant,
        expected_generation: u64,
    ) -> bool {
        let mut map = self.entries.write();
        if self.generation.load(Ordering::Acquire) != expected_generation {
            return false;
        }
        self.record_locked(&mut map, ip, target, domain, ttl, now)
    }

    fn record_locked(
        &self,
        map: &mut HashMap<Ipv4Addr, IpDecisionEntry>,
        ip: Ipv4Addr,
        target: PolicyTarget,
        domain: Option<&str>,
        ttl: Duration,
        now: Instant,
    ) -> bool {
        let dns_expire_at = now + ttl.max(Duration::from_secs(30));

        if let Some(existing) = map.get_mut(&ip)
            && existing.is_alive(now, self.route_grace, self.flow_idle_timeout)
        {
            if existing.target.cache_priority() > target.cache_priority() {
                // Keep higher-priority decision, but extend expiration if newer TTL is longer.
                if dns_expire_at > existing.dns_expire_at {
                    existing.dns_expire_at = dns_expire_at;
                }
                return false;
            }
            existing.target = target;
            if let Some(d) = domain {
                existing.domain = Some(d.into());
            }
            existing.dns_expire_at = dns_expire_at;
            return true;
        }

        if !map.contains_key(&ip) && map.len() >= self.max_entries {
            map.retain(|_, entry| entry.is_alive(now, self.route_grace, self.flow_idle_timeout));
            if map.len() >= self.max_entries
                && let Some(oldest_ip) = map
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_flow_active_at)
                    .map(|(k, _)| *k)
            {
                map.remove(&oldest_ip);
            }
        }

        map.insert(
            ip,
            IpDecisionEntry {
                target,
                domain: domain.map(Into::into),
                dns_expire_at,
                last_flow_active_at: now,
            },
        );
        true
    }

    /// Look up an active decision and refresh `last_flow_active_at` so long-lived flows stay alive.
    pub fn lookup_and_touch(&self, ip: Ipv4Addr, now: Instant) -> Option<PolicyTarget> {
        let mut map = self.entries.write();
        Self::lookup_and_touch_locked(&mut map, ip, now, self.route_grace, self.flow_idle_timeout)
    }

    /// Look up an active decision and refresh `last_flow_active_at` ONLY if
    /// `current_generation() == expected_gen`.
    ///
    /// Prevents a reader holding an older `CatProxySnapshot` from combining that snapshot with
    /// cache entries populated under a newer reload generation.
    pub fn lookup_and_touch_for_generation(
        &self,
        ip: Ipv4Addr,
        expected_gen: u64,
        now: Instant,
    ) -> Option<PolicyTarget> {
        let mut map = self.entries.write();
        if self.generation.load(Ordering::Acquire) != expected_gen {
            return None;
        }
        Self::lookup_and_touch_locked(&mut map, ip, now, self.route_grace, self.flow_idle_timeout)
    }

    fn lookup_and_touch_locked(
        map: &mut HashMap<Ipv4Addr, IpDecisionEntry>,
        ip: Ipv4Addr,
        now: Instant,
        route_grace: Duration,
        flow_idle_timeout: Duration,
    ) -> Option<PolicyTarget> {
        let entry = map.get_mut(&ip)?;
        if entry.is_alive(now, route_grace, flow_idle_timeout) {
            entry.last_flow_active_at = now;
            Some(entry.target.clone())
        } else {
            map.remove(&ip);
            None
        }
    }

    /// Read-only inspection without mutating `last_flow_active_at`.
    pub fn peek(&self, ip: Ipv4Addr, now: Instant) -> Option<IpDecisionEntry> {
        let map = self.entries.read();
        let entry = map.get(&ip)?;
        if entry.is_alive(now, self.route_grace, self.flow_idle_timeout) {
            Some(entry.clone())
        } else {
            None
        }
    }

    /// Garbage-collect entries whose DNS TTL + grace AND active-flow idle timeout have both expired.
    pub fn gc(&self, now: Instant) -> Vec<Ipv4Addr> {
        let mut map = self.entries.write();
        let mut evicted = Vec::new();
        map.retain(|&ip, entry| {
            if entry.is_alive(now, self.route_grace, self.flow_idle_timeout) {
                true
            } else {
                evicted.push(ip);
                false
            }
        });
        evicted
    }
}
