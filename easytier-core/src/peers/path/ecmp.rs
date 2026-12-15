//! Per-flow multi-relay ECMP (latency-band weighted Rendezvous / HRW flow striping).
//!
//! Selects among healthy, relay-enabled next-hop relays that fall within a
//! configurable latency band of the lowest-cost healthy relay, using inverse-latency
//! weighted Highest Random Weight (Rendezvous) hashing so that:
//! - TCP/UDP flows with a [`FlowKey`] stay pinned to a single relay (no per-packet reordering).
//! - Removing a failed relay (`unusable = true`) only remaps flows that were assigned to
//!   the failed relay; flows on surviving relays experience 0% churn.
//! - Non-TCP/UDP or unkeyed packets (`flow_key = None`) deterministically use the single
//!   lowest-cost healthy relay without jitter.

use std::net::IpAddr;

use crate::{config::PeerId, packet::flow::FlowKey};

/// Default maximum number of relays participating in the ECMP latency band.
pub const DEFAULT_MAX_RELAYS: usize = 4;
/// Minimum allowed value for [`RelayEcmpPolicy::max_relays`].
pub const MIN_MAX_RELAYS: usize = 1;
/// Maximum allowed value for [`RelayEcmpPolicy::max_relays`].
pub const MAX_MAX_RELAYS: usize = 8;
/// Default multiplicative latency-band ratio (`min_cost * 1.5`).
pub const DEFAULT_LATENCY_BAND_RATIO: f64 = 1.5;
/// Default additive latency-band slack in milliseconds (`min_cost + 30ms`).
pub const DEFAULT_LATENCY_BAND_SLACK_MS: u32 = 30;

/// A candidate relay next-hop evaluated for per-flow multi-relay ECMP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayEcmpCandidate {
    /// Relay peer identifier.
    pub peer_id: PeerId,
    /// Effective path cost / RTT in milliseconds (lower is better).
    pub effective_cost_ms: u32,
    /// Whether this peer permits relaying traffic (`allow_relay` policy).
    pub allow_relay: bool,
    /// Whether the path/relay is currently marked unusable (failed / dead).
    pub unusable: bool,
}

impl RelayEcmpCandidate {
    /// Returns `true` if this candidate is permitted to relay and currently usable.
    #[inline]
    pub fn is_eligible(&self) -> bool {
        self.allow_relay && !self.unusable
    }
}

/// Policy controlling latency-band filtering and ECMP relay set sizing.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RelayEcmpPolicy {
    /// Maximum number of relays kept in the ECMP band (default `4`, clamped to `1..=8`).
    pub max_relays: usize,
    /// Multiplicative threshold relative to the lowest-cost healthy relay (default `1.5`).
    pub latency_band_ratio: f64,
    /// Additive slack in milliseconds above the lowest-cost healthy relay (default `30`).
    ///
    /// A candidate qualifies when
    /// `effective_cost_ms <= max(min_cost * latency_band_ratio, min_cost + latency_band_slack_ms)`.
    pub latency_band_slack_ms: u32,
}

impl Default for RelayEcmpPolicy {
    fn default() -> Self {
        Self {
            max_relays: DEFAULT_MAX_RELAYS,
            latency_band_ratio: DEFAULT_LATENCY_BAND_RATIO,
            latency_band_slack_ms: DEFAULT_LATENCY_BAND_SLACK_MS,
        }
    }
}

impl RelayEcmpPolicy {
    /// Returns `max_relays` clamped into `1..=8`.
    #[inline]
    pub fn clamped_max_relays(&self) -> usize {
        self.max_relays.clamp(MIN_MAX_RELAYS, MAX_MAX_RELAYS)
    }

    /// Returns a sanitized latency-band ratio (`>= 1.0`, finite).
    #[inline]
    pub fn sanitized_ratio(&self) -> f64 {
        if self.latency_band_ratio.is_finite() && self.latency_band_ratio >= 1.0 {
            self.latency_band_ratio
        } else {
            1.0
        }
    }

    /// Computes the inclusive latency-band ceiling (in ms) for a given `min_cost_ms`.
    #[inline]
    pub fn latency_band_ceiling_ms(&self, min_cost_ms: u32) -> f64 {
        let min_f = f64::from(min_cost_ms);
        let ratio_bound = min_f * self.sanitized_ratio();
        let slack_bound = min_f + f64::from(self.latency_band_slack_ms);
        ratio_bound.max(slack_bound)
    }
}

/// Filters relay candidates down to the healthy, relay-enabled latency band.
///
/// - Excludes any candidate where `!allow_relay || unusable`.
/// - Sorts deterministically by `(effective_cost_ms, peer_id)` and deduplicates by `peer_id`
///   (keeping the lowest-cost entry if duplicates are provided).
/// - Keeps candidates with `effective_cost_ms <= max(min_cost * ratio, min_cost + slack_ms)`.
/// - Caps the returned slice at `policy.clamped_max_relays()`.
/// - Returns an empty `Vec` if no candidate is eligible (fail-closed).
pub fn filter_latency_band(
    candidates: &[RelayEcmpCandidate],
    policy: &RelayEcmpPolicy,
) -> Vec<RelayEcmpCandidate> {
    let mut eligible: Vec<RelayEcmpCandidate> = candidates
        .iter()
        .copied()
        .filter(RelayEcmpCandidate::is_eligible)
        .collect();
    if eligible.is_empty() {
        return eligible;
    }

    eligible.sort_by_key(|c| (c.effective_cost_ms, c.peer_id));

    // Deduplicate by peer_id, preserving the lowest-cost entry (already first after sort).
    let mut deduped: Vec<RelayEcmpCandidate> = Vec::with_capacity(eligible.len());
    for cand in eligible {
        if !deduped.iter().any(|existing| existing.peer_id == cand.peer_id) {
            deduped.push(cand);
        }
    }

    let min_cost_ms = deduped[0].effective_cost_ms;
    let ceiling_ms = policy.latency_band_ceiling_ms(min_cost_ms);
    let max_relays = policy.clamped_max_relays();

    deduped
        .into_iter()
        .filter(|c| f64::from(c.effective_cost_ms) <= ceiling_ms)
        .take(max_relays)
        .collect()
}

/// Deterministic 64-bit hash of `(FlowKey, PeerId)` using FNV-1a + SplitMix64 finalizer.
#[inline]
fn hrw_hash_u64(flow_key: &FlowKey, peer_id: PeerId) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    #[inline]
    fn mix_bytes(mut h: u64, bytes: &[u8]) -> u64 {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        h
    }

    #[inline]
    fn mix_ip(h: u64, ip: IpAddr) -> u64 {
        match ip {
            IpAddr::V4(v4) => {
                let h = mix_bytes(h, &[4]);
                mix_bytes(h, &v4.octets())
            }
            IpAddr::V6(v6) => {
                let h = mix_bytes(h, &[6]);
                mix_bytes(h, &v6.octets())
            }
        }
    }

    let mut h = FNV_OFFSET_BASIS;
    h = mix_ip(h, flow_key.src.ip());
    h = mix_bytes(h, &flow_key.src.port().to_be_bytes());
    h = mix_ip(h, flow_key.dst.ip());
    h = mix_bytes(h, &flow_key.dst.port().to_be_bytes());
    h = mix_bytes(h, &[flow_key.protocol]);
    h = mix_bytes(h, &peer_id.to_be_bytes());

    // SplitMix64 finalizer for full 64-bit avalanche across sequential ports / peer IDs.
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Computes an inverse-latency weighted Rendezvous (HRW) score for `(flow_key, candidate)`.
///
/// Uses exponential/logarithmic weighted Rendezvous hashing:
/// `score = weight / (-ln(u))` where `u in (0, 1)` is uniformly derived from `hrw_hash_u64`
/// and `weight = 1.0 / max(effective_cost_ms, 1)`.
///
/// Properties:
/// - Candidate `i` wins with exact probability `w_i / sum_j(w_j)`.
/// - Score depends solely on `(flow_key, peer_id, effective_cost_ms)` of candidate `i`,
///   guaranteeing minimal disruption (0% churn on surviving relays) when another relay fails.
#[inline]
fn weighted_hrw_score(flow_key: &FlowKey, candidate: &RelayEcmpCandidate) -> f64 {
    let h = hrw_hash_u64(flow_key, candidate.peer_id);
    // Map top 53 bits to open interval (0, 1) so -ln(u) is always strictly positive & finite.
    let u = ((h >> 11) as f64 + 0.5) / ((1u64 << 53) as f64);
    let weight = 1.0 / f64::from(candidate.effective_cost_ms.max(1));
    weight / (-u.ln())
}

/// Selects a relay `PeerId` for a packet/flow using latency-band weighted Rendezvous ECMP.
///
/// - Returns `None` when no eligible relay exists.
/// - When `flow_key` is `None` (e.g. ICMP / fragmented / non-TCP/UDP), deterministically
///   returns the single lowest-cost healthy relay (no jitter).
/// - When `flow_key` is `Some(fk)`, selects the highest-scoring relay in the latency band
///   via inverse-latency weighted Rendezvous (HRW) hashing, tie-breaking deterministically
///   by `(effective_cost_ms, peer_id)`.
pub fn select_ecmp_relay_for_flow(
    candidates: &[RelayEcmpCandidate],
    flow_key: Option<FlowKey>,
    policy: &RelayEcmpPolicy,
) -> Option<PeerId> {
    let band = filter_latency_band(candidates, policy);
    if band.is_empty() {
        return None;
    }

    let Some(fk) = flow_key else {
        return Some(band[0].peer_id);
    };

    if band.len() == 1 {
        return Some(band[0].peer_id);
    }

    let mut best = band[0];
    let mut best_score = weighted_hrw_score(&fk, &best);

    for &cand in &band[1..] {
        let score = weighted_hrw_score(&fk, &cand);
        // `band` is already sorted by `(effective_cost_ms, peer_id)`, so strictly greater
        // preserves deterministic tie-breaking toward lower cost then lower peer_id.
        if score > best_score {
            best = cand;
            best_score = score;
        }
    }

    Some(best.peer_id)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;

    fn mk_candidate(
        peer_id: PeerId,
        effective_cost_ms: u32,
        allow_relay: bool,
        unusable: bool,
    ) -> RelayEcmpCandidate {
        RelayEcmpCandidate {
            peer_id,
            effective_cost_ms,
            allow_relay,
            unusable,
        }
    }

    fn mk_flow(src_port: u16, dst_port: u16) -> FlowKey {
        FlowKey {
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 126, 126, 1)), src_port),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 126, 126, 2)), dst_port),
            protocol: 6, // TCP
        }
    }

    #[test]
    fn latency_band_keeps_hk_relays_excludes_jp_and_falls_back_when_hk_unusable() {
        let policy = RelayEcmpPolicy::default();
        let hk_1 = mk_candidate(101, 46, true, false);
        let hk_2 = mk_candidate(102, 58, true, false);
        let jp_1 = mk_candidate(201, 271, true, false);

        // Both HK relays (46ms, 58ms) fall within max(46*1.5=69, 46+30=76); 271ms JP is excluded.
        let band = filter_latency_band(&[jp_1, hk_2, hk_1], &policy);
        assert_eq!(band, vec![hk_1, hk_2]);

        // Unkeyed traffic (ICMP / None) deterministically picks the lowest-cost healthy relay.
        assert_eq!(
            select_ecmp_relay_for_flow(&[jp_1, hk_2, hk_1], None, &policy),
            Some(101)
        );

        // When all HK relays become unusable, seamlessly fall back to the 271ms JP relay.
        let hk_1_dead = mk_candidate(101, 46, true, true);
        let hk_2_dead = mk_candidate(102, 58, true, true);
        let fallback_band = filter_latency_band(&[jp_1, hk_2_dead, hk_1_dead], &policy);
        assert_eq!(fallback_band, vec![jp_1]);
        assert_eq!(
            select_ecmp_relay_for_flow(
                &[jp_1, hk_2_dead, hk_1_dead],
                Some(mk_flow(40000, 443)),
                &policy,
            ),
            Some(201)
        );

        // If all relays are unusable, fail closed (None).
        let jp_1_dead = mk_candidate(201, 271, true, true);
        assert!(filter_latency_band(&[jp_1_dead, hk_2_dead, hk_1_dead], &policy).is_empty());
        assert_eq!(
            select_ecmp_relay_for_flow(
                &[jp_1_dead, hk_2_dead, hk_1_dead],
                Some(mk_flow(40000, 443)),
                &policy,
            ),
            None
        );
    }

    #[test]
    fn latency_band_slack_allows_nearby_low_rtt_relays() {
        let policy = RelayEcmpPolicy::default();
        let near_a = mk_candidate(1, 5, true, false);
        let near_b = mk_candidate(2, 20, true, false);
        let far = mk_candidate(3, 80, true, false);

        // max(5 * 1.5 = 7.5, 5 + 30 = 35) = 35ms -> 5ms & 20ms qualify, 80ms excluded.
        let band = filter_latency_band(&[far, near_b, near_a], &policy);
        assert_eq!(band, vec![near_a, near_b]);
    }

    #[test]
    fn respects_allow_relay_false() {
        let policy = RelayEcmpPolicy::default();
        let no_relay_fast = mk_candidate(10, 12, false, false);
        let relay_a = mk_candidate(20, 46, true, false);
        let relay_b = mk_candidate(21, 58, true, false);

        let band = filter_latency_band(&[no_relay_fast, relay_b, relay_a], &policy);
        assert_eq!(band, vec![relay_a, relay_b]);

        for port in 1000..1200 {
            let picked = select_ecmp_relay_for_flow(
                &[no_relay_fast, relay_b, relay_a],
                Some(mk_flow(port, 443)),
                &policy,
            );
            assert_ne!(picked, Some(10));
            assert!(matches!(picked, Some(20) | Some(21)));
        }

        // Only allow_relay=false candidates -> fail closed.
        assert_eq!(
            select_ecmp_relay_for_flow(&[no_relay_fast], Some(mk_flow(1234, 443)), &policy),
            None
        );
    }

    #[test]
    fn hrw_consistency_zero_churn_on_surviving_relays() {
        let policy = RelayEcmpPolicy::default();
        let r1 = mk_candidate(1001, 50, true, false);
        let r2 = mk_candidate(1002, 50, true, false);
        let r3 = mk_candidate(1003, 50, true, false);
        let all_three = [r1, r2, r3];

        let r2_dead = mk_candidate(1002, 50, true, true);
        let two_alive = [r1, r2_dead, r3];

        let mut moved_from_dead = 0usize;
        let mut churn_on_survivors = 0usize;
        let mut stayed_on_survivors = 0usize;

        for i in 0..1000u16 {
            let fk = mk_flow(20_000 + i, 443);
            let before = select_ecmp_relay_for_flow(&all_three, Some(fk), &policy).unwrap();
            let after = select_ecmp_relay_for_flow(&two_alive, Some(fk), &policy).unwrap();

            assert_ne!(after, r2.peer_id, "dead relay must never be selected");
            if before == r2.peer_id {
                moved_from_dead += 1;
            } else if before == after {
                stayed_on_survivors += 1;
            } else {
                churn_on_survivors += 1;
            }
        }

        assert_eq!(
            churn_on_survivors, 0,
            "flows on surviving relays must have 0% churn when another relay dies"
        );
        assert!(moved_from_dead > 200, "expected ~1/3 of flows on r2");
        assert!(stayed_on_survivors > 500, "expected ~2/3 of flows on survivors");
    }

    #[test]
    fn multi_flow_distribution_proportional_within_15_percent() {
        let policy = RelayEcmpPolicy::default();
        let relays = [
            mk_candidate(1, 50, true, false),
            mk_candidate(2, 50, true, false),
            mk_candidate(3, 50, true, false),
            mk_candidate(4, 50, true, false),
        ];

        let total_flows = 1000u16;
        let mut counts: HashMap<PeerId, usize> = HashMap::new();
        for i in 0..total_flows {
            let fk = mk_flow(10_000 + i, 443);
            let peer = select_ecmp_relay_for_flow(&relays, Some(fk), &policy).unwrap();
            *counts.entry(peer).or_default() += 1;
        }

        let expected = total_flows as f64 / relays.len() as f64; // 250.0
        let min_allowed = (expected * 0.85) as usize; // 212
        let max_allowed = (expected * 1.15) as usize; // 287

        for r in &relays {
            let count = counts.get(&r.peer_id).copied().unwrap_or(0);
            assert!(
                (min_allowed..=max_allowed).contains(&count),
                "relay {} got {} flows, expected within {}..={}",
                r.peer_id,
                count,
                min_allowed,
                max_allowed
            );
        }
    }

    #[test]
    fn max_relays_clamping_is_enforced() {
        let candidates: Vec<_> = (1..=10)
            .map(|id| mk_candidate(id, 40 + id, true, false))
            .collect();

        let policy_zero = RelayEcmpPolicy {
            max_relays: 0,
            ..Default::default()
        };
        assert_eq!(filter_latency_band(&candidates, &policy_zero).len(), 1);

        let policy_huge = RelayEcmpPolicy {
            max_relays: 64,
            ..Default::default()
        };
        assert_eq!(filter_latency_band(&candidates, &policy_huge).len(), 8);
    }
}
