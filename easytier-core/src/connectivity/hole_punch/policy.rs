use crate::{
    config::PeerId,
    peers::path::zone::ZonePolicy,
    proto::common::PeerFeatureFlag,
};

#[derive(Debug)]
pub struct BackOff {
    backoffs_ms: Vec<u64>,
    current_idx: usize,
}

impl BackOff {
    pub fn new(backoffs_ms: Vec<u64>) -> Self {
        Self {
            backoffs_ms,
            current_idx: 0,
        }
    }

    pub fn next_backoff(&mut self) -> u64 {
        let backoff = self.backoffs_ms[self.current_idx];
        self.current_idx = (self.current_idx + 1).min(self.backoffs_ms.len() - 1);
        backoff
    }

    pub fn rollback(&mut self) {
        self.current_idx = self.current_idx.saturating_sub(1);
    }

    pub async fn sleep_for_next_backoff(&mut self) {
        let backoff = self.next_backoff();
        if backoff > 0 {
            crate::foundation::time::sleep(crate::foundation::time::Duration::from_millis(backoff))
                .await;
        }
    }
}

pub fn should_try_p2p_with_peer(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    local_disable_p2p: bool,
    local_need_p2p: bool,
) -> bool {
    feature_flag
        .map(|flag| {
            (allow_public_server || !flag.is_public_server)
                && (!local_disable_p2p || flag.need_p2p)
                && (!flag.disable_p2p || local_need_p2p)
        })
        .unwrap_or(!local_disable_p2p)
}

pub fn should_background_p2p_with_peer(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    lazy_p2p: bool,
    local_disable_p2p: bool,
    local_need_p2p: bool,
) -> bool {
    should_try_p2p_with_peer(
        feature_flag,
        allow_public_server,
        local_disable_p2p,
        local_need_p2p,
    ) && (!lazy_p2p || feature_flag.map(|flag| flag.need_p2p).unwrap_or(false))
}

/// Zone-gated variant of [`should_try_p2p_with_peer`]: enforces the `NodeZone`
/// cross-zone hard gate in addition to peer feature flags.
#[allow(dead_code)]
pub fn should_try_p2p_with_peer_in_zone(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    local_disable_p2p: bool,
    local_need_p2p: bool,
    zone_policy: &ZonePolicy,
    peer_id: Option<PeerId>,
    remote_zone: Option<&str>,
) -> bool {
    zone_policy.can_auto_p2p(peer_id, remote_zone)
        && should_try_p2p_with_peer(
            feature_flag,
            allow_public_server,
            local_disable_p2p,
            local_need_p2p,
        )
}

/// Zone-gated variant of [`should_background_p2p_with_peer`]: enforces the `NodeZone`
/// cross-zone hard gate in addition to lazy-P2P and peer feature flags.
#[allow(clippy::too_many_arguments, dead_code)]
pub fn should_background_p2p_with_peer_in_zone(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    lazy_p2p: bool,
    local_disable_p2p: bool,
    local_need_p2p: bool,
    zone_policy: &ZonePolicy,
    peer_id: Option<PeerId>,
    remote_zone: Option<&str>,
) -> bool {
    zone_policy.can_auto_p2p(peer_id, remote_zone)
        && should_background_p2p_with_peer(
            feature_flag,
            allow_public_server,
            lazy_p2p,
            local_disable_p2p,
            local_need_p2p,
        )
}

/// Unified zone + `p2p_groups` gated variant of [`should_try_p2p_with_peer`].
#[allow(clippy::too_many_arguments)]
pub fn should_try_p2p_with_peer_in_zone_and_groups<S: AsRef<str>>(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    local_disable_p2p: bool,
    local_need_p2p: bool,
    zone_policy: &ZonePolicy,
    peer_id: Option<PeerId>,
    remote_zone: Option<&str>,
    remote_p2p_groups: &[S],
) -> bool {
    zone_policy.can_auto_p2p_with_groups(peer_id, remote_zone, remote_p2p_groups)
        && should_try_p2p_with_peer(
            feature_flag,
            allow_public_server,
            local_disable_p2p,
            local_need_p2p,
        )
}

/// Unified zone + `p2p_groups` gated variant of [`should_background_p2p_with_peer`].
#[allow(clippy::too_many_arguments)]
pub fn should_background_p2p_with_peer_in_zone_and_groups<S: AsRef<str>>(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    lazy_p2p: bool,
    local_disable_p2p: bool,
    local_need_p2p: bool,
    zone_policy: &ZonePolicy,
    peer_id: Option<PeerId>,
    remote_zone: Option<&str>,
    remote_p2p_groups: &[S],
) -> bool {
    zone_policy.can_auto_p2p_with_groups(peer_id, remote_zone, remote_p2p_groups)
        && should_background_p2p_with_peer(
            feature_flag,
            allow_public_server,
            lazy_p2p,
            local_disable_p2p,
            local_need_p2p,
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_saturates_and_can_rollback() {
        let mut backoff = BackOff::new(vec![10, 20]);

        assert_eq!(backoff.next_backoff(), 10);
        assert_eq!(backoff.next_backoff(), 20);
        assert_eq!(backoff.next_backoff(), 20);
        backoff.rollback();
        assert_eq!(backoff.next_backoff(), 10);
    }

    #[test]
    fn lazy_background_p2p_requires_need_p2p() {
        let no_need_p2p = PeerFeatureFlag {
            need_p2p: false,
            ..Default::default()
        };
        let need_p2p = PeerFeatureFlag {
            need_p2p: true,
            ..Default::default()
        };

        assert!(should_background_p2p_with_peer(
            Some(&no_need_p2p),
            false,
            false,
            false,
            false
        ));
        assert!(!should_background_p2p_with_peer(
            Some(&no_need_p2p),
            false,
            true,
            false,
            false
        ));
        assert!(should_background_p2p_with_peer(
            Some(&need_p2p),
            false,
            true,
            false,
            false
        ));
    }

    #[test]
    fn p2p_policy_respects_public_server_setting() {
        let public_server = PeerFeatureFlag {
            is_public_server: true,
            ..Default::default()
        };

        assert!(!should_try_p2p_with_peer(
            Some(&public_server),
            false,
            false,
            false
        ));
        assert!(should_try_p2p_with_peer(
            Some(&public_server),
            true,
            false,
            false
        ));
        assert!(!should_background_p2p_with_peer(
            Some(&public_server),
            false,
            false,
            false,
            false
        ));
        assert!(should_background_p2p_with_peer(
            Some(&public_server),
            true,
            false,
            false,
            false
        ));
    }

    #[test]
    fn disable_p2p_only_allows_need_p2p_exceptions() {
        let normal_peer = PeerFeatureFlag::default();
        let need_peer = PeerFeatureFlag {
            need_p2p: true,
            ..Default::default()
        };
        let disable_peer = PeerFeatureFlag {
            disable_p2p: true,
            ..Default::default()
        };
        let disable_need_peer = PeerFeatureFlag {
            disable_p2p: true,
            need_p2p: true,
            ..Default::default()
        };

        assert!(should_try_p2p_with_peer(
            Some(&normal_peer),
            false,
            false,
            false
        ));
        assert!(should_try_p2p_with_peer(None, false, false, false));
        assert!(!should_try_p2p_with_peer(None, false, true, false));
        assert!(!should_try_p2p_with_peer(
            Some(&normal_peer),
            false,
            true,
            false
        ));
        assert!(should_try_p2p_with_peer(
            Some(&need_peer),
            false,
            true,
            false
        ));
        assert!(!should_try_p2p_with_peer(
            Some(&disable_peer),
            false,
            false,
            false
        ));
        assert!(should_try_p2p_with_peer(
            Some(&disable_peer),
            false,
            false,
            true
        ));
        assert!(should_try_p2p_with_peer(
            Some(&disable_need_peer),
            false,
            true,
            true
        ));
        assert!(!should_try_p2p_with_peer(
            Some(&disable_need_peer),
            false,
            true,
            false
        ));
    }

    #[test]
    fn zone_hard_gate_blocks_cn_jp_and_allows_same_allowed_and_border() {
        let normal = PeerFeatureFlag::default();
        let cn_policy = ZonePolicy::new(Some("cn"), Vec::<&str>::new(), true);
        let jp_policy = ZonePolicy::new(Some("jp"), ["hk"], true);

        // cn <-> cn allowed
        assert!(should_try_p2p_with_peer_in_zone(
            Some(&normal),
            false,
            false,
            false,
            &cn_policy,
            Some(10),
            Some("cn"),
        ));
        // cn <-> jp blocked
        assert!(!should_try_p2p_with_peer_in_zone(
            Some(&normal),
            false,
            false,
            false,
            &cn_policy,
            Some(11),
            Some("jp"),
        ));
        assert!(!should_background_p2p_with_peer_in_zone(
            Some(&normal),
            false,
            false,
            false,
            false,
            &cn_policy,
            Some(11),
            Some("jp"),
        ));
        // jp <-> hk allowed
        assert!(should_try_p2p_with_peer_in_zone(
            Some(&normal),
            false,
            false,
            false,
            &jp_policy,
            Some(12),
            Some("hk"),
        ));
        // explicit border gateways allowed from cn
        assert!(should_try_p2p_with_peer_in_zone(
            Some(&normal),
            false,
            false,
            false,
            &cn_policy,
            Some(13),
            Some("border-hk"),
        ));
        let cn_with_border = cn_policy.with_border_peer(99);
        assert!(should_try_p2p_with_peer_in_zone(
            Some(&normal),
            false,
            false,
            false,
            &cn_with_border,
            Some(99),
            Some("jp"),
        ));
    }
}
