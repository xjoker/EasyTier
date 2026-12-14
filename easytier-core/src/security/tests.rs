use std::sync::{Arc, Mutex};
use std::time::Duration;

use easytier_ca::{
    NodeCertificate, NodeRole, PolicyBundle, RevocationTombstone, RootRotationRecord,
    SignedNodeCertificate, SignedPolicyBundle, SignedRevocationTombstone, SignedRootRotationRecord,
    TrustStore, generate_keypair,
};

use crate::config::AuthMode;
use crate::config::toml::TomlConfig;
use crate::packet::PacketType;
use crate::security::{
    BundlePoller, BundlePullError, EvictionEvent, GossipError, MAX_BUNDLE_BYTES,
    RevocationGossipState, TrustError, TrustManager, apply_dns_epoch_txt, build_gossip_packet,
    inject_tombstone_json, parse_and_apply_bundle_bytes, parse_dns_epoch_txt, parse_gossip_payload,
};

const NET_ID: &str = "test-zero-trust-mesh";
const NOW: u64 = 1_750_000_000;

fn sample_cert(serial: u64, static_pubkey: [u8; 32], epoch: u64) -> NodeCertificate {
    NodeCertificate {
        serial,
        node_id: format!("node-{serial}"),
        static_pubkey,
        network_id: NET_ID.to_string(),
        virtual_ips: vec!["10.144.0.10/24".to_string()],
        groups: vec!["ops".to_string(), "edge".to_string()],
        allowed_proxy_cidrs: vec!["10.200.0.0/16".to_string()],
        node_zone: "zone-a".to_string(),
        role: NodeRole::Client,
        epoch,
        not_before: NOW - 60,
        not_after: NOW + 3600,
    }
}

#[test]
fn valid_ca_cert_accepted_and_invalid_certs_rejected_in_ca_strict_mode() {
    let (root_sk, root_pk) = generate_keypair();
    let (other_sk, _) = generate_keypair();
    let trust_store = TrustStore::new(root_pk);
    let tm = TrustManager::new(NET_ID, AuthMode::CaStrict, trust_store, None).unwrap();

    let static_key = [0x42u8; 32];
    let cert = sample_cert(101, static_key, 1);
    let signed = SignedNodeCertificate::sign(cert.clone(), &root_sk).unwrap();
    let cert_json = serde_json::to_vec(&signed).unwrap();

    // Valid certificate is accepted.
    let verified = tm
        .verify_peer_cert(&cert_json, NET_ID, &static_key, NOW)
        .expect("valid cert must pass");
    assert_eq!(verified.cert.serial, 101);
    assert_eq!(verified.cert.node_zone, "zone-a");

    // Wrong Noise static public key is rejected.
    let wrong_static = [0x99u8; 32];
    assert!(
        tm.verify_peer_cert(&cert_json, NET_ID, &wrong_static, NOW)
            .is_err()
    );

    // Expired certificate is rejected.
    assert!(
        tm.verify_peer_cert(&cert_json, NET_ID, &static_key, NOW + 7200)
            .is_err()
    );

    // Tampered certificate payload is rejected.
    let mut tampered = signed.clone();
    tampered.cert.groups.push("superadmin".to_string());
    let tampered_json = serde_json::to_vec(&tampered).unwrap();
    assert!(
        tm.verify_peer_cert(&tampered_json, NET_ID, &static_key, NOW)
            .is_err()
    );

    // Certificate signed by unauthorized key is rejected.
    let forged = SignedNodeCertificate::sign(cert, &other_sk).unwrap();
    let forged_json = serde_json::to_vec(&forged).unwrap();
    assert!(
        tm.verify_peer_cert(&forged_json, NET_ID, &static_key, NOW)
            .is_err()
    );
}

#[test]
fn revoke_ops_tombstone_dedup_persist_and_eviction_callback() {
    let (root_sk, root_pk) = generate_keypair();
    let (ops_sk, ops_pk) = generate_keypair();
    let (rogue_sk, _) = generate_keypair();

    let mut trust_store = TrustStore::new(root_pk);
    trust_store.revocation_ops_pubkeys.push(ops_pk);

    let dir = tempfile::tempdir().unwrap();
    let rev_path = dir.path().join("revocations.json");

    let tm = TrustManager::new(
        NET_ID,
        AuthMode::CaStrict,
        trust_store.clone(),
        Some(rev_path.clone()),
    )
    .unwrap();

    let events: Arc<Mutex<Vec<EvictionEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_clone = events.clone();
    tm.register_eviction_callback(Arc::new(move |ev| {
        events_clone.lock().unwrap().push(ev);
    }));

    let static_key = [0x11u8; 32];
    let cert = sample_cert(555, static_key, 1);
    let signed_cert = SignedNodeCertificate::sign(cert.clone(), &root_sk).unwrap();
    let cert_json = serde_json::to_vec(&signed_cert).unwrap();
    tm.verify_peer_cert(&cert_json, NET_ID, &static_key, NOW)
        .unwrap();
    tm.register_peer_cert(77, cert.clone());
    assert_eq!(tm.peers_for_serial(555), vec![77]);

    // Unauthorized signer is rejected.
    let bad_tomb = SignedRevocationTombstone::sign(
        RevocationTombstone {
            network_id: NET_ID.to_string(),
            serial: 555,
            cert_fingerprint: cert.fingerprint().unwrap(),
            epoch: 1,
            seq: 1,
            issued_at: NOW,
            reason: "forged".to_string(),
        },
        &rogue_sk,
    )
    .unwrap();
    assert!(tm.apply_tombstone(bad_tomb).is_err());

    // Delegated revocation-ops signed tombstone is accepted, persisted, and triggers callback.
    let valid_tomb = SignedRevocationTombstone::sign(
        RevocationTombstone {
            network_id: NET_ID.to_string(),
            serial: 555,
            cert_fingerprint: cert.fingerprint().unwrap(),
            epoch: 1,
            seq: 1,
            issued_at: NOW,
            reason: "compromised laptop".to_string(),
        },
        &ops_sk,
    )
    .unwrap();
    assert!(tm.apply_tombstone(valid_tomb.clone()).unwrap());
    // Duplicate tombstone is deduplicated (returns false, no duplicate callback).
    assert!(!tm.apply_tombstone(valid_tomb).unwrap());

    let recorded = events.lock().unwrap().clone();
    assert_eq!(recorded, vec![EvictionEvent::RevokedSerials(vec![555])]);

    // Cert is now rejected immediately.
    assert!(
        tm.verify_peer_cert(&cert_json, NET_ID, &static_key, NOW)
            .is_err()
    );

    // Persisted file exists with 0600 permissions on Unix and survives restart.
    assert!(rev_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&rev_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let tm_reloaded =
        TrustManager::new(NET_ID, AuthMode::CaStrict, trust_store, Some(rev_path)).unwrap();
    assert!(tm_reloaded.is_revoked(555));
    assert!(
        tm_reloaded
            .verify_peer_cert(&cert_json, NET_ID, &static_key, NOW)
            .is_err()
    );
}

#[test]
fn revocation_gossip_packet_and_rate_limiting() {
    assert!((PacketType::RevocationGossip as u8) == 24);
    assert!((PacketType::RevocationGossip as u8) < 64);

    let (root_sk, root_pk) = generate_keypair();
    let tm = TrustManager::new(NET_ID, AuthMode::Hybrid, TrustStore::new(root_pk), None).unwrap();
    let gossip = RevocationGossipState::new(Duration::from_secs(60), 2);

    let tomb1 = SignedRevocationTombstone::sign(
        RevocationTombstone {
            network_id: NET_ID.to_string(),
            serial: 10,
            cert_fingerprint: "fp10".to_string(),
            epoch: 1,
            seq: 1,
            issued_at: NOW,
            reason: "revoke 10".to_string(),
        },
        &root_sk,
    )
    .unwrap();

    let pkt = build_gossip_packet(1, 2, &tomb1).unwrap();
    assert_eq!(
        pkt.peer_manager_header().unwrap().packet_type,
        PacketType::RevocationGossip as u8
    );
    let parsed = parse_gossip_payload(pkt.payload()).unwrap();
    assert_eq!(parsed.tombstone.serial, 10);

    // First inbound gossip returns Some(tombstone).
    let res1 = gossip
        .handle_inbound_gossip(&tm, 1, pkt.payload())
        .unwrap();
    assert!(res1.is_some());

    // Second inbound gossip with same tombstone is deduplicated -> None.
    let res2 = gossip
        .handle_inbound_gossip(&tm, 1, pkt.payload())
        .unwrap();
    assert!(res2.is_none());

    // Third inbound gossip from same peer within window hits rate limit.
    let err = gossip
        .handle_inbound_gossip(&tm, 1, pkt.payload())
        .unwrap_err();
    assert!(matches!(err, GossipError::RateLimited { peer_id: 1 }));
}

#[test]
fn pull_bundle_anti_rollback_size_cap_and_revocations() {
    let (root_sk, root_pk) = generate_keypair();
    let (ops_sk, ops_pk) = generate_keypair();
    let mut store = TrustStore::new(root_pk);
    store.revocation_ops_pubkeys.push(ops_pk);
    let tm = TrustManager::new(NET_ID, AuthMode::CaStrict, store, None).unwrap();

    let rev = SignedRevocationTombstone::sign(
        RevocationTombstone {
            network_id: NET_ID.to_string(),
            serial: 888,
            cert_fingerprint: "fp888".to_string(),
            epoch: 2,
            seq: 1,
            issued_at: NOW,
            reason: "bundle revoke".to_string(),
        },
        &ops_sk,
    )
    .unwrap();

    let bundle_v1 = SignedPolicyBundle::sign(
        PolicyBundle {
            network_id: NET_ID.to_string(),
            seq: 5,
            epoch: 2,
            min_epoch: 2,
            not_after: NOW + 3600,
            revocations: vec![rev.clone()],
            acls_toml: None,
            routes_toml: None,
            dns_seeds: vec![],
        },
        &root_sk,
    )
    .unwrap();
    let bytes_v1 = serde_json::to_vec(&bundle_v1).unwrap();

    let outcome = parse_and_apply_bundle_bytes(&tm, &bytes_v1, NOW).unwrap();
    assert_eq!(outcome.bundle_seq, 5);
    assert_eq!(outcome.min_epoch, 2);
    assert_eq!(outcome.newly_revoked_serials, vec![888]);
    assert!(tm.is_revoked(888));
    assert_eq!(tm.min_bundle_seq(), 5);

    // Anti-rollback: replaying seq == 5 or seq < 5 is rejected.
    assert!(parse_and_apply_bundle_bytes(&tm, &bytes_v1, NOW).is_err());

    let bundle_old = SignedPolicyBundle::sign(
        PolicyBundle {
            network_id: NET_ID.to_string(),
            seq: 4,
            epoch: 2,
            min_epoch: 2,
            not_after: NOW + 3600,
            revocations: vec![],
            acls_toml: None,
            routes_toml: None,
            dns_seeds: vec![],
        },
        &root_sk,
    )
    .unwrap();
    let bytes_old = serde_json::to_vec(&bundle_old).unwrap();
    assert!(parse_and_apply_bundle_bytes(&tm, &bytes_old, NOW).is_err());

    // Oversized body (> 1 MiB) is rejected before parsing.
    let oversized = vec![b' '; MAX_BUNDLE_BYTES + 1];
    let err = parse_and_apply_bundle_bytes(&tm, &oversized, NOW).unwrap_err();
    assert!(matches!(err, BundlePullError::BodyTooLarge { .. }));

    // Non-HTTPS URL rejected by BundlePoller.
    let err = BundlePoller::new("http://example.invalid/bundle.json", 30, tm.clone(), None)
        .err()
        .expect("http scheme must fail");
    assert!(matches!(err, BundlePullError::InsecureScheme(_)));

    // Local CLI/RPC tombstone injection hook works.
    let rev2 = SignedRevocationTombstone::sign(
        RevocationTombstone {
            network_id: NET_ID.to_string(),
            serial: 889,
            cert_fingerprint: "fp889".to_string(),
            epoch: 2,
            seq: 2,
            issued_at: NOW,
            reason: "cli inject".to_string(),
        },
        &ops_sk,
    )
    .unwrap();
    let rev2_json = serde_json::to_vec(&rev2).unwrap();
    assert!(inject_tombstone_json(&tm, &rev2_json).unwrap().is_some());
    assert!(tm.is_revoked(889));

    // DNS TXT epoch parsing & monotonic bump hook.
    assert_eq!(parse_dns_epoch_txt("v=et-epoch1; min_epoch=7"), Some(7));
    assert_eq!(apply_dns_epoch_txt(&tm, "v=et-epoch1; min_epoch=7").unwrap(), Some(7));
    assert_eq!(tm.min_epoch(), 7);
    assert_eq!(apply_dns_epoch_txt(&tm, "v=et-epoch1; min_epoch=5").unwrap(), None);
}

#[test]
fn epoch_psk_derivation_and_dual_epoch_grace_window() {
    // Legacy mode (epoch == 0) keeps [0u8; 32] for 100% wire compatibility.
    assert_eq!(TrustManager::derive_epoch_psk(NET_ID, 0), [0u8; 32]);

    // Non-zero epochs produce distinct non-zero 32-byte digests.
    let psk1 = TrustManager::derive_epoch_psk(NET_ID, 1);
    let psk2 = TrustManager::derive_epoch_psk(NET_ID, 2);
    let psk_other_net = TrustManager::derive_epoch_psk("other-net", 1);
    assert_ne!(psk1, [0u8; 32]);
    assert_ne!(psk1, psk2);
    assert_ne!(psk1, psk_other_net);

    // Dual-epoch grace window [epoch, next_epoch].
    let (_, root_pk) = generate_keypair();
    let tm = TrustManager::new(NET_ID, AuthMode::Hybrid, TrustStore::new(root_pk), None).unwrap();
    assert_eq!(tm.select_handshake_epoch(None).unwrap(), 0);

    tm.set_epochs(3, Some(4));
    assert_eq!(tm.accepted_epochs(), vec![3, 4]);
    assert_eq!(tm.select_handshake_epoch(Some(3)).unwrap(), 3);
    assert_eq!(tm.select_handshake_epoch(Some(4)).unwrap(), 4);
    assert!(matches!(
        tm.select_handshake_epoch(Some(2)),
        Err(TrustError::EpochNotAccepted { peer_epoch: 2, .. })
    ));
    assert!(matches!(
        tm.select_handshake_epoch(Some(5)),
        Err(TrustError::EpochNotAccepted { peer_epoch: 5, .. })
    ));
}

#[test]
fn root_rotation_persists_and_rotates_active_root() {
    let (_, root_pk) = generate_keypair();
    let (standby_sk, standby_pk) = generate_keypair();
    let (new_root_sk, new_root_pk) = generate_keypair();

    let mut store = TrustStore::new(root_pk);
    store.standby_root_pubkey = Some(standby_pk);

    let dir = tempfile::tempdir().unwrap();
    let rev_path = dir.path().join("revocations.json");
    let tm = TrustManager::new(NET_ID, AuthMode::CaStrict, store.clone(), Some(rev_path.clone()))
        .unwrap();

    let rot = SignedRootRotationRecord::sign(
        RootRotationRecord {
            network_id: NET_ID.to_string(),
            seq: 1,
            new_root_pubkey: new_root_pk,
            new_revocation_ops_pubkeys: vec![],
            new_standby_root_pubkey: None,
            issued_at: NOW,
            reason: "scheduled root rotation".to_string(),
        },
        &standby_sk,
    )
    .unwrap();
    assert!(tm.apply_root_rotation(rot).unwrap());

    // Certificate signed by the new root is now accepted.
    let static_key = [0x77u8; 32];
    let cert = sample_cert(901, static_key, 1);
    let signed = SignedNodeCertificate::sign(cert, &new_root_sk).unwrap();
    let json = serde_json::to_vec(&signed).unwrap();
    tm.verify_peer_cert(&json, NET_ID, &static_key, NOW).unwrap();

    // Reloaded TrustManager replays the persisted root rotation.
    let reloaded = TrustManager::new(NET_ID, AuthMode::CaStrict, store, Some(rev_path)).unwrap();
    reloaded
        .verify_peer_cert(&json, NET_ID, &static_key, NOW)
        .unwrap();
}

#[test]
fn security_toml_config_defaults_off_and_parses_fields() {
    assert!(TomlConfig::default().security().is_none());

    let parsed = TomlConfig::new_from_str(
        r#"
[security]
auth_mode = "ca-strict"
trust_store_path = "/etc/easytier/trust.json"
cert_path = "/etc/easytier/node.cert.json"
revocation_store_path = "/var/lib/easytier/revocations.json"
bundle_url = "https://policy.example.invalid/bundle.json"
bundle_poll_secs = 120
epoch = 2
next_epoch = 3
dns_epoch_txt_domain = "_epoch.example.invalid"
"#,
    )
    .unwrap();
    let sec = parsed.security().unwrap();
    assert_eq!(sec.auth_mode, AuthMode::CaStrict);
    assert_eq!(sec.bundle_poll_secs, 120);
    assert_eq!(sec.epoch, 2);
    assert_eq!(sec.next_epoch, Some(3));
    assert_eq!(
        sec.dns_epoch_txt_domain.as_deref(),
        Some("_epoch.example.invalid")
    );

    // Unknown fields in [security] are rejected.
    assert!(TomlConfig::new_from_str("[security]\nunknown_key = true\n").is_err());
}
