use easytier_ca::{
    CaError, DOMAIN_BUNDLE, DOMAIN_CERT, DOMAIN_REVOKE, DOMAIN_ROOT_ROTATE, NodeCertificate,
    NodeRole, PolicyBundle, RevocationTombstone, RootRotationRecord, SignedNodeCertificate,
    SignedPolicyBundle, SignedRevocationTombstone, SignedRootRotationRecord, TrustStore,
    canonical_signing_bytes, generate_keypair,
};
use ed25519_dalek::SigningKey;

struct TestPki {
    root_sk: SigningKey,
    standby_sk: SigningKey,
    revoke_ops_sk: SigningKey,
    trust: TrustStore,
}

impl TestPki {
    fn new() -> Self {
        let (root_sk, root_pk) = generate_keypair();
        let (standby_sk, standby_pk) = generate_keypair();
        let (revoke_ops_sk, revoke_ops_pk) = generate_keypair();
        let mut trust = TrustStore::new(root_pk);
        trust.standby_root_pubkey = Some(standby_pk);
        trust.revocation_ops_pubkeys = vec![revoke_ops_pk];
        Self {
            root_sk,
            standby_sk,
            revoke_ops_sk,
            trust,
        }
    }
}

fn sample_cert(static_pubkey: [u8; 32]) -> NodeCertificate {
    NodeCertificate {
        serial: 1001,
        node_id: "node-alpha".to_string(),
        static_pubkey,
        network_id: "net-prod".to_string(),
        virtual_ips: vec!["10.144.0.10/24".to_string()],
        groups: vec!["ops".to_string(), "exit-nodes".to_string()],
        allowed_proxy_cidrs: vec!["192.168.10.0/24".to_string()],
        node_zone: "us-west".to_string(),
        role: NodeRole::Exit,
        epoch: 1,
        not_before: 1_700_000_000,
        not_after: 1_700_086_400,
    }
}

#[test]
fn cert_valid_expired_future_and_tampered() {
    let pki = TestPki::new();
    let node_pk = [0x42u8; 32];
    let cert = sample_cert(node_pk);
    let signed = SignedNodeCertificate::sign(cert, &pki.root_sk).unwrap();

    // Valid inside window (and at exact boundary endpoints).
    signed
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_000_000)
        .unwrap();
    signed
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
        .unwrap();
    signed
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_086_400)
        .unwrap();

    // Future / not yet valid.
    let err = signed
        .verify(&pki.trust, "net-prod", &node_pk, 1_699_999_999)
        .unwrap_err();
    assert!(matches!(err, CaError::NotYetValid { .. }), "got: {err}");

    // Expired.
    let err = signed
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_086_401)
        .unwrap_err();
    assert!(matches!(err, CaError::Expired { .. }), "got: {err}");

    // Network mismatch.
    let err = signed
        .verify(&pki.trust, "net-staging", &node_pk, 1_700_040_000)
        .unwrap_err();
    assert!(matches!(err, CaError::NetworkMismatch { .. }), "got: {err}");

    // Static pubkey mismatch.
    let wrong_pk = [0x99u8; 32];
    let err = signed
        .verify(&pki.trust, "net-prod", &wrong_pk, 1_700_040_000)
        .unwrap_err();
    assert!(matches!(err, CaError::StaticPubkeyMismatch), "got: {err}");

    // Tampered payload field fails signature verification.
    let mut tampered = signed.clone();
    tampered.cert.role = NodeRole::Admin;
    let err = tampered
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
        .unwrap_err();
    assert!(
        matches!(err, CaError::SignatureVerificationFailed),
        "got: {err}"
    );

    // Tampered signature byte fails signature verification.
    let mut bad_sig = signed.clone();
    bad_sig.signature[0] ^= 0xff;
    let err = bad_sig
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
        .unwrap_err();
    assert!(
        matches!(err, CaError::SignatureVerificationFailed),
        "got: {err}"
    );
}

#[test]
fn revoke_ops_key_privilege_separation() {
    let mut pki = TestPki::new();
    let node_pk = [0x55u8; 32];
    let cert = sample_cert(node_pk);

    // 1. revoke-ops key MUST be allowed to sign RevocationTombstone.
    let tombstone = RevocationTombstone {
        network_id: "net-prod".to_string(),
        serial: cert.serial,
        cert_fingerprint: cert.fingerprint().unwrap(),
        epoch: 1,
        seq: 1,
        issued_at: 1_700_001_000,
        reason: "compromised laptop".to_string(),
    };
    let signed_tombstone =
        SignedRevocationTombstone::sign(tombstone.clone(), &pki.revoke_ops_sk).unwrap();
    signed_tombstone.verify(&pki.trust, "net-prod").unwrap();

    // Root key is also allowed to sign RevocationTombstone.
    let root_tombstone = SignedRevocationTombstone::sign(tombstone.clone(), &pki.root_sk).unwrap();
    root_tombstone.verify(&pki.trust, "net-prod").unwrap();

    // Standby key MUST NOT be allowed to sign RevocationTombstone.
    let standby_tombstone =
        SignedRevocationTombstone::sign(tombstone, &pki.standby_sk).unwrap();
    let err = standby_tombstone
        .verify(&pki.trust, "net-prod")
        .unwrap_err();
    assert!(
        matches!(err, CaError::UnauthorizedSigner(_)),
        "got: {err}"
    );

    // 2. CRITICAL: revoke-ops key MUST be REJECTED for NodeCertificate.
    let fake_cert = SignedNodeCertificate::sign(cert.clone(), &pki.revoke_ops_sk).unwrap();
    let err = fake_cert
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
        .unwrap_err();
    assert!(
        matches!(err, CaError::UnauthorizedSigner(_)),
        "got: {err}"
    );

    // Even if an attacker overwrites signer_pubkey with root_pubkey, signature verification fails.
    let mut spoofed_cert = fake_cert.clone();
    spoofed_cert.signer_pubkey = pki.trust.root_pubkey;
    let err = spoofed_cert
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
        .unwrap_err();
    assert!(
        matches!(err, CaError::SignatureVerificationFailed),
        "got: {err}"
    );

    // 3. CRITICAL: revoke-ops key MUST be REJECTED for PolicyBundle.
    let bundle = PolicyBundle {
        network_id: "net-prod".to_string(),
        seq: 1,
        epoch: 1,
        min_epoch: 1,
        not_after: 1_700_100_000,
        revocations: vec![signed_tombstone.clone()],
        acls_toml: None,
        routes_toml: None,
        dns_seeds: vec![],
    };
    let fake_bundle = SignedPolicyBundle::sign(bundle, &pki.revoke_ops_sk).unwrap();
    let err = fake_bundle
        .verify(&pki.trust, "net-prod", 1_700_040_000)
        .unwrap_err();
    assert!(
        matches!(err, CaError::UnauthorizedSigner(_)),
        "got: {err}"
    );

    // 4. Applying the revoke-ops tombstone immediately rejects a valid root-signed cert.
    let valid_cert = SignedNodeCertificate::sign(cert, &pki.root_sk).unwrap();
    valid_cert
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
        .unwrap();
    pki.trust
        .apply_revocation(&signed_tombstone, "net-prod")
        .unwrap();
    let err = valid_cert
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
        .unwrap_err();
    assert!(
        matches!(err, CaError::CertificateRevoked { serial: 1001 }),
        "got: {err}"
    );
}

#[test]
fn policy_bundle_monotonic_seq_and_epoch_enforcement() {
    let mut pki = TestPki::new();
    let node_pk = [0x33u8; 32];
    let cert_epoch1 = sample_cert(node_pk);
    let signed_cert = SignedNodeCertificate::sign(cert_epoch1, &pki.root_sk).unwrap();

    let rev = SignedRevocationTombstone::sign(
        RevocationTombstone {
            network_id: "net-prod".to_string(),
            serial: 2002,
            cert_fingerprint: String::new(),
            epoch: 2,
            seq: 1,
            issued_at: 1_700_005_000,
            reason: "decommissioned".to_string(),
        },
        &pki.revoke_ops_sk,
    )
    .unwrap();

    // Bundle seq=5, min_epoch=2.
    let bundle5 = SignedPolicyBundle::sign(
        PolicyBundle {
            network_id: "net-prod".to_string(),
            seq: 5,
            epoch: 2,
            min_epoch: 2,
            not_after: 1_700_100_000,
            revocations: vec![rev],
            acls_toml: Some("[default]\naction = \"deny\"\n".to_string()),
            routes_toml: None,
            dns_seeds: vec!["seed1.example.net".to_string()],
        },
        &pki.root_sk,
    )
    .unwrap();

    // Expired check fails closed.
    let err = bundle5
        .verify(&pki.trust, "net-prod", 1_700_100_001)
        .unwrap_err();
    assert!(matches!(err, CaError::Expired { .. }), "got: {err}");

    // Applying bundle5 updates min_bundle_seq=5, min_epoch=2, revoked_serials={2002}.
    pki.trust
        .apply_bundle(&bundle5, "net-prod", 1_700_010_000)
        .unwrap();
    assert_eq!(pki.trust.min_bundle_seq, 5);
    assert_eq!(pki.trust.min_epoch, 2);
    assert!(pki.trust.is_revoked(2002));

    // Old epoch=1 cert is now rejected because min_epoch=2.
    let err = signed_cert
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CaError::EpochTooLow {
                cert_epoch: 1,
                min_epoch: 2
            }
        ),
        "got: {err}"
    );

    // Replaying seq=5 (equal) is rejected.
    let err = bundle5
        .verify(&pki.trust, "net-prod", 1_700_010_000)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CaError::SequenceRollback {
                seq: 5,
                current_min: 5
            }
        ),
        "got: {err}"
    );

    // Lower seq=4 is rejected.
    let bundle4 = SignedPolicyBundle::sign(
        PolicyBundle {
            network_id: "net-prod".to_string(),
            seq: 4,
            epoch: 2,
            min_epoch: 2,
            not_after: 1_700_100_000,
            revocations: vec![],
            acls_toml: None,
            routes_toml: None,
            dns_seeds: vec![],
        },
        &pki.root_sk,
    )
    .unwrap();
    let err = bundle4
        .verify(&pki.trust, "net-prod", 1_700_010_000)
        .unwrap_err();
    assert!(matches!(err, CaError::SequenceRollback { .. }), "got: {err}");

    // Higher seq=6 but lower min_epoch=1 is rejected (anti-epoch-rollback).
    let bundle6_bad_epoch = SignedPolicyBundle::sign(
        PolicyBundle {
            network_id: "net-prod".to_string(),
            seq: 6,
            epoch: 2,
            min_epoch: 1,
            not_after: 1_700_100_000,
            revocations: vec![],
            acls_toml: None,
            routes_toml: None,
            dns_seeds: vec![],
        },
        &pki.root_sk,
    )
    .unwrap();
    let err = bundle6_bad_epoch
        .verify(&pki.trust, "net-prod", 1_700_010_000)
        .unwrap_err();
    assert!(matches!(err, CaError::MinEpochRollback { .. }), "got: {err}");
}

#[test]
fn standby_root_rotation_workflow() {
    let mut pki = TestPki::new();
    let (new_root_sk, new_root_pk) = generate_keypair();
    let (new_ops_sk, new_ops_pk) = generate_keypair();
    let node_pk = [0x77u8; 32];

    let old_cert = SignedNodeCertificate::sign(sample_cert(node_pk), &pki.root_sk).unwrap();
    let new_cert = SignedNodeCertificate::sign(sample_cert(node_pk), &new_root_sk).unwrap();

    // Before rotation: old_cert valid, new_cert rejected.
    old_cert
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
        .unwrap();
    assert!(
        new_cert
            .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
            .is_err()
    );

    let record = RootRotationRecord {
        network_id: "net-prod".to_string(),
        seq: 1,
        new_root_pubkey: new_root_pk,
        new_revocation_ops_pubkeys: vec![new_ops_pk],
        new_standby_root_pubkey: None,
        issued_at: 1_700_020_000,
        reason: "root key compromise drill".to_string(),
    };

    // Active root key CANNOT sign a root rotation record.
    let bad_rotation = SignedRootRotationRecord::sign(record.clone(), &pki.root_sk).unwrap();
    let err = bad_rotation.verify(&pki.trust, "net-prod").unwrap_err();
    assert!(
        matches!(err, CaError::UnauthorizedSigner(_)),
        "got: {err}"
    );

    // Standby key signs valid rotation record.
    let rotation = SignedRootRotationRecord::sign(record, &pki.standby_sk).unwrap();
    pki.trust
        .apply_root_rotation(&rotation, "net-prod")
        .unwrap();

    // After rotation: new_cert valid, old_cert rejected.
    new_cert
        .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
        .unwrap();
    assert!(
        old_cert
            .verify(&pki.trust, "net-prod", &node_pk, 1_700_040_000)
            .is_err()
    );

    // Old revoke-ops key is no longer trusted; new revoke-ops key IS trusted.
    let rev = RevocationTombstone {
        network_id: "net-prod".to_string(),
        serial: 9999,
        cert_fingerprint: String::new(),
        epoch: 1,
        seq: 1,
        issued_at: 1_700_021_000,
        reason: "post-rotation revoke".to_string(),
    };
    let old_ops_rev = SignedRevocationTombstone::sign(rev.clone(), &pki.revoke_ops_sk).unwrap();
    assert!(old_ops_rev.verify(&pki.trust, "net-prod").is_err());
    let new_ops_rev = SignedRevocationTombstone::sign(rev, &new_ops_sk).unwrap();
    new_ops_rev.verify(&pki.trust, "net-prod").unwrap();

    // Replaying the same rotation seq=1 is rejected.
    let err = rotation.verify(&pki.trust, "net-prod").unwrap_err();
    assert!(matches!(err, CaError::SequenceRollback { .. }), "got: {err}");
}

/// Golden canonical signing vector test for cross-runtime interop (Rust <-> browser WebCrypto).
///
/// Any external implementation (such as a TypeScript / WebCrypto control plane)
/// can verify its canonical JSON serializer and Ed25519 signer/verifier against
/// these exact byte sequences and hex outputs.
#[test]
fn golden_canonical_signing_vectors() {
    // Fixed deterministic Ed25519 seed (32 bytes of 0x11).
    let root_seed = [0x11u8; 32];
    let root_sk = SigningKey::from_bytes(&root_seed);
    let root_pk = root_sk.verifying_key().to_bytes();

    assert_eq!(
        hex::encode(root_pk),
        "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    );

    let cert = NodeCertificate {
        serial: 42,
        node_id: "edge-01".to_string(),
        static_pubkey: [0x22u8; 32],
        network_id: "mesh-alpha".to_string(),
        virtual_ips: vec!["10.10.0.2/24".to_string()],
        groups: vec!["admin".to_string(), "web".to_string()],
        allowed_proxy_cidrs: vec!["10.20.0.0/16".to_string()],
        node_zone: "eu-central".to_string(),
        role: NodeRole::Admin,
        epoch: 3,
        not_before: 1_700_000_000,
        not_after: 1_700_086_400,
    };

    let cert_signing_bytes = canonical_signing_bytes(DOMAIN_CERT, &cert).unwrap();
    let expected_cert_payload = concat!(
        "et-ca/cert/v1\0",
        r#"{"allowed_proxy_cidrs":["10.20.0.0/16"],"epoch":3,"groups":["admin","web"],"network_id":"mesh-alpha","node_id":"edge-01","node_zone":"eu-central","not_after":1700086400,"not_before":1700000000,"role":"admin","serial":42,"static_pubkey":"2222222222222222222222222222222222222222222222222222222222222222","virtual_ips":["10.10.0.2/24"]}"#
    );
    assert_eq!(
        String::from_utf8(cert_signing_bytes.clone()).unwrap(),
        expected_cert_payload
    );

    let signed_cert = SignedNodeCertificate::sign(cert.clone(), &root_sk).unwrap();
    // Deterministic Ed25519 signature and SHA-256 fingerprint over the exact golden bytes above.
    assert_eq!(
        hex::encode(signed_cert.signature),
        "f8e7e492fda452d30e0e240bb5e292bd8722bf0a013b16564760606b465be59ca0d4a43139890b11e499c692e632e19248723e7cede12f19ee23ca37a9172407"
    );
    assert_eq!(
        cert.fingerprint().unwrap(),
        "e03e3d97e3dd0a2ec5b90d6ea0a8c21eeb9427229eb69d0d128f387bcf69b590"
    );

    // Verify with TrustStore.
    let trust = TrustStore::new(root_pk);
    signed_cert
        .verify(&trust, "mesh-alpha", &[0x22u8; 32], 1_700_000_100)
        .unwrap();

    // Ensure all 4 domain prefixes are distinct and NUL-terminated.
    let domains = [DOMAIN_CERT, DOMAIN_REVOKE, DOMAIN_BUNDLE, DOMAIN_ROOT_ROTATE];
    for d in &domains {
        assert_eq!(d.last(), Some(&0u8));
    }
    assert_ne!(DOMAIN_CERT, DOMAIN_REVOKE);
    assert_ne!(DOMAIN_CERT, DOMAIN_BUNDLE);
    assert_ne!(DOMAIN_CERT, DOMAIN_ROOT_ROTATE);
}

#[test]
fn bundle_rejects_invalid_embedded_revocation() {
    let pki = TestPki::new();
    let (rogue_sk, _) = generate_keypair();
    let rogue_rev = SignedRevocationTombstone::sign(
        RevocationTombstone {
            network_id: "net-prod".to_string(),
            serial: 777,
            cert_fingerprint: String::new(),
            epoch: 1,
            seq: 1,
            issued_at: 1_700_001_000,
            reason: "unauthorized".to_string(),
        },
        &rogue_sk,
    )
    .unwrap();

    let bundle = SignedPolicyBundle::sign(
        PolicyBundle {
            network_id: "net-prod".to_string(),
            seq: 1,
            epoch: 1,
            min_epoch: 1,
            not_after: 1_700_100_000,
            revocations: vec![rogue_rev],
            acls_toml: None,
            routes_toml: None,
            dns_seeds: vec![],
        },
        &pki.root_sk,
    )
    .unwrap();

    let err = bundle
        .verify(&pki.trust, "net-prod", 1_700_002_000)
        .unwrap_err();
    assert!(
        matches!(err, CaError::InvalidEmbeddedRevocation { index: 0, .. }),
        "got: {err}"
    );
}

#[test]
fn root_rotation_fails_without_standby_key() {
    let (root_sk, root_pk) = generate_keypair();
    let (new_root_sk, new_root_pk) = generate_keypair();
    let trust = TrustStore::new(root_pk); // standby_root_pubkey is None

    let record = RootRotationRecord {
        network_id: "net-prod".to_string(),
        seq: 1,
        new_root_pubkey: new_root_pk,
        new_revocation_ops_pubkeys: vec![],
        new_standby_root_pubkey: None,
        issued_at: 1_700_000_000,
        reason: "no standby".to_string(),
    };
    let signed = SignedRootRotationRecord::sign(record, &root_sk).unwrap();
    let err = signed.verify(&trust, "net-prod").unwrap_err();
    assert!(
        matches!(err, CaError::NoStandbyRootConfigured),
        "got: {err}"
    );
    let _ = new_root_sk;
}
