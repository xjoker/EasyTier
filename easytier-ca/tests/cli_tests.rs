use std::fs;
use std::process::Command;

use easytier_ca::{SignedRootRotationRecord, TrustStore};
use tempfile::TempDir;

fn et_ca() -> Command {
    Command::new(env!("CARGO_BIN_EXE_et-ca"))
}

#[test]
fn et_ca_end_to_end_cli_workflow() {
    let dir = TempDir::new().unwrap();
    let ca_dir = dir.path().join("ca");

    // 1. et-ca init
    let out = et_ca()
        .args(["init", "--out-dir", ca_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    for name in [
        "root.key",
        "root.pub",
        "standby.key",
        "standby.pub",
        "revoke-ops.key",
        "revoke-ops.pub",
        "trust-store.json",
    ] {
        assert!(ca_dir.join(name).exists(), "missing {name}");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for key_file in ["root.key", "standby.key", "revoke-ops.key"] {
            let mode = fs::metadata(ca_dir.join(key_file))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{key_file} permissions must be 0600");
        }
    }

    let node_static_pk = "ab".repeat(32);
    let cert_path = dir.path().join("node1.cert.json");

    // 2. et-ca issue-cert
    let out = et_ca()
        .args([
            "issue-cert",
            "--ca-key",
            ca_dir.join("root.key").to_str().unwrap(),
            "--node-id",
            "node-1",
            "--static-pubkey",
            &node_static_pk,
            "--network-id",
            "mesh-1",
            "--serial",
            "500",
            "--vip",
            "10.144.0.5/24",
            "--group",
            "servers",
            "--proxy-cidr",
            "192.168.50.0/24",
            "--zone",
            "ap-east",
            "--role",
            "exit",
            "--epoch",
            "1",
            "--not-before",
            "1700000000",
            "--ttl-hours",
            "24",
            "--out",
            cert_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "issue-cert failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. et-ca verify-cert (valid)
    let out = et_ca()
        .args([
            "verify-cert",
            "--trust",
            ca_dir.join("trust-store.json").to_str().unwrap(),
            "--cert",
            cert_path.to_str().unwrap(),
            "--static-pubkey",
            &node_static_pk,
            "--now",
            "1700003600",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify-cert failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3b. et-ca verify-cert with wrong static pubkey fails
    let wrong_pk = "cd".repeat(32);
    let out = et_ca()
        .args([
            "verify-cert",
            "--trust",
            ca_dir.join("trust-store.json").to_str().unwrap(),
            "--cert",
            cert_path.to_str().unwrap(),
            "--static-pubkey",
            &wrong_pk,
            "--now",
            "1700003600",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "wrong static pubkey must fail");

    // 4. et-ca issue-cert with revoke-ops.key MUST fail verify-cert
    let bad_cert_path = dir.path().join("bad.cert.json");
    let out = et_ca()
        .args([
            "issue-cert",
            "--ca-key",
            ca_dir.join("revoke-ops.key").to_str().unwrap(),
            "--node-id",
            "evil",
            "--static-pubkey",
            &node_static_pk,
            "--network-id",
            "mesh-1",
            "--serial",
            "501",
            "--epoch",
            "1",
            "--not-before",
            "1700000000",
            "--ttl-hours",
            "24",
            "--out",
            bad_cert_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = et_ca()
        .args([
            "verify-cert",
            "--trust",
            ca_dir.join("trust-store.json").to_str().unwrap(),
            "--cert",
            bad_cert_path.to_str().unwrap(),
            "--now",
            "1700003600",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "cert signed by revoke-ops key must be rejected"
    );

    // 5. et-ca revoke using revoke-ops.key
    let rev_path = dir.path().join("revoke-500.json");
    let out = et_ca()
        .args([
            "revoke",
            "--key",
            ca_dir.join("revoke-ops.key").to_str().unwrap(),
            "--network-id",
            "mesh-1",
            "--serial",
            "500",
            "--cert",
            cert_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--seq",
            "1",
            "--reason",
            "key rotation",
            "--out",
            rev_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "revoke failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 6. et-ca sign-bundle embedding the revocation and ACLs
    let acls_path = dir.path().join("acls.toml");
    fs::write(&acls_path, "[default]\naction = \"allow\"\n").unwrap();
    let bundle_path = dir.path().join("bundle-1.json");
    let out = et_ca()
        .args([
            "sign-bundle",
            "--ca-key",
            ca_dir.join("root.key").to_str().unwrap(),
            "--network-id",
            "mesh-1",
            "--seq",
            "1",
            "--epoch",
            "1",
            "--min-epoch",
            "1",
            "--ttl-hours",
            "12",
            "--now",
            "1700000000",
            "--acls",
            acls_path.to_str().unwrap(),
            "--revocations",
            rev_path.to_str().unwrap(),
            "--out",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sign-bundle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 7. et-ca verify-bundle
    let out = et_ca()
        .args([
            "verify-bundle",
            "--trust",
            ca_dir.join("trust-store.json").to_str().unwrap(),
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--now",
            "1700003600",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify-bundle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 8. et-ca rotate-root using standby.key
    let new_root_dir = dir.path().join("ca-v2");
    assert!(
        et_ca()
            .args(["init", "--out-dir", new_root_dir.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .success()
    );
    let rotation_path = dir.path().join("rotation-1.json");
    let out = et_ca()
        .args([
            "rotate-root",
            "--standby-key",
            ca_dir.join("standby.key").to_str().unwrap(),
            "--new-root-pub",
            new_root_dir.join("root.pub").to_str().unwrap(),
            "--new-revoke-ops-pub",
            new_root_dir.join("revoke-ops.pub").to_str().unwrap(),
            "--network-id",
            "mesh-1",
            "--seq",
            "1",
            "--out",
            rotation_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rotate-root failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut trust: TrustStore =
        serde_json::from_str(&fs::read_to_string(ca_dir.join("trust-store.json")).unwrap())
            .unwrap();
    let rotation: SignedRootRotationRecord =
        serde_json::from_str(&fs::read_to_string(&rotation_path).unwrap()).unwrap();
    trust.apply_root_rotation(&rotation, "mesh-1").unwrap();
    assert_eq!(trust.root_pubkey, rotation.record.new_root_pubkey);
}
