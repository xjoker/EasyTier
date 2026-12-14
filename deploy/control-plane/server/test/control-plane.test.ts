import { describe, expect, it } from "vitest";
import {
  DOMAIN_CERT,
  canonicalSigningBytes,
  certFingerprint,
  createTrustStore,
  decryptVault,
  deriveEd25519PublicKeyHex,
  deriveVaultKeys,
  encryptVault,
  generateEd25519KeyPair,
  signNodeCertificate,
  signPolicyBundle,
  signRevocationTombstone,
  signRootRotationRecord,
  verifySignedNodeCertificate,
  type NodeCertificate,
  type PolicyBundle,
  type RevocationTombstone,
  type RootRotationRecord,
  type TelemetryReport,
  type VaultPayload,
} from "@easytier-cp/shared";
import { createControlPlaneHandler } from "../src/index.js";
import { MemoryStorage } from "../src/storage.js";

const decoder = new TextDecoder();

describe("easytier-ca cryptographic interop (golden vector)", () => {
  it("matches Rust easytier-ca golden_canonical_signing_vectors byte-for-byte", async () => {
    const rootSeedHex = "11".repeat(32);
    const rootPubHex = await deriveEd25519PublicKeyHex(rootSeedHex);

    expect(rootPubHex).toBe(
      "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
    );

    const cert: NodeCertificate = {
      serial: 42,
      node_id: "edge-01",
      static_pubkey: "22".repeat(32),
      network_id: "mesh-alpha",
      virtual_ips: ["10.10.0.2/24"],
      groups: ["admin", "web"],
      allowed_proxy_cidrs: ["10.20.0.0/16"],
      node_zone: "eu-central",
      role: "admin",
      epoch: 3,
      not_before: 1_700_000_000,
      not_after: 1_700_086_400,
    };

    const signingBytes = canonicalSigningBytes(DOMAIN_CERT, cert);
    const expectedPayload =
      "et-ca/cert/v1\0" +
      '{"allowed_proxy_cidrs":["10.20.0.0/16"],"epoch":3,"groups":["admin","web"],"network_id":"mesh-alpha","node_id":"edge-01","node_zone":"eu-central","not_after":1700086400,"not_before":1700000000,"role":"admin","serial":42,"static_pubkey":"2222222222222222222222222222222222222222222222222222222222222222","virtual_ips":["10.10.0.2/24"]}';

    expect(decoder.decode(signingBytes)).toBe(expectedPayload);

    const signed = await signNodeCertificate(cert, rootSeedHex);
    expect(signed.signature).toBe(
      "f8e7e492fda452d30e0e240bb5e292bd8722bf0a013b16564760606b465be59ca0d4a43139890b11e499c692e632e19248723e7cede12f19ee23ca37a9172407",
    );

    const fp = await certFingerprint(cert);
    expect(fp).toBe(
      "e03e3d97e3dd0a2ec5b90d6ea0a8c21eeb9427229eb69d0d128f387bcf69b590",
    );

    const trust = createTrustStore(rootPubHex);
    const verified = await verifySignedNodeCertificate(signed, trust, "mesh-alpha", 1_700_000_100);
    expect(verified.ok).toBe(true);
  });
});

describe("Zero-Knowledge Vault roundtrip & server storage isolation", () => {
  it("encrypts client-side, rejects wrong master password, and stores zero plaintext keys on server", async () => {
    const storage = new MemoryStorage();
    const handler = createControlPlaneHandler(storage, { nowUnix: () => 1_700_000_000 });

    const rootKey = await generateEd25519KeyPair();
    const standbyKey = await generateEd25519KeyPair();
    const revokeOpsKey = await generateEd25519KeyPair();
    const trustStore = createTrustStore(rootKey.pubkey_hex, standbyKey.pubkey_hex, [
      revokeOpsKey.pubkey_hex,
    ]);

    const payload: VaultPayload = {
      version: 1,
      network_id: "net-zk-test",
      root_key: rootKey,
      standby_root_key: standbyKey,
      revocation_ops_keys: [revokeOpsKey],
      next_serial: 1001,
      next_bundle_seq: 1,
      next_revocation_seq: 1,
      next_rotation_seq: 1,
      current_epoch: 1,
      issued_certs: [],
      revocations: [],
      latest_bundle: null,
      trust_store: trustStore,
      acls_toml: null,
      routes_toml: null,
      dns_seeds: [],
      dns_revocation_zone: "revoke.example.net",
    };

    const masterPassword = "correct-horse-battery-staple-99";
    // Use 100k iterations in test for speed while still passing server minimum
    const derived = await deriveVaultKeys(masterPassword, undefined, 100_000);
    const blob = await encryptVault(payload, derived, 1_700_000_000);

    // Upload encrypted blob to server
    const putRes = await handler(
      new Request("https://cp.example.test/api/vault", {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          "X-Vault-Auth": derived.vaultAuthHash,
        },
        body: JSON.stringify(blob),
      }),
    );
    expect(putRes.status).toBe(200);

    // Inspect EVERY value in server storage: ZERO plaintext key material or master password!
    const allStoredText = Array.from(storage.map.values()).join("\n");
    expect(allStoredText).not.toContain(rootKey.seed_hex);
    expect(allStoredText).not.toContain(standbyKey.seed_hex);
    expect(allStoredText).not.toContain(revokeOpsKey.seed_hex);
    expect(allStoredText).not.toContain(masterPassword);
    // Server doesn't even store raw vaultAuthHash (only SHA-256 of it)
    expect(allStoredText).not.toContain(derived.vaultAuthHash);

    // Wrong password fails both server auth and local decryption
    const wrongDerived = await deriveVaultKeys("wrong-password-1234", blob.kdf.salt_b64, 100_000);
    const badGet = await handler(
      new Request("https://cp.example.test/api/vault", {
        headers: { "X-Vault-Auth": wrongDerived.vaultAuthHash },
      }),
    );
    expect(badGet.status).toBe(401);
    await expect(decryptVault(blob, "wrong-password-1234")).rejects.toThrow(/decryption failed/i);

    // Right password fetches and decrypts identically
    const goodGet = await handler(
      new Request("https://cp.example.test/api/vault", {
        headers: { "X-Vault-Auth": derived.vaultAuthHash },
      }),
    );
    expect(goodGet.status).toBe(200);
    const fetchedBlob = await goodGet.json();
    const { payload: decrypted } = await decryptVault(fetchedBlob, masterPassword);
    expect(decrypted.root_key.seed_hex).toBe(rootKey.seed_hex);
    expect(decrypted.network_id).toBe("net-zk-test");

    // Defense-in-depth: server rejects accidental plaintext private key upload
    const leakRes = await handler(
      new Request("https://cp.example.test/api/vault", {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          "X-Vault-Auth": derived.vaultAuthHash,
        },
        body: JSON.stringify({ ...blob, leaked: { seed_hex: rootKey.seed_hex } }),
      }),
    );
    expect(leakRes.status).toBe(400);
  });
});

describe("Server-side Ed25519 signature verification & anti-rollback enforcement", () => {
  it("rejects tampered/unauthorized bundles, enforces monotonic seq & min_epoch, and validates standby root rotation", async () => {
    const storage = new MemoryStorage();
    let now = 1_700_010_000;
    const handler = createControlPlaneHandler(storage, { nowUnix: () => now });

    const root = await generateEd25519KeyPair();
    const standby = await generateEd25519KeyPair();
    const revokeOps = await generateEd25519KeyPair();
    const trust = createTrustStore(root.pubkey_hex, standby.pubkey_hex, [revokeOps.pubkey_hex]);

    // Init vault so X-Vault-Auth is registered
    const derived = await deriveVaultKeys("test-master-pass-123", undefined, 100_000);
    const dummyBlob = {
      version: 1 as const,
      kdf: { alg: "PBKDF2-SHA256" as const, iterations: 100_000, salt_b64: derived.saltB64 },
      iv_b64: "AAAAAAAAAAAAAAAA",
      ciphertext_b64: "AAAAAAAAAAAAAAAAAAAAAA==",
      updated_at: now,
    };
    expect(
      (
        await handler(
          new Request("https://cp.example.test/api/vault", {
            method: "PUT",
            headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
            body: JSON.stringify(dummyBlob),
          }),
        )
      ).status,
    ).toBe(200);

    // Publish initial trust store
    expect(
      (
        await handler(
          new Request("https://cp.example.test/api/artifacts/trust-store", {
            method: "PUT",
            headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
            body: JSON.stringify(trust),
          }),
        )
      ).status,
    ).toBe(200);

    // 1. Revoke-ops key CANNOT sign PolicyBundle
    const bundle5: PolicyBundle = {
      network_id: "net-prod",
      seq: 5,
      epoch: 2,
      min_epoch: 2,
      not_after: 1_700_100_000,
      revocations: [],
      acls_toml: '[default]\naction = "deny"\n',
      routes_toml: null,
      dns_seeds: ["seed1.example.net"],
    };
    const unauthorizedBundle = await signPolicyBundle(bundle5, revokeOps.seed_hex);
    const unauthRes = await handler(
      new Request("https://cp.example.test/api/artifacts/bundle", {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
        body: JSON.stringify(unauthorizedBundle),
      }),
    );
    expect(unauthRes.status).toBe(400);

    // 2. Tampered root-signed PolicyBundle is REJECTED
    const validBundle5 = await signPolicyBundle(bundle5, root.seed_hex);
    const tamperedBundle5 = {
      ...validBundle5,
      bundle: { ...validBundle5.bundle, min_epoch: 1 },
    };
    const tamperedRes = await handler(
      new Request("https://cp.example.test/api/artifacts/bundle", {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
        body: JSON.stringify(tamperedBundle5),
      }),
    );
    expect(tamperedRes.status).toBe(400);

    // 3. Valid root-signed PolicyBundle seq=5, min_epoch=2 is ACCEPTED
    const okBundleRes = await handler(
      new Request("https://cp.example.test/api/artifacts/bundle", {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
        body: JSON.stringify(validBundle5),
      }),
    );
    expect(okBundleRes.status).toBe(200);

    // Public unauthenticated pull works and sets wildcard CORS on /public/*
    const publicBundleRes = await handler(new Request("https://cp.example.test/public/bundle.json"));
    expect(publicBundleRes.status).toBe(200);
    expect(publicBundleRes.headers.get("access-control-allow-origin")).toBe("*");
    const publicBundle = await publicBundleRes.json();
    expect(publicBundle.bundle.seq).toBe(5);

    // 4. Replay seq=5 and rollback seq=4 are REJECTED with 409
    const replayRes = await handler(
      new Request("https://cp.example.test/api/artifacts/bundle", {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
        body: JSON.stringify(validBundle5),
      }),
    );
    expect(replayRes.status).toBe(409);

    const rollbackBundle4 = await signPolicyBundle({ ...bundle5, seq: 4 }, root.seed_hex);
    const rollbackRes = await handler(
      new Request("https://cp.example.test/api/artifacts/bundle", {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
        body: JSON.stringify(rollbackBundle4),
      }),
    );
    expect(rollbackRes.status).toBe(409);

    // 5. Higher seq=6 with lower min_epoch=1 is REJECTED with 409
    const epochRollback = await signPolicyBundle(
      { ...bundle5, seq: 6, min_epoch: 1 },
      root.seed_hex,
    );
    const epochRollbackRes = await handler(
      new Request("https://cp.example.test/api/artifacts/bundle", {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
        body: JSON.stringify(epochRollback),
      }),
    );
    expect(epochRollbackRes.status).toBe(409);

    // 6. Revoke-ops key CAN sign RevocationTombstone
    const tombstone: RevocationTombstone = {
      network_id: "net-prod",
      serial: 1001,
      cert_fingerprint: "00".repeat(32),
      epoch: 2,
      seq: 1,
      issued_at: now,
      reason: "compromised laptop",
    };
    const signedRev = await signRevocationTombstone(tombstone, revokeOps.seed_hex);
    const revRes = await handler(
      new Request("https://cp.example.test/api/artifacts/revoke", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
        body: JSON.stringify(signedRev),
      }),
    );
    expect(revRes.status).toBe(200);

    // 7. Standby root rotation: active root CANNOT sign it, standby key CAN
    const newRoot = await generateEd25519KeyPair();
    const rotRecord: RootRotationRecord = {
      network_id: "net-prod",
      seq: 1,
      new_root_pubkey: newRoot.pubkey_hex,
      new_revocation_ops_pubkeys: [],
      new_standby_root_pubkey: null,
      issued_at: now,
      reason: "key compromise drill",
    };
    const badRot = await signRootRotationRecord(rotRecord, root.seed_hex);
    expect(
      (
        await handler(
          new Request("https://cp.example.test/api/artifacts/root-rotate", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
            body: JSON.stringify(badRot),
          }),
        )
      ).status,
    ).toBe(400);

    const goodRot = await signRootRotationRecord(rotRecord, standby.seed_hex);
    const goodRotRes = await handler(
      new Request("https://cp.example.test/api/artifacts/root-rotate", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Vault-Auth": derived.vaultAuthHash },
        body: JSON.stringify(goodRot),
      }),
    );
    expect(goodRotRes.status).toBe(200);
    const rotBody = await goodRotRes.json();
    expect(rotBody.trust_store.root_pubkey).toBe(newRoot.pubkey_hex);
  });
});

describe("Telemetry ingestion, global mesh aggregation & security headers", () => {
  it("ingests bearer-authenticated telemetry, aggregates topology, expires stale nodes, and enforces CSP/CORS", async () => {
    const storage = new MemoryStorage();
    let now = 1_700_000_000;
    const handler = createControlPlaneHandler(storage, {
      staticReporterTokens: { "hk-gw-01": "tok-hk-secret", "us-exit-01": "tok-us-secret" },
      telemetryStaleSec: 60,
      nowUnix: () => now,
    });

    // Unauthenticated report rejected
    const unauth = await handler(
      new Request("https://cp.example.test/api/telemetry/report", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://evil.example" },
        body: JSON.stringify({ reporter_id: "hk-gw-01", network_id: "mesh", timestamp: now, nodes: [] }),
      }),
    );
    expect(unauth.status).toBe(401);
    // Strict security headers: no wildcard CORS on /api/*
    expect(unauth.headers.get("access-control-allow-origin")).toBeNull();
    expect(unauth.headers.get("content-security-policy")).toContain("default-src 'self'");
    expect(unauth.headers.get("x-frame-options")).toBe("DENY");

    const hkReport: TelemetryReport = {
      reporter_id: "hk-gw-01",
      network_id: "mesh-global",
      timestamp: now,
      nodes: [
        {
          node_id: "hk-gw-01",
          region: "HK",
          zone: "hk-ix",
          role: "relay",
          virtual_ip: "10.144.0.20",
          tx_bps: 50_000_000,
          rx_bps: 40_000_000,
          links: [
            {
              target_node_id: "us-exit-01",
              protocol: "vless",
              rtt_ms: 135,
              loss_rate: 0.002,
              bandwidth_mbps: 500,
              hops: ["ix-hk", "vless-us"],
              active: true,
            },
          ],
        },
      ],
    };

    const postHk = await handler(
      new Request("https://cp.example.test/api/telemetry/report", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer tok-hk-secret",
        },
        body: JSON.stringify(hkReport),
      }),
    );
    expect(postHk.status).toBe(200);

    const meshRes = await handler(new Request("https://cp.example.test/api/telemetry/mesh"));
    expect(meshRes.status).toBe(200);
    const mesh = await meshRes.json();
    expect(mesh.total_nodes).toBe(1);
    expect(mesh.online_nodes).toBe(1);
    expect(mesh.total_tx_bps).toBe(50_000_000);
    expect(mesh.links).toHaveLength(1);
    expect(mesh.links[0].protocol).toBe("vless");
    expect(mesh.links[0].hops).toEqual(["ix-hk", "vless-us"]);

    // Advance clock past stale threshold (60s)
    now += 120;
    const staleMeshRes = await handler(new Request("https://cp.example.test/api/telemetry/mesh"));
    const staleMesh = await staleMeshRes.json();
    expect(staleMesh.total_nodes).toBe(1);
    expect(staleMesh.online_nodes).toBe(0);
    expect(staleMesh.nodes[0].stale).toBe(true);
    expect(staleMesh.links[0].active).toBe(false);
  });
});
