import { reactive } from "vue";
import {
  DEFAULT_PBKDF2_ITERATIONS,
  applyBundleToTrustStore,
  applyRevocationToTrustStore,
  applyRootRotationToTrustStore,
  certFingerprint,
  createTrustStore,
  decryptVault,
  deriveEd25519PublicKeyHex,
  deriveVaultKeys,
  encryptVault,
  generateEd25519KeyPair,
  parseKey32Hex,
  signNodeCertificate,
  signPolicyBundle,
  signRevocationTombstone,
  signRootRotationRecord,
  type AggregatedMeshState,
  type DerivedVaultKeys,
  type EncryptedVaultBlob,
  type NodeCertificate,
  type NodeRole,
  type PolicyBundle,
  type RevocationTombstone,
  type RootRotationRecord,
  type SignedNodeCertificate,
  type SignedPolicyBundle,
  type SignedRevocationTombstone,
  type SignedRootRotationRecord,
  type VaultPayload,
} from "@easytier-cp/shared";

export type ActiveTab = "mesh" | "pki" | "policy" | "settings";

export interface LastRevocationEvidence {
  signed: SignedRevocationTombstone;
  dnsTxtRecord: string;
  cliPushCommand: string;
  publishedToServer: boolean;
}

export interface SessionState {
  activeTab: ActiveTab;
  selectedNodeId: string | null;
  serverReachable: boolean;
  offlineMode: boolean;
  vaultInitializedOnServer: boolean | null;
  vaultUnlocked: boolean;
  vault: VaultPayload | null;
  derivedKeys: DerivedVaultKeys | null;
  encryptedBackup: EncryptedVaultBlob | null;
  mesh: AggregatedMeshState | null;
  reporters: Array<{ reporter_id: string; created_at: number }>;
  statusMessage: string | null;
  errorMessage: string | null;
  lastRevocation: LastRevocationEvidence | null;
  busy: boolean;
}

function readUrlParams(): { tab: ActiveTab; node: string | null } {
  const params = new URLSearchParams(window.location.search);
  const rawTab = params.get("tab");
  const tab: ActiveTab =
    rawTab === "pki" || rawTab === "policy" || rawTab === "settings" ? rawTab : "mesh";
  const node = params.get("node");
  return { tab, node: node || null };
}

function syncUrl(tab: ActiveTab, node: string | null): void {
  const url = new URL(window.location.href);
  url.searchParams.set("tab", tab);
  if (node) {
    url.searchParams.set("node", node);
  } else {
    url.searchParams.delete("node");
  }
  window.history.pushState({}, "", url.toString());
}

const initial = readUrlParams();

export const session = reactive<SessionState>({
  activeTab: initial.tab,
  selectedNodeId: initial.node,
  serverReachable: true,
  offlineMode: false,
  vaultInitializedOnServer: null,
  vaultUnlocked: false,
  vault: null,
  derivedKeys: null,
  encryptedBackup: null,
  mesh: null,
  reporters: [],
  statusMessage: null,
  errorMessage: null,
  lastRevocation: null,
  busy: false,
});

let pollTimer: number | null = null;

export function setTab(tab: ActiveTab): void {
  session.activeTab = tab;
  syncUrl(tab, session.selectedNodeId);
}

export function selectNode(nodeId: string | null): void {
  session.selectedNodeId = nodeId;
  syncUrl(session.activeTab, nodeId);
}

export function clearNotice(): void {
  session.statusMessage = null;
  session.errorMessage = null;
}

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { "Content-Type": "application/json", ...extra };
  if (session.derivedKeys?.vaultAuthHash) {
    headers["X-Vault-Auth"] = session.derivedKeys.vaultAuthHash;
  }
  return headers;
}

export async function refreshHealthAndMeta(): Promise<void> {
  try {
    const res = await fetch("/api/vault/meta");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as { initialized: boolean };
    session.serverReachable = true;
    session.offlineMode = false;
    session.vaultInitializedOnServer = data.initialized;
  } catch {
    session.serverReachable = false;
    session.offlineMode = true;
  }
}

export async function refreshMesh(): Promise<void> {
  try {
    const res = await fetch("/api/telemetry/mesh", {
      headers: session.derivedKeys ? { "X-Vault-Auth": session.derivedKeys.vaultAuthHash } : {},
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    session.mesh = (await res.json()) as AggregatedMeshState;
    session.serverReachable = true;
  } catch {
    // Keep last known mesh or stay in offline-degraded mode
    session.serverReachable = false;
  }
}

export function startSessionPolling(): void {
  if (pollTimer !== null) return;
  window.addEventListener("popstate", () => {
    const p = readUrlParams();
    session.activeTab = p.tab;
    session.selectedNodeId = p.node;
  });
  void refreshHealthAndMeta();
  void refreshMesh();
  pollTimer = window.setInterval(() => {
    void refreshMesh();
  }, 10_000);
}

export async function initNewVault(params: {
  masterPassword: string;
  networkId: string;
  dnsRevocationZone: string;
  importRootSeed?: string;
  importStandbySeed?: string;
  importRevokeOpsSeed?: string;
  bootstrapToken?: string;
}): Promise<void> {
  session.busy = true;
  clearNotice();
  try {
    const rootKey = params.importRootSeed?.trim()
      ? {
          seed_hex: parseKey32Hex(params.importRootSeed),
          pubkey_hex: await deriveEd25519PublicKeyHex(parseKey32Hex(params.importRootSeed)),
        }
      : await generateEd25519KeyPair();

    const standbyKey = params.importStandbySeed?.trim()
      ? {
          seed_hex: parseKey32Hex(params.importStandbySeed),
          pubkey_hex: await deriveEd25519PublicKeyHex(parseKey32Hex(params.importStandbySeed)),
        }
      : await generateEd25519KeyPair();

    const revokeOpsKey = params.importRevokeOpsSeed?.trim()
      ? {
          seed_hex: parseKey32Hex(params.importRevokeOpsSeed),
          pubkey_hex: await deriveEd25519PublicKeyHex(parseKey32Hex(params.importRevokeOpsSeed)),
        }
      : await generateEd25519KeyPair();

    const trustStore = createTrustStore(rootKey.pubkey_hex, standbyKey.pubkey_hex, [
      revokeOpsKey.pubkey_hex,
    ]);

    const payload: VaultPayload = {
      version: 1,
      network_id: params.networkId.trim() || "mesh-prod",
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
      dns_revocation_zone: params.dnsRevocationZone.trim() || "revoke.mesh.example.net",
    };

    const derived = await deriveVaultKeys(params.masterPassword, undefined, DEFAULT_PBKDF2_ITERATIONS);
    const encrypted = await encryptVault(payload, derived);

    session.vault = payload;
    session.derivedKeys = derived;
    session.encryptedBackup = encrypted;
    session.vaultUnlocked = true;

    // Attempt to sync encrypted vault + initial trust-store to control-plane server
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "X-Vault-Auth": derived.vaultAuthHash,
      };
      if (params.bootstrapToken?.trim()) {
        headers["X-Bootstrap-Token"] = params.bootstrapToken.trim();
      }
      const putVault = await fetch("/api/vault", {
        method: "PUT",
        headers,
        body: JSON.stringify(encrypted),
      });
      if (!putVault.ok) {
        const err = (await putVault.json()) as { error?: string };
        throw new Error(err.error ?? `Vault sync failed (${putVault.status})`);
      }
      const putTrust = await fetch("/api/artifacts/trust-store", {
        method: "PUT",
        headers: authHeaders(),
        body: JSON.stringify(trustStore),
      });
      if (!putTrust.ok) {
        const err = (await putTrust.json()) as { error?: string };
        throw new Error(err.error ?? `Trust store publish failed (${putTrust.status})`);
      }
      session.vaultInitializedOnServer = true;
      session.offlineMode = false;
      session.statusMessage = "Zero-knowledge vault initialized, encrypted locally, and synced.";
    } catch (syncErr) {
      session.offlineMode = true;
      session.statusMessage = `Vault initialized in offline-degraded mode (${(syncErr as Error).message}). You can still sign & export JSON artifacts locally.`;
    }
  } catch (err) {
    session.errorMessage = (err as Error).message;
  } finally {
    session.busy = false;
  }
}

export async function unlockServerVault(masterPassword: string): Promise<void> {
  session.busy = true;
  clearNotice();
  try {
    const metaRes = await fetch("/api/vault/meta");
    if (!metaRes.ok) throw new Error(`Cannot fetch vault metadata (${metaRes.status})`);
    const meta = (await metaRes.json()) as {
      initialized: boolean;
      kdf?: { alg: "PBKDF2-SHA256"; iterations: number; salt_b64: string };
    };
    if (!meta.initialized || !meta.kdf) {
      throw new Error("No vault exists on server yet. Initialize a new vault first.");
    }

    const derived = await deriveVaultKeys(masterPassword, meta.kdf.salt_b64, meta.kdf.iterations);
    const vaultRes = await fetch("/api/vault", {
      headers: { "X-Vault-Auth": derived.vaultAuthHash },
    });
    if (!vaultRes.ok) {
      throw new Error("Master password rejected by server (invalid vault auth hash)");
    }
    const blob = (await vaultRes.json()) as EncryptedVaultBlob;
    const { payload } = await decryptVault(blob, masterPassword);

    session.vault = payload;
    session.derivedKeys = derived;
    session.encryptedBackup = blob;
    session.vaultUnlocked = true;
    session.offlineMode = false;
    session.statusMessage = "Vault unlocked in browser memory (zero private keys leave browser).";
    void refreshReporters();
  } catch (err) {
    session.errorMessage = (err as Error).message;
  } finally {
    session.busy = false;
  }
}

export async function unlockOfflineBackup(blobJson: string, masterPassword: string): Promise<void> {
  session.busy = true;
  clearNotice();
  try {
    const blob = JSON.parse(blobJson) as EncryptedVaultBlob;
    const { payload, derived } = await decryptVault(blob, masterPassword);
    session.vault = payload;
    session.derivedKeys = derived;
    session.encryptedBackup = blob;
    session.vaultUnlocked = true;
    session.statusMessage = "Offline encrypted vault backup unlocked locally.";
  } catch (err) {
    session.errorMessage = (err as Error).message;
  } finally {
    session.busy = false;
  }
}

export function lockVault(): void {
  session.vault = null;
  session.derivedKeys = null;
  session.vaultUnlocked = false;
  session.lastRevocation = null;
  session.statusMessage = "Vault locked and keys cleared from browser memory.";
}

export async function syncEncryptedVault(): Promise<boolean> {
  if (!session.vault || !session.derivedKeys) return false;
  const encrypted = await encryptVault(session.vault, session.derivedKeys);
  session.encryptedBackup = encrypted;
  try {
    const res = await fetch("/api/vault", {
      method: "PUT",
      headers: authHeaders(),
      body: JSON.stringify(encrypted),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    session.offlineMode = false;
    return true;
  } catch {
    session.offlineMode = true;
    return false;
  }
}

export async function issueNodeCertificate(input: {
  node_id: string;
  static_pubkey: string;
  virtual_ips: string[];
  groups: string[];
  allowed_proxy_cidrs: string[];
  node_zone: string;
  role: NodeRole;
  ttlHours: number;
}): Promise<SignedNodeCertificate | null> {
  if (!session.vault) return null;
  session.busy = true;
  clearNotice();
  try {
    const pubHex = parseKey32Hex(input.static_pubkey);
    const now = Math.floor(Date.now() / 1000);
    const cert: NodeCertificate = {
      serial: session.vault.next_serial,
      node_id: input.node_id.trim(),
      static_pubkey: pubHex,
      network_id: session.vault.network_id,
      virtual_ips: input.virtual_ips.filter(Boolean),
      groups: input.groups.filter(Boolean),
      allowed_proxy_cidrs: input.allowed_proxy_cidrs.filter(Boolean),
      node_zone: input.node_zone.trim() || "us-west",
      role: input.role,
      epoch: session.vault.current_epoch,
      not_before: now - 60,
      not_after: now + Math.max(1, input.ttlHours) * 3600,
    };

    const signed = await signNodeCertificate(cert, session.vault.root_key.seed_hex);
    session.vault.next_serial += 1;
    session.vault.issued_certs = [
      signed,
      ...session.vault.issued_certs.filter((c) => c.cert.node_id !== cert.node_id),
    ];

    let published = false;
    try {
      const res = await fetch(`/api/artifacts/certs/${encodeURIComponent(cert.node_id)}`, {
        method: "PUT",
        headers: authHeaders(),
        body: JSON.stringify(signed),
      });
      if (!res.ok) {
        const err = (await res.json()) as { error?: string };
        throw new Error(err.error ?? `HTTP ${res.status}`);
      }
      published = true;
    } catch (e) {
      session.offlineMode = true;
      session.statusMessage = `Certificate #${cert.serial} signed locally (server sync skipped: ${(e as Error).message}).`;
    }

    await syncEncryptedVault();
    if (published) {
      session.statusMessage = `Issued & published certificate #${cert.serial} for ${cert.node_id}.`;
    }
    return signed;
  } catch (err) {
    session.errorMessage = (err as Error).message;
    return null;
  } finally {
    session.busy = false;
  }
}

export async function revokeCertificate(
  signedCert: SignedNodeCertificate,
  reason: string,
): Promise<LastRevocationEvidence | null> {
  if (!session.vault) return null;
  session.busy = true;
  clearNotice();
  try {
    const signingSeed =
      session.vault.revocation_ops_keys[0]?.seed_hex ?? session.vault.root_key.seed_hex;
    const fp = await certFingerprint(signedCert.cert);
    const now = Math.floor(Date.now() / 1000);
    const tombstone: RevocationTombstone = {
      network_id: session.vault.network_id,
      serial: signedCert.cert.serial,
      cert_fingerprint: fp,
      epoch: session.vault.current_epoch,
      seq: session.vault.next_revocation_seq,
      issued_at: now,
      reason: reason.trim() || "operator eviction",
    };

    const signed = await signRevocationTombstone(tombstone, signingSeed);
    session.vault.next_revocation_seq += 1;
    session.vault.revocations = [
      signed,
      ...session.vault.revocations.filter((r) => r.tombstone.serial !== tombstone.serial),
    ];
    session.vault.trust_store = applyRevocationToTrustStore(session.vault.trust_store, signed);

    let publishedToServer = false;
    try {
      const res = await fetch("/api/artifacts/revoke", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify(signed),
      });
      if (!res.ok) {
        const err = (await res.json()) as { error?: string };
        throw new Error(err.error ?? `HTTP ${res.status}`);
      }
      publishedToServer = true;
    } catch {
      session.offlineMode = true;
    }

    await syncEncryptedVault();

    const zone = session.vault.dns_revocation_zone || "revoke.mesh.example.net";
    const dnsTxtRecord = `_et-revoke.${tombstone.serial}.${zone}. 60 IN TXT "v=1;net=${tombstone.network_id};serial=${tombstone.serial};seq=${tombstone.seq};sig=${signed.signature.slice(0, 32)}..."`;
    const cliPushCommand = `curl -sS -X POST "${window.location.origin}/api/artifacts/revoke" -H "Content-Type: application/json" -H "X-Vault-Auth: <VAULT_AUTH_HASH>" -d '${JSON.stringify(signed)}'`;

    const evidence: LastRevocationEvidence = {
      signed,
      dnsTxtRecord,
      cliPushCommand,
      publishedToServer,
    };
    session.lastRevocation = evidence;
    session.statusMessage = publishedToServer
      ? `Revoked serial #${tombstone.serial} (${signedCert.cert.node_id}) using Revoke-Ops key and published to control plane.`
      : `Revoked serial #${tombstone.serial} locally (offline mode). Use DNS TXT or export JSON.`;
    return evidence;
  } catch (err) {
    session.errorMessage = (err as Error).message;
    return null;
  } finally {
    session.busy = false;
  }
}

export async function publishPolicyBundle(input: {
  rotateEpoch: boolean;
  ttlHours: number;
  acls_toml: string;
  routes_toml: string;
  dns_seeds: string[];
}): Promise<SignedPolicyBundle | null> {
  if (!session.vault) return null;
  session.busy = true;
  clearNotice();
  try {
    const now = Math.floor(Date.now() / 1000);
    const nextEpoch = input.rotateEpoch
      ? session.vault.current_epoch + 1
      : session.vault.current_epoch;
    const seq = Math.max(session.vault.next_bundle_seq, session.vault.trust_store.min_bundle_seq + 1);

    const bundle: PolicyBundle = {
      network_id: session.vault.network_id,
      seq,
      epoch: nextEpoch,
      min_epoch: nextEpoch,
      not_after: now + Math.max(1, input.ttlHours) * 3600,
      revocations: session.vault.revocations,
      acls_toml: input.acls_toml.trim() ? input.acls_toml : null,
      routes_toml: input.routes_toml.trim() ? input.routes_toml : null,
      dns_seeds: input.dns_seeds.filter(Boolean),
    };

    const signed = await signPolicyBundle(bundle, session.vault.root_key.seed_hex);
    session.vault.current_epoch = nextEpoch;
    session.vault.next_bundle_seq = seq + 1;
    session.vault.acls_toml = bundle.acls_toml;
    session.vault.routes_toml = bundle.routes_toml;
    session.vault.dns_seeds = bundle.dns_seeds;
    session.vault.latest_bundle = signed;
    session.vault.trust_store = applyBundleToTrustStore(session.vault.trust_store, signed);

    let published = false;
    try {
      const res = await fetch("/api/artifacts/bundle", {
        method: "PUT",
        headers: authHeaders(),
        body: JSON.stringify(signed),
      });
      if (!res.ok) {
        const err = (await res.json()) as { error?: string };
        throw new Error(err.error ?? `HTTP ${res.status}`);
      }
      published = true;
    } catch (e) {
      session.offlineMode = true;
      session.statusMessage = `Policy bundle seq=${seq} signed locally (offline: ${(e as Error).message}).`;
    }

    await syncEncryptedVault();
    if (published) {
      session.statusMessage = `Published signed PolicyBundle seq=${seq}, min_epoch=${nextEpoch}.`;
    }
    return signed;
  } catch (err) {
    session.errorMessage = (err as Error).message;
    return null;
  } finally {
    session.busy = false;
  }
}

export async function performEmergencyRootRotation(
  reason: string,
): Promise<SignedRootRotationRecord | null> {
  if (!session.vault) return null;
  if (!session.vault.standby_root_key) {
    session.errorMessage = "No standby root key is stored in this vault.";
    return null;
  }
  session.busy = true;
  clearNotice();
  try {
    const newRoot = await generateEd25519KeyPair();
    const newStandby = await generateEd25519KeyPair();
    const newRevokeOps = await generateEd25519KeyPair();
    const seq = Math.max(
      session.vault.next_rotation_seq,
      session.vault.trust_store.min_rotation_seq + 1,
    );

    const record: RootRotationRecord = {
      network_id: session.vault.network_id,
      seq,
      new_root_pubkey: newRoot.pubkey_hex,
      new_revocation_ops_pubkeys: [newRevokeOps.pubkey_hex],
      new_standby_root_pubkey: newStandby.pubkey_hex,
      issued_at: Math.floor(Date.now() / 1000),
      reason: reason.trim() || "emergency standby root rotation",
    };

    const signed = await signRootRotationRecord(record, session.vault.standby_root_key.seed_hex);

    let published = false;
    try {
      const res = await fetch("/api/artifacts/root-rotate", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify(signed),
      });
      if (!res.ok) {
        const err = (await res.json()) as { error?: string };
        throw new Error(err.error ?? `HTTP ${res.status}`);
      }
      published = true;
    } catch {
      session.offlineMode = true;
    }

    session.vault.root_key = newRoot;
    session.vault.standby_root_key = newStandby;
    session.vault.revocation_ops_keys = [newRevokeOps];
    session.vault.next_rotation_seq = seq + 1;
    session.vault.trust_store = applyRootRotationToTrustStore(session.vault.trust_store, signed);
    await syncEncryptedVault();

    session.statusMessage = published
      ? `Emergency root rotation seq=${seq} signed by standby key and applied on server.`
      : `Emergency root rotation seq=${seq} signed locally (offline mode). Export & distribute trust-store.json.`;
    return signed;
  } catch (err) {
    session.errorMessage = (err as Error).message;
    return null;
  } finally {
    session.busy = false;
  }
}

export async function refreshReporters(): Promise<void> {
  if (!session.derivedKeys) return;
  try {
    const res = await fetch("/api/telemetry/reporters", { headers: authHeaders() });
    if (!res.ok) return;
    const data = (await res.json()) as {
      reporters: Array<{ reporter_id: string; created_at: number }>;
    };
    session.reporters = data.reporters;
  } catch {
    // ignore in offline mode
  }
}

export async function createReporterToken(reporterId: string): Promise<string | null> {
  if (!session.derivedKeys) return null;
  try {
    const res = await fetch("/api/telemetry/reporters", {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify({ reporter_id: reporterId }),
    });
    if (!res.ok) {
      const err = (await res.json()) as { error?: string };
      throw new Error(err.error ?? `HTTP ${res.status}`);
    }
    const data = (await res.json()) as { token: string };
    await refreshReporters();
    return data.token;
  } catch (err) {
    session.errorMessage = (err as Error).message;
    return null;
  }
}

export async function deleteReporterToken(reporterId: string): Promise<void> {
  if (!session.derivedKeys) return;
  try {
    await fetch(`/api/telemetry/reporters/${encodeURIComponent(reporterId)}`, {
      method: "DELETE",
      headers: authHeaders(),
    });
    await refreshReporters();
  } catch (err) {
    session.errorMessage = (err as Error).message;
  }
}

export function downloadJson(filename: string, obj: unknown): void {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
