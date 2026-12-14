import {
  applyBundleToTrustStore,
  applyRevocationToTrustStore,
  applyRootRotationToTrustStore,
  sha256Hex,
  verifySignedNodeCertificate,
  verifySignedPolicyBundle,
  verifySignedRevocation,
  verifySignedRootRotation,
  type AggregatedMeshLink,
  type AggregatedMeshNode,
  type AggregatedMeshState,
  type EncryptedVaultBlob,
  type SignedNodeCertificate,
  type SignedPolicyBundle,
  type SignedRevocationTombstone,
  type SignedRootRotationRecord,
  type TelemetryReport,
  type TrustStore,
} from "@easytier-cp/shared";
import {
  SlidingWindowRateLimiter,
  applySecurityHeaders,
  readBoundedJson,
  timingSafeEqualStr,
} from "./security.js";
import type { StorageAdapter } from "./storage.js";

export interface ControlPlaneConfig {
  allowedOrigins?: string[];
  bootstrapToken?: string;
  /** Pre-configured reporter tokens as map of reporterId -> raw token */
  staticReporterTokens?: Record<string, string>;
  /** Seconds after which a node without telemetry reports is marked stale (default 120) */
  telemetryStaleSec?: number;
  /** Allow unauthenticated GET /api/telemetry/mesh (default true for read-only Earth map) */
  telemetryPublicRead?: boolean;
  /** Max API JSON payload size in bytes (default 256 KiB) */
  maxApiBytes?: number;
  /** Max encrypted vault size in bytes (default 1 MiB) */
  maxVaultBytes?: number;
  /** Rate limit requests per minute per IP (default 180) */
  rateLimitPerMin?: number;
  /** Clock function for deterministic testing */
  nowUnix?: () => number;
}

interface StoredVaultRecord {
  blob: EncryptedVaultBlob;
  auth_hash_sha256: string;
}

interface StoredReporterToken {
  reporter_id: string;
  token_sha256: string;
  created_at: number;
}

const KEY_VAULT = "vault/record";
const KEY_TRUST_STORE = "public/trust-store";
const KEY_BUNDLE = "public/bundle";
const KEY_REVOCATIONS = "public/revocations";
const PREFIX_CERT = "public/cert/";
const PREFIX_TELEMETRY = "telemetry/report/";
const PREFIX_REPORTER = "telemetry/reporter/";

const FORBIDDEN_PLAINTEXT_MARKERS = [
  "seed_hex",
  "root_key",
  "standby_root_key",
  "revocation_ops_keys",
  "BEGIN PRIVATE KEY",
];

function isValidNodeId(id: string): boolean {
  return /^[a-zA-Z0-9._-]{1,128}$/.test(id);
}

function isValidHex64(s: unknown): s is string {
  return typeof s === "string" && /^[0-9a-fA-F]{64}$/.test(s);
}

export function createControlPlaneHandler(
  storage: StorageAdapter,
  config: ControlPlaneConfig = {},
): (request: Request) => Promise<Response> {
  const allowedOrigins = config.allowedOrigins ?? [];
  const telemetryStaleSec = config.telemetryStaleSec ?? 120;
  const telemetryPublicRead = config.telemetryPublicRead ?? true;
  const maxApiBytes = config.maxApiBytes ?? 256 * 1024;
  const maxVaultBytes = config.maxVaultBytes ?? 1024 * 1024;
  const nowUnix = config.nowUnix ?? (() => Math.floor(Date.now() / 1000));
  const limiter = new SlidingWindowRateLimiter(config.rateLimitPerMin ?? 180, 60_000);

  function jsonResponse(
    body: unknown,
    status: number,
    req: Request,
    isPublicArtifact = false,
  ): Response {
    const headers = new Headers({ "Content-Type": "application/json; charset=utf-8" });
    applySecurityHeaders(headers, {
      isPublicArtifact,
      requestOrigin: req.headers.get("origin"),
      allowedOrigins,
    });
    return new Response(JSON.stringify(body), { status, headers });
  }

  async function readVaultRecord(): Promise<StoredVaultRecord | null> {
    const raw = await storage.get(KEY_VAULT);
    return raw ? (JSON.parse(raw) as StoredVaultRecord) : null;
  }

  async function verifyVaultAuth(req: Request): Promise<boolean> {
    const vaultAuth = req.headers.get("x-vault-auth")?.trim();
    if (!vaultAuth) return false;
    const record = await readVaultRecord();
    if (!record) return false;
    const digest = await sha256Hex(vaultAuth);
    return timingSafeEqualStr(digest, record.auth_hash_sha256);
  }

  async function verifyReporterBearer(req: Request): Promise<string | null> {
    const authHeader = req.headers.get("authorization");
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return null;
    }
    const token = authHeader.slice(7).trim();
    if (!token) return null;

    // 1. Check static configured tokens
    if (config.staticReporterTokens) {
      for (const [reporterId, expected] of Object.entries(config.staticReporterTokens)) {
        if (timingSafeEqualStr(token, expected)) {
          return reporterId;
        }
      }
    }

    // 2. Check stored hashed reporter tokens
    const tokenDigest = await sha256Hex(token);
    const keys = await storage.list(PREFIX_REPORTER);
    for (const key of keys) {
      const raw = await storage.get(key);
      if (!raw) continue;
      const rec = JSON.parse(raw) as StoredReporterToken;
      if (timingSafeEqualStr(tokenDigest, rec.token_sha256)) {
        return rec.reporter_id;
      }
    }
    return null;
  }

  async function readTrustStore(): Promise<TrustStore | null> {
    const raw = await storage.get(KEY_TRUST_STORE);
    return raw ? (JSON.parse(raw) as TrustStore) : null;
  }

  async function readRevocations(): Promise<SignedRevocationTombstone[]> {
    const raw = await storage.get(KEY_REVOCATIONS);
    return raw ? (JSON.parse(raw) as SignedRevocationTombstone[]) : [];
  }

  return async function handleRequest(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();
    const isPublic = path.startsWith("/public/");

    // Handle CORS preflight
    if (method === "OPTIONS") {
      const headers = new Headers();
      applySecurityHeaders(headers, {
        isPublicArtifact: isPublic,
        requestOrigin: request.headers.get("origin"),
        allowedOrigins,
      });
      return new Response(null, { status: 204, headers });
    }

    // Rate limit non-public API endpoints
    if (path.startsWith("/api/")) {
      const clientIp =
        request.headers.get("cf-connecting-ip") ??
        request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
        "local";
      if (!limiter.allow(clientIp)) {
        return jsonResponse({ error: "Too many requests" }, 429, request);
      }
    }

    // Health check
    if (method === "GET" && path === "/api/health") {
      const vault = await readVaultRecord();
      const trust = await readTrustStore();
      return jsonResponse(
        {
          status: "ok",
          vault_initialized: vault !== null,
          trust_store_initialized: trust !== null,
          timestamp: nowUnix(),
        },
        200,
        request,
      );
    }

    // ------------------------------------------------------------------
    // Zero-Knowledge Vault API
    // ------------------------------------------------------------------
    if (method === "GET" && path === "/api/vault/meta") {
      const record = await readVaultRecord();
      if (!record) {
        return jsonResponse({ initialized: false }, 200, request);
      }
      return jsonResponse(
        {
          initialized: true,
          version: record.blob.version,
          kdf: record.blob.kdf,
          updated_at: record.blob.updated_at,
        },
        200,
        request,
      );
    }

    if (method === "GET" && path === "/api/vault") {
      const record = await readVaultRecord();
      if (!record) {
        return jsonResponse({ error: "Vault not initialized" }, 404, request);
      }
      if (!(await verifyVaultAuth(request))) {
        return jsonResponse({ error: "Invalid vault authentication" }, 401, request);
      }
      return jsonResponse(record.blob, 200, request);
    }

    if (method === "PUT" && path === "/api/vault") {
      const parsed = await readBoundedJson<EncryptedVaultBlob>(request, maxVaultBytes);
      if (!parsed.ok) {
        return jsonResponse({ error: parsed.error }, parsed.status, request);
      }

      // Defense-in-depth: reject any accidental plaintext key material
      for (const marker of FORBIDDEN_PLAINTEXT_MARKERS) {
        if (parsed.rawText.includes(marker)) {
          return jsonResponse(
            { error: "Rejected: vault payload must be client-side AES-256-GCM ciphertext only" },
            400,
            request,
          );
        }
      }

      const blob = parsed.data;
      if (
        blob.version !== 1 ||
        blob.kdf?.alg !== "PBKDF2-SHA256" ||
        typeof blob.kdf.iterations !== "number" ||
        blob.kdf.iterations < 100_000 ||
        typeof blob.kdf.salt_b64 !== "string" ||
        typeof blob.iv_b64 !== "string" ||
        typeof blob.ciphertext_b64 !== "string"
      ) {
        return jsonResponse({ error: "Invalid encrypted vault schema" }, 400, request);
      }

      const vaultAuth = request.headers.get("x-vault-auth")?.trim();
      if (!vaultAuth || vaultAuth.length < 32) {
        return jsonResponse({ error: "Missing or weak X-Vault-Auth header" }, 400, request);
      }

      const existing = await readVaultRecord();
      if (existing) {
        // Updating existing vault requires current auth hash
        const currentAuth = request.headers.get("x-vault-auth")?.trim() ?? "";
        const currentDigest = await sha256Hex(currentAuth);
        if (!timingSafeEqualStr(currentDigest, existing.auth_hash_sha256)) {
          return jsonResponse({ error: "Unauthorized vault update" }, 401, request);
        }
      } else if (config.bootstrapToken) {
        const provided = request.headers.get("x-bootstrap-token") ?? "";
        if (!timingSafeEqualStr(provided, config.bootstrapToken)) {
          return jsonResponse({ error: "Invalid bootstrap token" }, 401, request);
        }
      }

      const newAuthHeader = request.headers.get("x-vault-new-auth")?.trim() || vaultAuth;
      const newAuthDigest = await sha256Hex(newAuthHeader);
      const stored: StoredVaultRecord = {
        blob: {
          version: 1,
          kdf: {
            alg: "PBKDF2-SHA256",
            iterations: blob.kdf.iterations,
            salt_b64: blob.kdf.salt_b64,
          },
          iv_b64: blob.iv_b64,
          ciphertext_b64: blob.ciphertext_b64,
          updated_at: nowUnix(),
        },
        auth_hash_sha256: newAuthDigest,
      };
      await storage.put(KEY_VAULT, JSON.stringify(stored));
      return jsonResponse({ ok: true, updated_at: stored.blob.updated_at }, 200, request);
    }

    // ------------------------------------------------------------------
    // Public Unauthenticated Signed Artifacts (/public/*)
    // ------------------------------------------------------------------
    if (method === "GET" && path === "/public/trust-store.json") {
      const trust = await readTrustStore();
      if (!trust) return jsonResponse({ error: "Trust store not published" }, 404, request, true);
      return jsonResponse(trust, 200, request, true);
    }

    if (method === "GET" && path === "/public/bundle.json") {
      const raw = await storage.get(KEY_BUNDLE);
      if (!raw) return jsonResponse({ error: "Policy bundle not published" }, 404, request, true);
      return jsonResponse(JSON.parse(raw), 200, request, true);
    }

    if (method === "GET" && path === "/public/revocations.json") {
      const revocations = await readRevocations();
      return jsonResponse(revocations, 200, request, true);
    }

    const publicCertMatch = method === "GET" ? /^\/public\/certs\/([^/]+)\.json$/.exec(path) : null;
    if (publicCertMatch) {
      const nodeId = decodeURIComponent(publicCertMatch[1]);
      if (!isValidNodeId(nodeId)) {
        return jsonResponse({ error: "Invalid node_id" }, 400, request, true);
      }
      const raw = await storage.get(`${PREFIX_CERT}${nodeId}`);
      if (!raw) return jsonResponse({ error: "Certificate not found" }, 404, request, true);
      return jsonResponse(JSON.parse(raw), 200, request, true);
    }

    // ------------------------------------------------------------------
    // Signed Artifact Publishing API (Server-side Ed25519 + Anti-Rollback)
    // ------------------------------------------------------------------
    if (method === "PUT" && path === "/api/artifacts/trust-store") {
      if (!(await verifyVaultAuth(request))) {
        return jsonResponse({ error: "Unauthorized" }, 401, request);
      }
      const parsed = await readBoundedJson<
        TrustStore | { trust_store: TrustStore; rotation?: SignedRootRotationRecord }
      >(request, maxApiBytes);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, request);

      const existing = await readTrustStore();
      const body = parsed.data;
      const incomingTrust = "trust_store" in body ? body.trust_store : body;
      const rotation = "rotation" in body ? body.rotation : undefined;

      if (!isValidHex64(incomingTrust?.root_pubkey)) {
        return jsonResponse({ error: "Invalid trust_store.root_pubkey" }, 400, request);
      }

      if (!existing) {
        const normalized: TrustStore = {
          root_pubkey: incomingTrust.root_pubkey.toLowerCase(),
          standby_root_pubkey: incomingTrust.standby_root_pubkey
            ? incomingTrust.standby_root_pubkey.toLowerCase()
            : null,
          revocation_ops_pubkeys: (incomingTrust.revocation_ops_pubkeys ?? []).map((k) =>
            k.toLowerCase(),
          ),
          min_epoch: incomingTrust.min_epoch ?? 0,
          min_bundle_seq: incomingTrust.min_bundle_seq ?? 0,
          revoked_serials: Array.from(new Set(incomingTrust.revoked_serials ?? [])).sort(
            (a, b) => a - b,
          ),
          min_rotation_seq: incomingTrust.min_rotation_seq ?? 0,
        };
        await storage.put(KEY_TRUST_STORE, JSON.stringify(normalized));
        return jsonResponse({ ok: true, trust_store: normalized }, 200, request);
      }

      // If trust store already exists, root_pubkey can ONLY change via valid SignedRootRotationRecord!
      if (existing.root_pubkey.toLowerCase() !== incomingTrust.root_pubkey.toLowerCase()) {
        if (!rotation) {
          return jsonResponse(
            {
              error:
                "Trust store already initialized: changing root_pubkey requires a valid standby-signed RootRotationRecord",
            },
            403,
            request,
          );
        }
        const rotCheck = await verifySignedRootRotation(rotation, existing);
        if (!rotCheck.ok) {
          return jsonResponse({ error: rotCheck.error }, 400, request);
        }
        const rotated = applyRootRotationToTrustStore(existing, rotation);
        await storage.put(KEY_TRUST_STORE, JSON.stringify(rotated));
        return jsonResponse({ ok: true, trust_store: rotated }, 200, request);
      }

      // Same root_pubkey: prevent anti-rollback downgrade of min_epoch / min_bundle_seq / min_rotation_seq
      if (
        (incomingTrust.min_bundle_seq ?? 0) < existing.min_bundle_seq ||
        (incomingTrust.min_epoch ?? 0) < existing.min_epoch ||
        (incomingTrust.min_rotation_seq ?? 0) < existing.min_rotation_seq
      ) {
        return jsonResponse(
          { error: "Anti-rollback violation: cannot decrease min_bundle_seq, min_epoch, or min_rotation_seq" },
          409,
          request,
        );
      }

      const mergedRevoked = Array.from(
        new Set([...existing.revoked_serials, ...(incomingTrust.revoked_serials ?? [])]),
      ).sort((a, b) => a - b);

      const updated: TrustStore = {
        root_pubkey: existing.root_pubkey,
        standby_root_pubkey: incomingTrust.standby_root_pubkey
          ? incomingTrust.standby_root_pubkey.toLowerCase()
          : existing.standby_root_pubkey,
        revocation_ops_pubkeys: (
          incomingTrust.revocation_ops_pubkeys ?? existing.revocation_ops_pubkeys
        ).map((k) => k.toLowerCase()),
        min_epoch: Math.max(existing.min_epoch, incomingTrust.min_epoch ?? 0),
        min_bundle_seq: Math.max(existing.min_bundle_seq, incomingTrust.min_bundle_seq ?? 0),
        revoked_serials: mergedRevoked,
        min_rotation_seq: Math.max(existing.min_rotation_seq, incomingTrust.min_rotation_seq ?? 0),
      };
      await storage.put(KEY_TRUST_STORE, JSON.stringify(updated));
      return jsonResponse({ ok: true, trust_store: updated }, 200, request);
    }

    if (method === "POST" && path === "/api/artifacts/root-rotate") {
      if (!(await verifyVaultAuth(request))) {
        return jsonResponse({ error: "Unauthorized" }, 401, request);
      }
      const existing = await readTrustStore();
      if (!existing) {
        return jsonResponse({ error: "Trust store not initialized" }, 400, request);
      }
      const parsed = await readBoundedJson<SignedRootRotationRecord>(request, maxApiBytes);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, request);

      const check = await verifySignedRootRotation(parsed.data, existing);
      if (!check.ok) {
        return jsonResponse({ error: check.error }, 400, request);
      }
      const rotated = applyRootRotationToTrustStore(existing, parsed.data);
      await storage.put(KEY_TRUST_STORE, JSON.stringify(rotated));
      return jsonResponse({ ok: true, trust_store: rotated }, 200, request);
    }

    if (method === "PUT" && path === "/api/artifacts/bundle") {
      if (!(await verifyVaultAuth(request))) {
        return jsonResponse({ error: "Unauthorized" }, 401, request);
      }
      const trust = await readTrustStore();
      if (!trust) {
        return jsonResponse({ error: "Trust store must be published before policy bundles" }, 400, request);
      }
      const parsed = await readBoundedJson<SignedPolicyBundle>(request, maxApiBytes);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, request);

      const check = await verifySignedPolicyBundle(parsed.data, trust, undefined, nowUnix());
      if (!check.ok) {
        const isRollback = check.error?.includes("rollback");
        return jsonResponse({ error: check.error }, isRollback ? 409 : 400, request);
      }

      const updatedTrust = applyBundleToTrustStore(trust, parsed.data);
      await storage.put(KEY_BUNDLE, JSON.stringify(parsed.data));
      await storage.put(KEY_TRUST_STORE, JSON.stringify(updatedTrust));

      // Merge embedded revocations into /public/revocations.json
      const existingRevs = await readRevocations();
      const bySerial = new Map<number, SignedRevocationTombstone>();
      for (const r of existingRevs) bySerial.set(r.tombstone.serial, r);
      for (const r of parsed.data.bundle.revocations) bySerial.set(r.tombstone.serial, r);
      await storage.put(KEY_REVOCATIONS, JSON.stringify(Array.from(bySerial.values())));

      return jsonResponse(
        {
          ok: true,
          seq: parsed.data.bundle.seq,
          min_epoch: updatedTrust.min_epoch,
          revoked_count: updatedTrust.revoked_serials.length,
        },
        200,
        request,
      );
    }

    if (method === "POST" && path === "/api/artifacts/revoke") {
      if (!(await verifyVaultAuth(request))) {
        return jsonResponse({ error: "Unauthorized" }, 401, request);
      }
      const trust = await readTrustStore();
      if (!trust) {
        return jsonResponse({ error: "Trust store must be published first" }, 400, request);
      }
      const parsed = await readBoundedJson<SignedRevocationTombstone>(request, maxApiBytes);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, request);

      const check = await verifySignedRevocation(parsed.data, trust);
      if (!check.ok) {
        return jsonResponse({ error: check.error }, 400, request);
      }

      const existingRevs = await readRevocations();
      const bySerial = new Map<number, SignedRevocationTombstone>();
      for (const r of existingRevs) bySerial.set(r.tombstone.serial, r);
      bySerial.set(parsed.data.tombstone.serial, parsed.data);

      const updatedTrust = applyRevocationToTrustStore(trust, parsed.data);
      await storage.put(KEY_REVOCATIONS, JSON.stringify(Array.from(bySerial.values())));
      await storage.put(KEY_TRUST_STORE, JSON.stringify(updatedTrust));

      return jsonResponse(
        { ok: true, revoked_serial: parsed.data.tombstone.serial },
        200,
        request,
      );
    }

    const putCertMatch = method === "PUT" ? /^\/api\/artifacts\/certs\/([^/]+)$/.exec(path) : null;
    if (putCertMatch) {
      if (!(await verifyVaultAuth(request))) {
        return jsonResponse({ error: "Unauthorized" }, 401, request);
      }
      const nodeId = decodeURIComponent(putCertMatch[1]);
      if (!isValidNodeId(nodeId)) {
        return jsonResponse({ error: "Invalid node_id" }, 400, request);
      }
      const trust = await readTrustStore();
      if (!trust) {
        return jsonResponse({ error: "Trust store must be published first" }, 400, request);
      }
      const parsed = await readBoundedJson<SignedNodeCertificate>(request, maxApiBytes);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, request);

      if (parsed.data.cert?.node_id !== nodeId) {
        return jsonResponse(
          { error: `node_id mismatch: path '${nodeId}' != cert.node_id '${parsed.data.cert?.node_id}'` },
          400,
          request,
        );
      }

      const check = await verifySignedNodeCertificate(parsed.data, trust, undefined, nowUnix());
      if (!check.ok) {
        return jsonResponse({ error: check.error }, 400, request);
      }

      await storage.put(`${PREFIX_CERT}${nodeId}`, JSON.stringify(parsed.data));
      return jsonResponse({ ok: true, node_id: nodeId, serial: parsed.data.cert.serial }, 200, request);
    }

    if (method === "GET" && path === "/api/artifacts/certs") {
      if (!(await verifyVaultAuth(request))) {
        return jsonResponse({ error: "Unauthorized" }, 401, request);
      }
      const keys = await storage.list(PREFIX_CERT);
      const certs: SignedNodeCertificate[] = [];
      for (const k of keys) {
        const raw = await storage.get(k);
        if (raw) certs.push(JSON.parse(raw) as SignedNodeCertificate);
      }
      return jsonResponse({ certs }, 200, request);
    }

    // ------------------------------------------------------------------
    // Telemetry Reporter Token Management (Vault-Auth gated)
    // ------------------------------------------------------------------
    if (method === "GET" && path === "/api/telemetry/reporters") {
      if (!(await verifyVaultAuth(request))) {
        return jsonResponse({ error: "Unauthorized" }, 401, request);
      }
      const keys = await storage.list(PREFIX_REPORTER);
      const reporters: Array<{ reporter_id: string; created_at: number }> = [];
      for (const k of keys) {
        const raw = await storage.get(k);
        if (raw) {
          const r = JSON.parse(raw) as StoredReporterToken;
          reporters.push({ reporter_id: r.reporter_id, created_at: r.created_at });
        }
      }
      return jsonResponse({ reporters }, 200, request);
    }

    if (method === "POST" && path === "/api/telemetry/reporters") {
      if (!(await verifyVaultAuth(request))) {
        return jsonResponse({ error: "Unauthorized" }, 401, request);
      }
      const parsed = await readBoundedJson<{ reporter_id: string; token?: string }>(
        request,
        maxApiBytes,
      );
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, request);
      const reporterId = parsed.data.reporter_id?.trim();
      if (!reporterId || !isValidNodeId(reporterId)) {
        return jsonResponse({ error: "Invalid reporter_id" }, 400, request);
      }
      const rawBytes = new Uint8Array(24);
      globalThis.crypto.getRandomValues(rawBytes);
      const token =
        parsed.data.token?.trim() ||
        "et_tel_" +
          Array.from(rawBytes)
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");

      const rec: StoredReporterToken = {
        reporter_id: reporterId,
        token_sha256: await sha256Hex(token),
        created_at: nowUnix(),
      };
      await storage.put(`${PREFIX_REPORTER}${reporterId}`, JSON.stringify(rec));
      return jsonResponse(
        { ok: true, reporter_id: reporterId, token, created_at: rec.created_at },
        201,
        request,
      );
    }

    const delReporterMatch =
      method === "DELETE" ? /^\/api\/telemetry\/reporters\/([^/]+)$/.exec(path) : null;
    if (delReporterMatch) {
      if (!(await verifyVaultAuth(request))) {
        return jsonResponse({ error: "Unauthorized" }, 401, request);
      }
      const reporterId = decodeURIComponent(delReporterMatch[1]);
      await storage.delete(`${PREFIX_REPORTER}${reporterId}`);
      return jsonResponse({ ok: true, deleted: reporterId }, 200, request);
    }

    // ------------------------------------------------------------------
    // Telemetry Ingestion & Global Mesh Aggregation
    // ------------------------------------------------------------------
    if (method === "POST" && path === "/api/telemetry/report") {
      const authedReporter = await verifyReporterBearer(request);
      if (!authedReporter) {
        return jsonResponse({ error: "Invalid or missing telemetry bearer token" }, 401, request);
      }
      const parsed = await readBoundedJson<TelemetryReport>(request, maxApiBytes);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, request);

      const report = parsed.data;
      if (!Array.isArray(report.nodes) || report.nodes.length > 500) {
        return jsonResponse({ error: "Invalid telemetry report nodes array" }, 400, request);
      }

      const storedReport: TelemetryReport = {
        reporter_id: authedReporter,
        network_id: report.network_id || "default",
        timestamp: nowUnix(),
        nodes: report.nodes,
      };
      await storage.put(`${PREFIX_TELEMETRY}${authedReporter}`, JSON.stringify(storedReport));
      return jsonResponse(
        {
          ok: true,
          reporter_id: authedReporter,
          ingested_nodes: storedReport.nodes.length,
          timestamp: storedReport.timestamp,
        },
        200,
        request,
      );
    }

    if (method === "GET" && path === "/api/telemetry/mesh") {
      if (!telemetryPublicRead) {
        const hasVault = await verifyVaultAuth(request);
        const hasReporter = await verifyReporterBearer(request);
        if (!hasVault && !hasReporter) {
          return jsonResponse({ error: "Unauthorized" }, 401, request);
        }
      }

      const now = nowUnix();
      const keys = await storage.list(PREFIX_TELEMETRY);
      const nodeMap = new Map<string, AggregatedMeshNode>();
      let networkId: string | null = null;

      for (const k of keys) {
        const raw = await storage.get(k);
        if (!raw) continue;
        const report = JSON.parse(raw) as TelemetryReport;
        if (!networkId && report.network_id) networkId = report.network_id;

        const isStale = now - report.timestamp > telemetryStaleSec;
        for (const n of report.nodes) {
          const prev = nodeMap.get(n.node_id);
          // Keep the freshest snapshot for each node_id
          if (!prev || report.timestamp >= prev.last_seen) {
            nodeMap.set(n.node_id, {
              ...n,
              last_seen: report.timestamp,
              reporter_id: report.reporter_id,
              stale: isStale,
            });
          }
        }
      }

      const nodes = Array.from(nodeMap.values()).sort((a, b) => a.node_id.localeCompare(b.node_id));
      const linkMap = new Map<string, AggregatedMeshLink>();
      let onlineNodes = 0;
      let totalTx = 0;
      let totalRx = 0;

      for (const node of nodes) {
        if (!node.stale) {
          onlineNodes++;
          totalTx += node.tx_bps || 0;
          totalRx += node.rx_bps || 0;
        }
        for (const link of node.links ?? []) {
          const pairKey = [node.node_id, link.target_node_id].sort().join("<->") + ":" + link.protocol;
          const existing = linkMap.get(pairKey);
          if (!existing || (!node.stale && link.active)) {
            linkMap.set(pairKey, {
              source: node.node_id,
              target: link.target_node_id,
              protocol: link.protocol,
              rtt_ms: link.rtt_ms,
              loss_rate: link.loss_rate,
              bandwidth_mbps: link.bandwidth_mbps ?? 0,
              tx_bps: link.tx_bps ?? 0,
              rx_bps: link.rx_bps ?? 0,
              hops: link.hops ?? ["direct"],
              active: !node.stale && link.active,
            });
          }
        }
      }

      const state: AggregatedMeshState = {
        generated_at: now,
        network_id: networkId,
        stale_after_sec: telemetryStaleSec,
        total_nodes: nodes.length,
        online_nodes: onlineNodes,
        total_tx_bps: totalTx,
        total_rx_bps: totalRx,
        nodes,
        links: Array.from(linkMap.values()),
      };
      return jsonResponse(state, 200, request);
    }

    return jsonResponse({ error: "Not found" }, 404, request);
  };
}
