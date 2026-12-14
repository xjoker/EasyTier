import {
  DOMAIN_BUNDLE,
  DOMAIN_CERT,
  DOMAIN_REVOKE,
  DOMAIN_ROOT_ROTATE,
  base64UrlToBytes,
  bytesToHex,
  canonicalSigningBytes,
  hexToBytes,
} from "./canonical.js";
import type {
  KeyPairHex,
  NodeCertificate,
  PolicyBundle,
  RevocationTombstone,
  RootRotationRecord,
  SignedNodeCertificate,
  SignedPolicyBundle,
  SignedRevocationTombstone,
  SignedRootRotationRecord,
  TrustStore,
} from "./types.js";

// ASN.1 PKCS#8 header for Ed25519 private key wrapping a 32-byte raw seed
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable in this runtime");
  }
  return subtle;
}

export async function importEd25519PrivateKey(seedHex: string): Promise<CryptoKey> {
  const seed = hexToBytes(seedHex, 32);
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.length + 32);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed, ED25519_PKCS8_PREFIX.length);
  return getSubtle().importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
}

export async function importEd25519PublicKey(pubkeyHex: string): Promise<CryptoKey> {
  const pub = hexToBytes(pubkeyHex, 32);
  return getSubtle().importKey("raw", pub as BufferSource, { name: "Ed25519" }, false, ["verify"]);
}

export async function deriveEd25519PublicKeyHex(seedHex: string): Promise<string> {
  const priv = await importEd25519PrivateKey(seedHex);
  const jwk = await getSubtle().exportKey("jwk", priv);
  if (!jwk.x) {
    throw new Error("Failed to derive Ed25519 public key from seed");
  }
  const pubBytes = base64UrlToBytes(jwk.x);
  if (pubBytes.length !== 32) {
    throw new Error(`Unexpected Ed25519 public key length: ${pubBytes.length}`);
  }
  return bytesToHex(pubBytes);
}

export async function generateEd25519KeyPair(): Promise<KeyPairHex> {
  const seed = new Uint8Array(32);
  globalThis.crypto.getRandomValues(seed);
  const seed_hex = bytesToHex(seed);
  const pubkey_hex = await deriveEd25519PublicKeyHex(seed_hex);
  return { seed_hex, pubkey_hex };
}

export async function signCanonical(
  domainPrefix: string,
  payload: unknown,
  seedHex: string,
): Promise<string> {
  const privKey = await importEd25519PrivateKey(seedHex);
  const msg = canonicalSigningBytes(domainPrefix, payload);
  const sigBuf = await getSubtle().sign({ name: "Ed25519" }, privKey, msg as BufferSource);
  return bytesToHex(new Uint8Array(sigBuf));
}

export async function verifyCanonical(
  domainPrefix: string,
  payload: unknown,
  pubkeyHex: string,
  signatureHex: string,
): Promise<boolean> {
  try {
    const pubKey = await importEd25519PublicKey(pubkeyHex);
    const sig = hexToBytes(signatureHex, 64);
    const msg = canonicalSigningBytes(domainPrefix, payload);
    return await getSubtle().verify({ name: "Ed25519" }, pubKey, sig as BufferSource, msg as BufferSource);
  } catch {
    return false;
  }
}

export async function certFingerprint(cert: NodeCertificate): Promise<string> {
  const bytes = canonicalSigningBytes(DOMAIN_CERT, cert);
  const digest = await getSubtle().digest("SHA-256", bytes as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

export async function signNodeCertificate(
  cert: NodeCertificate,
  rootSeedHex: string,
): Promise<SignedNodeCertificate> {
  const signer_pubkey = await deriveEd25519PublicKeyHex(rootSeedHex);
  const signature = await signCanonical(DOMAIN_CERT, cert, rootSeedHex);
  return { cert, signature, signer_pubkey };
}

export async function signRevocationTombstone(
  tombstone: RevocationTombstone,
  signingSeedHex: string,
): Promise<SignedRevocationTombstone> {
  const signer_pubkey = await deriveEd25519PublicKeyHex(signingSeedHex);
  const signature = await signCanonical(DOMAIN_REVOKE, tombstone, signingSeedHex);
  return { tombstone, signature, signer_pubkey };
}

export async function signPolicyBundle(
  bundle: PolicyBundle,
  rootSeedHex: string,
): Promise<SignedPolicyBundle> {
  const signer_pubkey = await deriveEd25519PublicKeyHex(rootSeedHex);
  const signature = await signCanonical(DOMAIN_BUNDLE, bundle, rootSeedHex);
  return { bundle, signature, signer_pubkey };
}

export async function signRootRotationRecord(
  record: RootRotationRecord,
  standbySeedHex: string,
): Promise<SignedRootRotationRecord> {
  const signer_pubkey = await deriveEd25519PublicKeyHex(standbySeedHex);
  const signature = await signCanonical(DOMAIN_ROOT_ROTATE, record, standbySeedHex);
  return { record, signature, signer_pubkey };
}

export function createTrustStore(
  rootPubkeyHex: string,
  standbyRootPubkeyHex: string | null = null,
  revocationOpsPubkeys: string[] = [],
): TrustStore {
  return {
    root_pubkey: rootPubkeyHex.toLowerCase(),
    standby_root_pubkey: standbyRootPubkeyHex ? standbyRootPubkeyHex.toLowerCase() : null,
    revocation_ops_pubkeys: revocationOpsPubkeys.map((k) => k.toLowerCase()),
    min_epoch: 0,
    min_bundle_seq: 0,
    revoked_serials: [],
    min_rotation_seq: 0,
  };
}

export interface VerifyResult {
  ok: boolean;
  error?: string;
}

export async function verifySignedNodeCertificate(
  signed: SignedNodeCertificate,
  trustStore: TrustStore,
  expectedNetworkId?: string,
  nowUnix: number = Math.floor(Date.now() / 1000),
): Promise<VerifyResult> {
  if (signed.signer_pubkey.toLowerCase() !== trustStore.root_pubkey.toLowerCase()) {
    return { ok: false, error: "unauthorized signer: node certificate must be signed by active root CA" };
  }
  const validSig = await verifyCanonical(
    DOMAIN_CERT,
    signed.cert,
    trustStore.root_pubkey,
    signed.signature,
  );
  if (!validSig) {
    return { ok: false, error: "signature verification failed" };
  }
  if (expectedNetworkId && signed.cert.network_id !== expectedNetworkId) {
    return {
      ok: false,
      error: `network_id mismatch: expected '${expectedNetworkId}', got '${signed.cert.network_id}'`,
    };
  }
  if (signed.cert.epoch < trustStore.min_epoch) {
    return {
      ok: false,
      error: `certificate epoch ${signed.cert.epoch} is below min_epoch ${trustStore.min_epoch}`,
    };
  }
  if (trustStore.revoked_serials.includes(signed.cert.serial)) {
    return { ok: false, error: `certificate serial ${signed.cert.serial} is revoked` };
  }
  if (signed.cert.not_before > signed.cert.not_after) {
    return { ok: false, error: "certificate validity window is inverted" };
  }
  if (nowUnix > signed.cert.not_after) {
    return { ok: false, error: `certificate expired at ${signed.cert.not_after}` };
  }
  return { ok: true };
}

export async function verifySignedRevocation(
  signed: SignedRevocationTombstone,
  trustStore: TrustStore,
  expectedNetworkId?: string,
): Promise<VerifyResult> {
  const signer = signed.signer_pubkey.toLowerCase();
  const isAuthorized =
    signer === trustStore.root_pubkey.toLowerCase() ||
    trustStore.revocation_ops_pubkeys.some((k) => k.toLowerCase() === signer);

  if (!isAuthorized) {
    return {
      ok: false,
      error: "unauthorized signer: revocation must be signed by active root CA or revocation-ops key",
    };
  }
  const validSig = await verifyCanonical(
    DOMAIN_REVOKE,
    signed.tombstone,
    signer,
    signed.signature,
  );
  if (!validSig) {
    return { ok: false, error: "revocation signature verification failed" };
  }
  if (expectedNetworkId && signed.tombstone.network_id !== expectedNetworkId) {
    return {
      ok: false,
      error: `network_id mismatch: expected '${expectedNetworkId}', got '${signed.tombstone.network_id}'`,
    };
  }
  return { ok: true };
}

export async function verifySignedPolicyBundle(
  signed: SignedPolicyBundle,
  trustStore: TrustStore,
  expectedNetworkId?: string,
  nowUnix: number = Math.floor(Date.now() / 1000),
): Promise<VerifyResult> {
  if (signed.signer_pubkey.toLowerCase() !== trustStore.root_pubkey.toLowerCase()) {
    return { ok: false, error: "unauthorized signer: policy bundle must be signed by active root CA" };
  }
  const validSig = await verifyCanonical(
    DOMAIN_BUNDLE,
    signed.bundle,
    trustStore.root_pubkey,
    signed.signature,
  );
  if (!validSig) {
    return { ok: false, error: "policy bundle signature verification failed" };
  }
  if (expectedNetworkId && signed.bundle.network_id !== expectedNetworkId) {
    return {
      ok: false,
      error: `network_id mismatch: expected '${expectedNetworkId}', got '${signed.bundle.network_id}'`,
    };
  }
  if (signed.bundle.seq <= trustStore.min_bundle_seq) {
    return {
      ok: false,
      error: `sequence rollback detected: seq (${signed.bundle.seq}) must be strictly greater than current (${trustStore.min_bundle_seq})`,
    };
  }
  if (nowUnix > signed.bundle.not_after) {
    return { ok: false, error: `policy bundle expired at ${signed.bundle.not_after}` };
  }
  if (signed.bundle.min_epoch < trustStore.min_epoch) {
    return {
      ok: false,
      error: `min_epoch rollback detected: bundle min_epoch (${signed.bundle.min_epoch}) < current (${trustStore.min_epoch})`,
    };
  }
  for (let i = 0; i < signed.bundle.revocations.length; i++) {
    const revRes = await verifySignedRevocation(
      signed.bundle.revocations[i],
      trustStore,
      expectedNetworkId ?? signed.bundle.network_id,
    );
    if (!revRes.ok) {
      return { ok: false, error: `embedded revocation #${i} invalid: ${revRes.error}` };
    }
  }
  return { ok: true };
}

export async function verifySignedRootRotation(
  signed: SignedRootRotationRecord,
  trustStore: TrustStore,
  expectedNetworkId?: string,
): Promise<VerifyResult> {
  if (!trustStore.standby_root_pubkey) {
    return { ok: false, error: "no standby root public key is configured in trust store" };
  }
  if (signed.signer_pubkey.toLowerCase() !== trustStore.standby_root_pubkey.toLowerCase()) {
    return {
      ok: false,
      error: "unauthorized signer: root rotation must be signed by configured standby root key",
    };
  }
  const validSig = await verifyCanonical(
    DOMAIN_ROOT_ROTATE,
    signed.record,
    trustStore.standby_root_pubkey,
    signed.signature,
  );
  if (!validSig) {
    return { ok: false, error: "root rotation signature verification failed" };
  }
  if (
    expectedNetworkId &&
    signed.record.network_id &&
    signed.record.network_id !== expectedNetworkId
  ) {
    return {
      ok: false,
      error: `network_id mismatch: expected '${expectedNetworkId}', got '${signed.record.network_id}'`,
    };
  }
  if (signed.record.seq <= trustStore.min_rotation_seq) {
    return {
      ok: false,
      error: `rotation sequence rollback detected: seq (${signed.record.seq}) <= current (${trustStore.min_rotation_seq})`,
    };
  }
  return { ok: true };
}

export function applyBundleToTrustStore(trust: TrustStore, signed: SignedPolicyBundle): TrustStore {
  const revoked = new Set<number>(trust.revoked_serials);
  for (const r of signed.bundle.revocations) {
    revoked.add(r.tombstone.serial);
  }
  return {
    ...trust,
    min_bundle_seq: signed.bundle.seq,
    min_epoch: Math.max(trust.min_epoch, signed.bundle.min_epoch),
    revoked_serials: Array.from(revoked).sort((a, b) => a - b),
  };
}

export function applyRevocationToTrustStore(
  trust: TrustStore,
  signed: SignedRevocationTombstone,
): TrustStore {
  const revoked = new Set<number>(trust.revoked_serials);
  revoked.add(signed.tombstone.serial);
  return {
    ...trust,
    revoked_serials: Array.from(revoked).sort((a, b) => a - b),
  };
}

export function applyRootRotationToTrustStore(
  trust: TrustStore,
  signed: SignedRootRotationRecord,
): TrustStore {
  return {
    ...trust,
    root_pubkey: signed.record.new_root_pubkey.toLowerCase(),
    revocation_ops_pubkeys: signed.record.new_revocation_ops_pubkeys.map((k) => k.toLowerCase()),
    standby_root_pubkey: signed.record.new_standby_root_pubkey
      ? signed.record.new_standby_root_pubkey.toLowerCase()
      : trust.standby_root_pubkey,
    min_rotation_seq: signed.record.seq,
  };
}
