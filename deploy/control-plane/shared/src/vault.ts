import { base64ToBytes, bytesToBase64, bytesToHex } from "./canonical.js";
import type { EncryptedVaultBlob, VaultPayload } from "./types.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const DEFAULT_PBKDF2_ITERATIONS = 600_000;
const HKDF_INFO_ENC = textEncoder.encode("easytier-cp/vault-enc/v1");
const HKDF_INFO_AUTH = textEncoder.encode("easytier-cp/vault-auth/v1");

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable");
  }
  return subtle;
}

export interface DerivedVaultKeys {
  encryptionKey: CryptoKey;
  vaultAuthHash: string; // Sent to server for vault read/write auth; NEVER the encryption key!
  saltB64: string;
  iterations: number;
}

/**
 * Bitwarden-style Zero-Knowledge key derivation:
 *   masterPassword + salt -> PBKDF2-SHA256 (600,000 iters) -> 32-byte masterKey
 *   masterKey -> HKDF-SHA256(info="vault-enc")  -> AES-256-GCM encryptionKey (client-only!)
 *   masterKey -> HKDF-SHA256(info="vault-auth") -> SHA-256 -> vaultAuthHash (server auth only)
 */
export async function deriveVaultKeys(
  masterPassword: string,
  saltB64?: string,
  iterations: number = DEFAULT_PBKDF2_ITERATIONS,
): Promise<DerivedVaultKeys> {
  if (!masterPassword || masterPassword.length < 8) {
    throw new Error("Master password must be at least 8 characters");
  }
  const subtle = getSubtle();
  const saltBytes = saltB64
    ? base64ToBytes(saltB64)
    : globalThis.crypto.getRandomValues(new Uint8Array(16));

  const pwKey = await subtle.importKey(
    "raw",
    textEncoder.encode(masterPassword),
    { name: "PBKDF2" },
    false,
    ["deriveBits"],
  );

  const masterBits = await subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: saltBytes as BufferSource,
      iterations,
    },
    pwKey,
    256,
  );

  const hkdfBase = await subtle.importKey("raw", masterBits, { name: "HKDF" }, false, [
    "deriveKey",
    "deriveBits",
  ]);

  const encryptionKey = await subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: saltBytes as BufferSource,
      info: HKDF_INFO_ENC,
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );

  const authBits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: saltBytes as BufferSource,
      info: HKDF_INFO_AUTH,
    },
    hkdfBase,
    256,
  );
  const authDigest = await subtle.digest("SHA-256", authBits);
  const vaultAuthHash = bytesToHex(new Uint8Array(authDigest));

  return {
    encryptionKey,
    vaultAuthHash,
    saltB64: bytesToBase64(saltBytes),
    iterations,
  };
}

export async function encryptVault(
  payload: VaultPayload,
  derived: DerivedVaultKeys,
  nowUnix: number = Math.floor(Date.now() / 1000),
): Promise<EncryptedVaultBlob> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = textEncoder.encode(JSON.stringify(payload));
  const aad = textEncoder.encode(`easytier-cp/vault/v1:${derived.saltB64}`);

  const ciphertextBuf = await getSubtle().encrypt(
    {
      name: "AES-GCM",
      iv: iv as BufferSource,
      additionalData: aad as BufferSource,
    },
    derived.encryptionKey,
    plaintext as BufferSource,
  );

  return {
    version: 1,
    kdf: {
      alg: "PBKDF2-SHA256",
      iterations: derived.iterations,
      salt_b64: derived.saltB64,
    },
    iv_b64: bytesToBase64(iv),
    ciphertext_b64: bytesToBase64(new Uint8Array(ciphertextBuf)),
    updated_at: nowUnix,
  };
}

export async function decryptVault(
  blob: EncryptedVaultBlob,
  masterPassword: string,
): Promise<{ payload: VaultPayload; derived: DerivedVaultKeys }> {
  if (blob.version !== 1 || blob.kdf.alg !== "PBKDF2-SHA256") {
    throw new Error("Unsupported vault format or KDF");
  }
  const derived = await deriveVaultKeys(masterPassword, blob.kdf.salt_b64, blob.kdf.iterations);
  const iv = base64ToBytes(blob.iv_b64);
  const ciphertext = base64ToBytes(blob.ciphertext_b64);
  const aad = textEncoder.encode(`easytier-cp/vault/v1:${blob.kdf.salt_b64}`);

  try {
    const plainBuf = await getSubtle().decrypt(
      {
        name: "AES-GCM",
        iv: iv as BufferSource,
        additionalData: aad as BufferSource,
      },
      derived.encryptionKey,
      ciphertext as BufferSource,
    );
    const payload = JSON.parse(textDecoder.decode(plainBuf)) as VaultPayload;
    return { payload, derived };
  } catch {
    throw new Error("Vault decryption failed: invalid master password or corrupted ciphertext");
  }
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await getSubtle().digest("SHA-256", textEncoder.encode(input));
  return bytesToHex(new Uint8Array(digest));
}
