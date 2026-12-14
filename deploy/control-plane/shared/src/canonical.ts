const textEncoder = new TextEncoder();

export const DOMAIN_CERT = "et-ca/cert/v1\0";
export const DOMAIN_REVOKE = "et-ca/revoke/v1\0";
export const DOMAIN_BUNDLE = "et-ca/bundle/v1\0";
export const DOMAIN_ROOT_ROTATE = "et-ca/root-rotate/v1\0";

/**
 * Recursively sorts all object keys in lexicographical UTF-8 / code-point order,
 * matching `easytier-ca::canonicalize_json_value` byte-for-byte.
 */
export function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const val = record[key];
      if (val !== undefined) {
        sorted[key] = canonicalize(val);
      }
    }
    return sorted;
  }
  return value;
}

export function canonicalJsonString(payload: unknown): string {
  return JSON.stringify(canonicalize(payload));
}

export function canonicalJsonBytes(payload: unknown): Uint8Array {
  return textEncoder.encode(canonicalJsonString(payload));
}

export function canonicalSigningBytes(domainPrefix: string, payload: unknown): Uint8Array {
  const prefix = textEncoder.encode(domainPrefix);
  const body = canonicalJsonBytes(payload);
  const out = new Uint8Array(prefix.length + body.length);
  out.set(prefix, 0);
  out.set(body, prefix.length);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string, expectedBytes?: number): Uint8Array {
  const trimmed = hex.trim();
  if (trimmed.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(trimmed)) {
    throw new Error(`Invalid hex string (length=${trimmed.length})`);
  }
  const len = trimmed.length / 2;
  if (expectedBytes !== undefined && len !== expectedBytes) {
    throw new Error(`Expected ${expectedBytes} bytes (${expectedBytes * 2} hex chars), got ${len} bytes`);
  }
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64.trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function base64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  return base64ToBytes(padded);
}

export function parseKey32Hex(input: string): string {
  const trimmed = input.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return trimmed.toLowerCase();
  }
  try {
    const bytes = base64UrlToBytes(trimmed);
    if (bytes.length === 32) {
      return bytesToHex(bytes);
    }
  } catch {
    // fall through
  }
  throw new Error(`Expected 32-byte key in 64-char hex or base64, got ${trimmed.length} chars`);
}
