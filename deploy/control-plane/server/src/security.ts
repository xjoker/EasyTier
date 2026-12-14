export const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

export function applySecurityHeaders(
  headers: Headers,
  options: {
    isPublicArtifact: boolean;
    requestOrigin: string | null;
    allowedOrigins: string[];
  },
): void {
  headers.set("Content-Security-Policy", STRICT_CSP);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

  if (options.isPublicArtifact) {
    headers.set("Access-Control-Allow-Origin", "*");
    headers.set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
    headers.set("Cache-Control", "public, max-age=15, stale-while-revalidate=60");
  } else {
    // NEVER set wildcard '*' CORS on /api/*
    if (options.requestOrigin && options.allowedOrigins.includes(options.requestOrigin)) {
      headers.set("Access-Control-Allow-Origin", options.requestOrigin);
      headers.set("Vary", "Origin");
      headers.set("Access-Control-Allow-Methods", "GET, PUT, POST, DELETE, OPTIONS");
      headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Vault-Auth, X-Bootstrap-Token");
    }
    headers.set("Cache-Control", "no-store");
  }
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  constructor(
    private readonly maxRequests: number,
    private readonly windowMs: number,
  ) {}

  allow(clientKey: string, nowMs: number = Date.now()): boolean {
    const cutoff = nowMs - this.windowMs;
    const prev = this.buckets.get(clientKey) ?? [];
    const recent = prev.filter((ts) => ts > cutoff);
    if (recent.length >= this.maxRequests) {
      this.buckets.set(clientKey, recent);
      return false;
    }
    recent.push(nowMs);
    this.buckets.set(clientKey, recent);
    // Prune map opportunistically
    if (this.buckets.size > 4096) {
      for (const [k, list] of this.buckets.entries()) {
        if (list.length === 0 || list[list.length - 1] <= cutoff) {
          this.buckets.delete(k);
        }
      }
    }
    return true;
  }
}

export async function readBoundedJson<T>(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; data: T; rawText: string } | { ok: false; status: number; error: string }> {
  const contentLength = request.headers.get("content-length");
  if (contentLength) {
    const len = Number(contentLength);
    if (Number.isFinite(len) && len > maxBytes) {
      return { ok: false, status: 413, error: `Payload exceeds maximum size of ${maxBytes} bytes` };
    }
  }
  const rawText = await request.text();
  const byteLen = new TextEncoder().encode(rawText).byteLength;
  if (byteLen > maxBytes) {
    return { ok: false, status: 413, error: `Payload exceeds maximum size of ${maxBytes} bytes` };
  }
  try {
    const data = JSON.parse(rawText) as T;
    return { ok: true, data, rawText };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON body" };
  }
}
