import { createControlPlaneHandler } from "./index.js";
import { KvStorage, type KvNamespaceLike } from "./storage.js";

export interface WorkerEnv {
  CONTROL_PLANE_KV: KvNamespaceLike;
  ASSETS?: { fetch(request: Request): Promise<Response> };
  ALLOWED_ORIGINS?: string;
  BOOTSTRAP_TOKEN?: string;
  TELEMETRY_TOKENS_JSON?: string;
  TELEMETRY_STALE_SEC?: string;
  TELEMETRY_PUBLIC_READ?: string;
}

function parseStaticTokens(raw?: string): Record<string, string> | undefined {
  if (!raw) return undefined;
  try {
    return JSON.parse(raw) as Record<string, string>;
  } catch {
    return undefined;
  }
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/public/")) {
      const handler = createControlPlaneHandler(new KvStorage(env.CONTROL_PLANE_KV), {
        allowedOrigins: env.ALLOWED_ORIGINS
          ? env.ALLOWED_ORIGINS.split(",").map((s) => s.trim()).filter(Boolean)
          : [],
        bootstrapToken: env.BOOTSTRAP_TOKEN || undefined,
        staticReporterTokens: parseStaticTokens(env.TELEMETRY_TOKENS_JSON),
        telemetryStaleSec: env.TELEMETRY_STALE_SEC ? Number(env.TELEMETRY_STALE_SEC) : 120,
        telemetryPublicRead: env.TELEMETRY_PUBLIC_READ !== "false",
      });
      return handler(request);
    }

    // Serve built Vue SPA static assets via Cloudflare Workers Assets binding
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response("EasyTier Control Plane Worker (build web/dist for UI assets)", {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  },
};
