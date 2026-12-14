import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { extname, join, normalize, resolve } from "node:path";
import { createControlPlaneHandler } from "./index.js";
import { STRICT_CSP } from "./security.js";
import { FileStorage } from "./file-storage.js";

const PORT = Number(process.env.PORT ?? 8787);
const HOST = process.env.HOST ?? "0.0.0.0";
const DATA_DIR = resolve(process.env.DATA_DIR ?? "./data");
const STATIC_DIR = resolve(process.env.STATIC_DIR ?? "../web/dist");

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

function parseStaticTokens(raw?: string): Record<string, string> | undefined {
  if (!raw) return undefined;
  try {
    return JSON.parse(raw) as Record<string, string>;
  } catch {
    return undefined;
  }
}

const apiHandler = createControlPlaneHandler(new FileStorage(DATA_DIR), {
  allowedOrigins: process.env.ALLOWED_ORIGINS
    ? process.env.ALLOWED_ORIGINS.split(",").map((s) => s.trim()).filter(Boolean)
    : [],
  bootstrapToken: process.env.BOOTSTRAP_TOKEN || undefined,
  staticReporterTokens: parseStaticTokens(process.env.TELEMETRY_TOKENS_JSON),
  telemetryStaleSec: process.env.TELEMETRY_STALE_SEC ? Number(process.env.TELEMETRY_STALE_SEC) : 120,
  telemetryPublicRead: process.env.TELEMETRY_PUBLIC_READ !== "false",
});

async function readNodeBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks);
}

async function serveStatic(pathname: string, res: ServerResponse): Promise<void> {
  const safePath = normalize(pathname === "/" ? "/index.html" : pathname).replace(/^(\.\.[/\\])+/, "");
  let target = join(STATIC_DIR, safePath);
  try {
    const info = await stat(target);
    if (info.isDirectory()) {
      target = join(target, "index.html");
    }
  } catch {
    // SPA fallback to index.html
    target = join(STATIC_DIR, "index.html");
  }

  try {
    const data = await readFile(target);
    const ext = extname(target);
    res.writeHead(200, {
      "Content-Type": MIME_TYPES[ext] ?? "application/octet-stream",
      "Content-Security-Policy": STRICT_CSP,
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=31536000, immutable",
    });
    res.end(data);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Frontend assets not built. Run `npm run build` first.");
  }
}

const server = createServer(async (req, res) => {
  const urlStr = `http://${req.headers.host ?? "localhost"}${req.url ?? "/"}`;
  const url = new URL(urlStr);

  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/public/")) {
    const headers = new Headers();
    for (const [key, val] of Object.entries(req.headers)) {
      if (Array.isArray(val)) {
        headers.set(key, val.join(", "));
      } else if (val !== undefined) {
        headers.set(key, val);
      }
    }
    const method = (req.method ?? "GET").toUpperCase();
    const body = method === "GET" || method === "HEAD" ? undefined : await readNodeBody(req);
    const webReq = new Request(urlStr, {
      method,
      headers,
      body: body ? (body as unknown as BodyInit) : undefined,
    });

    const webRes = await apiHandler(webReq);
    const outHeaders: Record<string, string> = {};
    webRes.headers.forEach((v, k) => {
      outHeaders[k] = v;
    });
    res.writeHead(webRes.status, outHeaders);
    const buf = Buffer.from(await webRes.arrayBuffer());
    res.end(buf);
    return;
  }

  await serveStatic(url.pathname, res);
});

server.listen(PORT, HOST, () => {
  console.log(`[easytier-control-plane] listening on http://${HOST}:${PORT} (data=${DATA_DIR})`);
});
