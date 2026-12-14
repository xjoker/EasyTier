# EasyTier Zero-Knowledge Control Plane & Global Mesh Dashboard

Bitwarden-style **zero-knowledge** PKI Control Plane and Global Mesh Telemetry Dashboard for EasyTier.
Runs identically on **Cloudflare Workers + KV** or **self-hosted Docker / Node.js**.

## Security Architecture

- **Zero-Knowledge Vault**: Ed25519 Root CA, Standby Root, and Revocation-Ops private keys are generated and encrypted **purely in the browser** via WebCrypto (`PBKDF2-SHA256` 600,000 iterations → `HKDF-SHA256` split into independent AES-256-GCM encryption key and `X-Vault-Auth` hash). The server stores only ciphertext and never sees your master password or private keys.
- **Byte-for-Byte `easytier-ca` Interop**: Canonical sorted-key UTF-8 JSON + NUL-terminated domain prefixes (`et-ca/cert/v1\0`, `et-ca/revoke/v1\0`, `et-ca/bundle/v1\0`, `et-ca/root-rotate/v1\0`) with pure Ed25519 (RFC 8032).
- **Server-Side Signature & Anti-Rollback Verification**: Even a stolen API token cannot forge a certificate, publish an unsigned bundle, or roll back `seq` / `min_epoch`.
- **Offline-Degraded Capable**: If the server is unreachable, the browser client can still unlock an encrypted backup, sign certificates/revocations/bundles locally, and export signed JSON files.

## Public Node Pull Endpoints

`easytier-core --bundle-url` nodes fetch unauthenticated, CDN-cacheable signed artifacts from:

- `GET /public/trust-store.json`
- `GET /public/bundle.json`
- `GET /public/revocations.json`
- `GET /public/certs/:node_id.json`

## Option 1: Self-Host with Docker

```bash
cd deploy/control-plane
docker compose up -d --build
# Open http://localhost:8787
```

Data (encrypted vault + signed public artifacts + telemetry snapshots) is persisted in the `control_plane_data` Docker volume (`/data`).

## Option 2: Deploy to Cloudflare Workers

1. Build the shared crypto module, Worker backend, and Vue 3 frontend:
   ```bash
   cd deploy/control-plane
   npm install
   npm run build
   ```
2. Create a KV namespace and update `id` in `wrangler.toml`:
   ```bash
   npx wrangler kv namespace create CONTROL_PLANE_KV
   ```
3. (Optional) Configure bootstrap token or static telemetry tokens:
   ```bash
   npx wrangler secret put BOOTSTRAP_TOKEN
   npx wrangler secret put TELEMETRY_TOKENS_JSON
   ```
4. Deploy:
   ```bash
   npx wrangler deploy
   ```

## Opt-In Telemetry Reporting

Mint a per-reporter bearer token in **Vault & Settings** (or set `TELEMETRY_TOKENS_JSON`) and push read-only mesh snapshots:

```bash
curl -X POST https://your-control-plane/api/telemetry/report \
  -H "Authorization: Bearer <REPORTER_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "reporter_id": "hk-ix-gw-01",
    "network_id": "mesh-prod",
    "timestamp": 1700000000,
    "nodes": [
      {
        "node_id": "hk-ix-gw-01",
        "region": "HK",
        "zone": "hk-ix",
        "role": "relay",
        "virtual_ip": "10.144.0.20",
        "tx_bps": 45000000,
        "rx_bps": 39000000,
        "links": [
          {
            "target_node_id": "jp-tyo-exit-01",
            "protocol": "ix",
            "rtt_ms": 42,
            "loss_rate": 0.0,
            "hops": ["ix-hk"],
            "active": true
          }
        ]
      }
    ]
  }'
```

## Development & Tests

```bash
cd deploy/control-plane
npm install
npm test
npm run build
```
