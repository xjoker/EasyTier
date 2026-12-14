export type NodeRole = "admin" | "exit" | "relay" | "client";

export interface NodeCertificate {
  serial: number;
  node_id: string;
  static_pubkey: string; // 64 lowercase hex chars (32 bytes)
  network_id: string;
  virtual_ips: string[];
  groups: string[];
  allowed_proxy_cidrs: string[];
  node_zone: string;
  role: NodeRole;
  epoch: number;
  not_before: number;
  not_after: number;
}

export interface SignedNodeCertificate {
  cert: NodeCertificate;
  signature: string; // 128 lowercase hex chars (64 bytes)
  signer_pubkey: string; // 64 lowercase hex chars (32 bytes)
}

export interface RevocationTombstone {
  network_id: string;
  serial: number;
  cert_fingerprint: string;
  epoch: number;
  seq: number;
  issued_at: number;
  reason: string;
}

export interface SignedRevocationTombstone {
  tombstone: RevocationTombstone;
  signature: string; // 128 lowercase hex chars (64 bytes)
  signer_pubkey: string; // 64 lowercase hex chars (32 bytes)
}

export interface PolicyBundle {
  network_id: string;
  seq: number;
  epoch: number;
  min_epoch: number;
  not_after: number;
  revocations: SignedRevocationTombstone[];
  acls_toml: string | null;
  routes_toml: string | null;
  dns_seeds: string[];
}

export interface SignedPolicyBundle {
  bundle: PolicyBundle;
  signature: string;
  signer_pubkey: string;
}

export interface RootRotationRecord {
  network_id: string;
  seq: number;
  new_root_pubkey: string;
  new_revocation_ops_pubkeys: string[];
  new_standby_root_pubkey: string | null;
  issued_at: number;
  reason: string;
}

export interface SignedRootRotationRecord {
  record: RootRotationRecord;
  signature: string;
  signer_pubkey: string;
}

export interface TrustStore {
  root_pubkey: string;
  standby_root_pubkey: string | null;
  revocation_ops_pubkeys: string[];
  min_epoch: number;
  min_bundle_seq: number;
  revoked_serials: number[];
  min_rotation_seq: number;
}

export interface KeyPairHex {
  seed_hex: string; // 64 lowercase hex chars (32-byte Ed25519 seed)
  pubkey_hex: string; // 64 lowercase hex chars (32-byte Ed25519 pubkey)
}

export interface VaultPayload {
  version: 1;
  network_id: string;
  root_key: KeyPairHex;
  standby_root_key: KeyPairHex | null;
  revocation_ops_keys: KeyPairHex[];
  next_serial: number;
  next_bundle_seq: number;
  next_revocation_seq: number;
  next_rotation_seq: number;
  current_epoch: number;
  issued_certs: SignedNodeCertificate[];
  revocations: SignedRevocationTombstone[];
  latest_bundle: SignedPolicyBundle | null;
  trust_store: TrustStore;
  acls_toml: string | null;
  routes_toml: string | null;
  dns_seeds: string[];
  dns_revocation_zone: string;
}

export interface EncryptedVaultBlob {
  version: 1;
  kdf: {
    alg: "PBKDF2-SHA256";
    iterations: number;
    salt_b64: string;
  };
  iv_b64: string;
  ciphertext_b64: string;
  updated_at: number;
}

export type RegionCode = "CN" | "HK" | "JP" | "US" | "EU" | "SG" | "OTHER";

export type LinkProtocol = "udp" | "tcp" | "wg" | "ws" | "wss" | "quic" | "ix" | "ss" | "vless" | "relay";

export interface TelemetryLink {
  target_node_id: string;
  protocol: LinkProtocol;
  rtt_ms: number;
  loss_rate: number; // 0.0 - 1.0
  bandwidth_mbps?: number;
  tx_bps?: number;
  rx_bps?: number;
  hops?: string[]; // e.g. ["direct"] or ["ix-hk", "vless-jp"]
  active: boolean;
}

export interface TelemetryNodeSnapshot {
  node_id: string;
  hostname?: string;
  region: RegionCode;
  zone: string;
  role: NodeRole;
  virtual_ip?: string;
  lat?: number;
  lon?: number;
  tx_bps: number;
  rx_bps: number;
  cpu_pct?: number;
  mem_pct?: number;
  version?: string;
  cert_serial?: number;
  cert_epoch?: number;
  links: TelemetryLink[];
}

export interface TelemetryReport {
  reporter_id: string;
  network_id: string;
  timestamp: number; // unix seconds
  nodes: TelemetryNodeSnapshot[];
}

export interface AggregatedMeshNode extends TelemetryNodeSnapshot {
  last_seen: number;
  reporter_id: string;
  stale: boolean;
}

export interface AggregatedMeshLink {
  source: string;
  target: string;
  protocol: LinkProtocol;
  rtt_ms: number;
  loss_rate: number;
  bandwidth_mbps: number;
  tx_bps: number;
  rx_bps: number;
  hops: string[];
  active: boolean;
}

export interface AggregatedMeshState {
  generated_at: number;
  network_id: string | null;
  stale_after_sec: number;
  total_nodes: number;
  online_nodes: number;
  total_tx_bps: number;
  total_rx_bps: number;
  nodes: AggregatedMeshNode[];
  links: AggregatedMeshLink[];
}
