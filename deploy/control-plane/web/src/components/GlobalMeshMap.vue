<script setup lang="ts">
import { computed, ref } from "vue";
import type { AggregatedMeshLink, AggregatedMeshNode, RegionCode } from "@easytier-cp/shared";
import { refreshMesh, selectNode, session } from "../state/session";

const regionFilter = ref<RegionCode | "ALL">("ALL");
const showDemo = ref(false);

const REGION_ANCHORS: Record<RegionCode, { lat: number; lon: number; label: string }> = {
  US: { lat: 37.5, lon: -122.0, label: "US-West" },
  EU: { lat: 50.1, lon: 8.6, label: "EU-Central" },
  CN: { lat: 31.2, lon: 121.5, label: "CN-East" },
  HK: { lat: 22.3, lon: 114.2, label: "HK-IX" },
  JP: { lat: 35.7, lon: 139.7, label: "JP-Tokyo" },
  SG: { lat: 1.35, lon: 103.8, label: "SG-Edge" },
  OTHER: { lat: 20.0, lon: 0.0, label: "Global" },
};

const DEMO_NODES: AggregatedMeshNode[] = [
  {
    node_id: "cn-sh-edge-01",
    region: "CN",
    zone: "cn-east",
    role: "relay",
    virtual_ip: "10.144.0.10",
    lat: 31.23,
    lon: 121.47,
    tx_bps: 42_000_000,
    rx_bps: 38_000_000,
    last_seen: Math.floor(Date.now() / 1000),
    reporter_id: "demo",
    stale: false,
    links: [
      { target_node_id: "hk-ix-gw-01", protocol: "ix", rtt_ms: 28, loss_rate: 0.0, bandwidth_mbps: 500, active: true, hops: ["ix-hk"] },
      { target_node_id: "jp-tyo-exit-01", protocol: "vless", rtt_ms: 46, loss_rate: 0.004, bandwidth_mbps: 300, active: true, hops: ["vless-jp"] },
    ],
  },
  {
    node_id: "hk-ix-gw-01",
    region: "HK",
    zone: "hk-ix",
    role: "relay",
    virtual_ip: "10.144.0.20",
    lat: 22.32,
    lon: 114.17,
    tx_bps: 95_000_000,
    rx_bps: 89_000_000,
    last_seen: Math.floor(Date.now() / 1000),
    reporter_id: "demo",
    stale: false,
    links: [
      { target_node_id: "jp-tyo-exit-01", protocol: "wg", rtt_ms: 44, loss_rate: 0.0, bandwidth_mbps: 1000, active: true, hops: ["direct"] },
      { target_node_id: "us-sjc-exit-01", protocol: "ss", rtt_ms: 142, loss_rate: 0.008, bandwidth_mbps: 400, active: true, hops: ["ix-hk", "ss-us"] },
    ],
  },
  {
    node_id: "jp-tyo-exit-01",
    region: "JP",
    zone: "ap-northeast",
    role: "exit",
    virtual_ip: "10.144.0.30",
    lat: 35.68,
    lon: 139.69,
    tx_bps: 64_000_000,
    rx_bps: 58_000_000,
    last_seen: Math.floor(Date.now() / 1000),
    reporter_id: "demo",
    stale: false,
    links: [
      { target_node_id: "us-sjc-exit-01", protocol: "udp", rtt_ms: 108, loss_rate: 0.002, bandwidth_mbps: 800, active: true, hops: ["direct"] },
    ],
  },
  {
    node_id: "us-sjc-exit-01",
    region: "US",
    zone: "us-west",
    role: "exit",
    virtual_ip: "10.144.0.40",
    lat: 37.33,
    lon: -121.89,
    tx_bps: 78_000_000,
    rx_bps: 72_000_000,
    last_seen: Math.floor(Date.now() / 1000),
    reporter_id: "demo",
    stale: false,
    links: [
      { target_node_id: "eu-fra-core-01", protocol: "quic", rtt_ms: 138, loss_rate: 0.001, bandwidth_mbps: 1000, active: true, hops: ["direct"] },
    ],
  },
  {
    node_id: "eu-fra-core-01",
    region: "EU",
    zone: "eu-central",
    role: "admin",
    virtual_ip: "10.144.0.50",
    lat: 50.11,
    lon: 8.68,
    tx_bps: 31_000_000,
    rx_bps: 29_000_000,
    last_seen: Math.floor(Date.now() / 1000),
    reporter_id: "demo",
    stale: false,
    links: [
      { target_node_id: "hk-ix-gw-01", protocol: "vless", rtt_ms: 196, loss_rate: 0.025, bandwidth_mbps: 250, active: true, hops: ["vless-eu", "ix-hk"] },
    ],
  },
];

const DEMO_LINKS: AggregatedMeshLink[] = [
  { source: "cn-sh-edge-01", target: "hk-ix-gw-01", protocol: "ix", rtt_ms: 28, loss_rate: 0.0, bandwidth_mbps: 500, tx_bps: 24e6, rx_bps: 20e6, hops: ["ix-hk"], active: true },
  { source: "cn-sh-edge-01", target: "jp-tyo-exit-01", protocol: "vless", rtt_ms: 46, loss_rate: 0.004, bandwidth_mbps: 300, tx_bps: 18e6, rx_bps: 18e6, hops: ["vless-jp"], active: true },
  { source: "hk-ix-gw-01", target: "jp-tyo-exit-01", protocol: "wg", rtt_ms: 44, loss_rate: 0.0, bandwidth_mbps: 1000, tx_bps: 40e6, rx_bps: 38e6, hops: ["direct"], active: true },
  { source: "hk-ix-gw-01", target: "us-sjc-exit-01", protocol: "ss", rtt_ms: 142, loss_rate: 0.008, bandwidth_mbps: 400, tx_bps: 35e6, rx_bps: 31e6, hops: ["ix-hk", "ss-us"], active: true },
  { source: "jp-tyo-exit-01", target: "us-sjc-exit-01", protocol: "udp", rtt_ms: 108, loss_rate: 0.002, bandwidth_mbps: 800, tx_bps: 26e6, rx_bps: 24e6, hops: ["direct"], active: true },
  { source: "us-sjc-exit-01", target: "eu-fra-core-01", protocol: "quic", rtt_ms: 138, loss_rate: 0.001, bandwidth_mbps: 1000, tx_bps: 31e6, rx_bps: 29e6, hops: ["direct"], active: true },
  { source: "eu-fra-core-01", target: "hk-ix-gw-01", protocol: "vless", rtt_ms: 196, loss_rate: 0.025, bandwidth_mbps: 250, tx_bps: 12e6, rx_bps: 11e6, hops: ["vless-eu", "ix-hk"], active: true },
];

const activeNodes = computed<AggregatedMeshNode[]>(() => {
  const live = session.mesh?.nodes ?? [];
  const base = live.length > 0 ? live : showDemo.value ? DEMO_NODES : [];
  if (regionFilter.value === "ALL") return base;
  return base.filter((n) => n.region === regionFilter.value);
});

const activeLinks = computed<AggregatedMeshLink[]>(() => {
  const live = session.mesh?.links ?? [];
  const base = (session.mesh?.nodes?.length ?? 0) > 0 ? live : showDemo.value ? DEMO_LINKS : [];
  const visible = new Set(activeNodes.value.map((n) => n.node_id));
  return base.filter((l) => visible.has(l.source) && visible.has(l.target));
});

function project(lat: number, lon: number): { x: number; y: number } {
  const x = ((lon + 180) / 360) * 1000;
  const y = ((90 - lat) / 180) * 500;
  return { x, y };
}

function nodeCoords(node: AggregatedMeshNode): { x: number; y: number } {
  const anchor = REGION_ANCHORS[node.region] ?? REGION_ANCHORS.OTHER;
  const lat = node.lat ?? anchor.lat;
  const lon = node.lon ?? anchor.lon;
  return project(lat, lon);
}

const nodeCoordMap = computed(() => {
  const m = new Map<string, { x: number; y: number }>();
  for (const n of activeNodes.value) {
    m.set(n.node_id, nodeCoords(n));
  }
  return m;
});

function linkPath(link: AggregatedMeshLink): string {
  const a = nodeCoordMap.value.get(link.source);
  const b = nodeCoordMap.value.get(link.target);
  if (!a || !b) return "";
  const mx = (a.x + b.x) / 2;
  const my = (a.y + b.y) / 2 - Math.min(60, Math.hypot(b.x - a.x, b.y - a.y) * 0.16);
  return `M ${a.x} ${a.y} Q ${mx} ${my} ${b.x} ${b.y}`;
}

function linkClass(link: AggregatedMeshLink): string {
  if (!link.active) return "link-stale";
  if (link.loss_rate >= 0.02 || link.rtt_ms >= 180) return "link-degraded";
  if (link.loss_rate >= 0.005 || link.rtt_ms >= 100) return "link-warn";
  return "link-ok";
}

function formatMbps(bps: number): string {
  return `${(bps / 1_000_000).toFixed(1)} Mbps`;
}

function isRevoked(node: AggregatedMeshNode): boolean {
  if (!session.vault || node.cert_serial === undefined) return false;
  return session.vault.trust_store.revoked_serials.includes(node.cert_serial);
}
</script>

<template>
  <div class="mesh-workspace">
    <div class="mesh-toolbar">
      <div class="metrics-strip">
        <div class="metric">
          <span class="metric-label">Nodes Online</span>
          <span class="metric-value">
            {{ activeNodes.filter((n) => !n.stale).length }} / {{ activeNodes.length }}
          </span>
        </div>
        <div class="metric">
          <span class="metric-label">Active Links</span>
          <span class="metric-value">{{ activeLinks.filter((l) => l.active).length }}</span>
        </div>
        <div class="metric">
          <span class="metric-label">Aggregate TX</span>
          <span class="metric-value">
            {{ formatMbps(activeNodes.reduce((s, n) => s + (n.stale ? 0 : n.tx_bps), 0)) }}
          </span>
        </div>
        <div class="metric">
          <span class="metric-label">Aggregate RX</span>
          <span class="metric-value">
            {{ formatMbps(activeNodes.reduce((s, n) => s + (n.stale ? 0 : n.rx_bps), 0)) }}
          </span>
        </div>
      </div>

      <div class="toolbar-actions">
        <div class="region-pills">
          <button
            v-for="r in (['ALL', 'CN', 'HK', 'JP', 'US', 'EU', 'SG'] as const)"
            :key="r"
            class="btn btn-sm"
            :class="{ 'btn-primary': regionFilter === r }"
            @click="regionFilter = r"
          >
            {{ r }}
          </button>
        </div>
        <button
          v-if="(session.mesh?.nodes?.length ?? 0) === 0"
          class="btn btn-sm"
          @click="showDemo = !showDemo"
        >
          {{ showDemo ? "Hide Sample Mesh" : "Preview Sample Mesh" }}
        </button>
        <button class="btn btn-sm" @click="refreshMesh">Refresh</button>
      </div>
    </div>

    <div class="map-canvas">
      <svg viewBox="0 0 1000 500" class="world-svg" role="img" aria-label="Global Mesh Topology Map">
        <!-- Lat/Lon graticule -->
        <g class="graticule">
          <line v-for="x in [100,200,300,400,500,600,700,800,900]" :key="'v'+x" :x1="x" y1="0" :x2="x" y2="500" />
          <line v-for="y in [83,166,250,333,416]" :key="'h'+y" x1="0" :y1="y" x2="1000" :y2="y" />
        </g>

        <!-- Stylized continent silhouettes -->
        <g class="continents">
          <!-- North America -->
          <path d="M 85 95 L 210 75 L 290 110 L 260 185 L 215 215 L 185 245 L 155 215 L 115 160 Z" />
          <!-- South America -->
          <path d="M 245 265 L 310 275 L 345 335 L 305 435 L 270 430 L 250 345 Z" />
          <!-- Europe -->
          <path d="M 465 95 L 575 80 L 605 130 L 555 165 L 475 165 L 455 130 Z" />
          <!-- Africa -->
          <path d="M 465 185 L 565 185 L 605 260 L 565 385 L 515 390 L 475 295 L 445 240 Z" />
          <!-- Asia -->
          <path d="M 580 85 L 845 80 L 905 145 L 875 215 L 795 255 L 710 245 L 620 210 L 595 145 Z" />
          <!-- Oceania -->
          <path d="M 795 310 L 895 315 L 915 385 L 840 400 L 790 365 Z" />
        </g>

        <!-- Links -->
        <g class="links">
          <path
            v-for="link in activeLinks"
            :key="`${link.source}-${link.target}-${link.protocol}`"
            :d="linkPath(link)"
            class="mesh-link"
            :class="[linkClass(link), { 'link-tunnel': ['ix', 'ss', 'vless'].includes(link.protocol) }]"
          >
            <title>{{ link.source }} -> {{ link.target }} ({{ link.protocol.toUpperCase() }}, {{ link.rtt_ms }}ms, {{ (link.loss_rate * 100).toFixed(1) }}% loss)</title>
          </path>
        </g>

        <!-- Nodes -->
        <g class="nodes">
          <g
            v-for="node in activeNodes"
            :key="node.node_id"
            :transform="`translate(${nodeCoords(node).x}, ${nodeCoords(node).y})`"
            class="mesh-node"
            :class="{
              selected: session.selectedNodeId === node.node_id,
              stale: node.stale,
              revoked: isRevoked(node),
            }"
            @click="selectNode(node.node_id)"
          >
            <circle r="11" class="node-halo" />
            <circle r="5.5" class="node-core" />
            <text y="-10" text-anchor="middle" class="node-label">{{ node.node_id }}</text>
            <text y="18" text-anchor="middle" class="node-sublabel">
              {{ node.region }} · {{ node.role }}
            </text>
          </g>
        </g>
      </svg>

      <div v-if="activeNodes.length === 0" class="empty-overlay">
        <p>No live telemetry snapshots reported yet.</p>
        <p class="empty-hint">
          Configure an opt-in node reporter via <code>POST /api/telemetry/report</code> or click
          <strong>Preview Sample Mesh</strong> to inspect the Earth map.
        </p>
      </div>

      <div class="map-legend">
        <span><i class="dot ok" /> &lt;100ms / &lt;0.5% loss</span>
        <span><i class="dot warn" /> 100-180ms / 0.5-2%</span>
        <span><i class="dot danger" /> &gt;180ms / &gt;2% loss</span>
        <span><i class="line-dashed" /> IX / SS / VLESS hop</span>
      </div>
    </div>
  </div>
</template>

<style scoped>
.mesh-workspace {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 520px;
}
.mesh-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 16px;
  border-bottom: 1px solid var(--border-hairline);
  background: var(--bg-surface);
}
.metrics-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 20px;
}
.metric {
  display: flex;
  flex-direction: column;
}
.metric-label {
  font-size: 11px;
  color: var(--text-muted);
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.metric-value {
  font-size: 15px;
  font-weight: 600;
  font-family: var(--font-mono);
}
.toolbar-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.region-pills {
  display: flex;
  gap: 4px;
}
.map-canvas {
  position: relative;
  flex: 1;
  background: radial-gradient(circle at 50% 45%, var(--bg-elevated) 0%, var(--bg-base) 85%);
  overflow: hidden;
  display: flex;
  align-items: center;
  justify-content: center;
}
.world-svg {
  width: 100%;
  height: 100%;
  max-height: calc(100vh - 140px);
}
.graticule line {
  stroke: var(--border-hairline);
  stroke-width: 0.6;
}
.continents path {
  fill: rgba(148, 163, 184, 0.08);
  stroke: rgba(148, 163, 184, 0.22);
  stroke-width: 1;
}
.mesh-link {
  fill: none;
  stroke-width: 2;
  opacity: 0.85;
}
.link-tunnel {
  stroke-dasharray: 5 4;
}
.link-ok {
  stroke: var(--accent-ok);
}
.link-warn {
  stroke: var(--accent-warn);
}
.link-degraded {
  stroke: var(--accent-danger);
}
.link-stale {
  stroke: var(--text-muted);
  opacity: 0.35;
}
.mesh-node {
  cursor: pointer;
}
.node-halo {
  fill: var(--accent-primary-dim);
  stroke: var(--accent-primary);
  stroke-width: 1;
  opacity: 0.7;
}
.node-core {
  fill: var(--accent-primary);
}
.mesh-node.selected .node-halo {
  fill: var(--accent-ok-dim);
  stroke: var(--accent-ok);
  stroke-width: 2;
}
.mesh-node.selected .node-core {
  fill: var(--accent-ok);
}
.mesh-node.stale .node-core {
  fill: var(--text-muted);
}
.mesh-node.revoked .node-core {
  fill: var(--accent-danger);
}
.node-label {
  fill: var(--text-primary);
  font-size: 10px;
  font-family: var(--font-mono);
  font-weight: 600;
}
.node-sublabel {
  fill: var(--text-secondary);
  font-size: 9px;
  text-transform: uppercase;
}
.empty-overlay {
  position: absolute;
  text-align: center;
  background: rgba(11, 15, 23, 0.85);
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-md);
  padding: 16px 22px;
  max-width: 440px;
}
.empty-hint {
  color: var(--text-secondary);
  margin-bottom: 0;
}
.map-legend {
  position: absolute;
  bottom: 12px;
  left: 16px;
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  padding: 6px 12px;
  background: rgba(11, 15, 23, 0.85);
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-sm);
  font-size: 11px;
  color: var(--text-secondary);
}
.dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  margin-right: 4px;
}
.dot.ok {
  background: var(--accent-ok);
}
.dot.warn {
  background: var(--accent-warn);
}
.dot.danger {
  background: var(--accent-danger);
}
.line-dashed {
  display: inline-block;
  width: 14px;
  border-top: 2px dashed var(--accent-primary);
  vertical-align: middle;
  margin-right: 4px;
}
</style>
