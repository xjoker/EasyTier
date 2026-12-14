<script setup lang="ts">
import { computed, ref } from "vue";
import { revokeCertificate, selectNode, session } from "../state/session";

const revokeReason = ref("compromised node eviction");

const node = computed(() => {
  if (!session.selectedNodeId) return null;
  return session.mesh?.nodes.find((n) => n.node_id === session.selectedNodeId) ?? null;
});

const matchingCert = computed(() => {
  if (!session.selectedNodeId || !session.vault) return null;
  return session.vault.issued_certs.find((c) => c.cert.node_id === session.selectedNodeId) ?? null;
});

const isRevoked = computed(() => {
  if (!matchingCert.value || !session.vault) return false;
  return session.vault.trust_store.revoked_serials.includes(matchingCert.value.cert.serial);
});

async function handleRevoke() {
  if (!matchingCert.value) return;
  await revokeCertificate(matchingCert.value, revokeReason.value);
}

function formatMbps(bps: number): string {
  return `${(bps / 1_000_000).toFixed(2)} Mbps`;
}
</script>

<template>
  <aside v-if="session.selectedNodeId" class="drawer">
    <div class="drawer-header">
      <div>
        <div class="section-heading">Node Inspector</div>
        <h3 class="drawer-title">{{ session.selectedNodeId }}</h3>
      </div>
      <button class="btn btn-sm" @click="selectNode(null)">Close</button>
    </div>

    <div class="drawer-body">
      <div v-if="node" class="kv-grid">
        <div>
          <span class="kv-k">Region / Zone</span>
          <span class="kv-v">{{ node.region }} / {{ node.zone }}</span>
        </div>
        <div>
          <span class="kv-k">Role</span>
          <span class="badge badge-info">{{ node.role }}</span>
        </div>
        <div>
          <span class="kv-k">Virtual IP</span>
          <span class="kv-v mono">{{ node.virtual_ip || "-" }}</span>
        </div>
        <div>
          <span class="kv-k">Status</span>
          <span class="badge" :class="node.stale ? 'badge-warn' : 'badge-ok'">
            {{ node.stale ? "Stale" : "Online" }}
          </span>
        </div>
        <div>
          <span class="kv-k">TX Rate</span>
          <span class="kv-v mono">{{ formatMbps(node.tx_bps) }}</span>
        </div>
        <div>
          <span class="kv-k">RX Rate</span>
          <span class="kv-v mono">{{ formatMbps(node.rx_bps) }}</span>
        </div>
      </div>
      <p v-else class="muted">
        No live telemetry reported for <code>{{ session.selectedNodeId }}</code> yet.
      </p>

      <div v-if="node && node.links.length > 0" class="drawer-section">
        <div class="section-heading">Connected Peers &amp; Active Paths ({{ node.links.length }})</div>
        <table class="data-table">
          <thead>
            <tr>
              <th>Peer</th>
              <th>Proto</th>
              <th>RTT</th>
              <th>Loss</th>
              <th>Hops</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="l in node.links" :key="`${l.target_node_id}-${l.protocol}`">
              <td class="mono">{{ l.target_node_id }}</td>
              <td><span class="badge badge-info">{{ l.protocol }}</span></td>
              <td class="mono">{{ l.rtt_ms }}ms</td>
              <td class="mono">{{ (l.loss_rate * 100).toFixed(1) }}%</td>
              <td class="mono-trunc">{{ (l.hops || ["direct"]).join(" -> ") }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="matchingCert" class="drawer-section">
        <div class="section-heading">PKI Certificate &amp; Instant Eviction</div>
        <div class="kv-grid">
          <div>
            <span class="kv-k">Serial</span>
            <span class="kv-v mono">#{{ matchingCert.cert.serial }}</span>
          </div>
          <div>
            <span class="kv-k">Epoch</span>
            <span class="kv-v mono">{{ matchingCert.cert.epoch }}</span>
          </div>
        </div>
        <div v-if="isRevoked" class="badge badge-danger" style="margin-top: 10px">
          Revoked in Trust Store
        </div>
        <div v-else class="evict-box">
          <input v-model="revokeReason" type="text" placeholder="Revocation reason" />
          <button class="btn btn-danger" :disabled="session.busy" @click="handleRevoke">
            One-Click Revoke Node
          </button>
        </div>
      </div>
    </div>
  </aside>
</template>

<style scoped>
.drawer {
  width: 390px;
  max-width: 100vw;
  border-left: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  display: flex;
  flex-direction: column;
  height: 100%;
  overflow-y: auto;
}
.drawer-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 14px 16px;
  border-bottom: 1px solid var(--border-hairline);
}
.drawer-title {
  margin: 0;
  font-size: 15px;
  font-family: var(--font-mono);
}
.drawer-body {
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.kv-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
}
.kv-k {
  display: block;
  font-size: 11px;
  color: var(--text-muted);
}
.kv-v {
  font-size: 13px;
  font-weight: 500;
}
.drawer-section {
  border-top: 1px solid var(--border-hairline);
  padding-top: 14px;
}
.evict-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 10px;
}
.muted {
  color: var(--text-secondary);
}
@media (max-width: 860px) {
  .drawer {
    position: fixed;
    inset: 0;
    width: 100%;
    z-index: 40;
  }
}
</style>
