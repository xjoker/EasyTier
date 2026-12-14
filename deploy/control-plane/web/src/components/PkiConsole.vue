<script setup lang="ts">
import { ref } from "vue";
import type { NodeRole, SignedNodeCertificate } from "@easytier-cp/shared";
import {
  downloadJson,
  issueNodeCertificate,
  revokeCertificate,
  selectNode,
  session,
} from "../state/session";

const nodeId = ref("");
const staticPubkey = ref("");
const virtualIps = ref("10.144.0.10/24");
const groups = ref("ops");
const proxyCidrs = ref("");
const nodeZone = ref("us-west");
const role = ref<NodeRole>("client");
const ttlHours = ref(720);
const revokeReason = ref("instant eviction");

async function handleIssue() {
  if (!nodeId.value.trim() || !staticPubkey.value.trim()) return;
  const res = await issueNodeCertificate({
    node_id: nodeId.value,
    static_pubkey: staticPubkey.value,
    virtual_ips: virtualIps.value.split(",").map((s) => s.trim()),
    groups: groups.value.split(",").map((s) => s.trim()),
    allowed_proxy_cidrs: proxyCidrs.value.split(",").map((s) => s.trim()),
    node_zone: nodeZone.value,
    role: role.value,
    ttlHours: Number(ttlHours.value) || 720,
  });
  if (res) {
    nodeId.value = "";
    staticPubkey.value = "";
  }
}

async function handleRevoke(cert: SignedNodeCertificate) {
  await revokeCertificate(cert, revokeReason.value);
}

function isRevoked(serial: number): boolean {
  return session.vault?.trust_store.revoked_serials.includes(serial) ?? false;
}

function copyText(text: string) {
  void navigator.clipboard?.writeText(text);
  session.statusMessage = "Copied to clipboard.";
}
</script>

<template>
  <div class="pki-pane">
    <section class="pane-section">
      <div class="section-heading">Issue Signed Node Certificate (Browser Ed25519 Root CA)</div>
      <form class="issue-form" @submit.prevent="handleIssue">
        <div class="form-grid">
          <label>
            <span>Node ID</span>
            <input v-model="nodeId" placeholder="edge-hk-01" required />
          </label>
          <label>
            <span>Node Static Public Key (64-char hex or base64)</span>
            <input v-model="staticPubkey" class="mono" placeholder="2222...2222" required />
          </label>
          <label>
            <span>Virtual IPs (comma-separated)</span>
            <input v-model="virtualIps" class="mono" placeholder="10.144.0.10/24" />
          </label>
          <label>
            <span>Groups (comma-separated)</span>
            <input v-model="groups" placeholder="ops, exit-nodes" />
          </label>
          <label>
            <span>Allowed Proxy CIDRs</span>
            <input v-model="proxyCidrs" class="mono" placeholder="10.20.0.0/16" />
          </label>
          <label>
            <span>Zone</span>
            <input v-model="nodeZone" placeholder="hk-ix" />
          </label>
          <label>
            <span>Role</span>
            <select v-model="role">
              <option value="client">client</option>
              <option value="relay">relay</option>
              <option value="exit">exit</option>
              <option value="admin">admin</option>
            </select>
          </label>
          <label>
            <span>TTL (hours)</span>
            <input v-model.number="ttlHours" type="number" min="1" max="8760" />
          </label>
        </div>
        <div class="form-actions">
          <button class="btn btn-primary" type="submit" :disabled="!session.vaultUnlocked || session.busy">
            Sign &amp; Publish Certificate
          </button>
          <span v-if="session.vault" class="muted">
            Next Serial: <code>#{{ session.vault.next_serial }}</code> · Active Epoch:
            <code>{{ session.vault.current_epoch }}</code>
          </span>
        </div>
      </form>
    </section>

    <section v-if="session.lastRevocation" class="pane-section eviction-evidence">
      <div class="section-heading">Latest Eviction Tombstone — Immediate Propagation</div>
      <div class="evidence-row">
        <div>
          <span class="ev-label">DNS TXT Record (Out-of-Band Eviction)</span>
          <pre class="code-box">{{ session.lastRevocation.dnsTxtRecord }}</pre>
        </div>
        <button class="btn btn-sm" @click="copyText(session.lastRevocation.dnsTxtRecord)">Copy DNS TXT</button>
      </div>
      <div class="evidence-row">
        <div>
          <span class="ev-label">CLI Push Command</span>
          <pre class="code-box">{{ session.lastRevocation.cliPushCommand }}</pre>
        </div>
        <button class="btn btn-sm" @click="copyText(session.lastRevocation.cliPushCommand)">Copy CLI</button>
      </div>
      <div>
        <button
          class="btn btn-sm"
          @click="downloadJson(`revoke-${session.lastRevocation.signed.tombstone.serial}.json`, session.lastRevocation.signed)"
        >
          Export Signed Tombstone JSON
        </button>
      </div>
    </section>

    <section class="pane-section">
      <div class="table-header">
        <div class="section-heading" style="margin: 0">
          Issued Certificates ({{ session.vault?.issued_certs.length ?? 0 }})
        </div>
        <div class="reason-bar">
          <input v-model="revokeReason" placeholder="Default eviction reason" style="max-width: 240px" />
        </div>
      </div>

      <table v-if="session.vault && session.vault.issued_certs.length > 0" class="data-table">
        <thead>
          <tr>
            <th>Serial</th>
            <th>Node ID</th>
            <th>Role / Zone</th>
            <th>Virtual IPs</th>
            <th>Epoch</th>
            <th>Status</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="c in session.vault.issued_certs" :key="c.cert.serial">
            <td class="mono">#{{ c.cert.serial }}</td>
            <td>
              <button class="link-btn mono" @click="selectNode(c.cert.node_id)">
                {{ c.cert.node_id }}
              </button>
            </td>
            <td>
              <span class="badge badge-info">{{ c.cert.role }}</span>
              <span class="muted" style="margin-left: 6px">{{ c.cert.node_zone }}</span>
            </td>
            <td class="mono-trunc">{{ c.cert.virtual_ips.join(", ") || "-" }}</td>
            <td class="mono">{{ c.cert.epoch }}</td>
            <td>
              <span class="badge" :class="isRevoked(c.cert.serial) ? 'badge-danger' : 'badge-ok'">
                {{ isRevoked(c.cert.serial) ? "Revoked" : "Active" }}
              </span>
            </td>
            <td class="action-cell">
              <button
                class="btn btn-sm"
                @click="downloadJson(`${c.cert.node_id}.cert.json`, c)"
              >
                JSON
              </button>
              <button
                v-if="!isRevoked(c.cert.serial)"
                class="btn btn-sm btn-danger"
                :disabled="session.busy"
                @click="handleRevoke(c)"
              >
                Revoke
              </button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="muted">
        {{ session.vaultUnlocked ? "No certificates issued yet." : "Unlock your zero-knowledge vault above to issue or revoke node certificates." }}
      </p>
    </section>
  </div>
</template>

<style scoped>
.pki-pane {
  padding: 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 22px;
  overflow-y: auto;
  height: 100%;
}
.pane-section {
  border-bottom: 1px solid var(--border-hairline);
  padding-bottom: 18px;
}
.form-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}
label span {
  display: block;
  font-size: 11px;
  color: var(--text-secondary);
  margin-bottom: 4px;
}
.form-actions {
  display: flex;
  align-items: center;
  gap: 14px;
}
.table-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 10px;
}
.action-cell {
  display: flex;
  gap: 6px;
}
.link-btn {
  background: none;
  border: none;
  color: var(--accent-primary);
  cursor: pointer;
  padding: 0;
  text-decoration: underline;
}
.eviction-evidence {
  background: var(--accent-danger-dim);
  border: 1px solid var(--accent-danger);
  border-radius: var(--radius-md);
  padding: 14px;
}
.evidence-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 10px;
}
.evidence-row > div {
  flex: 1;
  min-width: 0;
}
.ev-label {
  display: block;
  font-size: 11px;
  color: var(--text-secondary);
  margin-bottom: 4px;
}
.code-box {
  margin: 0;
  padding: 8px;
  background: var(--bg-base);
  border: 1px solid var(--border-hairline);
  border-radius: var(--radius-sm);
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.muted {
  color: var(--text-secondary);
}
</style>
