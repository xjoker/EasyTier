<script setup lang="ts">
import { ref } from "vue";
import {
  createReporterToken,
  deleteReporterToken,
  downloadJson,
  lockVault,
  session,
  syncEncryptedVault,
} from "../state/session";

const newReporterId = ref("");
const mintedToken = ref<string | null>(null);

async function handleMintReporter() {
  if (!newReporterId.value.trim()) return;
  const tok = await createReporterToken(newReporterId.value.trim());
  if (tok) {
    mintedToken.value = tok;
    newReporterId.value = "";
  }
}

async function handleForceSync() {
  const ok = await syncEncryptedVault();
  session.statusMessage = ok
    ? "Encrypted vault synced to server."
    : "Server unreachable; vault remains in local browser memory.";
}
</script>

<template>
  <div class="settings-pane">
    <section class="pane-section">
      <div class="section-heading">Offline-Degraded Export &amp; Zero-Knowledge Backup</div>
      <p class="muted">
        All artifacts are signed in your browser. Even if the Cloudflare Worker or Docker server is
        offline, you can export signed JSON files directly for <code>easytier-core --bundle-url</code> or manual distribution.
      </p>
      <div class="btn-row">
        <button
          class="btn"
          :disabled="!session.vault"
          @click="session.vault && downloadJson('trust-store.json', session.vault.trust_store)"
        >
          Export trust-store.json
        </button>
        <button
          class="btn"
          :disabled="!session.vault?.latest_bundle"
          @click="session.vault?.latest_bundle && downloadJson('bundle.json', session.vault.latest_bundle)"
        >
          Export bundle.json
        </button>
        <button
          class="btn"
          :disabled="!session.vault"
          @click="session.vault && downloadJson('revocations.json', session.vault.revocations)"
        >
          Export revocations.json
        </button>
        <button
          class="btn btn-primary"
          :disabled="!session.encryptedBackup"
          @click="session.encryptedBackup && downloadJson('easytier-vault-encrypted.json', session.encryptedBackup)"
        >
          Export Encrypted Vault Backup
        </button>
        <button class="btn" :disabled="!session.vaultUnlocked" @click="handleForceSync">
          Sync Encrypted Vault
        </button>
        <button class="btn btn-danger" :disabled="!session.vaultUnlocked" @click="lockVault">
          Lock Vault &amp; Clear Keys
        </button>
      </div>
    </section>

    <section class="pane-section">
      <div class="section-heading">Public Pull Endpoints (For easytier-core Nodes)</div>
      <div class="endpoint-list mono">
        <div>GET /public/trust-store.json</div>
        <div>GET /public/bundle.json</div>
        <div>GET /public/revocations.json</div>
        <div>GET /public/certs/:node_id.json</div>
      </div>
    </section>

    <section class="pane-section">
      <div class="section-heading">Opt-In Telemetry Reporters (Per-Reporter Bearer Tokens)</div>
      <form class="reporter-form" @submit.prevent="handleMintReporter">
        <input
          v-model="newReporterId"
          placeholder="reporter_id (e.g. hk-ix-gw-01)"
          :disabled="!session.vaultUnlocked"
        />
        <button class="btn btn-primary" type="submit" :disabled="!session.vaultUnlocked || !newReporterId.trim()">
          Mint Reporter Token
        </button>
      </form>

      <div v-if="mintedToken" class="minted-box">
        <div class="section-heading">New Reporter Bearer Token (shown once)</div>
        <code class="mono">{{ mintedToken }}</code>
      </div>

      <table v-if="session.reporters.length > 0" class="data-table" style="margin-top: 12px">
        <thead>
          <tr>
            <th>Reporter ID</th>
            <th>Created At</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in session.reporters" :key="r.reporter_id">
            <td class="mono">{{ r.reporter_id }}</td>
            <td class="mono">{{ new Date(r.created_at * 1000).toISOString() }}</td>
            <td>
              <button class="btn btn-sm btn-danger" @click="deleteReporterToken(r.reporter_id)">
                Revoke Token
              </button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="muted" style="margin-top: 10px">No dynamic reporter tokens minted yet.</p>
    </section>
  </div>
</template>

<style scoped>
.settings-pane {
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
.btn-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.endpoint-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  color: var(--accent-primary);
}
.reporter-form {
  display: flex;
  gap: 10px;
  max-width: 480px;
}
.minted-box {
  margin-top: 12px;
  padding: 10px 12px;
  background: var(--accent-ok-dim);
  border: 1px solid var(--accent-ok);
  border-radius: var(--radius-sm);
  word-break: break-all;
}
.muted {
  color: var(--text-secondary);
}
</style>
