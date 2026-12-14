<script setup lang="ts">
import { ref } from "vue";
import {
  initNewVault,
  session,
  unlockOfflineBackup,
  unlockServerVault,
} from "../state/session";

const mode = ref<"unlock" | "init" | "offline">("unlock");
const password = ref("");
const networkId = ref("mesh-prod");
const dnsZone = ref("revoke.mesh.example.net");
const bootstrapToken = ref("");
const showImportKeys = ref(false);
const importRootSeed = ref("");
const importStandbySeed = ref("");
const importRevokeOpsSeed = ref("");
const offlineBackupJson = ref("");

async function handleUnlock() {
  if (!password.value) return;
  await unlockServerVault(password.value);
  password.value = "";
}

async function handleInit() {
  if (!password.value) return;
  await initNewVault({
    masterPassword: password.value,
    networkId: networkId.value,
    dnsRevocationZone: dnsZone.value,
    importRootSeed: importRootSeed.value || undefined,
    importStandbySeed: importStandbySeed.value || undefined,
    importRevokeOpsSeed: importRevokeOpsSeed.value || undefined,
    bootstrapToken: bootstrapToken.value || undefined,
  });
  password.value = "";
}

async function handleOfflineUnlock() {
  if (!password.value || !offlineBackupJson.value) return;
  await unlockOfflineBackup(offlineBackupJson.value, password.value);
  password.value = "";
}
</script>

<template>
  <div class="vault-gate">
    <div class="vault-header">
      <div>
        <div class="section-heading">Zero-Knowledge Browser Vault</div>
        <p class="vault-desc">
          CA private keys are generated and encrypted in your browser with AES-256-GCM (PBKDF2-SHA256, 600,000 iterations).
          The server stores ciphertext only and never sees your master password or signing keys.
        </p>
      </div>
      <div class="mode-tabs">
        <button
          class="btn btn-sm"
          :class="{ 'btn-primary': mode === 'unlock' }"
          @click="mode = 'unlock'"
        >
          Unlock Server Vault
        </button>
        <button
          class="btn btn-sm"
          :class="{ 'btn-primary': mode === 'init' }"
          @click="mode = 'init'"
        >
          Initialize New CA
        </button>
        <button
          class="btn btn-sm"
          :class="{ 'btn-primary': mode === 'offline' }"
          @click="mode = 'offline'"
        >
          Restore Offline Backup
        </button>
      </div>
    </div>

    <form v-if="mode === 'unlock'" class="vault-form" @submit.prevent="handleUnlock">
      <div class="field-row">
        <label>
          <span>Master Password</span>
          <input
            v-model="password"
            type="password"
            autocomplete="current-password"
            placeholder="Enter master password (min 8 chars)"
            required
          />
        </label>
        <button class="btn btn-primary" type="submit" :disabled="session.busy">
          {{ session.busy ? "Deriving keys..." : "Unlock Vault" }}
        </button>
      </div>
    </form>

    <form v-else-if="mode === 'init'" class="vault-form" @submit.prevent="handleInit">
      <div class="grid-3">
        <label>
          <span>Master Password (min 8 chars)</span>
          <input
            v-model="password"
            type="password"
            autocomplete="new-password"
            placeholder="Strong master passphrase"
            required
          />
        </label>
        <label>
          <span>Network ID</span>
          <input v-model="networkId" type="text" placeholder="mesh-prod" required />
        </label>
        <label>
          <span>DNS Revocation Zone</span>
          <input v-model="dnsZone" type="text" placeholder="revoke.mesh.example.net" />
        </label>
      </div>

      <div class="import-toggle">
        <label class="inline-check">
          <input v-model="showImportKeys" type="checkbox" />
          <span>Import existing <code>et-ca</code> Ed25519 32-byte seed keys (optional)</span>
        </label>
        <input
          v-model="bootstrapToken"
          type="password"
          class="bootstrap-input"
          placeholder="Bootstrap Token (if server requires it)"
        />
      </div>

      <div v-if="showImportKeys" class="grid-3">
        <label>
          <span>Root CA Seed (64-char hex or base64)</span>
          <input v-model="importRootSeed" class="mono" type="password" placeholder="Optional" />
        </label>
        <label>
          <span>Standby Root Seed</span>
          <input v-model="importStandbySeed" class="mono" type="password" placeholder="Optional" />
        </label>
        <label>
          <span>Revoke-Ops Seed</span>
          <input v-model="importRevokeOpsSeed" class="mono" type="password" placeholder="Optional" />
        </label>
      </div>

      <div>
        <button class="btn btn-primary" type="submit" :disabled="session.busy">
          {{ session.busy ? "Generating Ed25519 Keys & Encrypting..." : "Generate CA & Encrypt Vault" }}
        </button>
      </div>
    </form>

    <form v-else class="vault-form" @submit.prevent="handleOfflineUnlock">
      <label>
        <span>Encrypted Vault Backup JSON</span>
        <textarea
          v-model="offlineBackupJson"
          class="mono"
          rows="4"
          placeholder='{"version":1,"kdf":{...},"iv_b64":"...","ciphertext_b64":"..."}'
          required
        />
      </label>
      <div class="field-row">
        <label>
          <span>Master Password</span>
          <input v-model="password" type="password" placeholder="Master password" required />
        </label>
        <button class="btn btn-primary" type="submit" :disabled="session.busy">
          Unlock Offline Backup
        </button>
      </div>
    </form>
  </div>
</template>

<style scoped>
.vault-gate {
  padding: 16px 20px;
  border-bottom: 1px solid var(--border-hairline);
  background: var(--bg-surface);
}
.vault-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 14px;
}
.vault-desc {
  margin: 0;
  color: var(--text-secondary);
  max-width: 680px;
}
.mode-tabs {
  display: flex;
  gap: 6px;
}
.vault-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.field-row {
  display: flex;
  align-items: flex-end;
  gap: 10px;
  max-width: 560px;
}
.field-row label {
  flex: 1;
}
.grid-3 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 10px;
}
label span {
  display: block;
  font-size: 11px;
  color: var(--text-secondary);
  margin-bottom: 4px;
}
.import-toggle {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.inline-check {
  display: flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
}
.inline-check input {
  width: auto;
}
.inline-check span {
  margin: 0;
}
.bootstrap-input {
  max-width: 260px;
}
</style>
