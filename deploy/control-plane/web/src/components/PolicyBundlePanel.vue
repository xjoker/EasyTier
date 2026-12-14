<script setup lang="ts">
import { ref, watchEffect } from "vue";
import {
  downloadJson,
  performEmergencyRootRotation,
  publishPolicyBundle,
  session,
} from "../state/session";

const rotateEpoch = ref(false);
const ttlHours = ref(168);
const aclsToml = ref("");
const routesToml = ref("");
const dnsSeedsText = ref("");
const rotationReason = ref("root key compromise drill");
const rotationConfirm = ref("");

watchEffect(() => {
  if (session.vault && !aclsToml.value && session.vault.acls_toml) {
    aclsToml.value = session.vault.acls_toml;
  }
  if (session.vault && !routesToml.value && session.vault.routes_toml) {
    routesToml.value = session.vault.routes_toml;
  }
  if (session.vault && !dnsSeedsText.value && session.vault.dns_seeds.length > 0) {
    dnsSeedsText.value = session.vault.dns_seeds.join("\n");
  }
});

async function handlePublishBundle() {
  const seeds = dnsSeedsText.value
    .split(/\r?\n|,/)
    .map((s) => s.trim())
    .filter(Boolean);
  await publishPolicyBundle({
    rotateEpoch: rotateEpoch.value,
    ttlHours: Number(ttlHours.value) || 168,
    acls_toml: aclsToml.value,
    routes_toml: routesToml.value,
    dns_seeds: seeds,
  });
  rotateEpoch.value = false;
}

async function handleRootRotation() {
  if (rotationConfirm.value !== "ROTATE") return;
  const signed = await performEmergencyRootRotation(rotationReason.value);
  if (signed) {
    rotationConfirm.value = "";
  }
}
</script>

<template>
  <div class="policy-pane">
    <section class="pane-section">
      <div class="section-heading">Sign &amp; Publish Immutable Policy Bundle</div>
      <div v-if="session.vault" class="bundle-meta">
        <span>Next Seq: <code>#{{ session.vault.next_bundle_seq }}</code></span>
        <span>Current Epoch: <code>{{ session.vault.current_epoch }}</code></span>
        <span>Embedded Revocations: <code>{{ session.vault.revocations.length }}</code></span>
      </div>

      <form class="bundle-form" @submit.prevent="handlePublishBundle">
        <div class="row-2">
          <label>
            <span>ACLs TOML (optional)</span>
            <textarea
              v-model="aclsToml"
              class="mono"
              rows="6"
              placeholder='[default]&#10;action = "deny"'
            />
          </label>
          <label>
            <span>Routes TOML (optional)</span>
            <textarea
              v-model="routesToml"
              class="mono"
              rows="6"
              placeholder='# Signed static route overrides'
            />
          </label>
        </div>

        <div class="row-3">
          <label>
            <span>DNS Seeds (one per line or comma-separated)</span>
            <input v-model="dnsSeedsText" class="mono" placeholder="seed1.example.net, seed2.example.net" />
          </label>
          <label>
            <span>Bundle Validity TTL (hours)</span>
            <input v-model.number="ttlHours" type="number" min="1" max="8760" />
          </label>
          <label class="inline-check" style="align-self: flex-end; padding-bottom: 6px">
            <input v-model="rotateEpoch" type="checkbox" />
            <span>Bump <code>min_epoch</code> (evicts all older-epoch certs!)</span>
          </label>
        </div>

        <div class="actions">
          <button class="btn btn-primary" type="submit" :disabled="!session.vaultUnlocked || session.busy">
            Sign &amp; Publish Bundle
          </button>
          <button
            v-if="session.vault?.latest_bundle"
            type="button"
            class="btn"
            @click="downloadJson('bundle.json', session.vault.latest_bundle)"
          >
            Export Latest bundle.json
          </button>
        </div>
      </form>
    </section>

    <section class="pane-section danger-zone">
      <div class="section-heading">Emergency Standby Root Rotation</div>
      <p class="muted">
        Signs a <code>RootRotationRecord</code> with the offline <strong>Standby Recovery Root</strong> key,
        atomically replacing the active Root CA and Revocation-Ops keys in the Trust Store.
        Requires typing <code>ROTATE</code> to execute.
      </p>

      <div v-if="session.vault" class="key-grid">
        <div>
          <span class="k-label">Active Root Pubkey</span>
          <code class="k-val">{{ session.vault.trust_store.root_pubkey }}</code>
        </div>
        <div>
          <span class="k-label">Standby Root Pubkey</span>
          <code class="k-val">{{ session.vault.trust_store.standby_root_pubkey || "None" }}</code>
        </div>
      </div>

      <form class="rotate-form" @submit.prevent="handleRootRotation">
        <input v-model="rotationReason" placeholder="Reason for emergency root rotation" />
        <input
          v-model="rotationConfirm"
          class="mono"
          placeholder='Type "ROTATE" to confirm'
          style="max-width: 210px"
        />
        <button
          class="btn btn-danger"
          type="submit"
          :disabled="!session.vaultUnlocked || session.busy || rotationConfirm !== 'ROTATE'"
        >
          Execute Standby Root Rotation
        </button>
      </form>
    </section>
  </div>
</template>

<style scoped>
.policy-pane {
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
.bundle-meta {
  display: flex;
  gap: 18px;
  margin-bottom: 12px;
  color: var(--text-secondary);
}
.bundle-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.row-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 12px;
}
.row-3 {
  display: grid;
  grid-template-columns: 2fr 1fr 1.5fr;
  gap: 12px;
}
label span {
  display: block;
  font-size: 11px;
  color: var(--text-secondary);
  margin-bottom: 4px;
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
.actions {
  display: flex;
  gap: 10px;
}
.danger-zone {
  border: 1px solid var(--accent-danger);
  border-radius: var(--radius-md);
  padding: 16px;
  background: var(--accent-danger-dim);
}
.key-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 10px;
  margin: 12px 0;
}
.k-label {
  display: block;
  font-size: 11px;
  color: var(--text-secondary);
}
.k-val {
  word-break: break-all;
  color: var(--text-primary);
}
.rotate-form {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}
.rotate-form input:first-child {
  flex: 1;
  min-width: 220px;
}
.muted {
  color: var(--text-secondary);
}
</style>
