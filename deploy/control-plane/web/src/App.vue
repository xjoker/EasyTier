<script setup lang="ts">
import { onMounted } from "vue";
import GlobalMeshMap from "./components/GlobalMeshMap.vue";
import NodeDetailDrawer from "./components/NodeDetailDrawer.vue";
import PkiConsole from "./components/PkiConsole.vue";
import PolicyBundlePanel from "./components/PolicyBundlePanel.vue";
import SettingsPanel from "./components/SettingsPanel.vue";
import VaultUnlockBanner from "./components/VaultUnlockBanner.vue";
import { clearNotice, lockVault, session, setTab, startSessionPolling } from "./state/session";

onMounted(() => {
  startSessionPolling();
});
</script>

<template>
  <div class="workbench-shell">
    <header class="topbar">
      <div class="brand">
        <span class="brand-dot" />
        <span class="brand-title">EasyTier Control Plane</span>
        <span class="badge badge-info">Zero-Knowledge PKI</span>
      </div>

      <nav class="nav-tabs" aria-label="Primary Navigation">
        <button
          class="nav-tab"
          :class="{ active: session.activeTab === 'mesh' }"
          @click="setTab('mesh')"
        >
          Global Mesh
        </button>
        <button
          class="nav-tab"
          :class="{ active: session.activeTab === 'pki' }"
          @click="setTab('pki')"
        >
          PKI &amp; Eviction
        </button>
        <button
          class="nav-tab"
          :class="{ active: session.activeTab === 'policy' }"
          @click="setTab('policy')"
        >
          Policy &amp; Rotation
        </button>
        <button
          class="nav-tab"
          :class="{ active: session.activeTab === 'settings' }"
          @click="setTab('settings')"
        >
          Vault &amp; Settings
        </button>
      </nav>

      <div class="topbar-status">
        <span v-if="session.offlineMode" class="badge badge-warn">Offline-Degraded</span>
        <span v-else class="badge badge-ok">Server Synced</span>

        <span v-if="session.vaultUnlocked" class="badge badge-ok">Vault Unlocked</span>
        <span v-else class="badge badge-warn">Vault Locked</span>

        <button v-if="session.vaultUnlocked" class="btn btn-sm" @click="lockVault">Lock</button>
      </div>
    </header>

    <div v-if="session.errorMessage" class="banner banner-danger">
      <span>{{ session.errorMessage }}</span>
      <button class="btn btn-sm" @click="clearNotice">Dismiss</button>
    </div>
    <div v-else-if="session.statusMessage" class="banner banner-ok">
      <span>{{ session.statusMessage }}</span>
      <button class="btn btn-sm" @click="clearNotice">Dismiss</button>
    </div>

    <VaultUnlockBanner v-if="!session.vaultUnlocked && session.activeTab !== 'mesh'" />

    <div class="workbench-body">
      <main class="workspace-canvas">
        <GlobalMeshMap v-show="session.activeTab === 'mesh'" />
        <PkiConsole v-show="session.activeTab === 'pki'" />
        <PolicyBundlePanel v-show="session.activeTab === 'policy'" />
        <SettingsPanel v-show="session.activeTab === 'settings'" />
      </main>
      <NodeDetailDrawer />
    </div>
  </div>
</template>

<style scoped>
.workbench-shell {
  display: flex;
  flex-direction: column;
  height: 100vh;
  width: 100vw;
  overflow: hidden;
}
.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 16px;
  height: 46px;
  border-bottom: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  flex-shrink: 0;
}
.brand {
  display: flex;
  align-items: center;
  gap: 8px;
}
.brand-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--accent-primary);
}
.brand-title {
  font-weight: 700;
  font-size: 13px;
  letter-spacing: 0.02em;
}
.nav-tabs {
  display: flex;
  height: 100%;
  gap: 2px;
}
.nav-tab {
  background: none;
  border: none;
  border-bottom: 2px solid transparent;
  color: var(--text-secondary);
  padding: 0 14px;
  cursor: pointer;
  font-weight: 500;
  height: 100%;
}
.nav-tab:hover {
  color: var(--text-primary);
}
.nav-tab.active {
  color: var(--accent-primary);
  border-bottom-color: var(--accent-primary);
}
.topbar-status {
  display: flex;
  align-items: center;
  gap: 8px;
}
.workbench-body {
  display: flex;
  flex: 1;
  min-height: 0;
  overflow: hidden;
}
.workspace-canvas {
  flex: 1;
  min-width: 0;
  height: 100%;
  overflow: hidden;
}
@media (max-width: 860px) {
  .topbar {
    flex-wrap: wrap;
    height: auto;
    padding: 8px 12px;
  }
  .nav-tab {
    padding: 6px 10px;
  }
}
</style>
