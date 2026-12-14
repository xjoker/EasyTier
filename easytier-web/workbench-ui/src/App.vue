<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { localSession, refreshLive, startLivePolling } from './store/localSession'
import OverviewView from './views/OverviewView.vue'
import CatProxyView from './views/CatProxyView.vue'
import SecurityView from './views/SecurityView.vue'
import ConfigLogsView from './views/ConfigLogsView.vue'

type TabKey = 'overview' | 'catproxy' | 'security' | 'config'

const validTabs: TabKey[] = ['overview', 'catproxy', 'security', 'config']
const activeTab = ref<TabKey>('overview')
const dark = ref(false)

function readTabFromUrl(): TabKey {
  const params = new URLSearchParams(window.location.search)
  const t = params.get('tab') as TabKey | null
  return t && validTabs.includes(t) ? t : 'overview'
}

function setTab(tab: TabKey) {
  activeTab.value = tab
  const url = new URL(window.location.href)
  url.searchParams.set('tab', tab)
  window.history.pushState({}, '', url.toString())
}

function toggleTheme() {
  dark.value = !dark.value
  document.documentElement.setAttribute('data-theme', dark.value ? 'dark' : 'light')
}

onMounted(() => {
  activeTab.value = readTabFromUrl()
  window.addEventListener('popstate', () => {
    activeTab.value = readTabFromUrl()
  })
  startLivePolling()
})
</script>

<template>
  <div class="wb-shell">
    <header class="wb-header">
      <div class="wb-group">
        <div class="wb-brand">
          <span>EasyTier Local Workbench</span>
          <span class="wb-pill ok">127.0.0.1</span>
        </div>
        <nav class="wb-nav" aria-label="Workbench Destinations">
          <button
            class="wb-nav-btn"
            :class="{ active: activeTab === 'overview' }"
            @click="setTab('overview')"
          >
            Overview &amp; Mesh Health
          </button>
          <button
            class="wb-nav-btn"
            :class="{ active: activeTab === 'catproxy' }"
            @click="setTab('catproxy')"
          >
            CatProxy &amp; Split Routing
          </button>
          <button
            class="wb-nav-btn"
            :class="{ active: activeTab === 'security' }"
            @click="setTab('security')"
          >
            Proxy, Discovery &amp; Security
          </button>
          <button
            class="wb-nav-btn"
            :class="{ active: activeTab === 'config' }"
            @click="setTab('config')"
          >
            Local Config &amp; Logs
          </button>
        </nav>
      </div>

      <div class="wb-group">
        <span
          v-if="localSession.health"
          class="wb-pill"
          :class="localSession.health.core_connected ? 'ok' : 'warn'"
        >
          {{ localSession.health.core_connected ? 'Core Online' : 'Core Offline' }}
        </span>
        <span v-if="localSession.health" class="wb-muted wb-mono">
          v{{ localSession.health.version }}
        </span>
        <button class="wb-btn" :disabled="localSession.loading" @click="refreshLive">
          {{ localSession.loading ? 'Refreshing...' : 'Refresh' }}
        </button>
        <button class="wb-btn" @click="toggleTheme">
          {{ dark ? 'Light' : 'Dark' }}
        </button>
      </div>
    </header>

    <main class="wb-main">
      <div v-if="localSession.error" class="wb-banner err">
        Workbench API error: {{ localSession.error }}
      </div>

      <section v-show="activeTab === 'overview'">
        <OverviewView />
      </section>
      <section v-show="activeTab === 'catproxy'">
        <CatProxyView />
      </section>
      <section v-show="activeTab === 'security'">
        <SecurityView />
      </section>
      <section v-show="activeTab === 'config'">
        <ConfigLogsView />
      </section>
    </main>
  </div>
</template>
