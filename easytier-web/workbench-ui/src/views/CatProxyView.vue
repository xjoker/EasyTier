<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
  localApi,
  type CatProxyStateResponse,
  type ExplainResponse,
} from '../store/localSession'

const state = ref<CatProxyStateResponse | null>(null)
const configYaml = ref('')
const rules = ref<Record<string, string>>({})
const selectedFile = ref<string>('__config__')
const newRuleFilename = ref('')
const saving = ref(false)
const saveBanner = ref<{ kind: 'ok' | 'err'; text: string } | null>(null)

const explainTarget = ref('example.com')
const explaining = ref(false)
const explainResult = ref<ExplainResponse | null>(null)

const ruleNames = computed(() => Object.keys(rules.value).sort())

const editorContent = computed({
  get() {
    if (selectedFile.value === '__config__') return configYaml.value
    return rules.value[selectedFile.value] ?? ''
  },
  set(val: string) {
    if (selectedFile.value === '__config__') {
      configYaml.value = val
    } else {
      rules.value[selectedFile.value] = val
    }
  },
})

async function loadCatProxy() {
  try {
    const res = await localApi.getCatProxy()
    state.value = res
    configYaml.value = res.config_yaml
    rules.value = { ...res.rules }
  } catch (e) {
    saveBanner.value = { kind: 'err', text: `Failed to load CatProxy: ${String(e)}` }
  }
}

function toggleEnabledInYaml() {
  if (/^\s*enabled\s*:\s*true\b/m.test(configYaml.value)) {
    configYaml.value = configYaml.value.replace(/^(\s*enabled\s*:\s*)true\b/m, '$1false')
  } else if (/^\s*enabled\s*:\s*false\b/m.test(configYaml.value)) {
    configYaml.value = configYaml.value.replace(/^(\s*enabled\s*:\s*)false\b/m, '$1true')
  } else {
    configYaml.value = `enabled: true\n${configYaml.value}`
  }
}

function addRuleFile() {
  const name = newRuleFilename.value.trim()
  if (!name) return
  const normalized = /\.(list|yaml|yml|txt)$/.test(name) ? name : `${name}.list`
  if (!rules.value[normalized]) {
    rules.value[normalized] = `# Clash-compatible rules (${normalized})\n`
  }
  selectedFile.value = normalized
  newRuleFilename.value = ''
}

async function saveCatProxy() {
  saving.value = true
  saveBanner.value = null
  try {
    const res = await localApi.saveCatProxy({
      config_yaml: configYaml.value,
      rules: rules.value,
    })
    if (res.ok) {
      saveBanner.value = {
        kind: 'ok',
        text: `Validated and saved atomically to ${res.path ?? 'disk'}.`,
      }
      await loadCatProxy()
    } else {
      saveBanner.value = { kind: 'err', text: res.error || 'Save failed' }
    }
  } catch (e) {
    saveBanner.value = { kind: 'err', text: String(e) }
  } finally {
    saving.value = false
  }
}

async function runExplain() {
  const t = explainTarget.value.trim()
  if (!t) return
  explaining.value = true
  try {
    explainResult.value = await localApi.explainCatProxy(t, {
      config_yaml: configYaml.value,
      rules: rules.value,
    })
  } catch (e) {
    explainResult.value = {
      ok: false,
      error: String(e),
      input: t,
      input_kind: null,
      matched_rule: null,
      rule_location: null,
      target_group: null,
      exit_nodes: [],
      fail_action: null,
      dns_upstream: null,
      no_resolve_status: null,
    }
  } finally {
    explaining.value = false
  }
}

onMounted(() => {
  void loadCatProxy()
})
</script>

<template>
  <div>
    <div class="wb-row">
      <div class="wb-group">
        <strong>CatProxy L3 Split Routing</strong>
        <span v-if="state" class="wb-pill" :class="state.enabled ? 'ok' : 'warn'">
          {{ state.enabled ? 'ENABLED' : 'DISABLED' }}
        </span>
        <span v-if="state" class="wb-muted wb-mono">{{ state.config_path }}</span>
      </div>
      <div class="wb-group">
        <button class="wb-btn" @click="toggleEnabledInYaml">Toggle enabled</button>
        <button class="wb-btn primary" :disabled="saving" @click="saveCatProxy">
          {{ saving ? 'Saving...' : 'Validate & Save' }}
        </button>
      </div>
    </div>

    <div v-if="saveBanner" class="wb-banner" :class="saveBanner.kind">
      {{ saveBanner.text }}
    </div>
    <div v-if="state?.compile_error" class="wb-banner err">
      Compile error: {{ state.compile_error }}
    </div>

    <div class="wb-kpi-strip">
      <div class="wb-kpi">
        <div class="wb-kpi-label">Route Mode</div>
        <div class="wb-kpi-val wb-mono">{{ state?.route_mode || '-' }}</div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">Default Exit</div>
        <div class="wb-kpi-val wb-mono">{{ state?.default_exit || '-' }}</div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">Exit Groups</div>
        <div class="wb-kpi-val wb-mono">{{ state?.exit_groups.join(', ') || 'none' }}</div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">On Disk</div>
        <div class="wb-kpi-val">{{ state?.exists_on_disk ? 'Saved' : 'Template' }}</div>
      </div>
    </div>

    <div class="wb-section-head">
      <h3>Interactive Rule Tester (explain)</h3>
      <span class="wb-muted">Evaluates live unsaved edits in-process</span>
    </div>
    <div class="wb-group" style="margin-bottom: 10px">
      <input
        v-model="explainTarget"
        class="wb-input wb-mono"
        style="min-width: 280px"
        placeholder="Domain or IP (e.g. example.com or 1.1.1.1)"
        @keyup.enter="runExplain"
      />
      <button class="wb-btn primary" :disabled="explaining" @click="runExplain">
        {{ explaining ? 'Testing...' : 'Explain' }}
      </button>
    </div>

    <div v-if="explainResult" class="wb-banner" :class="explainResult.ok ? 'ok' : 'err'">
      <template v-if="explainResult.ok">
        <div class="wb-mono">
          <strong>{{ explainResult.input }}</strong> ({{ explainResult.input_kind }})
          &rarr; <strong>{{ explainResult.target_group }}</strong>
          <span v-if="explainResult.exit_nodes.length">
            via [{{ explainResult.exit_nodes.join(', ') }}]
          </span>
        </div>
        <div class="wb-muted wb-mono" style="margin-top: 4px">
          Rule: {{ explainResult.matched_rule || 'default' }}
          <span v-if="explainResult.rule_location">({{ explainResult.rule_location }})</span>
          · DNS: {{ explainResult.dns_upstream }}
          · fail-action: {{ explainResult.fail_action || '-' }}
          · no-resolve: {{ explainResult.no_resolve_status }}
        </div>
      </template>
      <template v-else>
        Explain error: {{ explainResult.error }}
      </template>
    </div>

    <div class="wb-section-head">
      <h3>Config &amp; Clash-Compatible Rule Files</h3>
    </div>
    <div class="wb-split">
      <div>
        <div class="wb-list">
          <button
            class="wb-list-item wb-mono"
            :class="{ active: selectedFile === '__config__' }"
            @click="selectedFile = '__config__'"
          >
            config.yaml
          </button>
          <button
            v-for="name in ruleNames"
            :key="name"
            class="wb-list-item wb-mono"
            :class="{ active: selectedFile === name }"
            @click="selectedFile = name"
          >
            rules/{{ name }}
          </button>
        </div>
        <div class="wb-group" style="margin-top: 10px">
          <input
            v-model="newRuleFilename"
            class="wb-input wb-mono"
            style="flex: 1; min-width: 140px"
            placeholder="20-extra.list"
            @keyup.enter="addRuleFile"
          />
          <button class="wb-btn" @click="addRuleFile">+ New</button>
        </div>
      </div>

      <div>
        <textarea
          v-model="editorContent"
          class="wb-editor"
          spellcheck="false"
          aria-label="CatProxy file editor"
        />
      </div>
    </div>
  </div>
</template>
