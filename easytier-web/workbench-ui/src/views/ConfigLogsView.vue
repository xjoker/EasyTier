<script setup lang="ts">
import { onMounted, ref } from 'vue'
import {
  localApi,
  refreshLive,
  type ConfigFileResponse,
  type LogsResponse,
  type ReloadResponse,
  type ValidateConfigResponse,
} from '../store/localSession'

const cfgResp = ref<ConfigFileResponse | null>(null)
const selectedFile = ref<string>('')
const content = ref('')
const validating = ref(false)
const saving = ref(false)
const reloading = ref(false)

const validateResult = ref<ValidateConfigResponse | null>(null)
const statusBanner = ref<{ kind: 'ok' | 'warn' | 'err'; text: string } | null>(null)
const reloadResult = ref<ReloadResponse | null>(null)

const logLines = ref(200)
const logs = ref<LogsResponse | null>(null)
const loadingLogs = ref(false)

async function loadConfig(file?: string) {
  try {
    const res = await localApi.getConfig(file)
    cfgResp.value = res
    selectedFile.value = res.active_file
    content.value = res.content
    validateResult.value = null
  } catch (e) {
    statusBanner.value = { kind: 'err', text: `Failed to load config: ${String(e)}` }
  }
}

async function runValidate() {
  validating.value = true
  statusBanner.value = null
  try {
    validateResult.value = await localApi.validateConfig(content.value)
  } catch (e) {
    statusBanner.value = { kind: 'err', text: String(e) }
  } finally {
    validating.value = false
  }
}

async function saveAtomically() {
  saving.value = true
  statusBanner.value = null
  try {
    const res = await localApi.saveConfig(content.value, selectedFile.value || undefined)
    if (res.ok) {
      statusBanner.value = {
        kind: 'ok',
        text: res.backup_path
          ? `Saved atomically to ${res.path} (backup: ${res.backup_path}).`
          : `Saved atomically to ${res.path}.`,
      }
      await loadConfig(selectedFile.value || undefined)
      await refreshLive()
    } else {
      statusBanner.value = { kind: 'err', text: res.error || 'Save failed' }
    }
  } catch (e) {
    statusBanner.value = { kind: 'err', text: String(e) }
  } finally {
    saving.value = false
  }
}

async function triggerReload() {
  reloading.value = true
  try {
    reloadResult.value = await localApi.reloadConfig()
  } catch (e) {
    reloadResult.value = {
      ok: false,
      executed_cmd: null,
      stdout: '',
      stderr: '',
      message: String(e),
    }
  } finally {
    reloading.value = false
  }
}

async function loadLogs() {
  loadingLogs.value = true
  try {
    logs.value = await localApi.getLogs(logLines.value)
  } catch (e) {
    logs.value = { source: 'error', lines: [String(e)], truncated: false }
  } finally {
    loadingLogs.value = false
  }
}

onMounted(() => {
  void loadConfig()
  void loadLogs()
})
</script>

<template>
  <div>
    <div class="wb-row">
      <div class="wb-group">
        <strong>Local TOML Config</strong>
        <select
          v-if="cfgResp && cfgResp.files.length"
          v-model="selectedFile"
          class="wb-select wb-mono"
          @change="loadConfig(selectedFile)"
        >
          <option v-for="f in cfgResp.files" :key="f" :value="f">{{ f }}</option>
        </select>
        <span v-if="cfgResp" class="wb-muted wb-mono">{{ cfgResp.active_path }}</span>
      </div>
      <div class="wb-group">
        <button class="wb-btn" :disabled="validating" @click="runValidate">
          {{ validating ? 'Checking...' : 'Validate (--check-config)' }}
        </button>
        <button class="wb-btn primary" :disabled="saving" @click="saveAtomically">
          {{ saving ? 'Saving...' : 'Save Atomically' }}
        </button>
        <button class="wb-btn" :disabled="reloading" @click="triggerReload">
          {{ reloading ? 'Reloading...' : 'Reload Service' }}
        </button>
      </div>
    </div>

    <div v-if="statusBanner" class="wb-banner" :class="statusBanner.kind">
      {{ statusBanner.text }}
    </div>

    <div
      v-if="validateResult"
      class="wb-banner"
      :class="validateResult.ok ? 'ok' : 'err'"
    >
      <div>
        <strong>{{ validateResult.ok ? 'Validation passed' : 'Validation failed' }}</strong>
        · in-process TOML: {{ validateResult.in_process_ok ? 'OK' : 'ERR' }}
        · easytier-core --check-config:
        {{
          validateResult.cli_check_ran
            ? validateResult.cli_check_ok
              ? 'OK'
              : 'ERR'
            : 'binary not found (in-process validated)'
        }}
      </div>
      <div v-if="validateResult.error" class="wb-mono" style="margin-top: 4px">
        {{ validateResult.error }}
      </div>
      <div v-if="validateResult.cli_output" class="wb-mono wb-muted" style="margin-top: 4px">
        {{ validateResult.cli_output }}
      </div>
    </div>

    <div
      v-if="reloadResult"
      class="wb-banner"
      :class="reloadResult.ok ? 'ok' : 'warn'"
    >
      <div>{{ reloadResult.message }}</div>
      <pre v-if="reloadResult.stdout || reloadResult.stderr" class="wb-pre" style="margin-top: 6px">{{
        [reloadResult.stdout, reloadResult.stderr].filter(Boolean).join('\n')
      }}</pre>
    </div>

    <div v-if="cfgResp?.summary" class="wb-kpi-strip">
      <div class="wb-kpi">
        <div class="wb-kpi-label">Hostname / IPv4</div>
        <div class="wb-kpi-val wb-mono">{{ cfgResp.summary.hostname }}</div>
        <div class="wb-muted wb-mono">{{ cfgResp.summary.ipv4 }}</div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">Listeners / Peers</div>
        <div class="wb-kpi-val">
          {{ cfgResp.summary.listener_count }} / {{ cfgResp.summary.peer_count }}
        </div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">Proxy / Zone Pools</div>
        <div class="wb-kpi-val">
          {{ cfgResp.summary.proxy_profiles }} / {{ cfgResp.summary.zone_proxies }}
        </div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">Discovery / No-Relay</div>
        <div class="wb-kpi-val wb-mono">
          {{ cfgResp.summary.has_discovery ? 'DNS' : 'off' }} ·
          {{ cfgResp.summary.disable_relay_data ? 'no-relay' : 'relay-ok' }}
        </div>
      </div>
    </div>

    <textarea
      v-model="content"
      class="wb-editor"
      spellcheck="false"
      aria-label="Local TOML config editor"
    />

    <div v-if="cfgResp?.backups.length" class="wb-muted wb-mono" style="margin-top: 6px">
      Recent backups: {{ cfgResp.backups.slice(0, 5).join(', ') }}
    </div>

    <div class="wb-section-head">
      <h3>Recent Logs</h3>
      <div class="wb-group">
        <span v-if="logs" class="wb-muted wb-mono">source: {{ logs.source }}</span>
        <select v-model.number="logLines" class="wb-select" @change="loadLogs">
          <option :value="100">100 lines</option>
          <option :value="200">200 lines</option>
          <option :value="500">500 lines</option>
        </select>
        <button class="wb-btn" :disabled="loadingLogs" @click="loadLogs">
          {{ loadingLogs ? 'Loading...' : 'Refresh Logs' }}
        </button>
      </div>
    </div>
    <pre class="wb-pre">{{
      logs?.lines.length ? logs.lines.join('\n') : 'No log lines available.'
    }}</pre>
  </div>
</template>
