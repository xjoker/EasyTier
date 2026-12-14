<script setup lang="ts">
import { computed } from 'vue'
import { localSession } from '../store/localSession'

const sec = computed(() => localSession.security)
const cfg = computed(() => sec.value?.config ?? null)
const flags = computed(() => cfg.value?.flags ?? null)
const discovery = computed(() => cfg.value?.discovery ?? null)
const zoneProxies = computed(() => cfg.value?.zone_proxies ?? [])
const proxyProfiles = computed(() => cfg.value?.proxy_profiles ?? [])
const credentials = computed(() => sec.value?.credentials ?? [])
const nodeInfo = computed(() => sec.value?.node_info ?? null)
</script>

<template>
  <div>
    <div class="wb-row">
      <div class="wb-group">
        <strong>Proxy, Discovery &amp; Security</strong>
        <span v-if="cfg" class="wb-muted wb-mono">{{ cfg.config_path }}</span>
      </div>
      <span v-if="cfg && !cfg.config_exists" class="wb-pill warn">No TOML file on disk yet</span>
    </div>

    <div v-if="cfg?.parse_error" class="wb-banner err">
      Config parse error: {{ cfg.parse_error }}
    </div>

    <div class="wb-kpi-strip" v-if="flags">
      <div class="wb-kpi">
        <div class="wb-kpi-label">disable_relay_data</div>
        <div class="wb-kpi-val">
          <span class="wb-pill" :class="flags.disable_relay_data ? 'ok' : 'warn'">
            {{ flags.disable_relay_data ? 'TRUE (No Relay)' : 'FALSE' }}
          </span>
        </div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">private_mode</div>
        <div class="wb-kpi-val">{{ flags.private_mode ? 'true' : 'false' }}</div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">enable_exit_node</div>
        <div class="wb-kpi-val">{{ flags.enable_exit_node ? 'true' : 'false' }}</div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">enable_encryption</div>
        <div class="wb-kpi-val">{{ flags.enable_encryption ? 'true' : 'false' }}</div>
      </div>
    </div>

    <div class="wb-section-head">
      <h3>Zone Proxy Pools ([[zone_proxy]])</h3>
      <span class="wb-muted">Target zone failover &amp; multipath proxy pools</span>
    </div>
    <div class="wb-table-wrap">
      <table class="wb-table">
        <thead>
          <tr>
            <th>Target Zone</th>
            <th>Profiles</th>
            <th>Parallel / Profile</th>
            <th>Max Active</th>
            <th>Probe Interval</th>
            <th>Probe URL</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="z in zoneProxies" :key="z.target_zone">
            <td class="wb-mono"><strong>{{ z.target_zone }}</strong></td>
            <td class="wb-mono">{{ z.profiles.join(', ') }}</td>
            <td class="wb-mono">{{ z.parallel_conns_per_profile }}</td>
            <td class="wb-mono">{{ z.max_active_profiles }}</td>
            <td class="wb-mono">{{ z.probe_interval_secs }}s ({{ z.probe_timeout_ms }}ms)</td>
            <td class="wb-mono wb-muted">{{ z.probe_url }}</td>
          </tr>
          <tr v-if="!zoneProxies.length">
            <td colspan="6" class="wb-muted">No [[zone_proxy]] pools configured in active TOML.</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="wb-section-head">
      <h3>Outbound Proxy Profiles ([[proxy_profile]])</h3>
      <span class="wb-muted">SS / SS2022 / VLESS+REALITY / SOCKS5 (secrets redacted)</span>
    </div>
    <div class="wb-table-wrap">
      <table class="wb-table">
        <thead>
          <tr>
            <th>Profile</th>
            <th>Hop Server</th>
            <th>Protocol</th>
            <th>Transport</th>
            <th>SNI</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody>
          <template v-for="p in proxyProfiles" :key="p.name">
            <tr v-for="(h, idx) in p.hops" :key="`${p.name}-${idx}`">
              <td class="wb-mono"><strong>{{ p.name }}</strong></td>
              <td class="wb-mono">{{ h.server }}</td>
              <td><span class="wb-pill">{{ h.protocol }}</span></td>
              <td>
                <span v-if="h.reality" class="wb-pill ok">REALITY</span>
                <span v-if="h.tls" class="wb-pill">TLS</span>
                <span v-if="h.ws" class="wb-pill">WS</span>
                <span v-if="!h.reality && !h.tls && !h.ws" class="wb-muted">raw</span>
              </td>
              <td class="wb-mono wb-muted">{{ h.sni || '-' }}</td>
              <td class="wb-mono wb-muted">{{ h.detail }}</td>
            </tr>
          </template>
          <tr v-if="!proxyProfiles.length">
            <td colspan="6" class="wb-muted">No [[proxy_profile]] entries configured in active TOML.</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="wb-section-head">
      <h3>DNS TXT Auto-Discovery ([discovery])</h3>
      <span class="wb-muted">Signed &amp; encrypted DNS TXT seed discovery</span>
    </div>
    <div v-if="discovery" class="wb-table-wrap">
      <table class="wb-table">
        <tbody>
          <tr>
            <th>Zones</th>
            <td class="wb-mono">{{ discovery.zones.join(', ') || '-' }}</td>
          </tr>
          <tr>
            <th>Trusted Ed25519 Pubkeys</th>
            <td class="wb-mono">{{ discovery.pubkeys.join(', ') || '-' }}</td>
          </tr>
          <tr>
            <th>Key File</th>
            <td class="wb-mono">
              {{ discovery.key_file }}
              <span class="wb-pill" :class="discovery.key_file_exists ? 'ok' : 'warn'">
                {{ discovery.key_file_exists ? 'exists' : 'missing' }}
              </span>
            </td>
          </tr>
          <tr>
            <th>Resolvers</th>
            <td class="wb-mono">{{ discovery.resolvers.join(', ') || 'system' }}</td>
          </tr>
          <tr>
            <th>Cache / Replay Guard</th>
            <td class="wb-mono">
              {{ discovery.cache_file }} (min_seq={{ discovery.min_seq }}, poll={{ discovery.poll_interval_secs }}s)
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div v-else class="wb-banner">
      <code>[discovery]</code> is not configured in the active TOML file.
    </div>

    <div class="wb-section-head">
      <h3>Node Certificate &amp; Trust Status Preview</h3>
      <span class="wb-muted">Live credentials &amp; node identity from local easytier-core</span>
    </div>
    <div class="wb-table-wrap" v-if="credentials.length">
      <table class="wb-table">
        <thead>
          <tr>
            <th>Credential / Peer</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(c, idx) in credentials" :key="idx">
            <td class="wb-mono">{{ c.id ?? c.name ?? `cred-${idx}` }}</td>
            <td class="wb-mono wb-muted">{{ JSON.stringify(c) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <pre v-else class="wb-pre">{{
      nodeInfo
        ? JSON.stringify(
            {
              peer_id: nodeInfo.peer_id,
              hostname: nodeInfo.hostname,
              version: nodeInfo.version,
              machine_id: nodeInfo.machine_id,
              credentials_count: credentials.length,
            },
            null,
            2,
          )
        : 'easytier-core is offline; connect local RPC to preview live node trust & credentials.'
    }}</pre>
  </div>
</template>
