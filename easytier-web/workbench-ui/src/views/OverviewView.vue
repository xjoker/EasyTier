<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { localSession, refreshLive } from '../store/localSession'

const selectedPeerId = ref<string | null>(null)

const overview = computed(() => localSession.overview)
const nodeInfo = computed(() => overview.value?.node_info ?? null)
const peers = computed(() => overview.value?.peers ?? [])
const routes = computed(() => overview.value?.routes ?? [])
const linkStats = computed(() => overview.value?.link_stats ?? [])
const linkEvents = computed(() => overview.value?.link_events ?? [])
const qosCooldowns = computed(() => overview.value?.udp_qos_cooldowns ?? [])
const multipath = computed(() => overview.value?.multipath ?? null)

const activeQosCount = computed(() => qosCooldowns.value.filter((q) => q.active).length)

const routeByPeerId = computed(() => {
  const m = new Map<string, Record<string, unknown>>()
  for (const r of routes.value) {
    const pid = String(r.peer_id ?? '')
    if (pid) m.set(pid, r)
  }
  return m
})

const selectedPeer = computed(() => {
  if (!selectedPeerId.value) return null
  return peers.value.find((p) => String(p.peer_id ?? '') === selectedPeerId.value) ?? null
})

function openPeerDrawer(peerId: string) {
  selectedPeerId.value = peerId
  const url = new URL(window.location.href)
  url.searchParams.set('peer', peerId)
  window.history.pushState({}, '', url.toString())
}

function closePeerDrawer() {
  selectedPeerId.value = null
  const url = new URL(window.location.href)
  url.searchParams.delete('peer')
  window.history.pushState({}, '', url.toString())
}

function peerLatencyMs(peer: Record<string, unknown>): string {
  const conns = Array.isArray(peer.conns) ? (peer.conns as Array<Record<string, unknown>>) : []
  const latencies: number[] = []
  for (const c of conns) {
    const stats = c.stats as Record<string, unknown> | undefined
    const us = Number(stats?.latency_us ?? 0)
    if (us > 0) latencies.push(us / 1000)
  }
  if (!latencies.length) return '-'
  return `${Math.min(...latencies).toFixed(1)} ms`
}

function peerLossPct(peer: Record<string, unknown>): string {
  const conns = Array.isArray(peer.conns) ? (peer.conns as Array<Record<string, unknown>>) : []
  const losses: number[] = []
  for (const c of conns) {
    const loss = Number(c.loss_rate ?? 0)
    if (!Number.isNaN(loss)) losses.push(loss * 100)
  }
  if (!losses.length) return '-'
  return `${Math.min(...losses).toFixed(2)}%`
}

function peerTransports(peer: Record<string, unknown>): string {
  const conns = Array.isArray(peer.conns) ? (peer.conns as Array<Record<string, unknown>>) : []
  if (!conns.length) return 'none'
  const types = conns.map((c) => {
    const t = c.tunnel as Record<string, unknown> | undefined
    return String(t?.tunnel_type ?? 'unknown')
  })
  return types.join(', ')
}

function formatIpv4(obj: unknown): string {
  if (!obj) return '-'
  if (typeof obj === 'string') return obj
  const rec = obj as Record<string, unknown>
  const addr = rec.address as Record<string, unknown> | undefined
  if (addr && typeof addr.addr === 'number') {
    const n = addr.addr >>> 0
    return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`
  }
  return JSON.stringify(obj)
}

onMounted(() => {
  const params = new URLSearchParams(window.location.search)
  const pid = params.get('peer')
  if (pid) selectedPeerId.value = pid
  window.addEventListener('popstate', () => {
    const p = new URLSearchParams(window.location.search).get('peer')
    selectedPeerId.value = p
  })
})
</script>

<template>
  <div>
    <div v-if="overview && !overview.core_connected" class="wb-banner warn">
      <strong>Local easytier-core is not reachable</strong>
      ({{ overview.rpc_portal }}): {{ overview.core_error || 'connection refused' }}.
      Local config editing, CatProxy rule testing, and log inspection remain available.
      <button class="wb-btn" style="margin-left: 8px" @click="refreshLive">Retry RPC</button>
    </div>

    <div class="wb-kpi-strip">
      <div class="wb-kpi">
        <div class="wb-kpi-label">Local Node</div>
        <div class="wb-kpi-val wb-mono">
          {{ nodeInfo?.hostname || 'offline' }}
        </div>
        <div class="wb-muted wb-mono">{{ formatIpv4(nodeInfo?.ipv4_addr) }}</div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">Peers / Routes</div>
        <div class="wb-kpi-val">{{ peers.length }} / {{ routes.length }}</div>
        <div class="wb-muted">RPC: {{ overview?.rpc_portal || '127.0.0.1:15888' }}</div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">Multipath (ET_TCP_CONNS)</div>
        <div class="wb-kpi-val">
          {{ multipath ? `${multipath.effective_tcp_conns}x` : '1x' }}
        </div>
        <div class="wb-muted">
          {{ multipath?.active_tcp_conns_total ?? 0 }} TCP conns ·
          {{ multipath?.peers_with_multipath ?? 0 }} multi-path peers
        </div>
      </div>
      <div class="wb-kpi">
        <div class="wb-kpi-label">UDP QoS Cooldowns</div>
        <div class="wb-kpi-val">
          <span :class="activeQosCount > 0 ? 'wb-pill warn' : 'wb-pill ok'">
            {{ activeQosCount }} active
          </span>
        </div>
        <div class="wb-muted">{{ qosCooldowns.length }} total recorded</div>
      </div>
    </div>

    <div class="wb-section-head">
      <h3>Connected Peers ({{ peers.length }})</h3>
      <span class="wb-muted">Click a peer row to inspect tunnels and route details</span>
    </div>
    <div class="wb-table-wrap">
      <table class="wb-table">
        <thead>
          <tr>
            <th>Peer ID</th>
            <th>Hostname</th>
            <th>Virtual IPv4</th>
            <th>Cost</th>
            <th>Transports</th>
            <th>Latency</th>
            <th>Loss</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="p in peers"
            :key="String(p.peer_id)"
            class="clickable"
            @click="openPeerDrawer(String(p.peer_id))"
          >
            <td class="wb-mono">{{ p.peer_id }}</td>
            <td>{{ routeByPeerId.get(String(p.peer_id))?.hostname || '-' }}</td>
            <td class="wb-mono">
              {{ formatIpv4(routeByPeerId.get(String(p.peer_id))?.ipv4_addr) }}
            </td>
            <td class="wb-mono">{{ routeByPeerId.get(String(p.peer_id))?.cost ?? '-' }}</td>
            <td class="wb-mono">{{ peerTransports(p) }}</td>
            <td class="wb-mono">{{ peerLatencyMs(p) }}</td>
            <td class="wb-mono">{{ peerLossPct(p) }}</td>
          </tr>
          <tr v-if="!peers.length">
            <td colspan="7" class="wb-muted">No peers reported by local easytier-core.</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="wb-section-head">
      <h3>Link Monitor Stats ({{ linkStats.length }})</h3>
      <span class="wb-muted">Passive link measurements &amp; capacity estimates</span>
    </div>
    <div class="wb-table-wrap">
      <table class="wb-table">
        <thead>
          <tr>
            <th>Peer ID</th>
            <th>Protocol</th>
            <th>RTT (ms)</th>
            <th>Loss</th>
            <th>Throughput / Capacity</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(s, idx) in linkStats" :key="idx">
            <td class="wb-mono">{{ s.peer_id ?? s.dst_peer_id ?? '-' }}</td>
            <td class="wb-mono">{{ s.protocol ?? s.transport ?? '-' }}</td>
            <td class="wb-mono">{{ s.rtt_ms ?? s.latency_ms ?? '-' }}</td>
            <td class="wb-mono">{{ s.loss_rate ?? '-' }}</td>
            <td class="wb-mono">{{ s.estimated_bw_bps ?? s.rx_bps ?? '-' }}</td>
            <td class="wb-mono wb-muted">{{ JSON.stringify(s).slice(0, 100) }}</td>
          </tr>
          <tr v-if="!linkStats.length">
            <td colspan="6" class="wb-muted">No link-stats samples available.</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="wb-section-head">
      <h3>Recent Link Events ({{ linkEvents.length }})</h3>
    </div>
    <div class="wb-table-wrap">
      <table class="wb-table">
        <thead>
          <tr>
            <th>Timestamp</th>
            <th>Peer ID</th>
            <th>Event</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(ev, idx) in linkEvents.slice(0, 30)" :key="idx">
            <td class="wb-mono">{{ ev.timestamp ?? ev.ts ?? '-' }}</td>
            <td class="wb-mono">{{ ev.peer_id ?? '-' }}</td>
            <td class="wb-mono">{{ ev.kind ?? ev.event_type ?? '-' }}</td>
            <td class="wb-mono wb-muted">{{ ev.detail ?? JSON.stringify(ev).slice(0, 120) }}</td>
          </tr>
          <tr v-if="!linkEvents.length">
            <td colspan="4" class="wb-muted">No recent link-events recorded.</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="wb-section-head">
      <h3>UDP QoS Cooldowns ({{ qosCooldowns.length }})</h3>
      <span class="wb-muted">Persisted UDP QoS probation &amp; cooldown state</span>
    </div>
    <div class="wb-table-wrap">
      <table class="wb-table">
        <thead>
          <tr>
            <th>Source Peer</th>
            <th>Dest Peer</th>
            <th>Remote IP</th>
            <th>Strikes</th>
            <th>Remaining</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(q, idx) in qosCooldowns" :key="idx">
            <td class="wb-mono">{{ q.src }}</td>
            <td class="wb-mono">{{ q.dst }}</td>
            <td class="wb-mono">{{ q.remote_ip || '-' }}</td>
            <td class="wb-mono">{{ q.strikes }}</td>
            <td class="wb-mono">{{ q.remaining_secs }}s</td>
            <td>
              <span class="wb-pill" :class="q.active ? 'warn' : 'ok'">
                {{ q.active ? 'COOLDOWN' : 'EXPIRED' }}
              </span>
            </td>
          </tr>
          <tr v-if="!qosCooldowns.length">
            <td colspan="6" class="wb-muted">No UDP QoS cooldowns recorded in state dir.</td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- URL-synced Peer Detail Drawer -->
    <div v-if="selectedPeer" class="wb-drawer-backdrop" @click.self="closePeerDrawer">
      <aside class="wb-drawer" aria-label="Peer Details">
        <div class="wb-row">
          <strong>Peer {{ selectedPeer.peer_id }}</strong>
          <button class="wb-btn" @click="closePeerDrawer">Close</button>
        </div>
        <div class="wb-section-head"><h3>Route Info</h3></div>
        <pre class="wb-pre">{{ JSON.stringify(routeByPeerId.get(String(selectedPeer.peer_id)) ?? {}, null, 2) }}</pre>
        <div class="wb-section-head"><h3>Active Tunnels &amp; Stats</h3></div>
        <pre class="wb-pre">{{ JSON.stringify(selectedPeer, null, 2) }}</pre>
      </aside>
    </div>
  </div>
</template>
