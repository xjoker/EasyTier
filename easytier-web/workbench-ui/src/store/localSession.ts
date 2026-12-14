import { reactive } from 'vue'

export interface HealthResponse {
  ok: boolean
  mode: string
  version: string
  bind_addr: string
  rpc_portal: string
  config_dir: string
  core_connected: boolean
  core_error: string | null
  timestamp: number
}

export interface UdpQosCooldownEntry {
  src: number
  dst: number
  remote_ip: string | null
  strikes: number
  expires_unix_secs: number
  remaining_secs: number
  active: boolean
}

export interface MultipathStatus {
  et_tcp_conns_env: string | null
  effective_tcp_conns: number
  active_tcp_conns_total: number
  peers_with_multipath: number
}

export interface OverviewSnapshot {
  core_connected: boolean
  core_error: string | null
  rpc_portal: string
  node_info: Record<string, unknown> | null
  peers: Array<Record<string, unknown>>
  routes: Array<Record<string, unknown>>
  link_stats: Array<Record<string, unknown>>
  link_events: Array<Record<string, unknown>>
  credentials: Array<Record<string, unknown>>
  udp_qos_cooldowns: UdpQosCooldownEntry[]
  multipath: MultipathStatus
  timestamp: number
}

export interface CatProxyStore {
  config_yaml: string
  rules: Record<string, string>
}

export interface CatProxyStateResponse {
  config_path: string
  exists_on_disk: boolean
  enabled: boolean
  route_mode: string
  default_exit: string
  exit_groups: string[]
  config_yaml: string
  rules: Record<string, string>
  compile_error: string | null
}

export interface ExplainResponse {
  ok: boolean
  error: string | null
  input: string | null
  input_kind: string | null
  matched_rule: string | null
  rule_location: string | null
  target_group: string | null
  exit_nodes: string[]
  fail_action: string | null
  dns_upstream: string | null
  no_resolve_status: string | null
}

export interface ProxyHopPreview {
  server: string
  protocol: string
  detail: string
  tls: boolean
  ws: boolean
  reality: boolean
  sni: string | null
}

export interface ProxyProfilePreview {
  name: string
  hops: ProxyHopPreview[]
}

export interface ZoneProxyPreview {
  target_zone: string
  profiles: string[]
  parallel_conns_per_profile: number
  max_active_profiles: number
  probe_interval_secs: number
  probe_timeout_ms: number
  probe_url: string
}

export interface DiscoveryPreview {
  enabled: boolean
  zones: string[]
  pubkeys: string[]
  key_file: string
  key_file_exists: boolean
  resolvers: string[]
  cache_file: string
  cache_file_exists: boolean
  min_seq: number
  poll_interval_secs: number
}

export interface SecurityFlagsPreview {
  disable_relay_data: boolean
  private_mode: boolean
  enable_exit_node: boolean
  multi_thread: boolean
  enable_encryption: boolean
  latency_first: boolean
}

export interface SecurityResponse {
  config: {
    config_path: string
    config_exists: boolean
    parse_error: string | null
    proxy_profiles: ProxyProfilePreview[]
    zone_proxies: ZoneProxyPreview[]
    discovery: DiscoveryPreview | null
    flags: SecurityFlagsPreview
    cat_proxy_config: string | null
  }
  core_connected: boolean
  core_error: string | null
  node_info: Record<string, unknown> | null
  credentials: Array<Record<string, unknown>>
  timestamp: number
}

export interface TomlSummary {
  hostname: string
  ipv4: string
  listener_count: number
  peer_count: number
  proxy_profiles: number
  zone_proxies: number
  has_discovery: boolean
  disable_relay_data: boolean
  cat_proxy_config: string | null
}

export interface ConfigFileResponse {
  config_dir: string
  files: string[]
  active_file: string
  active_path: string
  exists: boolean
  content: string
  summary: TomlSummary | null
  parse_error: string | null
  backups: string[]
}

export interface ValidateConfigResponse {
  ok: boolean
  in_process_ok: boolean
  cli_check_ran: boolean
  cli_check_ok: boolean | null
  cli_output: string | null
  error: string | null
  summary: TomlSummary | null
}

export interface SaveConfigResponse {
  ok: boolean
  path: string | null
  backup_path: string | null
  summary: TomlSummary | null
  error: string | null
}

export interface ReloadResponse {
  ok: boolean
  executed_cmd: string | null
  stdout: string
  stderr: string
  message: string
}

export interface LogsResponse {
  source: string
  lines: string[]
  truncated: boolean
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  })
  if (!res.ok) {
    const txt = await res.text()
    throw new Error(txt || `HTTP ${res.status}`)
  }
  return (await res.json()) as T
}

export const localApi = {
  health: () => request<HealthResponse>('/api/local/health'),
  overview: () => request<OverviewSnapshot>('/api/local/overview'),
  security: () => request<SecurityResponse>('/api/local/security'),
  getCatProxy: () => request<CatProxyStateResponse>('/api/local/catproxy'),
  saveCatProxy: (store: CatProxyStore) =>
    request<{ ok: boolean; path?: string; error?: string }>('/api/local/catproxy', {
      method: 'PUT',
      body: JSON.stringify(store),
    }),
  explainCatProxy: (target: string, override_store?: CatProxyStore) =>
    request<ExplainResponse>('/api/local/catproxy/explain', {
      method: 'POST',
      body: JSON.stringify({ target, override_store }),
    }),
  getConfig: (file?: string) =>
    request<ConfigFileResponse>(
      file ? `/api/local/config?file=${encodeURIComponent(file)}` : '/api/local/config',
    ),
  validateConfig: (content: string) =>
    request<ValidateConfigResponse>('/api/local/config/validate', {
      method: 'POST',
      body: JSON.stringify({ content }),
    }),
  saveConfig: (content: string, file?: string) =>
    request<SaveConfigResponse>('/api/local/config', {
      method: 'PUT',
      body: JSON.stringify({ content, file }),
    }),
  reloadConfig: () =>
    request<ReloadResponse>('/api/local/config/reload', {
      method: 'POST',
    }),
  getLogs: (lines = 200) => request<LogsResponse>(`/api/local/logs?lines=${lines}`),
}

export const localSession = reactive({
  loading: false,
  error: '',
  health: null as HealthResponse | null,
  overview: null as OverviewSnapshot | null,
  security: null as SecurityResponse | null,
  lastUpdated: 0,
})

let pollTimer: number | null = null
let inFlight = false

export async function refreshLive(): Promise<void> {
  if (inFlight) return
  inFlight = true
  localSession.loading = true
  try {
    const [health, overview, security] = await Promise.all([
      localApi.health(),
      localApi.overview(),
      localApi.security(),
    ])
    localSession.health = health
    localSession.overview = overview
    localSession.security = security
    localSession.lastUpdated = overview.timestamp
    localSession.error = ''
  } catch (e) {
    localSession.error = String(e)
  } finally {
    inFlight = false
    localSession.loading = false
  }
}

export function startLivePolling(): void {
  if (pollTimer !== null) return
  void refreshLive()
  pollTimer = window.setInterval(() => {
    void refreshLive()
  }, 5000)
}
