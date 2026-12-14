//! `cat_proxy` MVP v1: True L3 split-routing with Clash-aligned YAML configuration,
//! anti-pollution split DNS, priority IP decision cache, and zero exit-node / proto / OSPF changes.

pub mod config;
pub mod decision;
pub mod dns;
pub mod platform_route;
pub mod rules;
pub mod yaml;

#[cfg(test)]
mod tests;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, LazyLock, Weak},
    time::Instant,
};

use arc_swap::ArcSwap;
use config::{CatProxyConfig, ExitSelectionMode, FailAction};
use decision::IpDecisionCache;
use rules::{CompiledRuleEngine, DnsEvalOutcome, PolicyTarget, RuleEngineHandle, RuleSource};
use yaml::YamlError;

/// L3 outbound IPv4 routing action returned to `PeerOutboundPacketRouter::get_msg_dst_peer_ipv4_for_flow`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatProxyIpv4Action {
    /// Destination should be routed directly via host gateway (not sent to an exit node).
    Direct,
    /// Destination is explicitly rejected (must NOT fall back to local exit or physical WAN).
    Reject,
    /// Destination should be forwarded to one of the given exit node virtual IPv4s.
    ExitNodes {
        group: String,
        nodes: Vec<Ipv4Addr>,
        fail_action: FailAction,
        mode: ExitSelectionMode,
    },
}

/// Atomically swappable snapshot containing `CatProxyConfig`, its `CompiledRuleEngine`,
/// and the monotonic reload `generation` so config, rules, and generation are always swapped
/// together in a single lock-free operation.
#[derive(Debug, Clone)]
pub struct CatProxySnapshot {
    pub config: CatProxyConfig,
    pub compiled: Arc<CompiledRuleEngine>,
    pub generation: u64,
}

/// Summary returned by [`CatProxyRuntime::reload_from_file`] on a successful hot reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadSummary {
    pub source_file: String,
    pub rule_count: usize,
    pub exit_group_count: usize,
    pub cleared_cache_entries: usize,
    pub restart_required_fields: Vec<&'static str>,
}

static ACTIVE_RUNTIMES: LazyLock<parking_lot::Mutex<Vec<Weak<CatProxyRuntime>>>> =
    LazyLock::new(|| parking_lot::Mutex::new(Vec::new()));

static SIGHUP_INSTALLER: LazyLock<parking_lot::Mutex<Option<fn()>>> =
    LazyLock::new(|| parking_lot::Mutex::new(None));

/// Register a one-shot Unix SIGHUP installer callback invoked lazily when the first active
/// `CatProxyRuntime` is registered, so processes without `cat_proxy` enabled keep default
/// `SIGHUP` termination behavior.
pub fn set_sighup_installer(installer: fn()) {
    let has_active = {
        let mut list = ACTIVE_RUNTIMES.lock();
        list.retain(|w| w.strong_count() > 0);
        !list.is_empty()
    };
    if has_active {
        installer();
    } else {
        *SIGHUP_INSTALLER.lock() = Some(installer);
    }
}

/// Register a live `CatProxyRuntime` so process-wide reload triggers (e.g. Unix `SIGHUP`)
/// can hot-reload it without restarting the process or dropping tunnels.
pub fn register_active_runtime(runtime: &Arc<CatProxyRuntime>) {
    {
        let mut list = ACTIVE_RUNTIMES.lock();
        list.retain(|w| w.strong_count() > 0 && !std::ptr::eq(w.as_ptr(), Arc::as_ptr(runtime)));
        list.push(Arc::downgrade(runtime));
    }
    if let Some(installer) = SIGHUP_INSTALLER.lock().take() {
        installer();
    }
}

/// Unregister a `CatProxyRuntime` from the process-wide reload registry.
pub fn unregister_active_runtime(runtime: &Arc<CatProxyRuntime>) {
    let mut list = ACTIVE_RUNTIMES.lock();
    list.retain(|w| w.strong_count() > 0 && !std::ptr::eq(w.as_ptr(), Arc::as_ptr(runtime)));
}

/// Reload every active registered `CatProxyRuntime` from its YAML `source_file`.
/// Invalid configs are rejected before swapping so existing rules remain active with zero disruption.
pub fn reload_all_active() -> Vec<(String, Result<ReloadSummary, YamlError>)> {
    let runtimes: Vec<Arc<CatProxyRuntime>> = {
        let mut list = ACTIVE_RUNTIMES.lock();
        let mut live = Vec::new();
        list.retain(|w| {
            if let Some(arc) = w.upgrade() {
                live.push(arc);
                true
            } else {
                false
            }
        });
        live
    };

    runtimes
        .into_iter()
        .map(|rt| {
            let source = rt.snapshot().config.source_file.clone();
            let outcome = rt.reload_from_file();
            (source, outcome)
        })
        .collect()
}

/// Active `cat_proxy` runtime attached to `PeerManagerCore` / `PeerOutboundPacketRouter`.
pub struct CatProxyRuntime {
    snapshot: Arc<ArcSwap<CatProxySnapshot>>,
    rules: RuleEngineHandle,
    cache: Arc<IpDecisionCache>,
    reload_lock: parking_lot::Mutex<()>,
    startup_enabled: bool,
    startup_apply_routes: bool,
    startup_route_mode: config::RouteMode,
    startup_dns_listen: Vec<SocketAddr>,
    startup_static_proxy_v4_cidrs: Vec<cidr::Ipv4Cidr>,
}

impl CatProxyRuntime {
    pub fn from_config(config: CatProxyConfig) -> Result<Self, YamlError> {
        let compiled = Arc::new(CompiledRuleEngine::compile(&config)?);
        let rules = RuleEngineHandle::from_arc(compiled.clone());
        let cache = Arc::new(IpDecisionCache::default());
        let generation = cache.current_generation();
        let startup_enabled = config.enabled;
        let startup_apply_routes = config.apply_routes;
        let startup_route_mode = config.route_mode;
        let startup_dns_listen = config.dns.listen.clone();
        let startup_static_proxy_v4_cidrs = compiled.static_proxy_v4_cidrs();
        let snapshot = Arc::new(ArcSwap::from_pointee(CatProxySnapshot {
            config,
            compiled,
            generation,
        }));
        Ok(Self {
            snapshot,
            rules,
            cache,
            reload_lock: parking_lot::Mutex::new(()),
            startup_enabled,
            startup_apply_routes,
            startup_route_mode,
            startup_dns_listen,
            startup_static_proxy_v4_cidrs,
        })
    }

    /// Lock-free load of the current atomic `(CatProxyConfig, CompiledRuleEngine, generation)` snapshot.
    pub fn snapshot(&self) -> arc_swap::Guard<Arc<CatProxySnapshot>> {
        self.snapshot.load()
    }

    /// Shared handle to the atomic snapshot swapper (used by `SplitDnsHandler` to capture
    /// `(rules, generation)` atomically before querying upstream DNS).
    pub fn snapshot_handle(&self) -> Arc<ArcSwap<CatProxySnapshot>> {
        self.snapshot.clone()
    }

    pub fn config(&self) -> CatProxyConfig {
        self.snapshot.load().config.clone()
    }

    pub fn rules(&self) -> &RuleEngineHandle {
        &self.rules
    }

    pub fn cache(&self) -> &Arc<IpDecisionCache> {
        &self.cache
    }

    pub fn default_exit_nodes(&self) -> Vec<Ipv4Addr> {
        self.snapshot.load().config.default_exit.clone()
    }

    /// Re-read `source_file`, fully validate & compile rules BEFORE swapping, atomically swap the
    /// `(config, compiled)` snapshot + `RuleEngineHandle`, and clear stale `IpDecisionCache` entries.
    ///
    /// On any parse or compile error, returns `Err` and leaves the live snapshot and cache untouched.
    pub fn reload_from_file(&self) -> Result<ReloadSummary, YamlError> {
        let _reload_guard = self.reload_lock.lock();
        let source_file = self.snapshot.load().config.source_file.clone();
        if source_file.is_empty() {
            return Err(YamlError::new(
                "<memory>",
                1,
                "cannot reload cat_proxy config: no source_file recorded",
            ));
        }

        let next_config = CatProxyConfig::load_from_file(&source_file)?.with_env_overrides();
        let next_compiled = Arc::new(CompiledRuleEngine::compile(&next_config)?);
        let rule_count = next_compiled.rules().len();
        let exit_group_count = next_config.exits.len();

        let mut restart_required_fields = Vec::new();
        if next_config.enabled != self.startup_enabled {
            restart_required_fields.push("enabled");
        }
        if next_config.apply_routes != self.startup_apply_routes {
            restart_required_fields.push("apply-routes");
        }
        if next_config.route_mode != self.startup_route_mode {
            restart_required_fields.push("route-mode");
        }
        if next_config.dns.listen != self.startup_dns_listen {
            restart_required_fields.push("dns.listen");
        }
        let next_static_cidrs = next_compiled.static_proxy_v4_cidrs();
        if (self.startup_apply_routes || next_config.apply_routes)
            && next_static_cidrs != self.startup_static_proxy_v4_cidrs
        {
            restart_required_fields.push("static-cidr-routes");
        }
        if !restart_required_fields.is_empty() {
            tracing::warn!(
                source_file = %source_file,
                fields = ?restart_required_fields,
                "cat_proxy hot reload applied rules/exits/dns upstreams, but changes to these fields require a process restart to take effect"
            );
        }

        let (next_generation, cleared_cache_entries) = self.cache.advance_generation_and_clear();
        let next_snapshot = Arc::new(CatProxySnapshot {
            config: next_config,
            compiled: next_compiled.clone(),
            generation: next_generation,
        });
        self.snapshot.store(next_snapshot);
        self.rules.swap_arc(next_compiled);

        Ok(ReloadSummary {
            source_file,
            rule_count,
            exit_group_count,
            cleared_cache_entries,
            restart_required_fields,
        })
    }

    /// Resolve L3 IPv4 destination to an exit action:
    /// 1. Check `IpDecisionCache` (touching active flow timestamp).
    /// 2. Fall back to bare-IP rule engine evaluation (`eval_ip`).
    pub fn resolve_ipv4(&self, dst: Ipv4Addr) -> CatProxyIpv4Action {
        let snap = self.snapshot.load();
        let now = Instant::now();
        let target = if let Some(cached) = self
            .cache
            .lookup_and_touch_for_generation(dst, snap.generation, now)
        {
            cached
        } else {
            match snap.compiled.eval_ip(IpAddr::V4(dst)) {
                Some(matched) => matched.target,
                None => PolicyTarget::Direct,
            }
        };

        Self::action_for_target(&snap.config, &target)
    }

    fn action_for_target(config: &CatProxyConfig, target: &PolicyTarget) -> CatProxyIpv4Action {
        match target {
            PolicyTarget::Direct => CatProxyIpv4Action::Direct,
            PolicyTarget::Reject => CatProxyIpv4Action::Reject,
            PolicyTarget::ExitGroup(group) => match config.exit_group(group) {
                Some((nodes, fail_action, mode)) => CatProxyIpv4Action::ExitNodes {
                    group: group.clone(),
                    nodes: nodes.to_vec(),
                    fail_action,
                    mode,
                },
                None => CatProxyIpv4Action::Reject,
            },
        }
    }
}

/// Detailed diagnostic output for `easytier-cli cat-proxy explain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainResult {
    pub input: String,
    pub input_kind: &'static str,
    pub matched_rule: Option<String>,
    pub matched_rule_type: Option<&'static str>,
    pub source_file: Option<String>,
    pub source_line: Option<usize>,
    pub target: String,
    pub exit_nodes: Vec<Ipv4Addr>,
    pub exit_mode: Option<ExitSelectionMode>,
    pub fail_action: Option<FailAction>,
    pub dns_upstream: String,
    pub dns_servers: Vec<SocketAddr>,
    pub no_resolve_status: String,
    pub skipped_no_resolve: Vec<RuleSource>,
}

/// Explain how `cat_proxy` evaluates a domain or IP address without modifying any runtime state.
pub fn explain_target(
    cfg: &CatProxyConfig,
    engine: &CompiledRuleEngine,
    input: &str,
) -> ExplainResult {
    let trimmed = input.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let matched = engine.eval_ip(ip);
        let (matched_rule, matched_rule_type, source_file, source_line, target, no_resolve_flag) =
            match matched {
                Some(m) => (
                    Some(m.source.raw.to_string()),
                    Some(m.rule_type),
                    Some(m.source.file.to_string()),
                    Some(m.source.line),
                    m.target,
                    m.no_resolve,
                ),
                None => (None, None, None, None, PolicyTarget::Direct, false),
            };

        let (exit_nodes, fail_action, exit_mode) = target_exit_details(cfg, &target);
        return ExplainResult {
            input: trimmed.to_owned(),
            input_kind: "ip",
            matched_rule,
            matched_rule_type,
            source_file,
            source_line,
            target: target.to_string(),
            exit_nodes,
            exit_mode,
            fail_action,
            dns_upstream: "none (bare IP, L3 evaluation)".to_owned(),
            dns_servers: Vec::new(),
            no_resolve_status: if no_resolve_flag {
                "matched rule has no-resolve (active for bare IP L3 evaluation)".to_owned()
            } else {
                "not applicable (bare IP L3 evaluation)".to_owned()
            },
            skipped_no_resolve: Vec::new(),
        };
    }

    match engine.eval_domain(trimmed) {
        DnsEvalOutcome::Matched(m) => {
            let (exit_nodes, fail_action, exit_mode) = target_exit_details(cfg, &m.target);
            let (dns_upstream, dns_servers) = dns_upstream_for_target(cfg, &m.target);
            let no_resolve_status = if m.skipped_no_resolve.is_empty() {
                "none skipped; matched before any IP rule".to_owned()
            } else {
                format!(
                    "skipped {} no-resolve IP rule(s) before match",
                    m.skipped_no_resolve.len()
                )
            };
            ExplainResult {
                input: trimmed.to_owned(),
                input_kind: "domain",
                matched_rule: Some(m.source.raw.to_string()),
                matched_rule_type: Some(m.rule_type),
                source_file: Some(m.source.file.to_string()),
                source_line: Some(m.source.line),
                target: m.target.to_string(),
                exit_nodes,
                exit_mode,
                fail_action,
                dns_upstream,
                dns_servers,
                no_resolve_status,
                skipped_no_resolve: m.skipped_no_resolve,
            }
        }
        DnsEvalOutcome::NeedIpResolve {
            trigger_source,
            skipped_no_resolve,
            ..
        } => {
            let no_resolve_status = format!(
                "lazy IP resolve triggered at {}:{} (skipped {} prior no-resolve rule(s))",
                trigger_source.file,
                trigger_source.line,
                skipped_no_resolve.len()
            );
            ExplainResult {
                input: trimmed.to_owned(),
                input_kind: "domain",
                matched_rule: Some(trigger_source.raw.to_string()),
                matched_rule_type: Some("IP-BARRIER"),
                source_file: Some(trigger_source.file.to_string()),
                source_line: Some(trigger_source.line),
                target: "DEFERRED (depends on resolved IP)".to_owned(),
                exit_nodes: Vec::new(),
                exit_mode: None,
                fail_action: None,
                dns_upstream: "domestic pre-resolve -> overseas if non-DIRECT".to_owned(),
                dns_servers: cfg.dns.domestic.clone(),
                no_resolve_status,
                skipped_no_resolve,
            }
        }
        DnsEvalOutcome::NoMatch { skipped_no_resolve } => {
            let no_resolve_status = if skipped_no_resolve.is_empty() {
                "no rule matched (implicit DIRECT)".to_owned()
            } else {
                format!(
                    "skipped {} no-resolve IP rule(s); no rule matched (implicit DIRECT)",
                    skipped_no_resolve.len()
                )
            };
            ExplainResult {
                input: trimmed.to_owned(),
                input_kind: "domain",
                matched_rule: None,
                matched_rule_type: None,
                source_file: None,
                source_line: None,
                target: "DIRECT (implicit)".to_owned(),
                exit_nodes: Vec::new(),
                exit_mode: None,
                fail_action: None,
                dns_upstream: "domestic".to_owned(),
                dns_servers: cfg.dns.domestic.clone(),
                no_resolve_status,
                skipped_no_resolve,
            }
        }
    }
}

fn target_exit_details(
    cfg: &CatProxyConfig,
    target: &PolicyTarget,
) -> (Vec<Ipv4Addr>, Option<FailAction>, Option<ExitSelectionMode>) {
    match target {
        PolicyTarget::ExitGroup(name) => match cfg.exit_group(name) {
            Some((nodes, fail_action, mode)) => (nodes.to_vec(), Some(fail_action), Some(mode)),
            None => (Vec::new(), Some(FailAction::Reject), None),
        },
        PolicyTarget::Direct | PolicyTarget::Reject => (Vec::new(), None, None),
    }
}

fn dns_upstream_for_target(
    cfg: &CatProxyConfig,
    target: &PolicyTarget,
) -> (String, Vec<SocketAddr>) {
    match target {
        PolicyTarget::Direct => ("domestic (dual-stack A/AAAA preserved)".to_owned(), cfg.dns.domestic.clone()),
        PolicyTarget::Reject => ("none (NXDOMAIN)".to_owned(), Vec::new()),
        PolicyTarget::ExitGroup(_) => (
            "overseas (AAAA/HTTPS/SVCB blocked with NODATA)".to_owned(),
            cfg.dns.overseas.clone(),
        ),
    }
}

#[cfg(not(target_family = "wasm"))]
mod service_impl {
    use super::*;
    use tokio_util::sync::CancellationToken;

    use crate::cat_proxy::{
        config::ResolvedRouteMode,
        dns::{DnsUpstream, ProxyIpHook, SocketDnsUpstream, SplitDnsHandler, SplitDnsServer},
        platform_route::{
            ActivePlatformRoute, CommandExecutor, DynamicRoutePlatform, NftChnrouteConfig,
            OsCommandExecutor,
        },
    };

    /// Runtime lifecycle owner for `cat_proxy`: manages the UDP+TCP split DNS server
    /// and platform route installation/cleanup, bound to `CoreInstance` start/stop.
    pub struct CatProxyService {
        runtime: Arc<CatProxyRuntime>,
        tun_iface: String,
        bypass_socket_mark: u32,
        no_tun: bool,
        upstream: Arc<dyn DnsUpstream>,
        executor: Arc<dyn CommandExecutor>,
        dns_handler: parking_lot::Mutex<Option<SplitDnsHandler>>,
        dns_server: tokio::sync::Mutex<Option<SplitDnsServer>>,
        platform_route: parking_lot::Mutex<Option<ActivePlatformRoute>>,
    }

    impl CatProxyService {
        pub fn new(
            runtime: Arc<CatProxyRuntime>,
            tun_iface: String,
            bypass_socket_mark: u32,
            no_tun: bool,
        ) -> Self {
            Self::new_with_backends(
                runtime,
                tun_iface,
                bypass_socket_mark,
                no_tun,
                Arc::new(SocketDnsUpstream::default()),
                Arc::new(OsCommandExecutor),
            )
        }

        pub fn new_with_backends(
            runtime: Arc<CatProxyRuntime>,
            tun_iface: String,
            bypass_socket_mark: u32,
            no_tun: bool,
            upstream: Arc<dyn DnsUpstream>,
            executor: Arc<dyn CommandExecutor>,
        ) -> Self {
            Self {
                runtime,
                tun_iface,
                bypass_socket_mark,
                no_tun,
                upstream,
                executor,
                dns_handler: parking_lot::Mutex::new(None),
                dns_server: tokio::sync::Mutex::new(None),
                platform_route: parking_lot::Mutex::new(None),
            }
        }

        pub fn runtime(&self) -> &Arc<CatProxyRuntime> {
            &self.runtime
        }

        pub fn dns_handler(&self) -> Option<SplitDnsHandler> {
            self.dns_handler.lock().clone()
        }

        fn effective_tun_iface(&self) -> String {
            let trimmed = self.tun_iface.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
            #[cfg(target_os = "linux")]
            {
                if std::path::Path::new("/sys/class/net/easytier0").exists() {
                    return "easytier0".to_owned();
                }
                if std::path::Path::new("/sys/class/net/tun0").exists() {
                    return "tun0".to_owned();
                }
            }
            "easytier0".to_owned()
        }

        pub async fn start(&self, cancel: CancellationToken) -> anyhow::Result<()> {
            let snap = self.runtime.snapshot();
            let cfg = &snap.config;
            let mut on_proxy_ip: Option<ProxyIpHook> = None;

            if cfg.apply_routes && !self.no_tun {
                let tun_iface = self.effective_tun_iface();
                let active = match cfg.route_mode.resolve_for_current_os() {
                    ResolvedRouteMode::NftChnroute => {
                        let nft_cfg = NftChnrouteConfig {
                            tun_iface: tun_iface.clone(),
                            bypass_socket_mark: self.bypass_socket_mark,
                            ..NftChnrouteConfig::default()
                        };
                        let cn_v4_cidrs = self.runtime.rules().load().geoip_cn().v4_cidrs().to_vec();
                        tracing::info!(
                            %tun_iface,
                            cn_cidrs = cn_v4_cidrs.len(),
                            bypass_mark = format_args!("0x{:x}", self.bypass_socket_mark),
                            "applying cat_proxy nft_chnroute platform routes"
                        );
                        ActivePlatformRoute::start_nft_chnroute(
                            self.executor.as_ref(),
                            nft_cfg,
                            &cn_v4_cidrs,
                        )?
                    }
                    ResolvedRouteMode::Dynamic32 => {
                        let static_cidrs = self.runtime.rules().load().static_proxy_v4_cidrs();
                        tracing::info!(
                            %tun_iface,
                            static_cidrs = static_cidrs.len(),
                            "applying cat_proxy dynamic_32 platform routes"
                        );
                        let (active, hook) = ActivePlatformRoute::start_dynamic_32(
                            self.executor.clone(),
                            DynamicRoutePlatform::current(),
                            tun_iface,
                            &static_cidrs,
                        )?;
                        on_proxy_ip = Some(hook);
                        active
                    }
                };
                *self.platform_route.lock() = Some(active);
            }

            let handler = SplitDnsHandler::new(
                self.runtime.rules().clone(),
                self.runtime.cache().clone(),
                cfg.dns.domestic.clone(),
                cfg.dns.overseas.clone(),
                self.upstream.clone(),
                on_proxy_ip,
            )
            .with_snapshot(self.runtime.snapshot_handle());
            *self.dns_handler.lock() = Some(handler.clone());

            if !cfg.dns.listen.is_empty() {
                match SplitDnsServer::start_with_cancel(&cfg.dns.listen, handler, cancel).await {
                    Ok(server) => {
                        tracing::info!(
                            udp = ?server.bound_udp_addrs(),
                            tcp = ?server.bound_tcp_addrs(),
                            "cat_proxy split DNS server started"
                        );
                        *self.dns_server.lock().await = Some(server);
                    }
                    Err(err) => {
                        *self.dns_handler.lock() = None;
                        if let Some(route) = self.platform_route.lock().take() {
                            route.cleanup(self.executor.as_ref());
                        }
                        return Err(err);
                    }
                }
            }

            register_active_runtime(&self.runtime);

            Ok(())
        }

        pub async fn stop(&self) {
            unregister_active_runtime(&self.runtime);
            *self.dns_handler.lock() = None;
            if let Some(server) = self.dns_server.lock().await.take() {
                server.shutdown_and_wait().await;
                tracing::info!("cat_proxy split DNS server stopped");
            }
            if let Some(route) = self.platform_route.lock().take() {
                route.cleanup(self.executor.as_ref());
                tracing::info!("cat_proxy platform routes cleaned up");
            }
        }

        pub async fn bound_dns_addrs(&self) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
            let guard = self.dns_server.lock().await;
            match guard.as_ref() {
                Some(server) => (
                    server.bound_udp_addrs().to_vec(),
                    server.bound_tcp_addrs().to_vec(),
                ),
                None => (Vec::new(), Vec::new()),
            }
        }
    }

    impl Drop for CatProxyService {
        fn drop(&mut self) {
            if let Some(route) = self.platform_route.get_mut().take() {
                route.cleanup(self.executor.as_ref());
            }
        }
    }
}

#[cfg(not(target_family = "wasm"))]
pub use service_impl::CatProxyService;

#[cfg(target_family = "wasm")]
pub struct CatProxyService {
    runtime: Arc<CatProxyRuntime>,
}

#[cfg(target_family = "wasm")]
impl CatProxyService {
    pub fn new(
        runtime: Arc<CatProxyRuntime>,
        _tun_iface: String,
        _bypass_socket_mark: u32,
        _no_tun: bool,
    ) -> Self {
        Self { runtime }
    }

    pub fn runtime(&self) -> &Arc<CatProxyRuntime> {
        &self.runtime
    }

    pub async fn start(&self, _cancel: tokio_util::sync::CancellationToken) -> anyhow::Result<()> {
        Ok(())
    }

    pub async fn stop(&self) {}
}
