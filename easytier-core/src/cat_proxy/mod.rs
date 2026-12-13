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
    sync::Arc,
    time::Instant,
};

use config::{CatProxyConfig, FailAction};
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
    },
}

/// Active `cat_proxy` runtime attached to `PeerManagerCore` / `PeerOutboundPacketRouter`.
pub struct CatProxyRuntime {
    config: CatProxyConfig,
    rules: RuleEngineHandle,
    cache: Arc<IpDecisionCache>,
}

impl CatProxyRuntime {
    pub fn from_config(config: CatProxyConfig) -> Result<Self, YamlError> {
        let compiled = CompiledRuleEngine::compile(&config)?;
        Ok(Self {
            config,
            rules: RuleEngineHandle::new(compiled),
            cache: Arc::new(IpDecisionCache::default()),
        })
    }

    pub fn config(&self) -> &CatProxyConfig {
        &self.config
    }

    pub fn rules(&self) -> &RuleEngineHandle {
        &self.rules
    }

    pub fn cache(&self) -> &Arc<IpDecisionCache> {
        &self.cache
    }

    pub fn default_exit_nodes(&self) -> &[Ipv4Addr] {
        &self.config.default_exit
    }

    /// Resolve L3 IPv4 destination to an exit action:
    /// 1. Check `IpDecisionCache` (touching active flow timestamp).
    /// 2. Fall back to bare-IP rule engine evaluation (`eval_ip`).
    pub fn resolve_ipv4(&self, dst: Ipv4Addr) -> CatProxyIpv4Action {
        let now = Instant::now();
        let target = if let Some(cached) = self.cache.lookup_and_touch(dst, now) {
            cached
        } else {
            let engine = self.rules.load();
            match engine.eval_ip(IpAddr::V4(dst)) {
                Some(matched) => matched.target,
                None => PolicyTarget::Direct,
            }
        };

        self.action_for_target(&target)
    }

    fn action_for_target(&self, target: &PolicyTarget) -> CatProxyIpv4Action {
        match target {
            PolicyTarget::Direct => CatProxyIpv4Action::Direct,
            PolicyTarget::Reject => CatProxyIpv4Action::Reject,
            PolicyTarget::ExitGroup(group) => match self.config.exit_group(group) {
                Some((nodes, fail_action)) => CatProxyIpv4Action::ExitNodes {
                    group: group.clone(),
                    nodes: nodes.to_vec(),
                    fail_action,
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

        let (exit_nodes, fail_action) = target_exit_details(cfg, &target);
        return ExplainResult {
            input: trimmed.to_owned(),
            input_kind: "ip",
            matched_rule,
            matched_rule_type,
            source_file,
            source_line,
            target: target.to_string(),
            exit_nodes,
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
            let (exit_nodes, fail_action) = target_exit_details(cfg, &m.target);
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
                fail_action: None,
                dns_upstream: "domestic".to_owned(),
                dns_servers: cfg.dns.domestic.clone(),
                no_resolve_status,
                skipped_no_resolve,
            }
        }
    }
}

fn target_exit_details(cfg: &CatProxyConfig, target: &PolicyTarget) -> (Vec<Ipv4Addr>, Option<FailAction>) {
    match target {
        PolicyTarget::ExitGroup(name) => match cfg.exit_group(name) {
            Some((nodes, fail_action)) => (nodes.to_vec(), Some(fail_action)),
            None => (Vec::new(), Some(FailAction::Reject)),
        },
        PolicyTarget::Direct | PolicyTarget::Reject => (Vec::new(), None),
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
            let cfg = self.runtime.config();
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
            );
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

            Ok(())
        }

        pub async fn stop(&self) {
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
