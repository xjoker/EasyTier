//! Platform route management for `cat_proxy`:
//! - Linux/OpenWrt (`nft_chnroute`): independent `table inet easytier_catproxy` with `cn_v4`
//!   interval set, fwmark, policy routing `table 100`, WAN inbound connmark (anti-SSH-lockout),
//!   LAN masquerade, TCP SYN MSS clamping, and atomic zero-residue cleanup.
//! - macOS/Windows (`dynamic_32`): dynamic `/32` routes, static bare-IP CIDR pre-installation,
//!   and startup system DNS cache flush command builders.

use std::{
    collections::{HashSet, VecDeque},
    net::Ipv4Addr,
};

use anyhow::anyhow;
use cidr::Ipv4Cidr;
use parking_lot::Mutex;

pub const NFT_TABLE_NAME: &str = "easytier_catproxy";
pub const DEFAULT_ROUTING_TABLE_ID: u32 = 100;
pub const DEFAULT_PROXY_FWMARK: u32 = 0x51a1;
pub const DEFAULT_BYPASS_SOCKET_MARK: u32 = 0x51a0;
pub const DEFAULT_WAN_CONNMARK: u32 = 0x51a2;
pub const DEFAULT_IP_RULE_PREF: u32 = 1000;
pub const MAX_DYNAMIC_32_HOSTS: usize = 2048;

pub fn validate_iface_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty()
        || name.len() > 15
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(anyhow!(
            "invalid network interface name {:?}: must match ^[A-Za-z0-9._-]{{1,15}}$",
            name
        ));
    }
    Ok(())
}

/// Built-in non-routable / private / link-local / CGNAT IPv4 prefixes that must never be
/// marked for proxy forwarding.
pub const RESERVED_BYPASS_V4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftChnrouteConfig {
    pub tun_iface: String,
    pub wan_ifaces: Vec<String>,
    pub routing_table_id: u32,
    pub proxy_fwmark: u32,
    pub bypass_socket_mark: u32,
    pub wan_connmark: u32,
    pub ip_rule_pref: u32,
    pub extra_bypass_cidrs: Vec<Ipv4Cidr>,
}

impl Default for NftChnrouteConfig {
    fn default() -> Self {
        Self {
            tun_iface: "easytier0".to_owned(),
            wan_ifaces: vec!["wan".to_owned(), "eth0".to_owned()],
            routing_table_id: DEFAULT_ROUTING_TABLE_ID,
            proxy_fwmark: DEFAULT_PROXY_FWMARK,
            bypass_socket_mark: DEFAULT_BYPASS_SOCKET_MARK,
            wan_connmark: DEFAULT_WAN_CONNMARK,
            ip_rule_pref: DEFAULT_IP_RULE_PREF,
            extra_bypass_cidrs: Vec::new(),
        }
    }
}

/// Render a self-contained, idempotent nftables ruleset in independent `table inet easytier_catproxy`.
///
/// Includes:
/// - `cn_v4` interval set (private/reserved + CN CIDRs)
/// - WAN inbound connmark (`ct mark set ...`) to prevent SSH/management lockout on WAN
/// - `prerouting` (LAN clients) & `output` (local host) fwmark selection bypassing `socket_mark` & `cn_v4`
/// - `postrouting` LAN masquerade out the EasyTier TUN interface
/// - `forward` TCP SYN MSS clamping (`rt mtu`) to prevent PMTUD blackholes
pub fn try_render_nft_chnroute_ruleset(
    cfg: &NftChnrouteConfig,
    cn_v4_cidrs: &[Ipv4Cidr],
) -> anyhow::Result<String> {
    validate_iface_name(&cfg.tun_iface)?;
    for iface in &cfg.wan_ifaces {
        validate_iface_name(iface)?;
    }
    Ok(render_nft_chnroute_ruleset_inner(cfg, cn_v4_cidrs))
}

pub fn render_nft_chnroute_ruleset(cfg: &NftChnrouteConfig, cn_v4_cidrs: &[Ipv4Cidr]) -> String {
    try_render_nft_chnroute_ruleset(cfg, cn_v4_cidrs)
        .expect("invalid interface name in NftChnrouteConfig")
}

fn render_nft_chnroute_ruleset_inner(cfg: &NftChnrouteConfig, cn_v4_cidrs: &[Ipv4Cidr]) -> String {
    let mut elements = Vec::with_capacity(
        RESERVED_BYPASS_V4_CIDRS.len() + cfg.extra_bypass_cidrs.len() + cn_v4_cidrs.len(),
    );
    for &reserved in RESERVED_BYPASS_V4_CIDRS {
        elements.push(reserved.to_owned());
    }
    for cidr in &cfg.extra_bypass_cidrs {
        elements.push(cidr.to_string());
    }
    for cidr in cn_v4_cidrs {
        elements.push(cidr.to_string());
    }

    let wan_match = if cfg.wan_ifaces.is_empty() {
        String::new()
    } else {
        let joined = cfg
            .wan_ifaces
            .iter()
            .map(|iface| format!("\"{iface}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!("iifname {{ {joined} }} ")
    };

    let mut out = String::new();
    out.push_str(&format!(
        "table inet {NFT_TABLE_NAME} {{\n"
    ));
    out.push_str("    set cn_v4 {\n");
    out.push_str("        type ipv4_addr\n");
    out.push_str("        flags interval\n");
    out.push_str("        auto-merge\n");
    if !elements.is_empty() {
        out.push_str("        elements = {\n");
        for (i, elem) in elements.iter().enumerate() {
            let sep = if i + 1 == elements.len() { "" } else { "," };
            out.push_str(&format!("            {elem}{sep}\n"));
        }
        out.push_str("        }\n");
    }
    out.push_str("    }\n\n");

    // 1. Mark inbound WAN connections with wan_connmark so return traffic (e.g. SSH) never enters TUN.
    out.push_str("    chain wan_in {\n");
    out.push_str("        type filter hook prerouting priority mangle - 5; policy accept;\n");
    out.push_str(&format!(
        "        {wan_match}ct state new ct mark set 0x{:x}\n",
        cfg.wan_connmark
    ));
    out.push_str("    }\n\n");

    // 2. LAN / forwarded traffic marking.
    out.push_str("    chain prerouting {\n");
    out.push_str("        type filter hook prerouting priority mangle; policy accept;\n");
    out.push_str(&format!("        iifname \"{}\" return\n", cfg.tun_iface));
    out.push_str(&format!(
        "        ct mark 0x{:x} return\n",
        cfg.wan_connmark
    ));
    out.push_str(&format!(
        "        meta mark 0x{:x} return\n",
        cfg.bypass_socket_mark
    ));
    out.push_str("        ip daddr @cn_v4 return\n");
    out.push_str(&format!(
        "        meta nfproto ipv4 meta mark set 0x{:x}\n",
        cfg.proxy_fwmark
    ));
    out.push_str("    }\n\n");

    // 3. Locally generated traffic marking.
    out.push_str("    chain output {\n");
    out.push_str("        type route hook output priority mangle; policy accept;\n");
    out.push_str(&format!(
        "        ct mark 0x{:x} return\n",
        cfg.wan_connmark
    ));
    out.push_str(&format!(
        "        meta mark 0x{:x} return\n",
        cfg.bypass_socket_mark
    ));
    out.push_str("        ip daddr @cn_v4 return\n");
    out.push_str(&format!(
        "        meta nfproto ipv4 meta mark set 0x{:x}\n",
        cfg.proxy_fwmark
    ));
    out.push_str("    }\n\n");

    // 4. LAN masquerade out of EasyTier TUN.
    out.push_str("    chain postrouting {\n");
    out.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
    out.push_str(&format!(
        "        oifname \"{}\" masquerade\n",
        cfg.tun_iface
    ));
    out.push_str("    }\n\n");

    // 5. TCP SYN MSS clamping on TUN forward path.
    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority mangle; policy accept;\n");
    out.push_str(&format!(
        "        oifname \"{}\" tcp flags syn tcp option maxseg size set rt mtu\n",
        cfg.tun_iface
    ));
    out.push_str(&format!(
        "        iifname \"{}\" tcp flags syn tcp option maxseg size set rt mtu\n",
        cfg.tun_iface
    ));
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

/// Policy routing setup commands for Linux/OpenWrt `nft_chnroute` mode (`table 100`).
pub fn nft_chnroute_apply_commands(cfg: &NftChnrouteConfig) -> Vec<CommandSpec> {
    let mark_hex = format!("0x{:x}", cfg.proxy_fwmark);
    let table_str = cfg.routing_table_id.to_string();
    let pref_str = cfg.ip_rule_pref.to_string();
    vec![
        CommandSpec::new(
            "ip",
            vec![
                "rule".into(),
                "add".into(),
                "fwmark".into(),
                mark_hex,
                "lookup".into(),
                table_str.clone(),
                "pref".into(),
                pref_str,
            ],
        ),
        CommandSpec::new(
            "ip",
            vec![
                "route".into(),
                "replace".into(),
                "default".into(),
                "dev".into(),
                cfg.tun_iface.clone(),
                "table".into(),
                table_str,
            ],
        ),
    ]
}

/// One-shot cleanup commands for exit or crash-restart (zero residue).
pub fn nft_chnroute_cleanup_commands(cfg: &NftChnrouteConfig) -> Vec<CommandSpec> {
    let mark_hex = format!("0x{:x}", cfg.proxy_fwmark);
    let table_str = cfg.routing_table_id.to_string();
    vec![
        CommandSpec::new(
            "nft",
            vec![
                "delete".into(),
                "table".into(),
                "inet".into(),
                NFT_TABLE_NAME.into(),
            ],
        ),
        CommandSpec::new(
            "ip",
            vec![
                "rule".into(),
                "del".into(),
                "fwmark".into(),
                mark_hex,
                "lookup".into(),
                table_str.clone(),
            ],
        ),
        CommandSpec::new(
            "ip",
            vec!["route".into(), "flush".into(), "table".into(), table_str],
        ),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicRoutePlatform {
    Linux,
    MacOs,
    Windows,
}

impl DynamicRoutePlatform {
    pub fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else {
            Self::MacOs
        }
    }
}

/// Build OS commands to flush the system DNS cache on startup in `dynamic_32` mode.
pub fn dns_cache_flush_commands(platform: DynamicRoutePlatform) -> Vec<CommandSpec> {
    match platform {
        DynamicRoutePlatform::Linux => Vec::new(),
        DynamicRoutePlatform::MacOs => vec![
            CommandSpec::new("dscacheutil", vec!["-flushcache".into()]),
            CommandSpec::new("killall", vec!["-HUP".into(), "mDNSResponder".into()]),
        ],
        DynamicRoutePlatform::Windows => {
            vec![CommandSpec::new("ipconfig", vec!["/flushdns".into()])]
        }
    }
}

/// Build OS command to add a dynamic `/32` host route pointing to `tun_iface`.
pub fn dynamic_32_add_command(
    platform: DynamicRoutePlatform,
    ip: Ipv4Addr,
    tun_iface: &str,
) -> CommandSpec {
    match platform {
        DynamicRoutePlatform::Linux => CommandSpec::new(
            "ip",
            vec![
                "route".into(),
                "replace".into(),
                format!("{ip}/32"),
                "dev".into(),
                tun_iface.to_owned(),
            ],
        ),
        DynamicRoutePlatform::MacOs => CommandSpec::new(
            "route",
            vec![
                "-n".into(),
                "add".into(),
                "-host".into(),
                format!("{ip}/32"),
                "-interface".into(),
                tun_iface.to_owned(),
            ],
        ),
        DynamicRoutePlatform::Windows => CommandSpec::new(
            "route",
            vec![
                "add".into(),
                ip.to_string(),
                "mask".into(),
                "255.255.255.255".into(),
                "0.0.0.0".into(),
                "if".into(),
                tun_iface.to_owned(),
            ],
        ),
    }
}

/// Build OS command to delete a dynamic `/32` host route.
pub fn dynamic_32_delete_command(platform: DynamicRoutePlatform, ip: Ipv4Addr) -> CommandSpec {
    match platform {
        DynamicRoutePlatform::Linux => CommandSpec::new(
            "ip",
            vec!["route".into(), "del".into(), format!("{ip}/32")],
        ),
        DynamicRoutePlatform::MacOs => CommandSpec::new(
            "route",
            vec!["-n".into(), "delete".into(), "-host".into(), format!("{ip}/32")],
        ),
        DynamicRoutePlatform::Windows => {
            CommandSpec::new("route", vec!["delete".into(), ip.to_string()])
        }
    }
}

/// Build OS command to pre-install a static bare-IP CIDR route pointing to `tun_iface`.
pub fn static_cidr_add_command(
    platform: DynamicRoutePlatform,
    cidr: Ipv4Cidr,
    tun_iface: &str,
) -> CommandSpec {
    match platform {
        DynamicRoutePlatform::Linux => CommandSpec::new(
            "ip",
            vec![
                "route".into(),
                "replace".into(),
                cidr.to_string(),
                "dev".into(),
                tun_iface.to_owned(),
            ],
        ),
        DynamicRoutePlatform::MacOs => CommandSpec::new(
            "route",
            vec![
                "-n".into(),
                "add".into(),
                "-net".into(),
                cidr.to_string(),
                "-interface".into(),
                tun_iface.to_owned(),
            ],
        ),
        DynamicRoutePlatform::Windows => CommandSpec::new(
            "route",
            vec![
                "add".into(),
                cidr.first_address().to_string(),
                "mask".into(),
                cidr.mask().to_string(),
                "0.0.0.0".into(),
                "if".into(),
                tun_iface.to_owned(),
            ],
        ),
    }
}

struct InstalledHostsState {
    set: HashSet<Ipv4Addr>,
    order: VecDeque<Ipv4Addr>,
}

/// Stateful tracker for `dynamic_32` routes (tracks installed `/32` and static CIDRs for cleanup).
pub struct Dynamic32RouteManager {
    platform: DynamicRoutePlatform,
    tun_iface: String,
    installed_hosts: Mutex<InstalledHostsState>,
    installed_cidrs: Mutex<Vec<Ipv4Cidr>>,
}

impl Dynamic32RouteManager {
    pub fn new(platform: DynamicRoutePlatform, tun_iface: impl Into<String>) -> Self {
        Self {
            platform,
            tun_iface: tun_iface.into(),
            installed_hosts: Mutex::new(InstalledHostsState {
                set: HashSet::new(),
                order: VecDeque::new(),
            }),
            installed_cidrs: Mutex::new(Vec::new()),
        }
    }

    pub fn plan_startup_commands(&self, static_cidrs: &[Ipv4Cidr]) -> Vec<CommandSpec> {
        let mut cmds = dns_cache_flush_commands(self.platform);
        let mut guard = self.installed_cidrs.lock();
        for &cidr in static_cidrs {
            if !guard.contains(&cidr) {
                guard.push(cidr);
                cmds.push(static_cidr_add_command(self.platform, cidr, &self.tun_iface));
            }
        }
        cmds
    }

    pub fn plan_install_host_with_eviction(
        &self,
        ip: Ipv4Addr,
    ) -> (Vec<CommandSpec>, Option<CommandSpec>) {
        if !super::dns::is_proxyable_ipv4(ip) {
            return (Vec::new(), None);
        }
        let mut guard = self.installed_hosts.lock();
        if guard.set.contains(&ip) {
            return (Vec::new(), None);
        }
        let mut evictions = Vec::new();
        while guard.set.len() >= MAX_DYNAMIC_32_HOSTS {
            if let Some(oldest) = guard.order.pop_front() {
                if guard.set.remove(&oldest) {
                    evictions.push(dynamic_32_delete_command(self.platform, oldest));
                }
            } else {
                break;
            }
        }
        guard.set.insert(ip);
        guard.order.push_back(ip);
        (
            evictions,
            Some(dynamic_32_add_command(self.platform, ip, &self.tun_iface)),
        )
    }

    pub fn plan_install_host(&self, ip: Ipv4Addr) -> Option<CommandSpec> {
        self.plan_install_host_with_eviction(ip).1
    }

    pub fn plan_remove_host(&self, ip: Ipv4Addr) -> Option<CommandSpec> {
        let mut guard = self.installed_hosts.lock();
        if guard.set.remove(&ip) {
            guard.order.retain(|&x| x != ip);
            Some(dynamic_32_delete_command(self.platform, ip))
        } else {
            None
        }
    }

    pub fn plan_cleanup_all(&self) -> Vec<CommandSpec> {
        let mut cmds = Vec::new();
        let hosts: Vec<Ipv4Addr> = {
            let mut guard = self.installed_hosts.lock();
            guard.order.clear();
            guard.set.drain().collect()
        };
        for ip in hosts {
            cmds.push(dynamic_32_delete_command(self.platform, ip));
        }
        let cidrs: Vec<Ipv4Cidr> = {
            let mut guard = self.installed_cidrs.lock();
            guard.drain(..).collect()
        };
        for cidr in cidrs {
            cmds.push(match self.platform {
                DynamicRoutePlatform::Linux => CommandSpec::new(
                    "ip",
                    vec!["route".into(), "del".into(), cidr.to_string()],
                ),
                DynamicRoutePlatform::MacOs => CommandSpec::new(
                    "route",
                    vec!["-n".into(), "delete".into(), "-net".into(), cidr.to_string()],
                ),
                DynamicRoutePlatform::Windows => CommandSpec::new(
                    "route",
                    vec!["delete".into(), cidr.first_address().to_string()],
                ),
            });
        }
        cmds
    }
}

#[cfg(not(target_family = "wasm"))]
mod exec_impl {
    use super::*;
    use std::{
        io::Write as _,
        process::{Command, Stdio},
        sync::Arc,
    };

    use anyhow::{Context as _, anyhow};

    use crate::cat_proxy::dns::ProxyIpHook;

    /// Abstraction over OS command execution for platform routes (enables deterministic unit tests).
    pub trait CommandExecutor: Send + Sync {
        fn run(&self, spec: &CommandSpec) -> anyhow::Result<()>;
        fn run_with_stdin(&self, spec: &CommandSpec, stdin_data: &str) -> anyhow::Result<()>;
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct OsCommandExecutor;

    impl CommandExecutor for OsCommandExecutor {
        fn run(&self, spec: &CommandSpec) -> anyhow::Result<()> {
            let output = Command::new(&spec.program)
                .args(&spec.args)
                .output()
                .with_context(|| {
                    format!(
                        "failed to spawn `{}` {:?}",
                        spec.program, spec.args
                    )
                })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(anyhow!(
                    "`{} {}` failed (status={}): {}",
                    spec.program,
                    spec.args.join(" "),
                    output.status,
                    stderr.trim()
                ));
            }
            Ok(())
        }

        fn run_with_stdin(&self, spec: &CommandSpec, stdin_data: &str) -> anyhow::Result<()> {
            let mut child = Command::new(&spec.program)
                .args(&spec.args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| {
                    format!(
                        "failed to spawn `{}` {:?}",
                        spec.program, spec.args
                    )
                })?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(stdin_data.as_bytes())
                    .with_context(|| format!("failed to write stdin to `{}`", spec.program))?;
            }
            let output = child
                .wait_with_output()
                .with_context(|| format!("failed to wait on `{}`", spec.program))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(anyhow!(
                    "`{} {}` failed (status={}): {}",
                    spec.program,
                    spec.args.join(" "),
                    output.status,
                    stderr.trim()
                ));
            }
            Ok(())
        }
    }

    /// Apply Linux/OpenWrt `nft_chnroute` ruleset and policy routing table idempotently.
    pub fn apply_nft_chnroute(
        executor: &dyn CommandExecutor,
        cfg: &NftChnrouteConfig,
        cn_v4_cidrs: &[Ipv4Cidr],
    ) -> anyhow::Result<()> {
        let ruleset = try_render_nft_chnroute_ruleset(cfg, cn_v4_cidrs)?;

        // Crash-recovery cleanup first (best effort, ignores missing table/rule).
        cleanup_nft_chnroute(executor, cfg);

        let nft_spec = CommandSpec::new("nft", vec!["-f".into(), "-".into()]);
        if let Err(err) = executor.run_with_stdin(&nft_spec, &ruleset) {
            cleanup_nft_chnroute(executor, cfg);
            return Err(err).context("failed to apply cat_proxy nftables ruleset");
        }

        for cmd in nft_chnroute_apply_commands(cfg) {
            if let Err(err) = executor.run(&cmd) {
                cleanup_nft_chnroute(executor, cfg);
                return Err(err).context("failed to apply cat_proxy policy routing rule");
            }
        }
        Ok(())
    }

    /// Best-effort zero-residue cleanup for `nft_chnroute`.
    pub fn cleanup_nft_chnroute(executor: &dyn CommandExecutor, cfg: &NftChnrouteConfig) {
        for cmd in nft_chnroute_cleanup_commands(cfg) {
            if let Err(err) = executor.run(&cmd) {
                tracing::debug!(
                    program = %cmd.program,
                    args = ?cmd.args,
                    error = %err,
                    "cat_proxy nft_chnroute cleanup command returned non-zero (ignored)"
                );
            }
        }
    }

    /// Active platform route state owned by `CatProxyService` for deterministic cleanup on stop.
    pub enum ActivePlatformRoute {
        NftChnroute(NftChnrouteConfig),
        Dynamic32(Arc<Dynamic32RouteManager>),
    }

    impl ActivePlatformRoute {
        pub fn start_nft_chnroute(
            executor: &dyn CommandExecutor,
            cfg: NftChnrouteConfig,
            cn_v4_cidrs: &[Ipv4Cidr],
        ) -> anyhow::Result<Self> {
            apply_nft_chnroute(executor, &cfg, cn_v4_cidrs)?;
            Ok(Self::NftChnroute(cfg))
        }

        pub fn start_dynamic_32(
            executor: Arc<dyn CommandExecutor>,
            platform: DynamicRoutePlatform,
            tun_iface: String,
            static_cidrs: &[Ipv4Cidr],
        ) -> anyhow::Result<(Self, ProxyIpHook)> {
            let mgr = Arc::new(Dynamic32RouteManager::new(platform, tun_iface));
            let flush_cmds = dns_cache_flush_commands(platform);
            for cmd in &flush_cmds {
                if let Err(err) = executor.run(cmd) {
                    tracing::debug!(
                        program = %cmd.program,
                        error = %err,
                        "cat_proxy DNS cache flush command returned non-zero (ignored)"
                    );
                }
            }

            let all_startup = mgr.plan_startup_commands(static_cidrs);
            for cmd in all_startup.iter().skip(flush_cmds.len()) {
                if let Err(err) = executor.run(cmd) {
                    // Roll back any partially installed static routes before returning error.
                    for cleanup in mgr.plan_cleanup_all() {
                        let _ = executor.run(&cleanup);
                    }
                    return Err(err).context("failed to install cat_proxy static CIDR route");
                }
            }

            let mgr_hook = mgr.clone();
            let exec_hook = executor.clone();
            let hook: ProxyIpHook = Arc::new(move |ip: Ipv4Addr| {
                let (evictions, add_cmd) = mgr_hook.plan_install_host_with_eviction(ip);
                for evict_cmd in evictions {
                    if let Err(err) = exec_hook.run(&evict_cmd) {
                        tracing::debug!(
                            program = %evict_cmd.program,
                            args = ?evict_cmd.args,
                            error = %err,
                            "cat_proxy failed to evict dynamic /32 host route"
                        );
                    }
                }
                if let Some(cmd) = add_cmd
                    && let Err(err) = exec_hook.run(&cmd)
                {
                    tracing::warn!(
                        %ip,
                        program = %cmd.program,
                        args = ?cmd.args,
                        error = %err,
                        "cat_proxy failed to install dynamic /32 host route"
                    );
                }
            });

            Ok((Self::Dynamic32(mgr), hook))
        }

        pub fn cleanup(self, executor: &dyn CommandExecutor) {
            match self {
                Self::NftChnroute(cfg) => cleanup_nft_chnroute(executor, &cfg),
                Self::Dynamic32(mgr) => {
                    for cmd in mgr.plan_cleanup_all() {
                        if let Err(err) = executor.run(&cmd) {
                            tracing::debug!(
                                program = %cmd.program,
                                args = ?cmd.args,
                                error = %err,
                                "cat_proxy dynamic_32 cleanup command returned non-zero (ignored)"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[cfg(not(target_family = "wasm"))]
pub use exec_impl::{
    ActivePlatformRoute, CommandExecutor, OsCommandExecutor, apply_nft_chnroute,
    cleanup_nft_chnroute,
};

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn nft_ruleset_rejects_injected_interface_names() {
        let mut cfg = NftChnrouteConfig {
            tun_iface: "tun0\" }\nflush ruleset\n#".to_string(),
            ..Default::default()
        };
        assert!(try_render_nft_chnroute_ruleset(&cfg, &[]).is_err());

        cfg.tun_iface = "tun0".to_string();
        cfg.wan_ifaces = vec!["eth0".to_string(), "wan0\"; drop".to_string()];
        assert!(try_render_nft_chnroute_ruleset(&cfg, &[]).is_err());

        cfg.wan_ifaces = vec!["eth0.2".to_string(), "pppoe-wan".to_string()];
        assert!(try_render_nft_chnroute_ruleset(&cfg, &[]).is_ok());

        // Over 15 chars rejected (IFNAMSIZ - 1).
        assert!(validate_iface_name("abcdefghijklmnop").is_err());
        assert!(validate_iface_name("").is_err());
    }

    #[test]
    fn dynamic_32_manager_caps_hosts_and_evicts_oldest() {
        let mgr = Dynamic32RouteManager::new(DynamicRoutePlatform::Linux, "tun0");
        // Non-global IPs are rejected directly.
        assert!(mgr.plan_install_host(Ipv4Addr::new(127, 0, 0, 1)).is_none());
        assert!(mgr.plan_install_host(Ipv4Addr::new(192, 168, 1, 1)).is_none());

        for i in 0..MAX_DYNAMIC_32_HOSTS {
            let b2 = ((i >> 8) & 0xff) as u8;
            let b3 = (i & 0xff) as u8;
            let ip = Ipv4Addr::new(1, 2, b2, b3);
            let (evictions, add) = mgr.plan_install_host_with_eviction(ip);
            assert!(evictions.is_empty());
            assert!(add.is_some());
        }
        assert_eq!(mgr.installed_hosts.lock().set.len(), MAX_DYNAMIC_32_HOSTS);

        let (evictions, add) = mgr.plan_install_host_with_eviction(Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(evictions.len(), 1);
        assert!(evictions[0].args.contains(&"1.2.0.0/32".to_string()));
        assert!(add.is_some());
        assert_eq!(mgr.installed_hosts.lock().set.len(), MAX_DYNAMIC_32_HOSTS);
    }
}
