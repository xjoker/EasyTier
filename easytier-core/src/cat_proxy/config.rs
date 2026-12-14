//! Clash-aligned directory configuration model for `cat_proxy` MVP v1.

use std::{
    collections::{BTreeMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use super::yaml::{YamlError, YamlNode, YamlValue, parse_yaml};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouteMode {
    #[default]
    Auto,
    NftChnroute,
    Dynamic32,
}

impl RouteMode {
    pub fn parse(file: &str, line: usize, raw: &str) -> Result<Self, YamlError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "nft_chnroute" => Ok(Self::NftChnroute),
            "dynamic_32" => Ok(Self::Dynamic32),
            other => Err(YamlError::new(
                file,
                line,
                format!(
                    "unsupported route-mode `{other}` (expected `auto`, `nft_chnroute`, or `dynamic_32`)"
                ),
            )),
        }
    }

    pub fn resolve_for_current_os(self) -> ResolvedRouteMode {
        match self {
            Self::NftChnroute => ResolvedRouteMode::NftChnroute,
            Self::Dynamic32 => ResolvedRouteMode::Dynamic32,
            Self::Auto => {
                if cfg!(target_os = "linux") {
                    ResolvedRouteMode::NftChnroute
                } else {
                    ResolvedRouteMode::Dynamic32
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedRouteMode {
    NftChnroute,
    Dynamic32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailAction {
    #[default]
    Reject,
    Default,
}

impl FailAction {
    pub fn parse(file: &str, line: usize, raw: &str) -> Result<Self, YamlError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reject" => Ok(Self::Reject),
            "default" => Ok(Self::Default),
            other => Err(YamlError::new(
                file,
                line,
                format!("unsupported fail-action `{other}` (expected `reject` or `default`)"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExitSelectionMode {
    /// Quality/latency-based selection with sticky flow bindings (default).
    #[default]
    Auto,
    /// Strict ordered failover in `nodes:` list order, skipping offline or unusable peers.
    Priority,
}

impl ExitSelectionMode {
    pub fn parse(file: &str, line: usize, raw: &str) -> Result<Self, YamlError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "priority" => Ok(Self::Priority),
            other => Err(YamlError::new(
                file,
                line,
                format!("unsupported exit mode `{other}` (expected `auto` or `priority`)"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Priority => "priority",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitGroupConfig {
    pub nodes: Vec<Ipv4Addr>,
    pub fail_action: FailAction,
    pub mode: ExitSelectionMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsConfig {
    pub listen: Vec<SocketAddr>,
    pub domestic: Vec<SocketAddr>,
    pub overseas: Vec<SocketAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleFileBehavior {
    #[default]
    Classical,
    Domain,
    IpCidr,
}

impl RuleFileBehavior {
    fn parse(file: &str, line: usize, raw: &str) -> Result<Self, YamlError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "classical" => Ok(Self::Classical),
            "domain" => Ok(Self::Domain),
            "ipcidr" => Ok(Self::IpCidr),
            other => Err(YamlError::new(
                file,
                line,
                format!(
                    "unsupported rule-file behavior `{other}` (expected `classical`, `domain`, or `ipcidr`)"
                ),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFileEntry {
    pub path: PathBuf,
    pub target: Option<String>,
    pub behavior: RuleFileBehavior,
    pub no_resolve: bool,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineRuleEntry {
    pub raw: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatProxyConfig {
    pub source_file: String,
    pub base_dir: PathBuf,
    pub enabled: bool,
    pub apply_routes: bool,
    pub route_mode: RouteMode,
    pub default_exit: Vec<Ipv4Addr>,
    pub exits: BTreeMap<String, ExitGroupConfig>,
    pub dns: DnsConfig,
    pub rule_files: Vec<RuleFileEntry>,
    pub rules: Vec<InlineRuleEntry>,
    pub geoip_cn_file: Option<PathBuf>,
    pub geosite_cn_file: Option<PathBuf>,
}

impl Default for CatProxyConfig {
    fn default() -> Self {
        Self {
            source_file: String::new(),
            base_dir: PathBuf::new(),
            enabled: false,
            apply_routes: true,
            route_mode: RouteMode::default(),
            default_exit: Vec::new(),
            exits: BTreeMap::new(),
            dns: DnsConfig::default(),
            rule_files: Vec::new(),
            rules: Vec::new(),
            geoip_cn_file: None,
            geosite_cn_file: None,
        }
    }
}

impl CatProxyConfig {
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, YamlError> {
        let path = path.as_ref();
        let file_str = path.display().to_string();
        let content = std::fs::read_to_string(path).map_err(|e| {
            YamlError::new(&file_str, 1, format!("failed to read config file: {e}"))
        })?;
        let base_dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Self::parse_str(&file_str, &base_dir, &content)
    }

    pub fn parse_str(file: &str, base_dir: &Path, input: &str) -> Result<Self, YamlError> {
        let doc = parse_yaml(file, input)?;
        let entries = doc.as_map(file)?;

        let mut cfg = Self {
            source_file: file.to_owned(),
            base_dir: base_dir.to_path_buf(),
            ..Default::default()
        };

        let mut seen_keys = HashSet::new();
        for (k, v) in entries {
            if !seen_keys.insert(k.text.as_str()) {
                return Err(YamlError::new(
                    file,
                    k.line,
                    format!("duplicate top-level key `{}`", k.text),
                ));
            }
            match k.text.as_str() {
                "enabled" => {
                    cfg.enabled = v.as_bool(file)?;
                }
                "apply-routes" => {
                    cfg.apply_routes = v.as_bool(file)?;
                }
                "route-mode" => {
                    cfg.route_mode = RouteMode::parse(file, v.line, v.as_str(file)?)?;
                }
                "default-exit" => {
                    cfg.default_exit = parse_ipv4_list(file, v)?;
                }
                "exits" => {
                    cfg.exits = parse_exits_map(file, v)?;
                }
                "dns" => {
                    cfg.dns = parse_dns_config(file, v)?;
                }
                "rule-files" => {
                    cfg.rule_files = parse_rule_files(file, base_dir, v)?;
                }
                "rules" => {
                    let items = v.as_seq(file)?;
                    for item in items {
                        cfg.rules.push(InlineRuleEntry {
                            raw: item.as_str(file)?.to_owned(),
                            line: item.line,
                        });
                    }
                }
                "geoip-cn-file" => {
                    if !matches!(v.value, YamlValue::Null) {
                        cfg.geoip_cn_file = Some(resolve_path(base_dir, v.as_str(file)?));
                    }
                }
                "geosite-cn-file" => {
                    if !matches!(v.value, YamlValue::Null) {
                        cfg.geosite_cn_file = Some(resolve_path(base_dir, v.as_str(file)?));
                    }
                }
                other => {
                    return Err(YamlError::new(
                        file,
                        k.line,
                        format!("unsupported top-level key `{other}`"),
                    ));
                }
            }
        }

        Ok(cfg)
    }

    pub fn with_env_overrides(mut self) -> Self {
        if let Ok(raw) = std::env::var("ET_CAT_PROXY_ENABLED")
            && let Some(parsed) = parse_env_bool(&raw)
        {
            self.enabled = parsed;
        }
        if let Ok(raw) = std::env::var("ET_CAT_PROXY_APPLY_ROUTES")
            && let Some(parsed) = parse_env_bool(&raw)
        {
            self.apply_routes = parsed;
        }
        self
    }

    /// Resolve the exit nodes, fail action, and selection mode for a named exit group (`default` or custom group).
    pub fn exit_group(&self, name: &str) -> Option<(&[Ipv4Addr], FailAction, ExitSelectionMode)> {
        if name.eq_ignore_ascii_case("default") {
            Some((
                self.default_exit.as_slice(),
                FailAction::Reject,
                ExitSelectionMode::Auto,
            ))
        } else {
            self.exits
                .get(name)
                .map(|g| (g.nodes.as_slice(), g.fail_action, g.mode))
        }
    }

    /// Check whether a target group name is declared in `exits` or is `default`.
    pub fn has_exit_group(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("default") || self.exits.contains_key(name)
    }
}

pub fn parse_env_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Resolve the effective `cat_proxy` YAML path from TOML config + `ET_CAT_PROXY_CONFIG` env var.
pub fn resolve_cat_proxy_config_path(toml_path: Option<&str>) -> Option<String> {
    if let Ok(env_path) = std::env::var("ET_CAT_PROXY_CONFIG") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    toml_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn resolve_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn parse_ipv4_list(file: &str, node: &YamlNode) -> Result<Vec<Ipv4Addr>, YamlError> {
    let items = node.as_seq(file)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item.as_str(file)?;
        let ip = raw.parse::<Ipv4Addr>().map_err(|_| {
            YamlError::new(
                file,
                item.line,
                format!("invalid IPv4 exit node address `{raw}`"),
            )
        })?;
        out.push(ip);
    }
    Ok(out)
}

fn parse_socket_addr_list(file: &str, node: &YamlNode) -> Result<Vec<SocketAddr>, YamlError> {
    let items = node.as_seq(file)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item.as_str(file)?;
        let addr = raw.parse::<SocketAddr>().map_err(|_| {
            YamlError::new(
                file,
                item.line,
                format!("invalid socket address `{raw}` (expected `ip:port`)"),
            )
        })?;
        out.push(addr);
    }
    Ok(out)
}

fn parse_exits_map(
    file: &str,
    node: &YamlNode,
) -> Result<BTreeMap<String, ExitGroupConfig>, YamlError> {
    let map = node.as_map(file)?;
    let mut exits = BTreeMap::new();
    for (group_key, group_val) in map {
        let name = group_key.text.trim();
        if name.is_empty()
            || name.eq_ignore_ascii_case("DIRECT")
            || name.eq_ignore_ascii_case("REJECT")
            || name.eq_ignore_ascii_case("default")
        {
            return Err(YamlError::new(
                file,
                group_key.line,
                format!("invalid exit group name `{name}` (reserved or empty)"),
            ));
        }
        let fields = group_val.as_map(file)?;
        let mut nodes = Vec::new();
        let mut fail_action = FailAction::Reject;
        let mut mode = ExitSelectionMode::Auto;
        let mut seen_fields = HashSet::new();
        for (fk, fv) in fields {
            if !seen_fields.insert(fk.text.as_str()) {
                return Err(YamlError::new(
                    file,
                    fk.line,
                    format!("duplicate key `{}` in exit group `{name}`", fk.text),
                ));
            }
            match fk.text.as_str() {
                "nodes" => {
                    nodes = parse_ipv4_list(file, fv)?;
                }
                "fail-action" => {
                    fail_action = FailAction::parse(file, fv.line, fv.as_str(file)?)?;
                }
                "mode" => {
                    mode = ExitSelectionMode::parse(file, fv.line, fv.as_str(file)?)?;
                }
                other => {
                    return Err(YamlError::new(
                        file,
                        fk.line,
                        format!(
                            "unsupported key `{other}` in exit group `{name}` (expected `nodes`, `fail-action`, or `mode`)"
                        ),
                    ));
                }
            }
        }
        if exits
            .insert(
                name.to_owned(),
                ExitGroupConfig {
                    nodes,
                    fail_action,
                    mode,
                },
            )
            .is_some()
        {
            return Err(YamlError::new(
                file,
                group_key.line,
                format!("duplicate exit group `{name}`"),
            ));
        }
    }
    Ok(exits)
}

fn parse_dns_config(file: &str, node: &YamlNode) -> Result<DnsConfig, YamlError> {
    let fields = node.as_map(file)?;
    let mut dns = DnsConfig::default();
    for (fk, fv) in fields {
        match fk.text.as_str() {
            "listen" => dns.listen = parse_socket_addr_list(file, fv)?,
            "domestic" => dns.domestic = parse_socket_addr_list(file, fv)?,
            "overseas" => dns.overseas = parse_socket_addr_list(file, fv)?,
            other => {
                return Err(YamlError::new(
                    file,
                    fk.line,
                    format!(
                        "unsupported key `{other}` in `dns` (expected `listen`, `domestic`, or `overseas`)"
                    ),
                ));
            }
        }
    }
    Ok(dns)
}

fn parse_rule_files(
    file: &str,
    base_dir: &Path,
    node: &YamlNode,
) -> Result<Vec<RuleFileEntry>, YamlError> {
    let items = node.as_seq(file)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match &item.value {
            YamlValue::Str(raw_path) => {
                out.push(RuleFileEntry {
                    path: resolve_path(base_dir, raw_path),
                    target: None,
                    behavior: RuleFileBehavior::Classical,
                    no_resolve: false,
                    line: item.line,
                });
            }
            YamlValue::Map(fields) => {
                let mut path = None;
                let mut target = None;
                let mut behavior = RuleFileBehavior::Classical;
                let mut no_resolve = false;
                for (fk, fv) in fields {
                    match fk.text.as_str() {
                        "path" => {
                            path = Some(resolve_path(base_dir, fv.as_str(file)?));
                        }
                        "target" => {
                            target = Some(fv.as_str(file)?.to_owned());
                        }
                        "behavior" => {
                            behavior = RuleFileBehavior::parse(file, fv.line, fv.as_str(file)?)?;
                        }
                        "no-resolve" => {
                            no_resolve = fv.as_bool(file)?;
                        }
                        other => {
                            return Err(YamlError::new(
                                file,
                                fk.line,
                                format!(
                                    "unsupported key `{other}` in `rule-files` item (expected `path`, `target`, `behavior`, or `no-resolve`)"
                                ),
                            ));
                        }
                    }
                }
                let path = path.ok_or_else(|| {
                    YamlError::new(file, item.line, "`rule-files` mapping item requires `path`")
                })?;
                out.push(RuleFileEntry {
                    path,
                    target,
                    behavior,
                    no_resolve,
                    line: item.line,
                });
            }
            _ => {
                return Err(YamlError::new(
                    file,
                    item.line,
                    "`rule-files` item must be a path string or mapping",
                ));
            }
        }
    }
    Ok(out)
}
