use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use easytier::common::config::TomlConfigLoader;
use easytier_core::cat_proxy::{
    config::{CatProxyConfig, FailAction},
    explain_target,
    rules::CompiledRuleEngine,
};
use serde::{Deserialize, Serialize};

use super::{
    WorkbenchConfig,
    config_ops::{atomic_write_with_backup, resolve_active_config_path},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatProxyStore {
    pub config_yaml: String,
    pub rules: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CatProxyStateResponse {
    pub config_path: String,
    pub exists_on_disk: bool,
    pub enabled: bool,
    pub route_mode: String,
    pub default_exit: String,
    pub exit_groups: Vec<String>,
    pub config_yaml: String,
    pub rules: BTreeMap<String, String>,
    pub compile_error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ExplainRequest {
    pub target: String,
    pub override_store: Option<CatProxyStore>,
}

#[derive(Debug, Serialize)]
pub struct ExplainResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub input: Option<String>,
    pub input_kind: Option<String>,
    pub matched_rule: Option<String>,
    pub rule_location: Option<String>,
    pub target_group: Option<String>,
    pub exit_nodes: Vec<String>,
    pub fail_action: Option<String>,
    pub dns_upstream: Option<String>,
    pub no_resolve_status: Option<String>,
}

impl Default for CatProxyStore {
    fn default() -> Self {
        let mut rules = BTreeMap::new();
        rules.insert(
            "10-custom.list".to_owned(),
            "# Clash-compatible rules (first-match-wins)\n# DOMAIN-SUFFIX,example.org,us-exit\n"
                .to_owned(),
        );
        Self {
            config_yaml: [
                "enabled: true",
                "route-mode: nft_chnroute",
                "default-exit:",
                "  - 10.144.144.2",
                "",
                "dns:",
                "  listen:",
                "    - 127.0.0.1:1053",
                "  domestic:",
                "    - 223.5.5.5:53",
                "    - 119.29.29.29:53",
                "  overseas:",
                "    - 1.1.1.1:53",
                "    - 8.8.8.8:53",
                "",
                "exits:",
                "  us-exit:",
                "    nodes:",
                "      - 10.144.144.2",
                "    fail-action: reject",
                "",
                "rule-files:",
                "  - path: rules/10-custom.list",
                "",
                "rules:",
                "  - GEOIP,CN,DIRECT,no-resolve",
                "  - MATCH,us-exit",
            ]
            .join("\n"),
            rules,
        }
    }
}

pub fn valid_rule_filename(name: &str) -> bool {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return false;
    }
    let valid_ext = name.ends_with(".list")
        || name.ends_with(".yaml")
        || name.ends_with(".yml")
        || name.ends_with(".txt");
    valid_ext
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn resolve_catproxy_config_path(cfg: &WorkbenchConfig) -> PathBuf {
    if let Ok((_, active_toml)) = resolve_active_config_path(cfg, None) {
        if let Ok(raw) = std::fs::read_to_string(&active_toml) {
            if let Ok(loader) = TomlConfigLoader::new_from_str(&raw) {
                if let Some(p) = loader.cat_proxy_config() {
                    let pb = PathBuf::from(p);
                    if pb.is_absolute() {
                        return pb;
                    }
                    return cfg.config_dir.join(pb);
                }
            }
        }
    }
    cfg.config_dir.join("cat-proxy").join("config.yaml")
}

pub fn compile_catproxy_store(
    store: &CatProxyStore,
) -> Result<(CatProxyConfig, CompiledRuleEngine), String> {
    let tmp = std::env::temp_dir().join(format!("et-web-catproxy-{}", uuid::Uuid::new_v4()));
    let rules_dir = tmp.join("rules");
    std::fs::create_dir_all(&rules_dir).map_err(|e| format!("temp dir failed: {e}"))?;
    let yaml_path = tmp.join("config.yaml");
    std::fs::write(&yaml_path, &store.config_yaml).map_err(|e| format!("write yaml failed: {e}"))?;
    for (name, body) in &store.rules {
        if !valid_rule_filename(name) {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(format!("invalid rule filename: {name}"));
        }
        std::fs::write(rules_dir.join(name), body)
            .map_err(|e| format!("write rule {name} failed: {e}"))?;
    }
    let res = CatProxyConfig::load_from_file(&yaml_path)
        .map_err(|e| format!("YAML parse error: {e}"))
        .and_then(|cfg| {
            CompiledRuleEngine::compile(&cfg)
                .map(|eng| (cfg, eng))
                .map_err(|e| format!("Rule compile error: {e}"))
        });
    let _ = std::fs::remove_dir_all(&tmp);
    res
}

fn load_store_from_disk(yaml_path: &Path) -> (bool, CatProxyStore) {
    if !yaml_path.is_file() {
        return (false, CatProxyStore::default());
    }
    let Ok(config_yaml) = std::fs::read_to_string(yaml_path) else {
        return (false, CatProxyStore::default());
    };
    let mut rules = BTreeMap::new();
    let rules_dir = yaml_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("rules");
    if let Ok(entries) = std::fs::read_dir(&rules_dir) {
        for entry in entries.filter_map(|e| e.ok()) {
            if !entry.path().is_file() {
                continue;
            }
            if let Ok(name) = entry.file_name().into_string() {
                if valid_rule_filename(&name) {
                    if let Ok(body) = std::fs::read_to_string(entry.path()) {
                        rules.insert(name, body);
                    }
                }
            }
        }
    }
    (true, CatProxyStore { config_yaml, rules })
}

pub fn read_catproxy_state(cfg: &WorkbenchConfig) -> CatProxyStateResponse {
    let yaml_path = resolve_catproxy_config_path(cfg);
    let (exists_on_disk, store) = load_store_from_disk(&yaml_path);

    match compile_catproxy_store(&store) {
        Ok((parsed, _)) => {
            let mut exit_groups: Vec<String> = parsed.exits.keys().cloned().collect();
            exit_groups.sort();
            let default_exit = parsed
                .default_exit
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            CatProxyStateResponse {
                config_path: yaml_path.display().to_string(),
                exists_on_disk,
                enabled: parsed.enabled,
                route_mode: format!("{:?}", parsed.route_mode),
                default_exit,
                exit_groups,
                config_yaml: store.config_yaml,
                rules: store.rules,
                compile_error: None,
            }
        }
        Err(err) => CatProxyStateResponse {
            config_path: yaml_path.display().to_string(),
            exists_on_disk,
            enabled: false,
            route_mode: "unknown".to_owned(),
            default_exit: String::new(),
            exit_groups: Vec::new(),
            config_yaml: store.config_yaml,
            rules: store.rules,
            compile_error: Some(err),
        },
    }
}

pub fn save_catproxy_store(
    cfg: &WorkbenchConfig,
    store: &CatProxyStore,
) -> Result<String, String> {
    // Validate first via in-process CatProxy compiler.
    compile_catproxy_store(store)?;

    let yaml_path = resolve_catproxy_config_path(cfg);
    let rules_dir = yaml_path
        .parent()
        .unwrap_or(&cfg.config_dir)
        .join("rules");
    std::fs::create_dir_all(&rules_dir)
        .map_err(|e| format!("Failed to create rules dir {}: {e}", rules_dir.display()))?;

    atomic_write_with_backup(&yaml_path, &store.config_yaml)?;

    for (name, body) in &store.rules {
        if !valid_rule_filename(name) {
            return Err(format!("Invalid rule filename: {name}"));
        }
        atomic_write_with_backup(&rules_dir.join(name), body)?;
    }

    Ok(yaml_path.display().to_string())
}

pub fn explain_catproxy(cfg: &WorkbenchConfig, req: ExplainRequest) -> ExplainResponse {
    let target = req.target.trim();
    if target.is_empty() || target.len() > 253 {
        return ExplainResponse {
            ok: false,
            error: Some("Invalid target domain or IP.".to_owned()),
            input: None,
            input_kind: None,
            matched_rule: None,
            rule_location: None,
            target_group: None,
            exit_nodes: Vec::new(),
            fail_action: None,
            dns_upstream: None,
            no_resolve_status: None,
        };
    }

    let store = req.override_store.unwrap_or_else(|| {
        let yaml_path = resolve_catproxy_config_path(cfg);
        load_store_from_disk(&yaml_path).1
    });

    let (parsed, engine) = match compile_catproxy_store(&store) {
        Ok(pair) => pair,
        Err(err) => {
            return ExplainResponse {
                ok: false,
                error: Some(err),
                input: None,
                input_kind: None,
                matched_rule: None,
                rule_location: None,
                target_group: None,
                exit_nodes: Vec::new(),
                fail_action: None,
                dns_upstream: None,
                no_resolve_status: None,
            };
        }
    };

    let r = explain_target(&parsed, &engine, target);
    ExplainResponse {
        ok: true,
        error: None,
        input: Some(r.input),
        input_kind: Some(r.input_kind.to_string()),
        matched_rule: r.matched_rule,
        rule_location: match (r.source_file, r.source_line) {
            (Some(f), Some(l)) => Some(format!("{f}:{l}")),
            _ => None,
        },
        target_group: Some(r.target),
        exit_nodes: r.exit_nodes.into_iter().map(|ip| ip.to_string()).collect(),
        fail_action: r.fail_action.map(|fa| match fa {
            FailAction::Reject => "reject".to_owned(),
            FailAction::Default => "default".to_owned(),
        }),
        dns_upstream: Some(r.dns_upstream.to_string()),
        no_resolve_status: Some(r.no_resolve_status.to_string()),
    }
}
