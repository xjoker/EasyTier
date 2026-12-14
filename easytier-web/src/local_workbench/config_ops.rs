use std::path::{Path, PathBuf};
use std::time::Duration;

use easytier::common::config::{ConfigLoader, ProxyHopProtocolConfig, TomlConfigLoader};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::time::timeout;

use super::{WorkbenchConfig, rpc::unix_now};

const CHECK_CONFIG_TIMEOUT: Duration = Duration::from_secs(5);
const RELOAD_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize)]
pub struct TomlSummary {
    pub hostname: String,
    pub ipv4: String,
    pub listener_count: usize,
    pub peer_count: usize,
    pub proxy_profiles: usize,
    pub zone_proxies: usize,
    pub has_discovery: bool,
    pub disable_relay_data: bool,
    pub cat_proxy_config: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyHopPreview {
    pub server: String,
    pub protocol: String,
    pub detail: String,
    pub tls: bool,
    pub ws: bool,
    pub reality: bool,
    pub sni: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyProfilePreview {
    pub name: String,
    pub hops: Vec<ProxyHopPreview>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ZoneProxyPreview {
    pub target_zone: String,
    pub profiles: Vec<String>,
    pub parallel_conns_per_profile: usize,
    pub max_active_profiles: usize,
    pub probe_interval_secs: u64,
    pub probe_timeout_ms: u64,
    pub probe_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryPreview {
    pub enabled: bool,
    pub zones: Vec<String>,
    pub pubkeys: Vec<String>,
    pub key_file: String,
    pub key_file_exists: bool,
    pub resolvers: Vec<String>,
    pub cache_file: String,
    pub cache_file_exists: bool,
    pub min_seq: u64,
    pub poll_interval_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityFlagsPreview {
    pub disable_relay_data: bool,
    pub private_mode: bool,
    pub enable_exit_node: bool,
    pub multi_thread: bool,
    pub enable_encryption: bool,
    pub latency_first: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityConfigPreview {
    pub config_path: String,
    pub config_exists: bool,
    pub parse_error: Option<String>,
    pub proxy_profiles: Vec<ProxyProfilePreview>,
    pub zone_proxies: Vec<ZoneProxyPreview>,
    pub discovery: Option<DiscoveryPreview>,
    pub flags: SecurityFlagsPreview,
    pub cat_proxy_config: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigFileResponse {
    pub config_dir: String,
    pub files: Vec<String>,
    pub active_file: String,
    pub active_path: String,
    pub exists: bool,
    pub content: String,
    pub summary: Option<TomlSummary>,
    pub parse_error: Option<String>,
    pub backups: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ValidateConfigRequest {
    pub content: String,
}

#[derive(Debug, Serialize)]
pub struct ValidateConfigResponse {
    pub ok: bool,
    pub in_process_ok: bool,
    pub cli_check_ran: bool,
    pub cli_check_ok: Option<bool>,
    pub cli_output: Option<String>,
    pub error: Option<String>,
    pub summary: Option<TomlSummary>,
}

#[derive(Debug, Deserialize)]
pub struct SaveConfigRequest {
    pub file: Option<String>,
    pub content: String,
}

#[derive(Debug, Serialize)]
pub struct SaveConfigResponse {
    pub ok: bool,
    pub path: Option<String>,
    pub backup_path: Option<String>,
    pub summary: Option<TomlSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ReloadResponse {
    pub ok: bool,
    pub executed_cmd: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct LogsResponse {
    pub source: String,
    pub lines: Vec<String>,
    pub truncated: bool,
}

pub fn valid_toml_filename(name: &str) -> bool {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return false;
    }
    name.ends_with(".toml")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn list_toml_files(config_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(config_dir) else {
        return Vec::new();
    };
    let mut files: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| valid_toml_filename(name))
        .collect();
    files.sort();
    files
}

fn list_backups(config_dir: &Path, base_name: &str) -> Vec<String> {
    let prefix = format!("{base_name}.bak.");
    let Ok(entries) = std::fs::read_dir(config_dir) else {
        return Vec::new();
    };
    let mut backups: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with(&prefix))
        .collect();
    backups.sort();
    backups.reverse();
    backups.truncate(15);
    backups
}

pub fn resolve_active_config_path(cfg: &WorkbenchConfig, requested_file: Option<&str>) -> Result<(String, PathBuf), String> {
    if let Some(req) = requested_file.map(str::trim).filter(|s| !s.is_empty()) {
        if !valid_toml_filename(req) {
            return Err(format!("Invalid config filename: {req}"));
        }
        return Ok((req.to_owned(), cfg.config_dir.join(req)));
    }
    if let Some(explicit) = &cfg.config_file {
        let name = explicit
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config.toml")
            .to_owned();
        return Ok((name, explicit.clone()));
    }
    let files = list_toml_files(&cfg.config_dir);
    if files.iter().any(|f| f == "config.toml") {
        return Ok(("config.toml".to_owned(), cfg.config_dir.join("config.toml")));
    }
    if let Some(first) = files.first() {
        return Ok((first.clone(), cfg.config_dir.join(first)));
    }
    Ok(("config.toml".to_owned(), cfg.config_dir.join("config.toml")))
}

pub fn starter_toml_template() -> String {
    [
        "hostname = \"local-node\"",
        "ipv4 = \"10.144.144.1\"",
        "listeners = [\"tcp://0.0.0.0:11010\", \"udp://0.0.0.0:11010\"]",
        "",
        "[network_identity]",
        "network_name = \"my-mesh\"",
        "network_secret = \"change-me\"",
        "",
        "[flags]",
        "private_mode = true",
        "multi_thread = true",
        "disable_relay_data = false",
    ]
    .join("\n")
}

pub fn summarize_toml(loader: &TomlConfigLoader) -> TomlSummary {
    TomlSummary {
        hostname: loader.get_hostname(),
        ipv4: loader
            .get_ipv4()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "dhcp".to_owned()),
        listener_count: loader.get_listeners().map(|v| v.len()).unwrap_or(0),
        peer_count: loader.get_peers().len(),
        proxy_profiles: loader.get_proxy_profiles().len(),
        zone_proxies: loader.get_zone_proxies().len(),
        has_discovery: loader.get_discovery().is_some(),
        disable_relay_data: loader.get_flags().disable_relay_data,
        cat_proxy_config: loader.cat_proxy_config().map(|s| s.to_owned()),
    }
}

pub fn read_config_file(
    cfg: &WorkbenchConfig,
    requested_file: Option<&str>,
) -> Result<ConfigFileResponse, String> {
    let files = list_toml_files(&cfg.config_dir);
    let (active_file, active_path) = resolve_active_config_path(cfg, requested_file)?;
    let exists = active_path.is_file();
    let content = if exists {
        std::fs::read_to_string(&active_path)
            .map_err(|e| format!("Failed to read {}: {e}", active_path.display()))?
    } else {
        starter_toml_template()
    };

    let (summary, parse_error) = match TomlConfigLoader::new_from_str(&content) {
        Ok(loader) => (Some(summarize_toml(&loader)), None),
        Err(e) => (None, Some(format!("{e}"))),
    };

    let backup_dir = active_path.parent().unwrap_or(&cfg.config_dir);
    let backups = list_backups(backup_dir, &active_file);

    Ok(ConfigFileResponse {
        config_dir: cfg.config_dir.display().to_string(),
        files,
        active_file,
        active_path: active_path.display().to_string(),
        exists,
        content,
        summary,
        parse_error,
        backups,
    })
}

pub async fn validate_config(
    cfg: &WorkbenchConfig,
    content: &str,
) -> ValidateConfigResponse {
    let (in_process_ok, summary, in_process_err) = match TomlConfigLoader::new_from_str(content) {
        Ok(loader) => (true, Some(summarize_toml(&loader)), None),
        Err(e) => (false, None, Some(format!("{e}"))),
    };

    // Also attempt `easytier-core --check-config -c <tmp>` if the binary is installed.
    let tmp_path = std::env::temp_dir().join(format!("et-web-check-{}.toml", uuid::Uuid::new_v4()));
    let mut cli_check_ran = false;
    let mut cli_check_ok = None;
    let mut cli_output = None;

    if std::fs::write(&tmp_path, content).is_ok() {
        let res = timeout(
            CHECK_CONFIG_TIMEOUT,
            Command::new(&cfg.easytier_core_bin)
                .arg("--check-config")
                .arg("-c")
                .arg(&tmp_path)
                .output(),
        )
        .await;
        let _ = std::fs::remove_file(&tmp_path);

        if let Ok(Ok(out)) = res {
            cli_check_ran = true;
            cli_check_ok = Some(out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let combined = format!("{stdout}{stderr}").trim().to_owned();
            if !combined.is_empty() {
                cli_output = Some(combined);
            }
        }
    }

    let ok = in_process_ok && cli_check_ok.unwrap_or(true);
    let error = if !in_process_ok {
        in_process_err
    } else if cli_check_ok == Some(false) {
        cli_output
            .clone()
            .or_else(|| Some("easytier-core --check-config failed".to_owned()))
    } else {
        None
    };

    ValidateConfigResponse {
        ok,
        in_process_ok,
        cli_check_ran,
        cli_check_ok,
        cli_output,
        error,
        summary,
    }
}

pub fn atomic_write_with_backup(path: &Path, content: &str) -> Result<Option<PathBuf>, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory {}: {e}", parent.display()))?;
    }

    let mut backup_path = None;
    if path.is_file() {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config.toml");
        let bak = path.with_file_name(format!("{fname}.bak.{}", unix_now()));
        std::fs::copy(path, &bak)
            .map_err(|e| format!("Failed to create backup {}: {e}", bak.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o600));
        }
        backup_path = Some(bak);
    }

    let tmp = path.with_file_name(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config.toml"),
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&tmp, content)
        .map_err(|e| format!("Failed to write temp file {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("Failed to atomically replace {}: {e}", path.display())
    })?;

    Ok(backup_path)
}

pub fn save_config_file(
    cfg: &WorkbenchConfig,
    req: &SaveConfigRequest,
) -> SaveConfigResponse {
    let loader = match TomlConfigLoader::new_from_str(&req.content) {
        Ok(l) => l,
        Err(e) => {
            return SaveConfigResponse {
                ok: false,
                path: None,
                backup_path: None,
                summary: None,
                error: Some(format!("TOML validation failed: {e}")),
            };
        }
    };

    let (_name, path) = match resolve_active_config_path(cfg, req.file.as_deref()) {
        Ok(pair) => pair,
        Err(e) => {
            return SaveConfigResponse {
                ok: false,
                path: None,
                backup_path: None,
                summary: None,
                error: Some(e),
            };
        }
    };

    match atomic_write_with_backup(&path, &req.content) {
        Ok(backup) => SaveConfigResponse {
            ok: true,
            path: Some(path.display().to_string()),
            backup_path: backup.map(|b| b.display().to_string()),
            summary: Some(summarize_toml(&loader)),
            error: None,
        },
        Err(e) => SaveConfigResponse {
            ok: false,
            path: Some(path.display().to_string()),
            backup_path: None,
            summary: None,
            error: Some(e),
        },
    }
}

pub fn inspect_security_config(cfg: &WorkbenchConfig) -> SecurityConfigPreview {
    let (_name, path) = resolve_active_config_path(cfg, None)
        .unwrap_or_else(|_| ("config.toml".to_owned(), cfg.config_dir.join("config.toml")));
    let exists = path.is_file();

    let empty_flags = SecurityFlagsPreview {
        disable_relay_data: false,
        private_mode: false,
        enable_exit_node: false,
        multi_thread: true,
        enable_encryption: true,
        latency_first: false,
    };

    if !exists {
        return SecurityConfigPreview {
            config_path: path.display().to_string(),
            config_exists: false,
            parse_error: None,
            proxy_profiles: Vec::new(),
            zone_proxies: Vec::new(),
            discovery: None,
            flags: empty_flags,
            cat_proxy_config: None,
        };
    }

    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            return SecurityConfigPreview {
                config_path: path.display().to_string(),
                config_exists: true,
                parse_error: Some(format!("Read error: {e}")),
                proxy_profiles: Vec::new(),
                zone_proxies: Vec::new(),
                discovery: None,
                flags: empty_flags,
                cat_proxy_config: None,
            };
        }
    };

    let loader = match TomlConfigLoader::new_from_str(&raw) {
        Ok(l) => l,
        Err(e) => {
            return SecurityConfigPreview {
                config_path: path.display().to_string(),
                config_exists: true,
                parse_error: Some(format!("TOML parse error: {e}")),
                proxy_profiles: Vec::new(),
                zone_proxies: Vec::new(),
                discovery: None,
                flags: empty_flags,
                cat_proxy_config: None,
            };
        }
    };

    let proxy_profiles = loader
        .get_proxy_profiles()
        .into_iter()
        .map(|p| ProxyProfilePreview {
            name: p.name,
            hops: p
                .hops
                .into_iter()
                .map(|h| {
                    let (protocol, detail) = match &h.protocol {
                        ProxyHopProtocolConfig::Socks5 { username, .. } => (
                            "socks5".to_owned(),
                            username
                                .as_deref()
                                .map(|u| format!("user={u}"))
                                .unwrap_or_else(|| "no-auth".to_owned()),
                        ),
                        ProxyHopProtocolConfig::HttpConnect { username, .. } => (
                            "http_connect".to_owned(),
                            username
                                .as_deref()
                                .map(|u| format!("user={u}"))
                                .unwrap_or_else(|| "no-auth".to_owned()),
                        ),
                        ProxyHopProtocolConfig::Ss2022 { cipher, .. } => {
                            ("ss2022".to_owned(), format!("cipher={cipher} (psk redacted)"))
                        }
                        ProxyHopProtocolConfig::Ss { cipher, .. } => {
                            ("ss".to_owned(), format!("cipher={cipher} (password redacted)"))
                        }
                        ProxyHopProtocolConfig::Vless { flow, .. } => (
                            "vless".to_owned(),
                            format!(
                                "flow={} (uuid redacted)",
                                flow.as_deref().unwrap_or("none")
                            ),
                        ),
                    };
                    ProxyHopPreview {
                        server: h.server,
                        protocol,
                        detail,
                        tls: h.transport.tls,
                        ws: h.transport.ws,
                        reality: h.transport.reality_public_key.is_some(),
                        sni: h.transport.sni,
                    }
                })
                .collect(),
        })
        .collect();

    let zone_proxies = loader
        .get_zone_proxies()
        .into_iter()
        .map(|z| ZoneProxyPreview {
            target_zone: z.target_zone,
            profiles: z.profiles,
            parallel_conns_per_profile: z.parallel_conns_per_profile,
            max_active_profiles: z.max_active_profiles,
            probe_interval_secs: z.probe_interval_secs,
            probe_timeout_ms: z.probe_timeout_ms,
            probe_url: z.probe_url,
        })
        .collect();

    let discovery = loader.get_discovery().map(|d| DiscoveryPreview {
        enabled: !d.zones.is_empty(),
        zones: d.zones,
        pubkeys: d.pubkeys,
        key_file_exists: d.key_file.is_file(),
        key_file: d.key_file.display().to_string(),
        resolvers: d.resolvers,
        cache_file_exists: d.cache_file.is_file(),
        cache_file: d.cache_file.display().to_string(),
        min_seq: d.min_seq,
        poll_interval_secs: d.poll_interval_secs,
    });

    let f = loader.get_flags();
    let flags = SecurityFlagsPreview {
        disable_relay_data: f.disable_relay_data,
        private_mode: f.private_mode,
        enable_exit_node: f.enable_exit_node,
        multi_thread: f.multi_thread,
        enable_encryption: f.enable_encryption,
        latency_first: f.latency_first,
    };

    SecurityConfigPreview {
        config_path: path.display().to_string(),
        config_exists: true,
        parse_error: None,
        proxy_profiles,
        zone_proxies,
        discovery,
        flags,
        cat_proxy_config: loader.cat_proxy_config().map(|s| s.to_owned()),
    }
}

pub async fn trigger_reload(cfg: &WorkbenchConfig) -> ReloadResponse {
    let Some(cmd) = cfg
        .reload_cmd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ReloadResponse {
            ok: false,
            executed_cmd: None,
            stdout: String::new(),
            stderr: String::new(),
            message: "No --reload-cmd configured. Restart easytier-core manually or start easytier-web with --reload-cmd 'systemctl reload-or-restart easytier'.".to_owned(),
        };
    };

    match timeout(RELOAD_TIMEOUT, Command::new("sh").arg("-c").arg(cmd).output()).await {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            let ok = out.status.success();
            ReloadResponse {
                ok,
                executed_cmd: Some(cmd.to_owned()),
                stdout,
                stderr,
                message: if ok {
                    "Reload command succeeded.".to_owned()
                } else {
                    format!("Reload command exited with status {}.", out.status)
                },
            }
        }
        Ok(Err(e)) => ReloadResponse {
            ok: false,
            executed_cmd: Some(cmd.to_owned()),
            stdout: String::new(),
            stderr: String::new(),
            message: format!("Failed to execute reload command: {e}"),
        },
        Err(_) => ReloadResponse {
            ok: false,
            executed_cmd: Some(cmd.to_owned()),
            stdout: String::new(),
            stderr: String::new(),
            message: "Reload command timed out.".to_owned(),
        },
    }
}

pub async fn read_recent_logs(cfg: &WorkbenchConfig, max_lines: usize) -> LogsResponse {
    let limit = max_lines.clamp(10, 2000);

    // 1. Determine log directory from --log-dir or active TOML [file_logger].dir.
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    if let Some(dir) = &cfg.log_dir {
        candidate_dirs.push(dir.clone());
    }
    if let Ok((_, active_path)) = resolve_active_config_path(cfg, None) {
        if let Ok(raw) = std::fs::read_to_string(&active_path) {
            if let Ok(val) = toml::from_str::<toml::Value>(&raw) {
                if let Some(dir) = val
                    .get("file_logger")
                    .and_then(|fl| fl.get("dir"))
                    .and_then(|d| d.as_str())
                {
                    candidate_dirs.push(PathBuf::from(dir));
                }
            }
        }
    }

    for dir in candidate_dirs {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            let mut log_files: Vec<(std::time::SystemTime, PathBuf)> = entries
                .filter_map(|e| e.ok())
                .filter(|e| e.path().is_file())
                .filter_map(|e| {
                    let meta = e.metadata().ok()?;
                    let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                    Some((modified, e.path()))
                })
                .collect();
            log_files.sort_by(|a, b| b.0.cmp(&a.0));
            if let Some((_, latest)) = log_files.first() {
                if let Ok(content) = std::fs::read_to_string(latest) {
                    let all_lines: Vec<String> = content.lines().map(|l| l.to_owned()).collect();
                    let truncated = all_lines.len() > limit;
                    let start = all_lines.len().saturating_sub(limit);
                    return LogsResponse {
                        source: latest.display().to_string(),
                        lines: all_lines[start..].to_vec(),
                        truncated,
                    };
                }
            }
        }
    }

    // 2. Try journalctl on Linux if available.
    if let Ok(Ok(out)) = timeout(
        Duration::from_secs(2),
        Command::new("journalctl")
            .args(["-u", "easytier", "--no-pager", "-n", &limit.to_string()])
            .output(),
    )
    .await
    {
        if out.status.success() {
            let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|l| l.to_owned())
                .collect();
            return LogsResponse {
                source: "journalctl -u easytier".to_owned(),
                lines,
                truncated: false,
            };
        }
    }

    LogsResponse {
        source: "none (configure --log-dir or [file_logger].dir in TOML)".to_owned(),
        lines: Vec::new(),
        truncated: false,
    }
}
