use std::path::PathBuf;

use anyhow::anyhow;
use clap::Subcommand;
use easytier_core::cat_proxy::{
    config::{CatProxyConfig, FailAction},
    explain_target,
    rules::CompiledRuleEngine,
};

#[derive(Debug, Subcommand)]
pub(crate) enum CatProxyCommand {
    /// Explain how a domain or IP address is routed by a cat-proxy YAML configuration.
    Explain {
        /// Path to the cat-proxy YAML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Domain name or IPv4/IPv6 address to explain.
        target: String,
    },
    /// Validate an optional cat-proxy YAML config and send SIGHUP to running easytier-core process(es)
    /// for zero-downtime hot reload.
    Reload {
        /// Optional path to the cat-proxy YAML configuration file to validate before sending SIGHUP.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Target easytier-core PID to signal with SIGHUP (auto-discovered via pgrep if omitted).
        #[arg(long)]
        pid: Option<u32>,
    },
}

impl CatProxyCommand {
    pub(crate) fn run(self) -> anyhow::Result<()> {
        match self {
            Self::Explain { config, target } => {
                let cfg = CatProxyConfig::load_from_file(&config)
                    .map_err(|e| anyhow!("failed to parse cat-proxy config: {e}"))?;
                let engine = CompiledRuleEngine::compile(&cfg)
                    .map_err(|e| anyhow!("failed to compile cat-proxy rules: {e}"))?;
                let result = explain_target(&cfg, &engine, &target);

                println!("Input:         {} ({})", result.input, result.input_kind);
                match (&result.matched_rule, result.matched_rule_type) {
                    (Some(raw), Some(kind)) => println!("Matched Rule:  {raw} [{kind}]"),
                    _ => println!("Matched Rule:  <none>"),
                }
                match (&result.source_file, result.source_line) {
                    (Some(file), Some(line)) => println!("Rule Location: {file}:{line}"),
                    _ => println!("Rule Location: <none>"),
                }
                println!("Target Group:  {}", result.target);
                if !result.exit_nodes.is_empty() {
                    let nodes: Vec<String> =
                        result.exit_nodes.iter().map(ToString::to_string).collect();
                    println!("Exit Nodes:    {}", nodes.join(", "));
                }
                if let Some(exit_mode) = result.exit_mode {
                    println!("Exit Mode:     {}", exit_mode.as_str());
                }
                if let Some(fail_action) = result.fail_action {
                    let fa = match fail_action {
                        FailAction::Reject => "reject",
                        FailAction::Default => "default",
                    };
                    println!("Fail Action:   {fa}");
                }
                if result.dns_servers.is_empty() {
                    println!("DNS Upstream:  {}", result.dns_upstream);
                } else {
                    let servers: Vec<String> =
                        result.dns_servers.iter().map(ToString::to_string).collect();
                    println!(
                        "DNS Upstream:  {} [{}]",
                        result.dns_upstream,
                        servers.join(", ")
                    );
                }
                println!("No-Resolve:    {}", result.no_resolve_status);
                if !result.skipped_no_resolve.is_empty() {
                    for skipped in &result.skipped_no_resolve {
                        println!(
                            "  skipped:     {}:{} ({})",
                            skipped.file, skipped.line, skipped.raw
                        );
                    }
                }
                Ok(())
            }
            Self::Reload { config, pid } => {
                if let Some(path) = config {
                    let cfg = CatProxyConfig::load_from_file(&path)
                        .map_err(|e| anyhow!("cat-proxy config validation failed: {e}"))?;
                    let engine = CompiledRuleEngine::compile(&cfg)
                        .map_err(|e| anyhow!("cat-proxy rules compilation failed: {e}"))?;
                    println!(
                        "Validated {} ({} rules, {} exit groups)",
                        path.display(),
                        engine.rules().len(),
                        cfg.exits.len()
                    );
                }
                send_sighup_reload(pid)
            }
        }
    }
}

#[cfg(unix)]
fn send_sighup_reload(pid: Option<u32>) -> anyhow::Result<()> {
    let pids = match pid {
        Some(0) => return Err(anyhow!("--pid must be a positive process ID (>= 1)")),
        Some(p) => vec![p],
        None => {
            let output = std::process::Command::new("pgrep")
                .args(["-x", "easytier-core"])
                .output()
                .map_err(|e| {
                    anyhow!(
                        "failed to run `pgrep -x easytier-core` ({e}); pass `--pid <pid>` or run `kill -HUP <pid>` directly"
                    )
                })?;
            if !output.status.success() {
                return Err(anyhow!(
                    "no running `easytier-core` process found; pass `--pid <pid>` or run `kill -HUP <pid>`"
                ));
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let parsed: Vec<u32> = stdout
                .lines()
                .filter_map(|line| line.trim().parse::<u32>().ok())
                .filter(|&p| p > 0)
                .collect();
            if parsed.is_empty() {
                return Err(anyhow!(
                    "no running `easytier-core` PIDs parsed; pass `--pid <pid>` or run `kill -HUP <pid>`"
                ));
            }
            parsed
        }
    };

    for target_pid in pids {
        let status = std::process::Command::new("kill")
            .args(["-HUP", &target_pid.to_string()])
            .status()
            .map_err(|e| anyhow!("failed to execute `kill -HUP {target_pid}`: {e}"))?;
        if !status.success() {
            return Err(anyhow!(
                "`kill -HUP {target_pid}` failed with exit status {status}"
            ));
        }
        println!(
            "Sent SIGHUP to easytier-core (pid={target_pid}); check easytier-core logs for hot-reload summary."
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn send_sighup_reload(pid: Option<u32>) -> anyhow::Result<()> {
    if pid == Some(0) {
        return Err(anyhow!("--pid must be a positive process ID (>= 1)"));
    }
    Err(anyhow!(
        "SIGHUP hot reload is only supported on Unix systems"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reload_rejects_pid_zero() {
        let err = CatProxyCommand::Reload {
            config: None,
            pid: Some(0),
        }
        .run()
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("--pid must be a positive process ID (>= 1)"),
            "unexpected error: {err}"
        );
    }
}
