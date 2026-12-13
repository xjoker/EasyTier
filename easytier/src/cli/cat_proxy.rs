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
        }
    }
}
