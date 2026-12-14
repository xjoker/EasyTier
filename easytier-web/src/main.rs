use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use easytier::{
    common::{
        config::{ConsoleLoggerConfig, FileLoggerConfig, LoggingConfigLoader},
        constants::EASYTIER_VERSION,
        log,
    },
    utils::panic::setup_panic_handler,
};
use mimalloc::MiMalloc;

mod local_workbench;

#[global_allocator]
static GLOBAL_MIMALLOC: MiMalloc = MiMalloc;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "easytier-web",
    author,
    version = EASYTIER_VERSION,
    about = "100% local-only management workbench for EasyTier (binds strictly to 127.0.0.1 by default)"
)]
struct Cli {
    /// Local address to bind the workbench HTTP server to.
    /// Defaults to 127.0.0.1; non-loopback addresses are refused unless --allow-non-local is passed.
    #[arg(
        short = 'b',
        long,
        env = "ET_WEB_BIND_ADDR",
        default_value = "127.0.0.1"
    )]
    bind_addr: IpAddr,

    /// Port for the local workbench HTTP server.
    #[arg(short = 'p', long, env = "ET_WEB_PORT", default_value = "11211")]
    port: u16,

    /// Explicitly permit binding to a non-loopback address (e.g. 0.0.0.0 or LAN IP).
    /// Disabled by default for local-only security.
    #[arg(long, env = "ET_WEB_ALLOW_NON_LOCAL", default_value = "false")]
    allow_non_local: bool,

    /// Local easytier-core RPC portal address (e.g. 127.0.0.1:15888, tcp://127.0.0.1:15888, or unix:///run/easytier/rpc.sock).
    #[arg(long, env = "ET_RPC_PORTAL", default_value = "127.0.0.1:15888")]
    rpc_portal: String,

    /// Directory containing local EasyTier TOML configs and cat-proxy rules.
    #[arg(long, env = "ET_CONFIG_DIR", default_value = "/etc/easytier")]
    config_dir: PathBuf,

    /// Explicit active TOML config file path (defaults to <config-dir>/config.toml or first .toml file).
    #[arg(long, env = "ET_CONFIG_FILE")]
    config_file: Option<PathBuf>,

    /// State directory holding runtime state such as udp_qos_cooldowns.json.
    #[arg(long, env = "ET_STATE_DIR", default_value = "/var/lib/easytier")]
    state_dir: PathBuf,

    /// Optional directory containing EasyTier log files.
    #[arg(long, env = "ET_LOG_DIR")]
    log_dir: Option<PathBuf>,

    /// Path to easytier-core binary used for --check-config validation.
    #[arg(long, env = "ET_CORE_BIN", default_value = "easytier-core")]
    easytier_core_bin: String,

    /// Path to easytier-cli binary used as optional JSON fallback.
    #[arg(long, env = "ET_CLI_BIN", default_value = "easytier-cli")]
    easytier_cli_bin: String,

    /// Optional shell command executed when the operator triggers a local config reload.
    #[arg(long, env = "ET_RELOAD_CMD")]
    reload_cmd: Option<String>,

    /// Optional directory to serve frontend static assets from disk instead of embedded bundle.
    #[arg(long, env = "ET_STATIC_DIR")]
    static_dir: Option<PathBuf>,

    /// Console log level (trace, debug, info, warn, error).
    #[arg(long, env = "ET_WEB_CONSOLE_LOG_LEVEL")]
    console_log_level: Option<String>,

    /// File log level.
    #[arg(long, env = "ET_WEB_FILE_LOG_LEVEL")]
    file_log_level: Option<String>,

    /// File log directory.
    #[arg(long, env = "ET_WEB_FILE_LOG_DIR")]
    file_log_dir: Option<String>,
}

impl LoggingConfigLoader for &Cli {
    fn get_console_logger_config(&self) -> ConsoleLoggerConfig {
        ConsoleLoggerConfig {
            level: self.console_log_level.clone(),
        }
    }

    fn get_file_logger_config(&self) -> FileLoggerConfig {
        FileLoggerConfig {
            dir: self.file_log_dir.clone(),
            level: self.file_log_level.clone(),
            file: None,
            size_mb: None,
            count: None,
        }
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    setup_panic_handler();
    easytier::utils::init_crypto_provider();

    let cli = Cli::parse();

    if let Err(err) = local_workbench::validate_bind_addr(cli.bind_addr, cli.allow_non_local) {
        eprintln!("Error: {err}");
        std::process::exit(2);
    }

    log::init_with_default_console_targets(&cli, false, &["CORE", "easytier_web"]).unwrap();

    let bind_addr = SocketAddr::new(cli.bind_addr, cli.port);
    let config = Arc::new(local_workbench::WorkbenchConfig {
        bind_addr,
        rpc_portal: cli.rpc_portal,
        config_dir: cli.config_dir,
        config_file: cli.config_file,
        state_dir: cli.state_dir,
        log_dir: cli.log_dir,
        easytier_core_bin: cli.easytier_core_bin,
        easytier_cli_bin: cli.easytier_cli_bin,
        reload_cmd: cli.reload_cmd,
        static_dir: cli.static_dir,
    });

    tracing::info!(
        version = EASYTIER_VERSION,
        bind_addr = %config.bind_addr,
        rpc_portal = %config.rpc_portal,
        config_dir = %config.config_dir.display(),
        "easytier-web local workbench starting (remote config-server disabled)"
    );

    let listener = match tokio::net::TcpListener::bind(config.bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("Failed to bind {}: {err}", config.bind_addr);
            std::process::exit(1);
        }
    };

    let app = local_workbench::build_router(config);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .unwrap();
}
