use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use easytier::proto::{
    api::instance::{
        CredentialManageRpc, CredentialManageRpcClientFactory, InstanceIdentifier,
        LinkMonitorRequest, LinkMonitorRpc, LinkMonitorRpcClientFactory, ListCredentialsRequest,
        ListPeerRequest, ListRouteRequest, PeerManageRpc, PeerManageRpcClientFactory,
        ShowNodeInfoRequest,
    },
    rpc::standalone::runtime_rpc_client,
    rpc_types::controller::BaseController,
};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::time::timeout;

use super::WorkbenchConfig;

const RPC_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdpQosCooldownEntry {
    pub src: u32,
    pub dst: u32,
    pub remote_ip: Option<String>,
    pub strikes: u32,
    pub expires_unix_secs: u64,
    #[serde(default)]
    pub remaining_secs: u64,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MultipathStatus {
    pub et_tcp_conns_env: Option<String>,
    pub effective_tcp_conns: u8,
    pub active_tcp_conns_total: usize,
    pub peers_with_multipath: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreSnapshot {
    pub core_connected: bool,
    pub core_error: Option<String>,
    pub rpc_portal: String,
    pub node_info: Option<serde_json::Value>,
    pub peers: Vec<serde_json::Value>,
    pub routes: Vec<serde_json::Value>,
    pub link_stats: Vec<serde_json::Value>,
    pub link_events: Vec<serde_json::Value>,
    pub credentials: Vec<serde_json::Value>,
    pub udp_qos_cooldowns: Vec<UdpQosCooldownEntry>,
    pub multipath: MultipathStatus,
    pub timestamp: u64,
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn normalize_rpc_url(raw: &str) -> Result<url::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty rpc_portal".to_owned());
    }
    if trimmed.starts_with("tcp://") || trimmed.starts_with("unix://") {
        return url::Url::parse(trimmed).map_err(|e| format!("invalid rpc_portal URL: {e}"));
    }
    if trimmed.starts_with('/') {
        return url::Url::parse(&format!("unix://{trimmed}"))
            .map_err(|e| format!("invalid unix socket path: {e}"));
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return url::Url::parse(&format!("tcp://{addr}"))
            .map_err(|e| format!("invalid socket addr: {e}"));
    }
    url::Url::parse(&format!("tcp://{trimmed}"))
        .map_err(|e| format!("invalid rpc_portal '{trimmed}': {e}"))
}

pub fn read_udp_qos_cooldowns(state_dir: &PathBuf) -> Vec<UdpQosCooldownEntry> {
    let path = std::env::var("ET_UDP_QOS_STATE_FILE")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("udp_qos_cooldowns.json"));

    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(mut entries) = serde_json::from_str::<Vec<UdpQosCooldownEntry>>(&raw) else {
        return Vec::new();
    };
    let now = unix_now();
    for entry in &mut entries {
        entry.remaining_secs = entry.expires_unix_secs.saturating_sub(now);
        entry.active = entry.expires_unix_secs > now;
    }
    entries.sort_by(|a, b| b.remaining_secs.cmp(&a.remaining_secs));
    entries
}

pub fn compute_multipath_status(peers: &[serde_json::Value]) -> MultipathStatus {
    let et_tcp_conns_env = std::env::var("ET_TCP_CONNS").ok();
    let effective_tcp_conns = et_tcp_conns_env
        .as_deref()
        .and_then(|s| s.trim().parse::<u8>().ok())
        .map(|v| v.clamp(1, 4))
        .unwrap_or(1);

    let mut active_tcp_conns_total = 0usize;
    let mut peers_with_multipath = 0usize;

    for peer in peers {
        if let Some(conns) = peer.get("conns").and_then(|v| v.as_array()) {
            let mut tcp_count = 0usize;
            for conn in conns {
                let is_tcp = conn
                    .get("tunnel")
                    .and_then(|t| t.get("tunnel_type"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.eq_ignore_ascii_case("tcp"))
                    .unwrap_or(false);
                if is_tcp {
                    tcp_count += 1;
                }
            }
            active_tcp_conns_total += tcp_count;
            if tcp_count > 1 || conns.len() > 1 {
                peers_with_multipath += 1;
            }
        }
    }

    MultipathStatus {
        et_tcp_conns_env,
        effective_tcp_conns,
        active_tcp_conns_total,
        peers_with_multipath,
    }
}

async fn run_cli_json(cli_bin: &str, rpc_portal: &str, args: &[&str]) -> Option<serde_json::Value> {
    let mut cmd = Command::new(cli_bin);
    if !rpc_portal.starts_with("unix://") && !rpc_portal.starts_with('/') {
        let stripped = rpc_portal.strip_prefix("tcp://").unwrap_or(rpc_portal);
        cmd.arg("-p").arg(stripped);
    }
    cmd.arg("-o").arg("json").args(args);
    let out = timeout(RPC_TIMEOUT, cmd.output()).await.ok()?.ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

pub async fn query_local_core(cfg: &WorkbenchConfig) -> CoreSnapshot {
    let now = unix_now();
    let udp_qos_cooldowns = read_udp_qos_cooldowns(&cfg.state_dir);

    let mut snap = CoreSnapshot {
        core_connected: false,
        core_error: None,
        rpc_portal: cfg.rpc_portal.clone(),
        node_info: None,
        peers: Vec::new(),
        routes: Vec::new(),
        link_stats: Vec::new(),
        link_events: Vec::new(),
        credentials: Vec::new(),
        udp_qos_cooldowns,
        multipath: compute_multipath_status(&[]),
        timestamp: now,
    };

    let url = match normalize_rpc_url(&cfg.rpc_portal) {
        Ok(u) => u,
        Err(e) => {
            snap.core_error = Some(e);
            return snap;
        }
    };

    // Direct native TCP RPC when using tcp:// (e.g. 127.0.0.1:15888).
    if url.scheme() == "tcp" {
        let mut rpc_client = runtime_rpc_client(url.clone());
        match timeout(
            RPC_TIMEOUT,
            rpc_client.scoped_client::<PeerManageRpcClientFactory<BaseController>>("".to_owned()),
        )
        .await
        {
            Ok(Ok(peer_cli)) => {
                let mut any_ok = false;
                let mut last_err = None;

                match timeout(
                    RPC_TIMEOUT,
                    peer_cli.show_node_info(
                        BaseController::default(),
                        ShowNodeInfoRequest {
                            instance: Some(InstanceIdentifier::default()),
                        },
                    ),
                )
                .await
                {
                    Ok(Ok(resp)) => {
                        any_ok = true;
                        if let Some(info) = resp.node_info {
                            snap.node_info = serde_json::to_value(info).ok();
                        }
                    }
                    Ok(Err(e)) => last_err = Some(format!("show_node_info RPC error: {e}")),
                    Err(_) => last_err = Some("show_node_info RPC timed out".to_owned()),
                }

                if let Ok(Ok(resp)) = timeout(
                    RPC_TIMEOUT,
                    peer_cli.list_peer(
                        BaseController::default(),
                        ListPeerRequest {
                            instance: Some(InstanceIdentifier::default()),
                        },
                    ),
                )
                .await
                {
                    any_ok = true;
                    if let Ok(serde_json::Value::Array(arr)) = serde_json::to_value(&resp.peer_infos)
                    {
                        snap.peers = arr;
                    }
                }

                if let Ok(Ok(resp)) = timeout(
                    RPC_TIMEOUT,
                    peer_cli.list_route(
                        BaseController::default(),
                        ListRouteRequest {
                            instance: Some(InstanceIdentifier::default()),
                        },
                    ),
                )
                .await
                {
                    any_ok = true;
                    if let Ok(serde_json::Value::Array(arr)) = serde_json::to_value(&resp.routes) {
                        snap.routes = arr;
                    }
                }

                if let Ok(Ok(lm_cli)) = timeout(
                    RPC_TIMEOUT,
                    rpc_client
                        .scoped_client::<LinkMonitorRpcClientFactory<BaseController>>("".to_owned()),
                )
                .await
                {
                    if let Ok(Ok(resp)) = timeout(
                        RPC_TIMEOUT,
                        lm_cli.link_stats(
                            BaseController::default(),
                            LinkMonitorRequest {
                                instance: Some(InstanceIdentifier::default()),
                                ..Default::default()
                            },
                        ),
                    )
                    .await
                    {
                        if let Ok(serde_json::Value::Array(arr)) =
                            serde_json::to_value(&resp.neighbors)
                        {
                            snap.link_stats = arr;
                        }
                    }

                    if let Ok(Ok(resp)) = timeout(
                        RPC_TIMEOUT,
                        lm_cli.link_events(
                            BaseController::default(),
                            LinkMonitorRequest {
                                instance: Some(InstanceIdentifier::default()),
                                ..Default::default()
                            },
                        ),
                    )
                    .await
                    {
                        if let Ok(serde_json::Value::Array(arr)) =
                            serde_json::to_value(&resp.events)
                        {
                            snap.link_events = arr;
                        }
                    }
                }

                if let Ok(Ok(cred_cli)) = timeout(
                    RPC_TIMEOUT,
                    rpc_client.scoped_client::<CredentialManageRpcClientFactory<BaseController>>(
                        "".to_owned(),
                    ),
                )
                .await
                {
                    if let Ok(Ok(resp)) = timeout(
                        RPC_TIMEOUT,
                        cred_cli.list_credentials(
                            BaseController::default(),
                            ListCredentialsRequest {
                                instance: Some(InstanceIdentifier::default()),
                            },
                        ),
                    )
                    .await
                    {
                        if let Ok(serde_json::Value::Array(arr)) =
                            serde_json::to_value(&resp.credentials)
                        {
                            snap.credentials = arr;
                        }
                    }
                }

                snap.core_connected = any_ok;
                if !any_ok {
                    snap.core_error = last_err
                        .or_else(|| Some(format!("Unable to reach easytier-core at {url}")));
                }
                snap.multipath = compute_multipath_status(&snap.peers);
                return snap;
            }
            Ok(Err(e)) => {
                snap.core_error = Some(format!("Cannot connect to easytier-core ({url}): {e}"));
            }
            Err(_) => {
                snap.core_error = Some(format!("Timed out connecting to easytier-core ({url})"));
            }
        }
    } else {
        // Unix socket or custom portal: try easytier-cli -o json fallback cleanly.
        if let Some(node) = run_cli_json(&cfg.easytier_cli_bin, &cfg.rpc_portal, &["node"]).await {
            snap.core_connected = true;
            snap.node_info = Some(node);
            if let Some(serde_json::Value::Array(peers)) =
                run_cli_json(&cfg.easytier_cli_bin, &cfg.rpc_portal, &["peer"]).await
            {
                snap.peers = peers;
            }
            if let Some(serde_json::Value::Array(routes)) =
                run_cli_json(&cfg.easytier_cli_bin, &cfg.rpc_portal, &["route"]).await
            {
                snap.routes = routes;
            }
            if let Some(serde_json::Value::Array(stats)) = run_cli_json(
                &cfg.easytier_cli_bin,
                &cfg.rpc_portal,
                &["link-stats", "--json"],
            )
            .await
            {
                snap.link_stats = stats;
            }
            if let Some(serde_json::Value::Array(events)) = run_cli_json(
                &cfg.easytier_cli_bin,
                &cfg.rpc_portal,
                &["link-events", "--json"],
            )
            .await
            {
                snap.link_events = events;
            }
            snap.multipath = compute_multipath_status(&snap.peers);
            return snap;
        }
        snap.core_error = Some(format!(
            "easytier-core not reachable via {} (unix/cli fallback unavailable)",
            cfg.rpc_portal
        ));
    }

    snap
}
