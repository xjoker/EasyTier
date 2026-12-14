pub mod assets;
pub mod catproxy;
pub mod config_ops;
pub mod rpc;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Query, Request, State},
    http::{HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use easytier::common::constants::EASYTIER_VERSION;
use serde::{Deserialize, Serialize};
use tower_http::cors::{AllowOrigin, CorsLayer};

#[derive(Debug, Clone)]
pub struct WorkbenchConfig {
    pub bind_addr: SocketAddr,
    pub rpc_portal: String,
    pub config_dir: PathBuf,
    pub config_file: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub log_dir: Option<PathBuf>,
    pub easytier_core_bin: String,
    pub easytier_cli_bin: String,
    pub reload_cmd: Option<String>,
    pub static_dir: Option<PathBuf>,
}

/// Refuse non-loopback bind addresses unless `--allow-non-local` is explicitly passed.
pub fn validate_bind_addr(addr: IpAddr, allow_non_local: bool) -> Result<(), String> {
    if !addr.is_loopback() && !allow_non_local {
        return Err(format!(
            "Refusing to bind non-loopback address {addr}. easytier-web is a local-only workbench and binds to 127.0.0.1 by default. Pass --allow-non-local to override."
        ));
    }
    Ok(())
}

/// Allow CORS only for loopback origins (`http://127.0.0.1:*`, `http://localhost:*`, `http://[::1]:*`).
/// Never emits `Access-Control-Allow-Origin: *`.
fn is_allowed_localhost_origin(origin: &HeaderValue) -> bool {
    let Ok(raw) = origin.to_str() else {
        return false;
    };
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    match parsed.host_str() {
        Some("localhost") | Some("127.0.0.1") | Some("[::1]") | Some("::1") => true,
        _ => false,
    }
}

fn localhost_cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin, _| {
            is_allowed_localhost_origin(origin)
        }))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::ACCEPT])
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("same-origin"),
    );
    resp
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    ok: bool,
    mode: &'static str,
    version: &'static str,
    bind_addr: String,
    rpc_portal: String,
    config_dir: String,
    core_connected: bool,
    core_error: Option<String>,
    timestamp: u64,
}

async fn handle_health(State(cfg): State<Arc<WorkbenchConfig>>) -> Json<HealthResponse> {
    let snap = rpc::query_local_core(&cfg).await;
    Json(HealthResponse {
        ok: true,
        mode: "local-workbench",
        version: EASYTIER_VERSION,
        bind_addr: cfg.bind_addr.to_string(),
        rpc_portal: cfg.rpc_portal.clone(),
        config_dir: cfg.config_dir.display().to_string(),
        core_connected: snap.core_connected,
        core_error: snap.core_error,
        timestamp: rpc::unix_now(),
    })
}

async fn handle_overview(State(cfg): State<Arc<WorkbenchConfig>>) -> Json<rpc::CoreSnapshot> {
    Json(rpc::query_local_core(&cfg).await)
}

#[derive(Debug, Serialize)]
struct SecurityResponse {
    config: config_ops::SecurityConfigPreview,
    core_connected: bool,
    core_error: Option<String>,
    node_info: Option<serde_json::Value>,
    credentials: Vec<serde_json::Value>,
    timestamp: u64,
}

async fn handle_security(State(cfg): State<Arc<WorkbenchConfig>>) -> Json<SecurityResponse> {
    let config = config_ops::inspect_security_config(&cfg);
    let snap = rpc::query_local_core(&cfg).await;
    Json(SecurityResponse {
        config,
        core_connected: snap.core_connected,
        core_error: snap.core_error,
        node_info: snap.node_info,
        credentials: snap.credentials,
        timestamp: rpc::unix_now(),
    })
}

async fn handle_get_catproxy(
    State(cfg): State<Arc<WorkbenchConfig>>,
) -> Json<catproxy::CatProxyStateResponse> {
    Json(catproxy::read_catproxy_state(&cfg))
}

async fn handle_put_catproxy(
    State(cfg): State<Arc<WorkbenchConfig>>,
    Json(payload): Json<catproxy::CatProxyStore>,
) -> Json<serde_json::Value> {
    match catproxy::save_catproxy_store(&cfg, &payload) {
        Ok(path) => Json(serde_json::json!({ "ok": true, "path": path })),
        Err(err) => Json(serde_json::json!({ "ok": false, "error": err })),
    }
}

async fn handle_explain_catproxy(
    State(cfg): State<Arc<WorkbenchConfig>>,
    Json(req): Json<catproxy::ExplainRequest>,
) -> Json<catproxy::ExplainResponse> {
    Json(catproxy::explain_catproxy(&cfg, req))
}

#[derive(Debug, Deserialize)]
struct ConfigQuery {
    file: Option<String>,
}

async fn handle_get_config(
    State(cfg): State<Arc<WorkbenchConfig>>,
    Query(q): Query<ConfigQuery>,
) -> Result<Json<config_ops::ConfigFileResponse>, (StatusCode, Json<serde_json::Value>)> {
    config_ops::read_config_file(&cfg, q.file.as_deref())
        .map(Json)
        .map_err(|err| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": err })),
            )
        })
}

async fn handle_validate_config(
    State(cfg): State<Arc<WorkbenchConfig>>,
    Json(req): Json<config_ops::ValidateConfigRequest>,
) -> Json<config_ops::ValidateConfigResponse> {
    Json(config_ops::validate_config(&cfg, &req.content).await)
}

async fn handle_save_config(
    State(cfg): State<Arc<WorkbenchConfig>>,
    Json(req): Json<config_ops::SaveConfigRequest>,
) -> Json<config_ops::SaveConfigResponse> {
    Json(config_ops::save_config_file(&cfg, &req))
}

async fn handle_reload_config(
    State(cfg): State<Arc<WorkbenchConfig>>,
) -> Json<config_ops::ReloadResponse> {
    Json(config_ops::trigger_reload(&cfg).await)
}

#[derive(Debug, Deserialize)]
struct LogsQuery {
    lines: Option<usize>,
}

async fn handle_logs(
    State(cfg): State<Arc<WorkbenchConfig>>,
    Query(q): Query<LogsQuery>,
) -> Json<config_ops::LogsResponse> {
    Json(config_ops::read_recent_logs(&cfg, q.lines.unwrap_or(200)).await)
}

pub fn build_router(config: Arc<WorkbenchConfig>) -> Router {
    let compression_layer = tower_http::compression::CompressionLayer::new()
        .br(true)
        .deflate(true)
        .gzip(true)
        .zstd(true)
        .quality(tower_http::compression::CompressionLevel::Default);

    Router::new()
        .route("/api/local/health", get(handle_health))
        .route("/api/local/overview", get(handle_overview))
        .route("/api/local/security", get(handle_security))
        .route(
            "/api/local/catproxy",
            get(handle_get_catproxy).put(handle_put_catproxy),
        )
        .route("/api/local/catproxy/explain", post(handle_explain_catproxy))
        .route(
            "/api/local/config",
            get(handle_get_config).put(handle_save_config),
        )
        .route("/api/local/config/validate", post(handle_validate_config))
        .route("/api/local/config/reload", post(handle_reload_config))
        .route("/api/local/logs", get(handle_logs))
        .fallback(get(assets::serve_static))
        .with_state(config)
        .layer(middleware::from_fn(security_headers))
        .layer(localhost_cors_layer())
        .layer(compression_layer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tower::ServiceExt;

    fn test_config(dir: &std::path::Path) -> Arc<WorkbenchConfig> {
        Arc::new(WorkbenchConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 11211)),
            rpc_portal: "127.0.0.1:1".to_owned(), // unreachable port to test graceful degradation
            config_dir: dir.to_path_buf(),
            config_file: None,
            state_dir: dir.to_path_buf(),
            log_dir: Some(dir.to_path_buf()),
            easytier_core_bin: "nonexistent-easytier-core-bin".to_owned(),
            easytier_cli_bin: "nonexistent-easytier-cli-bin".to_owned(),
            reload_cmd: None,
            static_dir: None,
        })
    }

    #[test]
    fn bind_addr_refuses_non_loopback_by_default() {
        assert!(validate_bind_addr(IpAddr::V4(Ipv4Addr::LOCALHOST), false).is_ok());
        assert!(validate_bind_addr(IpAddr::V6(Ipv6Addr::LOCALHOST), false).is_ok());
        assert!(validate_bind_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED), false).is_err());
        assert!(validate_bind_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), false).is_err());
        assert!(validate_bind_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED), true).is_ok());
    }

    #[test]
    fn cors_allows_only_localhost_never_wildcard() {
        assert!(is_allowed_localhost_origin(&HeaderValue::from_static(
            "http://127.0.0.1:11211"
        )));
        assert!(is_allowed_localhost_origin(&HeaderValue::from_static(
            "http://localhost:5173"
        )));
        assert!(is_allowed_localhost_origin(&HeaderValue::from_static(
            "http://[::1]:11211"
        )));
        assert!(!is_allowed_localhost_origin(&HeaderValue::from_static(
            "https://evil.example"
        )));
        assert!(!is_allowed_localhost_origin(&HeaderValue::from_static("*")));
    }

    #[test]
    fn catproxy_default_compiles_and_explains() {
        let store = catproxy::CatProxyStore::default();
        let (cfg, eng) =
            catproxy::compile_catproxy_store(&store).expect("default catproxy must compile");
        let res = easytier_core::cat_proxy::explain_target(&cfg, &eng, "example.com");
        assert_eq!(res.target, "us-exit");
    }

    #[test]
    fn filename_validators_block_traversal() {
        assert!(config_ops::valid_toml_filename("config.toml"));
        assert!(!config_ops::valid_toml_filename("../secret.toml"));
        assert!(!config_ops::valid_toml_filename("sub/config.toml"));
        assert!(catproxy::valid_rule_filename("10-custom.list"));
        assert!(!catproxy::valid_rule_filename("../evil.list"));
        assert!(!catproxy::valid_rule_filename("run.sh"));
    }

    #[tokio::test]
    async fn health_handles_missing_core_and_blocks_cross_origin() {
        let tmp = std::env::temp_dir().join(format!("et-wb-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let app = build_router(test_config(&tmp));

        let resp = app
            .oneshot(
                Request::get("/api/local/health")
                    .header("origin", "https://evil.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none(),
            "remote origin must not receive ACAO header"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["mode"], "local-workbench");
        assert_eq!(parsed["core_connected"], false);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn config_atomic_save_and_backup_works() {
        let tmp = std::env::temp_dir().join(format!("et-wb-cfg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg = test_config(&tmp);

        let initial = config_ops::starter_toml_template();
        let r1 = config_ops::save_config_file(
            &cfg,
            &config_ops::SaveConfigRequest {
                file: Some("config.toml".to_owned()),
                content: initial.clone(),
            },
        );
        assert!(r1.ok, "first save failed: {:?}", r1.error);
        assert!(r1.backup_path.is_none());

        let updated = initial.replace("local-node", "updated-node");
        let r2 = config_ops::save_config_file(
            &cfg,
            &config_ops::SaveConfigRequest {
                file: Some("config.toml".to_owned()),
                content: updated,
            },
        );
        assert!(r2.ok, "second save failed: {:?}", r2.error);
        assert!(r2.backup_path.is_some());

        let read_back = config_ops::read_config_file(&cfg, Some("config.toml")).unwrap();
        assert_eq!(read_back.summary.unwrap().hostname, "updated-node");
        assert_eq!(read_back.backups.len(), 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn udp_qos_cooldowns_read_from_state_dir() {
        let tmp = std::env::temp_dir().join(format!("et-wb-qos-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let future = rpc::unix_now() + 600;
        let payload = serde_json::json!([{
            "src": 100,
            "dst": 200,
            "remote_ip": "198.51.100.10",
            "strikes": 2,
            "expires_unix_secs": future
        }]);
        std::fs::write(tmp.join("udp_qos_cooldowns.json"), payload.to_string()).unwrap();

        let entries = rpc::read_udp_qos_cooldowns(&tmp);
        assert_eq!(entries.len(), 1);
        assert!(entries[0].active);
        assert_eq!(entries[0].strikes, 2);
        assert!(entries[0].remaining_secs > 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
