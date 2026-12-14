use std::path::Path;
use std::sync::Arc;

use axum::{
    body::Body,
    extract::State,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use rust_embed::RustEmbed;

use super::WorkbenchConfig;

#[derive(RustEmbed)]
#[folder = "workbench-ui/dist/"]
struct EmbeddedAssets;

fn mime_for_path(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn build_asset_response(path: &str, bytes: Vec<u8>, is_index: bool) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime_for_path(path));
    if is_index {
        builder = builder
            .header(header::CACHE_CONTROL, "no-cache, no-store, must-revalidate")
            .header(header::PRAGMA, "no-cache")
            .header(header::EXPIRES, "0");
    } else if path.starts_with("assets/") {
        builder = builder.header(header::CACHE_CONTROL, "public, max-age=31536000, immutable");
    }
    builder.body(Body::from(bytes)).unwrap()
}

pub async fn serve_static(State(cfg): State<Arc<WorkbenchConfig>>, uri: Uri) -> impl IntoResponse {
    let raw_path = uri.path().trim_start_matches('/');
    if raw_path.starts_with("api/") {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Reject path traversal attempts.
    if raw_path.contains("..") || raw_path.contains('\\') {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let req_path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    // Optional disk override via --static-dir.
    if let Some(static_dir) = &cfg.static_dir {
        let candidate = static_dir.join(req_path);
        if candidate.is_file() {
            if let Ok(bytes) = tokio::fs::read(&candidate).await {
                return build_asset_response(req_path, bytes, req_path == "index.html");
            }
        }
        let index = static_dir.join("index.html");
        if index.is_file() {
            if let Ok(bytes) = tokio::fs::read(&index).await {
                return build_asset_response("index.html", bytes, true);
            }
        }
    }

    if let Some(asset) = EmbeddedAssets::get(req_path) {
        return build_asset_response(req_path, asset.data.into_owned(), req_path == "index.html");
    }

    // SPA fallback to index.html for client-side routes.
    if let Some(index) = EmbeddedAssets::get("index.html") {
        return build_asset_response("index.html", index.data.into_owned(), true);
    }

    (
        StatusCode::SERVICE_UNAVAILABLE,
        "Workbench UI assets not built. Run `npm ci && npm run build` inside easytier-web/workbench-ui/.",
    )
        .into_response()
}
