use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use easytier_ca::{SignedPolicyBundle, SignedRevocationTombstone};
use thiserror::Error;
use url::Url;

use crate::security::trust_manager::{TrustError, TrustManager, current_unix_secs};

/// Strict maximum size of a pulled [`SignedPolicyBundle`] response body (1 MiB).
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;

/// Outcome of applying a verified [`SignedPolicyBundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleApplyOutcome {
    pub bundle_seq: u64,
    pub min_epoch: u64,
    pub newly_revoked_serials: Vec<u64>,
}

/// Errors returned by pull-only policy bundle fetching, parsing, or verification.
#[derive(Debug, Error)]
pub enum BundlePullError {
    #[error("policy bundle URL must use https scheme: {0}")]
    InsecureScheme(String),

    #[error("invalid policy bundle URL: {0}")]
    InvalidUrl(String),

    #[error("policy bundle exceeds maximum allowed size of {max} bytes (got {size})")]
    BodyTooLarge { size: usize, max: usize },

    #[error("HTTP fetch failed: {0}")]
    FetchFailed(String),

    #[error("failed to parse JSON payload: {0}")]
    InvalidJson(#[from] serde_json::Error),

    #[error("trust verification failed: {0}")]
    Trust(#[from] TrustError),
}

/// Enforces the 1 MiB size cap, parses a [`SignedPolicyBundle`] JSON payload,
/// and applies it atomically via [`TrustManager::apply_bundle`].
pub fn parse_and_apply_bundle_bytes(
    trust_manager: &TrustManager,
    bytes: &[u8],
    now_unix: u64,
) -> Result<BundleApplyOutcome, BundlePullError> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(BundlePullError::BodyTooLarge {
            size: bytes.len(),
            max: MAX_BUNDLE_BYTES,
        });
    }
    let signed: SignedPolicyBundle = serde_json::from_slice(bytes)?;
    let bundle_seq = signed.bundle.seq;
    let newly_revoked_serials = trust_manager.apply_bundle(signed, now_unix)?;
    let min_epoch = trust_manager.min_epoch();
    Ok(BundleApplyOutcome {
        bundle_seq,
        min_epoch,
        newly_revoked_serials,
    })
}

/// Local CLI/RPC injection hook for a JSON-encoded [`SignedRevocationTombstone`].
///
/// Returns `Ok(Some(tombstone))` if the tombstone was newly accepted (caller
/// should flood gossip and evict matching peers), or `Ok(None)` if duplicate.
pub fn inject_tombstone_json(
    trust_manager: &TrustManager,
    json_bytes: &[u8],
) -> Result<Option<SignedRevocationTombstone>, BundlePullError> {
    if json_bytes.len() > MAX_BUNDLE_BYTES {
        return Err(BundlePullError::BodyTooLarge {
            size: json_bytes.len(),
            max: MAX_BUNDLE_BYTES,
        });
    }
    let signed: SignedRevocationTombstone = serde_json::from_slice(json_bytes)?;
    let newly_added = trust_manager.apply_tombstone(signed.clone())?;
    Ok(newly_added.then_some(signed))
}

/// Parses a DNS TXT record carrying a minimum epoch announcement.
///
/// Supported formats:
/// - `v=et-epoch1; min_epoch=42`
/// - `min_epoch=42`
/// - whitespace or semicolon-delimited key-value tokens containing `min_epoch=<u64>`
pub fn parse_dns_epoch_txt(txt_record: &str) -> Option<u64> {
    for part in txt_record.split([';', ',', ' ', '\t', '\r', '\n']) {
        let token = part.trim().trim_matches('"');
        if let Some(val) = token.strip_prefix("min_epoch=")
            && let Ok(epoch) = val.trim().parse::<u64>()
        {
            return Some(epoch);
        }
    }
    None
}

/// Parses a DNS TXT epoch record and applies any monotonic `min_epoch` bump
/// to `trust_manager`. Returns `Ok(Some(new_min_epoch))` if `min_epoch` increased.
pub fn apply_dns_epoch_txt(
    trust_manager: &TrustManager,
    txt_record: &str,
) -> Result<Option<u64>, TrustError> {
    let Some(epoch) = parse_dns_epoch_txt(txt_record) else {
        return Ok(None);
    };
    if trust_manager.apply_dns_epoch_bump(epoch)? {
        Ok(Some(epoch))
    } else {
        Ok(None)
    }
}

/// Async callback invoked when a pulled bundle newly revokes one or more serials.
pub type AsyncEvictionHandler =
    Arc<dyn Fn(Vec<u64>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Optional background poller that periodically fetches a [`SignedPolicyBundle`]
/// over HTTPS, verifies it offline against [`TrustManager`], and triggers
/// immediate eviction for newly revoked serials.
///
/// OFF by default unless `bundle_url` is configured in `[security]`.
pub struct BundlePoller {
    url: Url,
    poll_interval: Duration,
    trust_manager: TrustManager,
    on_revoked: Option<AsyncEvictionHandler>,
}

impl BundlePoller {
    /// Creates a new [`BundlePoller`]. Rejects non-HTTPS URLs.
    pub fn new(
        bundle_url: &str,
        poll_secs: u64,
        trust_manager: TrustManager,
        on_revoked: Option<AsyncEvictionHandler>,
    ) -> Result<Self, BundlePullError> {
        let url = Url::parse(bundle_url)
            .map_err(|e| BundlePullError::InvalidUrl(format!("{bundle_url}: {e}")))?;
        if url.scheme() != "https" {
            return Err(BundlePullError::InsecureScheme(url.scheme().to_string()));
        }
        let poll_interval = Duration::from_secs(poll_secs.max(5));
        Ok(Self {
            url,
            poll_interval,
            trust_manager,
            on_revoked,
        })
    }

    /// Performs a single HTTPS fetch + offline verification + eviction cycle.
    pub async fn poll_once(&self) -> Result<BundleApplyOutcome, BundlePullError> {
        let body = fetch_https_capped(&self.url, MAX_BUNDLE_BYTES).await?;
        let outcome =
            parse_and_apply_bundle_bytes(&self.trust_manager, &body, current_unix_secs())?;
        if !outcome.newly_revoked_serials.is_empty()
            && let Some(handler) = &self.on_revoked
        {
            (handler)(outcome.newly_revoked_serials.clone()).await;
        }
        Ok(outcome)
    }

    /// Spawns the background polling loop on the current Tokio runtime.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(self.poll_interval);
            loop {
                interval.tick().await;
                match self.poll_once().await {
                    Ok(outcome) => {
                        tracing::debug!(
                            seq = outcome.bundle_seq,
                            min_epoch = outcome.min_epoch,
                            newly_revoked = outcome.newly_revoked_serials.len(),
                            "applied signed policy bundle"
                        );
                    }
                    Err(BundlePullError::Trust(TrustError::Ca(
                        easytier_ca::CaError::SequenceRollback { .. },
                    ))) => {
                        // Steady state: bundle sequence has not advanced since last poll.
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "policy bundle poll failed");
                    }
                }
            }
        })
    }
}

#[cfg(all(feature = "endpoint-discovery", not(target_family = "wasm")))]
async fn fetch_https_capped(url: &Url, max_bytes: usize) -> Result<Vec<u8>, BundlePullError> {
    use http_body_util::BodyExt as _;
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    let host = url
        .host_str()
        .ok_or_else(|| BundlePullError::InvalidUrl("missing host".to_string()))?;
    let port = url.port_or_known_default().unwrap_or(443);
    let authority = if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let path_and_query = match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    };

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_config));

    let tcp = TcpStream::connect((host, port))
        .await
        .map_err(|e| BundlePullError::FetchFailed(format!("tcp connect: {e}")))?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| BundlePullError::InvalidUrl(format!("invalid TLS server name: {e}")))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| BundlePullError::FetchFailed(format!("tls handshake: {e}")))?;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| BundlePullError::FetchFailed(format!("http1 handshake: {e}")))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "policy bundle HTTP connection closed");
        }
    });

    let req = Request::builder()
        .method("GET")
        .uri(path_and_query)
        .header("Host", authority)
        .header("Accept", "application/json")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .map_err(|e| BundlePullError::FetchFailed(format!("build request: {e}")))?;

    let mut resp = sender
        .send_request(req)
        .await
        .map_err(|e| BundlePullError::FetchFailed(format!("send request: {e}")))?;

    if !resp.status().is_success() {
        return Err(BundlePullError::FetchFailed(format!(
            "unexpected HTTP status {}",
            resp.status()
        )));
    }

    let mut out = Vec::new();
    let body = resp.body_mut();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| BundlePullError::FetchFailed(format!("read body: {e}")))?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(BundlePullError::BodyTooLarge {
                    size: out.len().saturating_add(chunk.len()),
                    max: max_bytes,
                });
            }
            out.extend_from_slice(chunk);
        }
    }

    Ok(out)
}

#[cfg(not(all(feature = "endpoint-discovery", not(target_family = "wasm"))))]
async fn fetch_https_capped(_url: &Url, _max_bytes: usize) -> Result<Vec<u8>, BundlePullError> {
    Err(BundlePullError::FetchFailed(
        "HTTPS bundle fetching requires the `endpoint-discovery` feature on non-wasm targets"
            .to_string(),
    ))
}
