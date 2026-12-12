use std::io;
use thiserror::Error;

/// Unified error type for `easytier-proxy`.
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("invalid proxy target: {0}")]
    InvalidTarget(String),

    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("replay attack detected")]
    ReplayDetected,

    #[error("timestamp outside allowed window (diff: {diff_secs}s)")]
    TimestampExpired { diff_secs: i64 },

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("WebSocket error: {0}")]
    WebSocket(String),

    #[error("proxy chain has no hops")]
    EmptyChain,

    #[error("invalid configuration: {0}")]
    Config(String),
}

pub type ProxyResult<T> = Result<T, ProxyError>;
