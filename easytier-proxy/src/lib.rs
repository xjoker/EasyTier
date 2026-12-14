//! Native Rust proxy chain and censorship-resistant transport/protocol crate for EasyTier.
//!
//! Architecture separates:
//! - [`target::ProxyTarget`] — preserves raw domain names for remote DNS resolution.
//! - [`dialer::BaseDialer`] & [`dialer::ProxyConnector`] — composable dialer × connector pipeline.
//! - [`transport::StreamTransport`] — pluggable TLS / WebSocket / WSS stream wrappers.
//! - [`chain::ProxyChain`] & [`chain::ProxyProfileConfig`] — multi-hop chaining with redacted credentials.
//! - [`protocol`] — `socks5h`, HTTP/1.1 `CONNECT`, Shadowsocks-2022 (SIP022), legacy Shadowsocks AEAD (SIP004), and VLESS v0.

pub mod chain;
pub mod dialer;
pub mod error;
pub mod protocol;
pub mod target;
pub mod transport;

pub use chain::{
    ProxyChain, ProxyHop, ProxyHopConfig, ProxyHopProtocolConfig, ProxyProfileConfig,
    TransportConfig,
};
pub use dialer::{
    AsyncStream, BaseDialer, BoxStream, PrefixedStream, ProxyConnector, SocketContext, SocketHook,
    TcpBaseDialer,
};
pub use error::{ProxyError, ProxyResult};
pub use protocol::ss_uri::parse_ss_uri;
pub use target::ProxyTarget;
pub use transport::{
    LayeredTransport, ObfsHttpClientTransport, ObfsHttpServerTransport, ObfsMode,
    ObfsTlsClientTransport, ObfsTlsServerTransport, RealityClientTransport, StreamTransport,
    TlsClientTransport, TlsServerTransport, WsClientTransport, WsServerTransport,
};
