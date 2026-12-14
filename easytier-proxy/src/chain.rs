use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dialer::{BaseDialer, BoxStream, ProxyConnector, TcpBaseDialer};
use crate::error::{ProxyError, ProxyResult};
use crate::protocol::http_connect::HttpConnectConnector;
use crate::protocol::socks5::Socks5Connector;
use crate::protocol::ss_aead::{SsAeadCipher, SsAeadConnector};
use crate::protocol::ss2022::{Ss2022Cipher, Ss2022Connector};
use crate::protocol::vless::{VISION_FLOW, VlessConnector};
use crate::target::ProxyTarget;
use crate::transport::{
    LayeredTransport, ObfsHttpClientTransport, ObfsMode, ObfsTlsClientTransport,
    RealityClientTransport, StreamTransport, TlsClientTransport, VisionTransport,
    WsClientTransport,
};

/// Optional stream transport configuration (TLS, WebSocket, or WSS).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportConfig {
    /// Enable TLS wrapping.
    #[serde(default)]
    pub tls: bool,
    /// Optional SNI override for TLS (defaults to the hop's host).
    #[serde(default)]
    pub sni: Option<String>,
    /// ALPN override. Defaults to HTTP/1.1 for WSS and to none for raw TLS.
    #[serde(default)]
    pub alpn: Vec<String>,
    /// Skip ordinary TLS trust verification (intended for self-signed tests).
    #[serde(default)]
    pub insecure_skip_verify: bool,
    /// Enable WebSocket framing (combine with `tls = true` for WSS).
    #[serde(default)]
    pub ws: bool,
    /// WebSocket request path (defaults to `/`). `?ed=N` sets the early-data limit in bytes.
    #[serde(default)]
    pub ws_path: Option<String>,
    /// WebSocket `Host` override. Defaults to TLS SNI for WSS or the hop host.
    #[serde(default)]
    pub ws_host: Option<String>,
    /// Enable REALITY with this X25519 public key in unpadded base64url.
    #[serde(default, alias = "pbk", skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,
    /// Up to eight bytes encoded as hex, with an empty value allowed.
    #[serde(default, alias = "sid", skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    /// REALITY ClientHello profile. Both `native` and imported `chrome` use the native hello.
    #[serde(default, alias = "fp", skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Optional `simple-obfs` obfuscation mode (`"http"` or `"tls"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_mode: Option<ObfsMode>,
    /// Optional `simple-obfs` `Host` / SNI override (defaults to the hop's host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_host: Option<String>,
}

impl fmt::Debug for TransportConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportConfig")
            .field("tls", &self.tls)
            .field("sni", &self.sni)
            .field("alpn", &self.alpn)
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .field("ws", &self.ws)
            .field("ws_path", &self.ws_path)
            .field("ws_host", &self.ws_host)
            .field(
                "reality_public_key",
                &self.reality_public_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "reality_short_id",
                &self.reality_short_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field("fingerprint", &self.fingerprint)
            .field("obfs_mode", &self.obfs_mode)
            .field("obfs_host", &self.obfs_host)
            .finish()
    }
}

impl TransportConfig {
    fn sni<'a>(&'a self, default_host: &'a str) -> &'a str {
        self.sni
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(default_host)
    }

    fn build_reality(&self, sni: &str) -> ProxyResult<Option<RealityClientTransport>> {
        let Some(public_key) = self.reality_public_key.as_deref() else {
            if self.reality_short_id.is_some() || self.fingerprint.is_some() {
                return Err(ProxyError::Config(
                    "REALITY parameters require reality_public_key (pbk)".into(),
                ));
            }
            return Ok(None);
        };
        if self.ws {
            return Err(ProxyError::Config("REALITY requires raw TCP".into()));
        }
        if self.obfs_mode.is_some() {
            return Err(ProxyError::Config(
                "REALITY cannot be combined with simple-obfs".into(),
            ));
        }
        if !matches!(
            self.fingerprint.as_deref(),
            None | Some("native" | "chrome")
        ) {
            return Err(ProxyError::Config("unsupported REALITY fingerprint".into()));
        }
        let alpn = self.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
        RealityClientTransport::new(
            sni,
            public_key,
            self.reality_short_id.as_deref().unwrap_or_default(),
            alpn,
        )
        .map(Some)
    }

    fn build_tls(&self, sni: &str) -> ProxyResult<TlsClientTransport> {
        // WebSocket upgrades use HTTP/1.1. Raw TLS offers no ALPN by default.
        let alpn = if self.alpn.is_empty() && self.ws {
            vec![b"http/1.1".to_vec()]
        } else {
            self.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        TlsClientTransport::new(sni, alpn, Vec::new(), self.insecure_skip_verify)
    }

    fn build_vision(&self, default_host: &str) -> ProxyResult<VisionTransport> {
        let sni = self.sni(default_host);
        if let Some(transport) = self.build_reality(sni)? {
            return Ok(VisionTransport::Reality(transport));
        }
        if !self.tls || self.ws {
            return Err(ProxyError::Config(
                "XTLS Vision requires raw TCP with TLS or REALITY".into(),
            ));
        }
        self.build_tls(sni).map(VisionTransport::Tls)
    }

    pub fn build(&self, default_host: &str) -> ProxyResult<Option<Arc<dyn StreamTransport>>> {
        let sni = self.sni(default_host);
        if let Some(transport) = self.build_reality(sni)? {
            return Ok(Some(Arc::new(transport)));
        }
        if !self.tls && !self.ws && self.obfs_mode.is_none() {
            return Ok(None);
        }
        let mut layered = LayeredTransport::new();
        if let Some(obfs_mode) = self.obfs_mode {
            let host = self
                .obfs_host
                .as_deref()
                .filter(|host| !host.is_empty())
                .unwrap_or(default_host);
            match obfs_mode {
                ObfsMode::Http => {
                    layered = layered.push(Arc::new(ObfsHttpClientTransport::new(host)));
                }
                ObfsMode::Tls => {
                    layered = layered.push(Arc::new(ObfsTlsClientTransport::new(host)));
                }
            }
        }
        if self.tls {
            layered = layered.push(Arc::new(self.build_tls(sni)?));
        }
        if self.ws {
            let host = self
                .ws_host
                .as_deref()
                .filter(|host| !host.is_empty())
                .unwrap_or(if self.tls { sni } else { default_host });
            let path = self.ws_path.as_deref().unwrap_or("/");
            layered = layered.push(Arc::new(WsClientTransport::new(host, path)));
        }
        Ok(Some(Arc::new(layered)))
    }
}

/// Protocol-specific configuration for a single hop in a [`ProxyProfileConfig`].
/// Credentials are redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum ProxyHopProtocolConfig {
    Socks5 {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    HttpConnect {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    Ss2022 {
        cipher: Ss2022Cipher,
        /// Base64-encoded PSK with the selected cipher's key length.
        psk: String,
    },
    /// Legacy Shadowsocks AEAD-2017 (SIP004).
    #[serde(alias = "shadowsocks")]
    Ss {
        cipher: SsAeadCipher,
        password: String,
    },
    Vless {
        uuid: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
    },
}

impl fmt::Debug for ProxyHopProtocolConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socks5 { username, password } => f
                .debug_struct("Socks5")
                .field("username", username)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::HttpConnect { username, password } => f
                .debug_struct("HttpConnect")
                .field("username", username)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::Ss2022 { cipher, .. } => f
                .debug_struct("Ss2022")
                .field("cipher", cipher)
                .field("psk", &"[REDACTED]")
                .finish(),
            Self::Ss { cipher, .. } => f
                .debug_struct("Ss")
                .field("cipher", cipher)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Vless { flow, .. } => f
                .debug_struct("Vless")
                .field("uuid", &"[REDACTED]")
                .field("flow", flow)
                .finish(),
        }
    }
}

/// Single hop definition inside a [`ProxyProfileConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyHopConfig {
    /// Proxy server address (`host:port`).
    pub server: String,
    /// Protocol and credentials.
    #[serde(flatten)]
    pub protocol: ProxyHopProtocolConfig,
    /// Optional stream transport (TLS / WS / WSS / simple-obfs).
    #[serde(default)]
    pub transport: TransportConfig,
    /// Optional UDP-over-TCP version (e.g. `uot = 2` from SIP022 / sing-box URIs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uot: Option<u8>,
}

/// TOML/serde-serializable proxy chain profile (1..N hops).
/// All credentials are redacted in [`fmt::Debug`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProfileConfig {
    /// Human-readable profile name.
    pub name: String,
    /// Ordered list of proxy hops (`hops[0]` is dialed first).
    pub hops: Vec<ProxyHopConfig>,
}

/// A runtime proxy hop consisting of its server address, optional stream transport,
/// and protocol connector.
pub struct ProxyHop {
    pub addr: ProxyTarget,
    pub transport: Option<Arc<dyn StreamTransport>>,
    pub connector: Arc<dyn ProxyConnector>,
}

impl ProxyHop {
    pub fn new(addr: ProxyTarget, connector: Arc<dyn ProxyConnector>) -> Self {
        Self {
            addr,
            transport: None,
            connector,
        }
    }

    pub fn with_transport(mut self, transport: Arc<dyn StreamTransport>) -> Self {
        self.transport = Some(transport);
        self
    }
}

/// Chains 1..N proxy hops (`BaseDialer -> Hop1 -> Hop2 -> ... -> final_target`).
pub struct ProxyChain {
    dialer: Arc<dyn BaseDialer>,
    hops: Vec<ProxyHop>,
}

impl ProxyChain {
    pub fn new(dialer: Arc<dyn BaseDialer>, hops: Vec<ProxyHop>) -> ProxyResult<Self> {
        if hops.is_empty() {
            return Err(ProxyError::EmptyChain);
        }
        Ok(Self { dialer, hops })
    }

    /// Construct a [`ProxyChain`] using the default [`TcpBaseDialer`].
    pub fn with_default_dialer(hops: Vec<ProxyHop>) -> ProxyResult<Self> {
        Self::new(Arc::new(TcpBaseDialer::default()), hops)
    }

    /// Build a runtime [`ProxyChain`] from a [`ProxyProfileConfig`].
    pub fn from_config(
        config: &ProxyProfileConfig,
        dialer: Arc<dyn BaseDialer>,
    ) -> ProxyResult<Self> {
        if config.hops.is_empty() {
            return Err(ProxyError::EmptyChain);
        }

        let mut hops = Vec::with_capacity(config.hops.len());
        for hop_cfg in &config.hops {
            let addr = ProxyTarget::parse_host_port(&hop_cfg.server)?;
            if hop_cfg.transport.reality_public_key.is_some()
                && !matches!(&hop_cfg.protocol, ProxyHopProtocolConfig::Vless { .. })
            {
                return Err(ProxyError::Config("REALITY requires a VLESS hop".into()));
            }
            if let ProxyHopProtocolConfig::Vless {
                uuid,
                flow: Some(flow),
            } = &hop_cfg.protocol
                && !flow.is_empty()
            {
                if flow != VISION_FLOW {
                    return Err(ProxyError::Config("unsupported VLESS flow".into()));
                }
                let tls = hop_cfg.transport.build_vision(&addr.host())?;
                hops.push(ProxyHop::new(
                    addr,
                    Arc::new(VlessConnector::new(*uuid).with_vision_transport(tls)),
                ));
                continue;
            }
            let transport = hop_cfg.transport.build(&addr.host())?;
            let connector: Arc<dyn ProxyConnector> = match &hop_cfg.protocol {
                ProxyHopProtocolConfig::Socks5 { username, password } => {
                    let conn = match (username, password) {
                        (Some(u), Some(p)) => Socks5Connector::with_auth(u.clone(), p.clone()),
                        (Some(u), None) => Socks5Connector::with_auth(u.clone(), String::new()),
                        _ => Socks5Connector::new(),
                    };
                    Arc::new(conn)
                }
                ProxyHopProtocolConfig::HttpConnect { username, password } => {
                    let conn = match (username, password) {
                        (Some(u), Some(p)) => HttpConnectConnector::with_auth(u.clone(), p.clone()),
                        (Some(u), None) => {
                            HttpConnectConnector::with_auth(u.clone(), String::new())
                        }
                        _ => HttpConnectConnector::new(),
                    };
                    Arc::new(conn)
                }
                ProxyHopProtocolConfig::Ss2022 { cipher, psk } => {
                    Arc::new(Ss2022Connector::from_base64(*cipher, psk)?)
                }
                ProxyHopProtocolConfig::Ss { cipher, password } => {
                    Arc::new(SsAeadConnector::new(*cipher, password))
                }
                ProxyHopProtocolConfig::Vless { uuid, .. } => Arc::new(VlessConnector::new(*uuid)),
            };
            hops.push(ProxyHop {
                addr,
                transport,
                connector,
            });
        }

        Ok(Self { dialer, hops })
    }

    /// Dial the chain and establish a tunnel to `final_target`.
    pub async fn connect(&self, final_target: &ProxyTarget) -> ProxyResult<BoxStream> {
        let mut stream = self.dialer.dial(&self.hops[0].addr).await?;
        for (idx, hop) in self.hops.iter().enumerate() {
            if let Some(transport) = &hop.transport {
                stream = transport.wrap(stream).await?;
            }
            let next_target = if idx + 1 < self.hops.len() {
                &self.hops[idx + 1].addr
            } else {
                final_target
            };
            stream = hop.connector.connect(stream, next_target).await?;
        }
        Ok(stream)
    }

    pub fn hops(&self) -> &[ProxyHop] {
        &self.hops
    }
}
