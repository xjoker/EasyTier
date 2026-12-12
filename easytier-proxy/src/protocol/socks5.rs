use std::fmt;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::dialer::{BoxStream, ProxyConnector};
use crate::error::{ProxyError, ProxyResult};
use crate::target::ProxyTarget;

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const USERPASS_VERSION: u8 = 0x01;
const CMD_CONNECT: u8 = 0x01;

/// Outbound SOCKS5 (`socks5h`) client connector implementing RFC 1928 and RFC 1929.
///
/// Domain targets are always sent with `ATYP = 0x03` so the remote SOCKS5 server
/// performs DNS resolution.
#[derive(Clone, Default)]
pub struct Socks5Connector {
    auth: Option<(String, String)>,
}

impl Socks5Connector {
    pub fn new() -> Self {
        Self { auth: None }
    }

    pub fn with_auth(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            auth: Some((username.into(), password.into())),
        }
    }
}

impl fmt::Debug for Socks5Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5Connector")
            .field("username", &self.auth.as_ref().map(|(u, _)| u))
            .field("has_password", &self.auth.is_some())
            .finish()
    }
}

#[async_trait]
impl ProxyConnector for Socks5Connector {
    async fn connect(&self, mut stream: BoxStream, target: &ProxyTarget) -> ProxyResult<BoxStream> {
        // 1. Method negotiation (RFC 1928 §3)
        let mut greeting = BytesMut::with_capacity(4);
        greeting.put_u8(SOCKS5_VERSION);
        if self.auth.is_some() {
            greeting.put_u8(2);
            greeting.put_u8(AUTH_NONE);
            greeting.put_u8(AUTH_USERPASS);
        } else {
            greeting.put_u8(1);
            greeting.put_u8(AUTH_NONE);
        }
        stream.write_all(&greeting).await?;
        stream.flush().await?;

        let mut method_reply = [0u8; 2];
        stream.read_exact(&mut method_reply).await?;
        if method_reply[0] != SOCKS5_VERSION {
            return Err(ProxyError::Protocol(format!(
                "invalid SOCKS5 greeting version: 0x{:02x}",
                method_reply[0]
            )));
        }

        match method_reply[1] {
            AUTH_NONE => {}
            AUTH_USERPASS => {
                let (user, pass) = self.auth.as_ref().ok_or_else(|| {
                    ProxyError::AuthFailed("server required username/password auth".into())
                })?;
                if user.len() > 255 || pass.len() > 255 {
                    return Err(ProxyError::AuthFailed(
                        "SOCKS5 username or password exceeds 255 bytes".into(),
                    ));
                }
                // RFC 1929 username/password subnegotiation
                let mut auth_req = BytesMut::with_capacity(3 + user.len() + pass.len());
                auth_req.put_u8(USERPASS_VERSION);
                auth_req.put_u8(user.len() as u8);
                auth_req.put_slice(user.as_bytes());
                auth_req.put_u8(pass.len() as u8);
                auth_req.put_slice(pass.as_bytes());
                stream.write_all(&auth_req).await?;
                stream.flush().await?;

                let mut auth_reply = [0u8; 2];
                stream.read_exact(&mut auth_reply).await?;
                if auth_reply[0] != USERPASS_VERSION || auth_reply[1] != 0x00 {
                    return Err(ProxyError::AuthFailed(format!(
                        "SOCKS5 username/password authentication rejected (status=0x{:02x})",
                        auth_reply[1]
                    )));
                }
            }
            AUTH_NO_ACCEPTABLE => {
                return Err(ProxyError::AuthFailed(
                    "SOCKS5 server rejected all offered authentication methods".into(),
                ));
            }
            other => {
                return Err(ProxyError::Protocol(format!(
                    "unsupported SOCKS5 auth method selected: 0x{other:02x}"
                )));
            }
        }

        // 2. CONNECT request (RFC 1928 §4)
        let mut req = BytesMut::with_capacity(32);
        req.put_u8(SOCKS5_VERSION);
        req.put_u8(CMD_CONNECT);
        req.put_u8(0x00); // RSV
        target.write_socks_addr(&mut req)?;
        stream.write_all(&req).await?;
        stream.flush().await?;

        // 3. CONNECT reply (RFC 1928 §6)
        let mut reply_head = [0u8; 3];
        stream.read_exact(&mut reply_head).await?;
        if reply_head[0] != SOCKS5_VERSION {
            return Err(ProxyError::Protocol(format!(
                "invalid SOCKS5 reply version: 0x{:02x}",
                reply_head[0]
            )));
        }
        if reply_head[1] != 0x00 {
            return Err(ProxyError::Protocol(format!(
                "SOCKS5 CONNECT failed: {} (0x{:02x})",
                socks5_reply_desc(reply_head[1]),
                reply_head[1]
            )));
        }
        // Drain BND.ADDR + BND.PORT
        let _bound = ProxyTarget::read_socks_addr(&mut stream).await?;
        Ok(stream)
    }
}

fn socks5_reply_desc(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}
