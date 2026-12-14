use std::fmt;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::dialer::{BoxStream, PrefixedStream, ProxyConnector};
use crate::error::{ProxyError, ProxyResult};
use crate::target::ProxyTarget;

const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

/// Outbound HTTP/1.1 `CONNECT` proxy connector with optional Basic authentication.
///
/// Preserves raw domain names in the request target and `Host` header so DNS is
/// resolved remotely by the proxy.
#[derive(Clone, Default)]
pub struct HttpConnectConnector {
    auth: Option<(String, String)>,
}

impl HttpConnectConnector {
    pub fn new() -> Self {
        Self { auth: None }
    }

    pub fn with_auth(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            auth: Some((username.into(), password.into())),
        }
    }
}

impl fmt::Debug for HttpConnectConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConnectConnector")
            .field("username", &self.auth.as_ref().map(|(u, _)| u))
            .field("has_password", &self.auth.is_some())
            .finish()
    }
}

#[async_trait]
impl ProxyConnector for HttpConnectConnector {
    async fn connect(&self, mut stream: BoxStream, target: &ProxyTarget) -> ProxyResult<BoxStream> {
        if let ProxyTarget::Domain(host, _) = target {
            ProxyTarget::validate_domain_host(host)?;
        }
        let authority = target.to_authority();
        let mut req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
        );
        if let Some((user, pass)) = &self.auth {
            let token = BASE64_STANDARD.encode(format!("{user}:{pass}"));
            req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        // Read response headers until `\r\n\r\n`, preserving any trailing tunneled bytes.
        let mut buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            if buf.len() >= MAX_RESPONSE_HEADER_BYTES {
                return Err(ProxyError::Protocol(
                    "HTTP CONNECT response header exceeded 16 KiB limit".into(),
                ));
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(ProxyError::Protocol(
                    "unexpected EOF while reading HTTP CONNECT response".into(),
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        };

        let header_bytes = &buf[..header_end - 4];
        let header_str = std::str::from_utf8(header_bytes)
            .map_err(|_| ProxyError::Protocol("HTTP CONNECT response is not valid UTF-8".into()))?;

        let status_line = header_str
            .split("\r\n")
            .next()
            .ok_or_else(|| ProxyError::Protocol("empty HTTP CONNECT response".into()))?;

        let status_code = parse_http_status_line(status_line)?;
        match status_code {
            200 => {}
            407 => {
                return Err(ProxyError::AuthFailed(format!(
                    "HTTP proxy authentication required: {status_line}"
                )));
            }
            code => {
                return Err(ProxyError::Protocol(format!(
                    "HTTP CONNECT rejected with status {code}: {status_line}"
                )));
            }
        }

        if header_end < buf.len() {
            let leftover = Bytes::copy_from_slice(&buf[header_end..]);
            Ok(Box::new(PrefixedStream::new(leftover, stream)))
        } else {
            Ok(stream)
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn parse_http_status_line(line: &str) -> ProxyResult<u16> {
    let mut parts = line.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| ProxyError::Protocol(format!("malformed HTTP status line: {line}")))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ProxyError::Protocol(format!(
            "unsupported HTTP version in CONNECT response: {version}"
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| ProxyError::Protocol(format!("missing status code: {line}")))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::Protocol(format!(
            "invalid HTTP status code: {code_str}"
        )));
    }
    code_str
        .parse::<u16>()
        .map_err(|_| ProxyError::Protocol(format!("invalid HTTP status code: {code_str}")))
}
