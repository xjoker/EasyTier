mod handshake;
mod keys;
mod record;

use std::io;
use std::task::{Context, Poll};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, ReadBuf};
use x25519_dalek::PublicKey;

use crate::dialer::BoxStream;
use crate::error::{ProxyError, ProxyResult};

use super::{StreamTransport, VisionIo};
use record::RealityStream;

/// A TLS 1.3 client authenticated with a REALITY public key and short ID.
#[derive(Clone)]
pub struct RealityClientTransport {
    server_name: Option<String>,
    public_key: PublicKey,
    short_id: [u8; 8],
    alpn: Vec<Vec<u8>>,
}

impl RealityClientTransport {
    /// Parse the server's unpadded base64url X25519 public key and hex short ID.
    pub fn new(
        server_name: &str,
        public_key: &str,
        short_id: &str,
        alpn: Vec<Vec<u8>>,
    ) -> ProxyResult<Self> {
        let server_name =
            match ServerName::try_from(server_name.strip_suffix('.').unwrap_or(server_name)) {
                Ok(ServerName::DnsName(name)) => Some(name.as_ref().to_owned()),
                Ok(ServerName::IpAddress(_)) => None,
                _ => return Err(ProxyError::Config("invalid REALITY SNI".into())),
            };
        let mut key = [0; 32];
        if URL_SAFE_NO_PAD.decode_slice(public_key, &mut key) != Ok(key.len()) {
            return Err(ProxyError::Config(
                "REALITY public key must be 32 bytes in unpadded base64url".into(),
            ));
        }
        let mut id = [0; 8];
        if short_id.len() > 16
            || short_id.len() % 2 != 0
            || !short_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(ProxyError::Config(
                "REALITY short ID must be 0 to 8 bytes in hex".into(),
            ));
        }
        for (byte, pair) in id.iter_mut().zip(short_id.as_bytes().chunks_exact(2)) {
            let hex = |digit| char::from(digit).to_digit(16).unwrap() as u8;
            *byte = (hex(pair[0]) << 4) | hex(pair[1]);
        }
        // Keep the full ClientHello within one 16 KiB TLS plaintext record.
        if alpn.iter().any(|name| name.is_empty() || name.len() > 255)
            || alpn.iter().map(|name| name.len() + 1).sum::<usize>() > 14 * 1024
        {
            return Err(ProxyError::Config("invalid REALITY ALPN list".into()));
        }
        Ok(Self {
            server_name,
            public_key: key.into(),
            short_id: id,
            alpn,
        })
    }

    pub(crate) async fn connect(&self, raw: BoxStream) -> ProxyResult<RealityStream> {
        handshake::connect(raw, self)
            .await
            .map_err(|error| ProxyError::Tls(error.to_string()))
    }
}

#[async_trait]
impl StreamTransport for RealityClientTransport {
    async fn wrap(&self, stream: BoxStream) -> ProxyResult<BoxStream> {
        Ok(Box::new(self.connect(stream).await?))
    }
}

impl VisionIo for RealityStream {
    fn raw(&mut self) -> &mut BoxStream {
        &mut self.raw
    }

    fn poll_direct_read(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = out.filled().len();
        self.read_buffered(out);
        if out.filled().len() > before {
            return Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.raw).poll_read(cx, out)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
