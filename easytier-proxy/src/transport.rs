use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use futures::{Sink, Stream};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_websockets::{ClientBuilder, Limits, Message, ServerBuilder, WebSocketStream};

use crate::dialer::BoxStream;
use crate::error::{ProxyError, ProxyResult};

/// Transport layer that wraps a raw [`BoxStream`] before a proxy protocol runs over it
/// (e.g., TLS, WebSocket, or TLS + WebSocket).
#[async_trait]
pub trait StreamTransport: Send + Sync {
    async fn wrap(&self, stream: BoxStream) -> ProxyResult<BoxStream>;
}

/// Configuration for client-side TLS stream wrapping.
#[derive(Clone)]
pub struct TlsClientTransport {
    connector: TlsConnector,
    server_name: String,
}

impl TlsClientTransport {
    /// Build a TLS client transport using WebPKI roots (and optional extra DER roots).
    pub fn new(
        server_name: impl Into<String>,
        alpn: Vec<Vec<u8>>,
        extra_roots: Vec<CertificateDer<'static>>,
        insecure_skip_verify: bool,
    ) -> ProxyResult<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = if insecure_skip_verify {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ProxyError::Tls(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for cert in extra_roots {
                roots
                    .add(cert)
                    .map_err(|e| ProxyError::Tls(format!("invalid root cert: {e}")))?;
            }
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ProxyError::Tls(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };

        config.alpn_protocols = alpn;
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            server_name: server_name.into(),
        })
    }

    pub fn from_config(config: Arc<ClientConfig>, server_name: impl Into<String>) -> Self {
        Self {
            connector: TlsConnector::from(config),
            server_name: server_name.into(),
        }
    }
}

#[async_trait]
impl StreamTransport for TlsClientTransport {
    async fn wrap(&self, stream: BoxStream) -> ProxyResult<BoxStream> {
        let server_name = ServerName::try_from(self.server_name.clone())
            .map_err(|_| ProxyError::Tls(format!("invalid SNI: {}", self.server_name)))?;
        let tls_stream = self
            .connector
            .connect(server_name, stream)
            .await
            .map_err(|e| ProxyError::Tls(e.to_string()))?;
        Ok(Box::new(tls_stream))
    }
}

/// Server-side TLS stream acceptor.
#[derive(Clone)]
pub struct TlsServerTransport {
    acceptor: TlsAcceptor,
}

impl TlsServerTransport {
    pub fn new(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        alpn: Vec<Vec<u8>>,
    ) -> ProxyResult<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ProxyError::Tls(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| ProxyError::Tls(format!("invalid server cert/key: {e}")))?;
        config.alpn_protocols = alpn;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
        })
    }

    pub async fn accept(&self, stream: BoxStream) -> ProxyResult<BoxStream> {
        let tls_stream = self
            .acceptor
            .accept(stream)
            .await
            .map_err(|e| ProxyError::Tls(e.to_string()))?;
        Ok(Box::new(tls_stream))
    }
}

/// Client-side WebSocket stream transport (binary frames exposed as [`BoxStream`]).
#[derive(Clone, Debug)]
pub struct WsClientTransport {
    /// WebSocket `Host` header value (e.g. `example.com`).
    pub host: String,
    /// Request path (e.g. `/ws`).
    pub path: String,
}

impl WsClientTransport {
    pub fn new(host: impl Into<String>, path: impl Into<String>) -> Self {
        let path = path.into();
        let path = if path.starts_with('/') {
            path
        } else {
            format!("/{path}")
        };
        Self {
            host: host.into(),
            path,
        }
    }
}

#[async_trait]
impl StreamTransport for WsClientTransport {
    async fn wrap(&self, stream: BoxStream) -> ProxyResult<BoxStream> {
        let uri_str = format!("ws://{}{}", self.host, self.path);
        let uri = http::Uri::try_from(uri_str)
            .map_err(|e| ProxyError::WebSocket(format!("invalid WS URI: {e}")))?;
        let (ws, _resp) = ClientBuilder::from_uri(uri)
            .limits(Limits::unlimited())
            .connect_on(stream)
            .await
            .map_err(|e| ProxyError::WebSocket(e.to_string()))?;
        Ok(Box::new(WsByteStream::new(ws)))
    }
}

/// Server-side WebSocket stream acceptor.
#[derive(Clone, Debug, Default)]
pub struct WsServerTransport;

impl WsServerTransport {
    pub fn new() -> Self {
        Self
    }

    pub async fn accept(&self, stream: BoxStream) -> ProxyResult<BoxStream> {
        let (_req, ws) = ServerBuilder::new()
            .limits(Limits::unlimited())
            .accept(stream)
            .await
            .map_err(|e| ProxyError::WebSocket(e.to_string()))?;
        Ok(Box::new(WsByteStream::new(ws)))
    }
}

/// Composes multiple [`StreamTransport`] layers in sequence (e.g. TLS -> WebSocket for WSS).
#[derive(Default)]
pub struct LayeredTransport {
    layers: Vec<Arc<dyn StreamTransport>>,
}

impl LayeredTransport {
    pub fn new() -> Self {
        Self { layers: Vec::new() }
    }

    pub fn push(mut self, layer: Arc<dyn StreamTransport>) -> Self {
        self.layers.push(layer);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }
}

#[async_trait]
impl StreamTransport for LayeredTransport {
    async fn wrap(&self, mut stream: BoxStream) -> ProxyResult<BoxStream> {
        for layer in &self.layers {
            stream = layer.wrap(stream).await?;
        }
        Ok(stream)
    }
}

/// Adapts a [`WebSocketStream`] into a standard [`AsyncRead`] + [`AsyncWrite`] byte stream
/// using binary WebSocket messages.
pub struct WsByteStream<S> {
    ws: WebSocketStream<S>,
    read_buf: Bytes,
}

impl<S> WsByteStream<S> {
    pub fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: Bytes::new(),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let to_copy = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..to_copy]);
                self.read_buf.advance(to_copy);
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(Some(Ok(msg))) => {
                    if msg.is_close() {
                        return Poll::Ready(Ok(()));
                    }
                    if msg.is_binary() || msg.is_text() {
                        let payload = msg.into_payload();
                        let bytes = Bytes::from(payload);
                        if !bytes.is_empty() {
                            self.read_buf = bytes;
                        }
                    }
                    // Ignore ping/pong frames (handled internally by tokio-websockets)
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match Pin::new(&mut self.ws).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Ready(Ok(())) => {}
        }
        let msg = Message::binary(Bytes::copy_from_slice(buf));
        if let Err(e) = Pin::new(&mut self.ws).start_send(msg) {
            return Poll::Ready(Err(io::Error::other(e.to_string())));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
