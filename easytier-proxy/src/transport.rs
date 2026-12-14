use std::future::Future;
use std::io::{self, Read};
use std::net::Ipv6Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, Bytes};
use futures::{Sink, Stream};
use http::{HeaderValue, Uri, header::SEC_WEBSOCKET_PROTOCOL, uri::Authority};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, ProtocolVersion, RootCertStore, ServerConfig,
    SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_websockets::{ClientBuilder, Limits, Message, ServerBuilder, WebSocketStream};
use url::form_urlencoded;

use crate::dialer::{AsyncStream, BoxStream};
use crate::error::{ProxyError, ProxyResult};

pub mod obfs;
mod reality;

pub use obfs::{
    ObfsHttpClientTransport, ObfsHttpServerTransport, ObfsMode, ObfsTlsClientTransport,
    ObfsTlsServerTransport,
};
pub use reality::RealityClientTransport;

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
            let algorithms = provider.signature_verification_algorithms;
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ProxyError::Tls(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipServerTrustVerification(algorithms)))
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

    async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
    ) -> ProxyResult<tokio_rustls::client::TlsStream<S>> {
        let server_name = ServerName::try_from(self.server_name.clone())
            .map_err(|_| ProxyError::Tls(format!("invalid SNI: {}", self.server_name)))?;
        self.connector
            .connect(server_name, stream)
            .await
            .map_err(|e| ProxyError::Tls(e.to_string()))
    }

    pub(crate) async fn connect_vision(&self, stream: BoxStream) -> ProxyResult<Box<dyn VisionIo>> {
        let tls = self.connect(TlsRecordStream::new(stream)).await?;
        if tls.get_ref().1.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            return Err(ProxyError::Tls("XTLS Vision requires TLS 1.3".into()));
        }
        Ok(Box::new(tls))
    }
}

#[async_trait]
impl StreamTransport for TlsClientTransport {
    async fn wrap(&self, stream: BoxStream) -> ProxyResult<BoxStream> {
        Ok(Box::new(self.connect(stream).await?))
    }
}

#[derive(Clone)]
pub(crate) enum VisionTransport {
    Tls(TlsClientTransport),
    Reality(RealityClientTransport),
}

impl VisionTransport {
    pub(crate) async fn connect(&self, stream: BoxStream) -> ProxyResult<Box<dyn VisionIo>> {
        match self {
            Self::Tls(transport) => transport.connect_vision(stream).await,
            Self::Reality(transport) => Ok(Box::new(transport.connect(stream).await?)),
        }
    }
}

pub(crate) trait VisionIo: AsyncStream {
    fn raw(&mut self) -> &mut BoxStream;

    fn poll_direct_read(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;
}

impl VisionIo for tokio_rustls::client::TlsStream<TlsRecordStream> {
    fn raw(&mut self) -> &mut BoxStream {
        &mut self.get_mut().0.raw
    }

    fn poll_direct_read(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let (wire, session) = self.get_mut();
        match session.reader().read(out.initialize_unfilled()) {
            Ok(n) if n > 0 => {
                out.advance(n);
                return Poll::Ready(Ok(()));
            }
            Ok(_) => (),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => (),
            Err(err) => return Poll::Ready(Err(err)),
        }
        Pin::new(&mut wire.raw).poll_read(cx, out)
    }
}

/// Bounds each rustls read to one outer record so Vision can resume at the raw wire boundary.
struct TlsRecordStream {
    raw: BoxStream,
    header: [u8; 5],
    header_len: usize,
    body_remaining: usize,
}

impl TlsRecordStream {
    fn new(raw: BoxStream) -> Self {
        Self {
            raw,
            header: [0; 5],
            header_len: 0,
            body_remaining: 0,
        }
    }
}

impl AsyncRead for TlsRecordStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let in_header = self.body_remaining == 0;
        let remaining = if in_header {
            self.header.len() - self.header_len
        } else {
            self.body_remaining
        };
        let mut buf = ReadBuf::new(out.initialize_unfilled_to(remaining.min(out.remaining())));
        ready!(Pin::new(&mut self.raw).poll_read(cx, &mut buf))?;
        let n = buf.filled().len();
        if in_header {
            let start = self.header_len;
            self.header[start..start + n].copy_from_slice(buf.filled());
            self.header_len += n;
            if self.header_len == self.header.len() {
                self.header_len = 0;
                self.body_remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
            }
        } else {
            self.body_remaining -= n;
        }
        out.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TlsRecordStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.raw).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_shutdown(cx)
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
    /// Request path (e.g. `/ws`). The Xray `ed` query parameter enables early data.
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
        let authority = if let Ok(ip) = self.host.parse::<Ipv6Addr>() {
            format!("[{ip}]")
        } else {
            self.host.clone()
        };
        let authority = Authority::try_from(authority)
            .map_err(|e| ProxyError::WebSocket(format!("invalid WS Host: {e}")))?;
        let (path, early_data_limit) = ws_request_path(&self.path);
        let uri = Uri::builder()
            .scheme("ws")
            .authority(authority)
            .path_and_query(path)
            .build()
            .map_err(|e| ProxyError::WebSocket(format!("invalid WS URI: {e}")))?;
        if early_data_limit == 0 {
            connect_ws(stream, uri, None).await
        } else {
            Ok(Box::new(WsUpgrade::AwaitingFirstWrite {
                stream,
                uri,
                early_data_limit,
                reader: None,
            }))
        }
    }
}

fn ws_request_path(path: &str) -> (String, usize) {
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_owned(), 0);
    };
    let mut pairs: Vec<_> = form_urlencoded::parse(query.as_bytes()).collect();
    let Some((_, limit)) = pairs.iter().find(|(key, _)| key == "ed") else {
        return (path.to_owned(), 0);
    };
    if limit.is_empty() {
        return (path.to_owned(), 0);
    }
    let limit = limit.parse::<u32>().unwrap_or(0) as usize;
    pairs.retain(|(key, _)| key != "ed");
    if pairs.is_empty() {
        return (base.to_owned(), limit);
    }
    pairs.sort_by(|(a, _), (b, _)| a.cmp(b));
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
        .replace('*', "%2A")
        .replace("%7E", "~");
    (format!("{base}?{query}"), limit)
}

const MAX_WS_PAYLOAD_LEN: usize = 1024 * 1024;

fn ws_limits() -> Limits {
    Limits::default().max_payload_len(Some(MAX_WS_PAYLOAD_LEN))
}

async fn connect_ws(
    stream: BoxStream,
    uri: Uri,
    early_data: Option<String>,
) -> ProxyResult<BoxStream> {
    let mut builder = ClientBuilder::from_uri(uri).limits(ws_limits());
    if let Some(data) = early_data {
        let header = HeaderValue::from_str(&data).expect("base64url is a valid HTTP header value");
        builder = builder
            .add_header(SEC_WEBSOCKET_PROTOCOL, header)
            .map_err(|e| ProxyError::WebSocket(e.to_string()))?;
    }
    let (ws, _) = builder
        .connect_on(stream)
        .await
        .map_err(|e| ProxyError::WebSocket(e.to_string()))?;
    Ok(Box::new(WsByteStream::new(ws)))
}

enum WsUpgrade {
    AwaitingFirstWrite {
        stream: BoxStream,
        uri: Uri,
        early_data_limit: usize,
        reader: Option<Waker>,
    },
    Upgrading {
        handshake: Pin<Box<dyn Future<Output = ProxyResult<BoxStream>> + Send>>,
        reader: Option<Waker>,
        writer: Option<Waker>,
    },
    Open(BoxStream),
    Failed,
}

impl WsUpgrade {
    fn start_upgrade(&mut self, first_write: &[u8]) -> Option<usize> {
        if !matches!(self, Self::AwaitingFirstWrite { .. }) {
            return None;
        }
        let Self::AwaitingFirstWrite {
            stream,
            uri,
            early_data_limit,
            reader,
        } = std::mem::replace(self, Self::Failed)
        else {
            unreachable!();
        };
        let early_data = (first_write.len() <= early_data_limit).then_some(first_write);
        if let Some(reader) = &reader {
            reader.wake_by_ref();
        }
        *self = Self::Upgrading {
            handshake: Box::pin(connect_ws(
                stream,
                uri,
                early_data.map(|data| URL_SAFE_NO_PAD.encode(data)),
            )),
            reader,
            writer: None,
        };
        early_data.map(<[u8]>::len)
    }

    fn poll_stream(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut BoxStream>> {
        if let Self::Upgrading {
            handshake,
            reader,
            writer,
        } = self
        {
            let result = ready!(handshake.as_mut().poll(cx));
            for waker in [reader.take(), writer.take()].into_iter().flatten() {
                waker.wake();
            }
            match result {
                Ok(stream) => *self = Self::Open(stream),
                Err(err) => {
                    *self = Self::Failed;
                    return Poll::Ready(Err(io::Error::other(err)));
                }
            }
        }
        match self {
            Self::Open(stream) => Poll::Ready(Ok(stream)),
            _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_write_stream(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut BoxStream>> {
        if let Self::Upgrading { writer, .. } = self {
            *writer = Some(cx.waker().clone());
        }
        self.poll_stream(cx)
    }
}

impl AsyncRead for WsUpgrade {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match &mut *self {
            Self::AwaitingFirstWrite { reader, .. } => {
                *reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Self::Upgrading { reader, .. } => *reader = Some(cx.waker().clone()),
            _ => {}
        }
        Pin::new(ready!(self.poll_stream(cx))?).poll_read(cx, buf)
    }
}

impl AsyncWrite for WsUpgrade {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(accepted) = self.start_upgrade(buf) {
            if let Poll::Ready(Err(err)) = self.poll_write_stream(cx) {
                return Poll::Ready(Err(err));
            }
            return Poll::Ready(Ok(accepted));
        }
        Pin::new(ready!(self.poll_write_stream(cx))?).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(*self, Self::AwaitingFirstWrite { .. }) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(ready!(self.poll_write_stream(cx))?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Self::AwaitingFirstWrite { stream, reader, .. } = &mut *self {
            let result = ready!(Pin::new(stream).poll_shutdown(cx));
            if let Some(reader) = reader.take() {
                reader.wake();
            }
            *self = Self::Failed;
            return Poll::Ready(result);
        }
        Pin::new(ready!(self.poll_write_stream(cx))?).poll_shutdown(cx)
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
            .limits(ws_limits())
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
struct SkipServerTrustVerification(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for SkipServerTrustVerification {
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use http::header::HOST;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, split};

    #[tokio::test]
    async fn websocket_upgrade_carries_first_write_only_when_it_fits() {
        let first = b"\xfb\xff";
        let second = b"next";
        for (limit, expected_header, expected_frame) in
            [(1, None, &first[..]), (2, Some("-_8"), &second[..])]
        {
            let (client_stream, server_stream) = duplex(1024);
            let path = format!("tunnel?z=last&ed={limit}&a=first");
            let transport = crate::TransportConfig {
                ws: true,
                ws_path: Some(path),
                sni: Some("unused.example".into()),
                ..Default::default()
            }
            .build("::1")
            .unwrap()
            .unwrap();
            let client = async {
                let stream = transport.wrap(Box::new(client_stream)).await.unwrap();
                let (mut reader, mut writer) = split(stream);
                let mut byte = [0];
                assert!(futures::poll!(std::pin::pin!(reader.read(&mut byte))).is_pending());
                writer.flush().await.unwrap();
                let reader_task = tokio::spawn(async move { reader.read_u8().await.unwrap() });
                writer.write_all(first).await.unwrap();
                writer.write_all(second).await.unwrap();
                writer.flush().await.unwrap();
                assert_eq!(reader_task.await.unwrap(), b'!');
            };
            let server = async {
                let (request, mut stream) =
                    ServerBuilder::new().accept(server_stream).await.unwrap();
                assert_eq!(request.uri().to_string(), "/tunnel?a=first&z=last");
                assert_eq!(request.headers()[HOST], "[::1]");
                let header = request.headers().get(SEC_WEBSOCKET_PROTOCOL);
                assert_eq!(header.map(|value| value.to_str().unwrap()), expected_header);
                let message = stream.next().await.unwrap().unwrap();
                assert!(message.is_binary());
                assert_eq!(message.into_payload().as_ref(), expected_frame);
                stream.send(Message::binary(&b"!"[..])).await.unwrap();
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(client, server);
            })
            .await
            .unwrap();
        }
    }
}
