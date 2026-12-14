//! Native `simple-obfs` (`obfs=http` and `obfs=tls`) stream transports compatible with
//! shadowsocks-libev `obfs-local`, Clash/Mihomo, and sing-box.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::{Buf, BufMut, BytesMut};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::dialer::BoxStream;
use crate::error::{ProxyError, ProxyResult};
use crate::transport::StreamTransport;

const MAX_OBFS_HTTP_HEADER_LEN: usize = 16 * 1024;
const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;
/// Leave headroom inside the ClientHello TLS record (max 16384B) for handshake framing and SNI.
const MAX_OBFS_TLS_FIRST_CHUNK: usize = 15_360;
/// Maximum allowed length for a `simple-obfs` `obfs_host` value (RFC 1035 hostname limit).
pub const MAX_OBFS_HOST_LEN: usize = 253;

/// Validates a `simple-obfs` `obfs_host` value against HTTP CRLF/header injection
/// and oversized TLS SNI payloads.
pub fn validate_obfs_host(host: &str) -> ProxyResult<()> {
    if host.is_empty() {
        return Err(ProxyError::Config("obfs_host must not be empty".into()));
    }
    if host.len() > MAX_OBFS_HOST_LEN {
        return Err(ProxyError::Config(format!(
            "obfs_host length {} exceeds maximum {MAX_OBFS_HOST_LEN} bytes",
            host.len()
        )));
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(ProxyError::Config(
            "obfs_host contains invalid characters (only ASCII alphanumeric, '.', '-', ':' allowed)"
                .into(),
        ));
    }
    Ok(())
}

const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;

const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;

const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_EXT_SESSION_TICKET: u16 = 0x0023;

/// `simple-obfs` obfuscation mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObfsMode {
    Http,
    Tls,
}

impl ObfsMode {
    pub fn parse(raw: &str) -> ProxyResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "tls" => Ok(Self::Tls),
            other => Err(ProxyError::Config(format!(
                "unsupported simple-obfs mode '{other}' (expected 'http' or 'tls')"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tls => "tls",
        }
    }
}

impl fmt::Display for ObfsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// simple-obfs HTTP (client & server)
// ---------------------------------------------------------------------------

/// Client-side `simple-obfs` HTTP (`obfs=http`) transport.
///
/// Wraps the first write in an HTTP/1.1 WebSocket-style upgrade request carrying the
/// initial payload after `\r\n\r\n`, and strips the peer's HTTP response header up to
/// `\r\n\r\n` on the first read. All subsequent reads and writes pass raw bytes.
#[derive(Clone, Debug)]
pub struct ObfsHttpClientTransport {
    host: String,
}

impl ObfsHttpClientTransport {
    pub fn new(host: impl Into<String>) -> Self {
        Self { host: host.into() }
    }

    pub fn host(&self) -> &str {
        &self.host
    }
}

#[async_trait]
impl StreamTransport for ObfsHttpClientTransport {
    async fn wrap(&self, stream: BoxStream) -> ProxyResult<BoxStream> {
        validate_obfs_host(&self.host)?;
        Ok(Box::new(ObfsHttpStream::new_client(
            stream,
            self.host.clone(),
        )))
    }
}

/// Server-side `simple-obfs` HTTP (`obfs=http`) transport.
///
/// Strips the client's HTTP request header up to `\r\n\r\n` on the first read, and
/// prepends an `HTTP/1.1 101 Switching Protocols` response header to the first write.
#[derive(Clone, Debug, Default)]
pub struct ObfsHttpServerTransport;

impl ObfsHttpServerTransport {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StreamTransport for ObfsHttpServerTransport {
    async fn wrap(&self, stream: BoxStream) -> ProxyResult<BoxStream> {
        Ok(Box::new(ObfsHttpStream::new_server(stream)))
    }
}

enum HttpRole {
    Client { host: String },
    Server,
}

enum HttpReadState {
    ReadingHeader { buf: BytesMut },
    DrainingRemainder { buf: BytesMut },
    Raw,
}

struct ObfsHttpStream {
    inner: BoxStream,
    role: HttpRole,
    read_state: HttpReadState,
    header_written: bool,
    write_buf: BytesMut,
}

impl ObfsHttpStream {
    fn new_client(inner: BoxStream, host: String) -> Self {
        Self {
            inner,
            role: HttpRole::Client { host },
            read_state: HttpReadState::ReadingHeader {
                buf: BytesMut::with_capacity(512),
            },
            header_written: false,
            write_buf: BytesMut::new(),
        }
    }

    fn new_server(inner: BoxStream) -> Self {
        Self {
            inner,
            role: HttpRole::Server,
            read_state: HttpReadState::ReadingHeader {
                buf: BytesMut::with_capacity(512),
            },
            header_written: false,
            write_buf: BytesMut::new(),
        }
    }

    fn flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on simple-obfs HTTP stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_buf.advance(n);
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn build_first_header(&self) -> String {
        let mut rng = rand::thread_rng();
        match &self.role {
            HttpRole::Client { host } => {
                let mut key_bytes = [0u8; 16];
                rng.fill_bytes(&mut key_bytes);
                let ws_key = BASE64_STANDARD.encode(key_bytes);
                format!(
                    "GET / HTTP/1.1\r\n\
                     Host: {host}\r\n\
                     User-Agent: curl/7.88.1\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Key: {ws_key}\r\n\
                     \r\n"
                )
            }
            HttpRole::Server => {
                let mut accept_bytes = [0u8; 20];
                rng.fill_bytes(&mut accept_bytes);
                let ws_accept = BASE64_STANDARD.encode(accept_bytes);
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Server: nginx/1.24.0\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {ws_accept}\r\n\
                     \r\n"
                )
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

impl AsyncRead for ObfsHttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut this.read_state {
                HttpReadState::Raw => {
                    return Pin::new(&mut this.inner).poll_read(cx, out);
                }
                HttpReadState::DrainingRemainder { buf } => {
                    if buf.is_empty() {
                        this.read_state = HttpReadState::Raw;
                        continue;
                    }
                    let take = buf.len().min(out.remaining());
                    out.put_slice(&buf[..take]);
                    buf.advance(take);
                    if buf.is_empty() {
                        this.read_state = HttpReadState::Raw;
                    }
                    return Poll::Ready(Ok(()));
                }
                HttpReadState::ReadingHeader { buf } => {
                    if let Some(pos) = find_header_end(buf) {
                        buf.advance(pos + 4);
                        let remainder = std::mem::take(buf);
                        if remainder.is_empty() {
                            this.read_state = HttpReadState::Raw;
                        } else {
                            this.read_state = HttpReadState::DrainingRemainder { buf: remainder };
                        }
                        continue;
                    }
                    if buf.len() >= MAX_OBFS_HTTP_HEADER_LEN {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "simple-obfs HTTP header exceeds maximum length",
                        )));
                    }
                    let mut tmp = [0u8; 1024];
                    let to_read = (MAX_OBFS_HTTP_HEADER_LEN - buf.len()).min(tmp.len());
                    let mut rb = ReadBuf::new(&mut tmp[..to_read]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        if buf.is_empty() {
                            this.read_state = HttpReadState::Raw;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before simple-obfs HTTP header terminator",
                        )));
                    }
                    buf.extend_from_slice(rb.filled());
                }
            }
        }
    }
}

impl AsyncWrite for ObfsHttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Poll::Pending = this.flush_write_buf(cx)? {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.header_written {
            let header = this.build_first_header();
            this.write_buf.reserve(header.len() + buf.len());
            this.write_buf.extend_from_slice(header.as_bytes());
            this.write_buf.extend_from_slice(buf);
            this.header_written = true;
            let _ = this.flush_write_buf(cx)?;
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Poll::Pending = this.flush_write_buf(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Poll::Pending = this.flush_write_buf(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// simple-obfs TLS (client & server)
// ---------------------------------------------------------------------------

/// Client-side `simple-obfs` TLS (`obfs=tls`) transport.
///
/// Wraps the first write inside a synthetic TLS 1.2 ClientHello (with SNI set to `host`
/// and payload carried in the SessionTicket extension `0x0023`), and wraps subsequent
/// writes in TLS ApplicationData records (`0x17 0x03 0x03 <len>`). On read, skips the
/// server's ServerHello + ChangeCipherSpec handshake records and unwraps ApplicationData
/// records.
#[derive(Clone, Debug)]
pub struct ObfsTlsClientTransport {
    host: String,
}

impl ObfsTlsClientTransport {
    pub fn new(host: impl Into<String>) -> Self {
        Self { host: host.into() }
    }

    pub fn host(&self) -> &str {
        &self.host
    }
}

#[async_trait]
impl StreamTransport for ObfsTlsClientTransport {
    async fn wrap(&self, stream: BoxStream) -> ProxyResult<BoxStream> {
        validate_obfs_host(&self.host)?;
        Ok(Box::new(ObfsTlsStream::new_client(
            stream,
            self.host.clone(),
        )))
    }
}

/// Server-side `simple-obfs` TLS (`obfs=tls`) transport for tests and inbound endpoints.
#[derive(Clone, Debug, Default)]
pub struct ObfsTlsServerTransport;

impl ObfsTlsServerTransport {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StreamTransport for ObfsTlsServerTransport {
    async fn wrap(&self, stream: BoxStream) -> ProxyResult<BoxStream> {
        Ok(Box::new(ObfsTlsStream::new_server(stream)))
    }
}

enum TlsRole {
    Client { host: String },
    Server,
}

enum TlsReadState {
    ReadingRecordHeader {
        buf: [u8; 5],
        filled: usize,
    },
    ReadingRecordBody {
        content_type: u8,
        remaining: usize,
        buf: BytesMut,
    },
    Eof,
}

struct ObfsTlsStream {
    inner: BoxStream,
    role: TlsRole,
    handshake_read_done: bool,
    read_state: TlsReadState,
    plain_read_buf: BytesMut,
    header_written: bool,
    write_buf: BytesMut,
}

impl ObfsTlsStream {
    fn new_client(inner: BoxStream, host: String) -> Self {
        Self {
            inner,
            role: TlsRole::Client { host },
            handshake_read_done: false,
            read_state: TlsReadState::ReadingRecordHeader {
                buf: [0u8; 5],
                filled: 0,
            },
            plain_read_buf: BytesMut::new(),
            header_written: false,
            write_buf: BytesMut::new(),
        }
    }

    fn new_server(inner: BoxStream) -> Self {
        Self {
            inner,
            role: TlsRole::Server,
            handshake_read_done: false,
            read_state: TlsReadState::ReadingRecordHeader {
                buf: [0u8; 5],
                filled: 0,
            },
            plain_read_buf: BytesMut::new(),
            header_written: false,
            write_buf: BytesMut::new(),
        }
    }

    fn flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on simple-obfs TLS stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_buf.advance(n);
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn unix_secs_u32() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// Build a synthetic TLS 1.2 ClientHello carrying `payload` in SessionTicket (`0x0023`)
/// and `host` in SNI (`0x0000`).
fn encode_obfs_client_hello(host: &str, payload: &[u8], out: &mut BytesMut) {
    let mut rng = rand::thread_rng();

    // Extensions
    let mut exts = BytesMut::with_capacity(payload.len() + host.len() + 64);

    // 1. SessionTicket extension (0x0023) holding the obfuscated first payload chunk
    exts.put_u16(TLS_EXT_SESSION_TICKET);
    exts.put_u16(payload.len() as u16);
    exts.extend_from_slice(payload);

    // 2. SNI extension (0x0000)
    if !host.is_empty() {
        let host_bytes = host.as_bytes();
        exts.put_u16(TLS_EXT_SERVER_NAME);
        exts.put_u16((host_bytes.len() + 5) as u16);
        exts.put_u16((host_bytes.len() + 3) as u16);
        exts.put_u8(0x00); // host_name
        exts.put_u16(host_bytes.len() as u16);
        exts.extend_from_slice(host_bytes);
    }

    // 3. Extended Master Secret (0x0017)
    exts.put_u16(0x0017);
    exts.put_u16(0);

    // 4. EC Point Formats (0x000b)
    exts.put_u16(0x000b);
    exts.put_u16(2);
    exts.put_u8(1);
    exts.put_u8(0);

    // 5. Supported Groups (0x000a): x25519, secp256r1
    exts.put_u16(0x000a);
    exts.put_u16(6);
    exts.put_u16(4);
    exts.put_u16(0x001d);
    exts.put_u16(0x0017);

    // Handshake body (ClientHello)
    const CIPHER_SUITES: &[u16] = &[
        0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0x009e, 0xc024, 0xc028, 0x006b,
        0xc023, 0xc027, 0x0067, 0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033, 0x009d, 0x009c,
        0x003d, 0x003c, 0x0035, 0x002f, 0x00ff,
    ];

    let mut body = BytesMut::with_capacity(2 + 32 + 33 + 2 + CIPHER_SUITES.len() * 2 + 2 + 2 + exts.len());
    // ClientVersion: TLS 1.2 (0x0303)
    body.put_u16(0x0303);
    // Random (4-byte unix time + 28 random bytes)
    body.put_u32(unix_secs_u32());
    let mut rand28 = [0u8; 28];
    rng.fill_bytes(&mut rand28);
    body.extend_from_slice(&rand28);
    // SessionID (32 random bytes)
    body.put_u8(32);
    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id);
    body.extend_from_slice(&session_id);
    // CipherSuites
    body.put_u16((CIPHER_SUITES.len() * 2) as u16);
    for &cs in CIPHER_SUITES {
        body.put_u16(cs);
    }
    // CompressionMethods: null
    body.put_u8(1);
    body.put_u8(0);
    // Extensions
    body.put_u16(exts.len() as u16);
    body.extend_from_slice(&exts);

    // Outer TLS Record: Handshake (0x16), TLS 1.0 (0x0301), length = 4 + body.len()
    let record_len = 4 + body.len();
    out.reserve(5 + record_len);
    out.put_u8(TLS_CONTENT_HANDSHAKE);
    out.put_u16(0x0301);
    out.put_u16(record_len as u16);
    // Handshake header: ClientHello (0x01) + 3-byte length
    out.put_u8(TLS_HANDSHAKE_CLIENT_HELLO);
    let blen = body.len();
    out.put_u8(((blen >> 16) & 0xff) as u8);
    out.put_u8(((blen >> 8) & 0xff) as u8);
    out.put_u8((blen & 0xff) as u8);
    out.extend_from_slice(&body);
}

/// Build a synthetic TLS 1.2 ServerHello + ChangeCipherSpec header.
fn encode_obfs_server_hello(out: &mut BytesMut) {
    let mut rng = rand::thread_rng();
    let mut body = BytesMut::with_capacity(80);
    // ServerVersion: TLS 1.2
    body.put_u16(0x0303);
    // Random (32 bytes)
    body.put_u32(unix_secs_u32());
    let mut rand28 = [0u8; 28];
    rng.fill_bytes(&mut rand28);
    body.extend_from_slice(&rand28);
    // SessionID (32 bytes)
    body.put_u8(32);
    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id);
    body.extend_from_slice(&session_id);
    // CipherSuite: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (0xc030)
    body.put_u16(0xc030);
    // CompressionMethod: null
    body.put_u8(0x00);
    // Extensions: Extended Master Secret (0x0017) + Renegotiation Info (0xff01)
    body.put_u16(9);
    body.put_u16(0x0017);
    body.put_u16(0);
    body.put_u16(0xff01);
    body.put_u16(1);
    body.put_u8(0);

    // ServerHello TLS record
    let record_len = 4 + body.len();
    out.reserve(5 + record_len + 6);
    out.put_u8(TLS_CONTENT_HANDSHAKE);
    out.put_u16(0x0303);
    out.put_u16(record_len as u16);
    out.put_u8(TLS_HANDSHAKE_SERVER_HELLO);
    let blen = body.len();
    out.put_u8(((blen >> 16) & 0xff) as u8);
    out.put_u8(((blen >> 8) & 0xff) as u8);
    out.put_u8((blen & 0xff) as u8);
    out.extend_from_slice(&body);

    // ChangeCipherSpec record (6 bytes)
    out.put_u8(TLS_CONTENT_CHANGE_CIPHER_SPEC);
    out.put_u16(0x0303);
    out.put_u16(1);
    out.put_u8(0x01);
}

fn encode_tls_app_data(payload: &[u8], out: &mut BytesMut) {
    for chunk in payload.chunks(MAX_TLS_RECORD_PAYLOAD) {
        out.reserve(5 + chunk.len());
        out.put_u8(TLS_CONTENT_APPLICATION_DATA);
        out.put_u16(0x0303);
        out.put_u16(chunk.len() as u16);
        out.extend_from_slice(chunk);
    }
}

/// Extract the SessionTicket (`0x0023`) extension payload from a TLS ClientHello handshake body.
fn extract_session_ticket_from_client_hello(record_body: &[u8]) -> io::Result<&[u8]> {
    if record_body.len() < 4 || record_body[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected TLS ClientHello in simple-obfs TLS stream",
        ));
    }
    let hs_len = ((record_body[1] as usize) << 16)
        | ((record_body[2] as usize) << 8)
        | (record_body[3] as usize);
    let mut cursor = record_body
        .get(4..4 + hs_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated TLS ClientHello"))?;

    // Version (2) + Random (32)
    if cursor.len() < 34 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TLS ClientHello fixed fields",
        ));
    }
    cursor = &cursor[34..];

    // SessionID
    if cursor.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TLS ClientHello session id",
        ));
    }
    let sid_len = cursor[0] as usize;
    cursor = cursor
        .get(1 + sid_len..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid session id length"))?;

    // CipherSuites
    if cursor.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TLS cipher suites",
        ));
    }
    let cs_len = u16::from_be_bytes([cursor[0], cursor[1]]) as usize;
    cursor = cursor
        .get(2 + cs_len..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid cipher suites length"))?;

    // CompressionMethods
    if cursor.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TLS compression methods",
        ));
    }
    let comp_len = cursor[0] as usize;
    cursor = cursor
        .get(1 + comp_len..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid compression length"))?;

    // Extensions
    if cursor.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing TLS ClientHello extensions",
        ));
    }
    let ext_total = u16::from_be_bytes([cursor[0], cursor[1]]) as usize;
    let mut exts = cursor
        .get(2..2 + ext_total)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated TLS extensions"))?;

    while exts.len() >= 4 {
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        let ext_data = exts.get(4..4 + ext_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated TLS extension body")
        })?;
        if ext_type == TLS_EXT_SESSION_TICKET {
            return Ok(ext_data);
        }
        exts = &exts[4 + ext_len..];
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "simple-obfs TLS ClientHello missing SessionTicket (0x0023) extension",
    ))
}

impl AsyncRead for ObfsTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !this.plain_read_buf.is_empty() {
                let take = this.plain_read_buf.len().min(out.remaining());
                out.put_slice(&this.plain_read_buf[..take]);
                this.plain_read_buf.advance(take);
                return Poll::Ready(Ok(()));
            }

            match &mut this.read_state {
                TlsReadState::Eof => return Poll::Ready(Ok(())),
                TlsReadState::ReadingRecordHeader { buf, filled } => {
                    while *filled < 5 {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            if *filled == 0 {
                                this.read_state = TlsReadState::Eof;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated simple-obfs TLS record header",
                            )));
                        }
                        *filled += n;
                    }
                    let content_type = buf[0];
                    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                    this.read_state = TlsReadState::ReadingRecordBody {
                        content_type,
                        remaining: rec_len,
                        buf: BytesMut::with_capacity(rec_len),
                    };
                }
                TlsReadState::ReadingRecordBody {
                    content_type,
                    remaining,
                    buf,
                } => {
                    while *remaining > 0 {
                        let mut tmp = [0u8; 4096];
                        let to_read = (*remaining).min(tmp.len());
                        let mut rb = ReadBuf::new(&mut tmp[..to_read]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated simple-obfs TLS record body",
                            )));
                        }
                        buf.extend_from_slice(rb.filled());
                        *remaining -= n;
                    }

                    let rec_type = *content_type;
                    let rec_body = std::mem::take(buf);
                    this.read_state = TlsReadState::ReadingRecordHeader {
                        buf: [0u8; 5],
                        filled: 0,
                    };

                    match (&this.role, this.handshake_read_done, rec_type) {
                        // Server first record: ClientHello carrying payload in SessionTicket
                        (TlsRole::Server, false, TLS_CONTENT_HANDSHAKE) => {
                            let ticket = extract_session_ticket_from_client_hello(&rec_body)?;
                            this.plain_read_buf.extend_from_slice(ticket);
                            this.handshake_read_done = true;
                        }
                        // Client initial handshake: skip ServerHello and ChangeCipherSpec
                        (
                            TlsRole::Client { .. },
                            false,
                            TLS_CONTENT_HANDSHAKE | TLS_CONTENT_CHANGE_CIPHER_SPEC,
                        ) => {
                            continue;
                        }
                        // Application Data (both client and server)
                        (_, _, TLS_CONTENT_APPLICATION_DATA) => {
                            this.handshake_read_done = true;
                            this.plain_read_buf.extend_from_slice(&rec_body);
                        }
                        _ => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected simple-obfs TLS record type 0x{rec_type:02x}"),
                            )));
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for ObfsTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Poll::Pending = this.flush_write_buf(cx)? {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if !this.header_written {
            match &this.role {
                TlsRole::Client { host } => {
                    let first_len = buf.len().min(MAX_OBFS_TLS_FIRST_CHUNK);
                    encode_obfs_client_hello(host, &buf[..first_len], &mut this.write_buf);
                    if first_len < buf.len() {
                        encode_tls_app_data(&buf[first_len..], &mut this.write_buf);
                    }
                }
                TlsRole::Server => {
                    encode_obfs_server_hello(&mut this.write_buf);
                    encode_tls_app_data(buf, &mut this.write_buf);
                }
            }
            this.header_written = true;
        } else {
            encode_tls_app_data(buf, &mut this.write_buf);
        }

        let _ = this.flush_write_buf(cx)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Poll::Pending = this.flush_write_buf(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Poll::Pending = this.flush_write_buf(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn obfs_http_roundtrip_with_split_io_and_large_payload() {
        let (client_raw, server_raw) = tokio::io::duplex(256);
        let client_transport = ObfsHttpClientTransport::new("cdn.example.com");
        let server_transport = ObfsHttpServerTransport::new();

        let client = client_transport.wrap(Box::new(client_raw)).await.unwrap();
        let server = server_transport.wrap(Box::new(server_raw)).await.unwrap();

        let client_payload: Vec<u8> = (0..80_000).map(|i| (i % 251) as u8).collect();
        let server_payload: Vec<u8> = (0..75_000).map(|i| ((i * 7) % 251) as u8).collect();

        let c_payload = client_payload.clone();
        let s_payload = server_payload.clone();

        let (mut c_rd, mut c_wr) = tokio::io::split(client);
        let (mut s_rd, mut s_wr) = tokio::io::split(server);

        let c_write = tokio::spawn(async move {
            // Send first chunk small, then large remainder
            c_wr.write_all(&c_payload[..17]).await.unwrap();
            c_wr.flush().await.unwrap();
            c_wr.write_all(&c_payload[17..]).await.unwrap();
            c_wr.shutdown().await.unwrap();
        });
        let c_read = tokio::spawn(async move {
            let mut got = Vec::new();
            c_rd.read_to_end(&mut got).await.unwrap();
            got
        });
        let s_read = tokio::spawn(async move {
            let mut got = Vec::new();
            let mut first = [0u8; 17];
            s_rd.read_exact(&mut first).await.unwrap();
            got.extend_from_slice(&first);
            s_rd.read_to_end(&mut got).await.unwrap();
            got
        });
        let s_write = tokio::spawn(async move {
            s_wr.write_all(&s_payload[..33]).await.unwrap();
            s_wr.flush().await.unwrap();
            s_wr.write_all(&s_payload[33..]).await.unwrap();
            s_wr.shutdown().await.unwrap();
        });

        let (cw, cr, sr, sw) = tokio::join!(c_write, c_read, s_read, s_write);
        cw.unwrap();
        sw.unwrap();
        assert_eq!(sr.unwrap(), client_payload);
        assert_eq!(cr.unwrap(), server_payload);
    }

    #[tokio::test]
    async fn obfs_http_wire_format_contains_expected_headers() {
        let (client_raw, mut wire) = tokio::io::duplex(4096);
        let mut client = ObfsHttpClientTransport::new("static.example.com")
            .wrap(Box::new(client_raw))
            .await
            .unwrap();

        client.write_all(b"HELLO-SS").await.unwrap();
        client.write_all(b"-RAW-TAIL").await.unwrap();
        client.shutdown().await.unwrap();

        let mut on_wire = Vec::new();
        wire.read_to_end(&mut on_wire).await.unwrap();

        let sep = find_header_end(&on_wire).expect("HTTP header separator present");
        let hdr = std::str::from_utf8(&on_wire[..sep]).unwrap();
        assert!(hdr.starts_with("GET / HTTP/1.1\r\n"));
        assert!(hdr.contains("Host: static.example.com\r\n"));
        assert!(hdr.contains("Upgrade: websocket\r\n"));
        assert!(hdr.contains("Connection: Upgrade\r\n"));
        assert!(hdr.contains("Sec-WebSocket-Key: "));
        assert!(!hdr.contains("Content-Length:"));
        assert_eq!(&on_wire[sep + 4..], b"HELLO-SS-RAW-TAIL");
    }

    #[tokio::test]
    async fn obfs_tls_roundtrip_with_large_payload() {
        let (client_raw, server_raw) = tokio::io::duplex(512);
        let mut client = ObfsTlsClientTransport::new("assets.example.com")
            .wrap(Box::new(client_raw))
            .await
            .unwrap();
        let mut server = ObfsTlsServerTransport::new()
            .wrap(Box::new(server_raw))
            .await
            .unwrap();

        let client_payload: Vec<u8> = (0..70_000).map(|i| ((i * 3) % 253) as u8).collect();
        let server_payload: Vec<u8> = (0..66_000).map(|i| ((i * 11) % 253) as u8).collect();

        let c_payload = client_payload.clone();
        let c_len = client_payload.len();
        let s_payload = server_payload.clone();

        let c_task = tokio::spawn(async move {
            client.write_all(&c_payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            got
        });

        let s_task = tokio::spawn(async move {
            let mut got = vec![0u8; c_len];
            server.read_exact(&mut got).await.unwrap();
            server.write_all(&s_payload).await.unwrap();
            server.shutdown().await.unwrap();
            got
        });

        let (c_got, s_got) = tokio::join!(c_task, s_task);
        assert_eq!(s_got.unwrap(), client_payload);
        assert_eq!(c_got.unwrap(), server_payload);
    }

    #[tokio::test]
    async fn obfs_tls_wire_format_is_client_hello_with_sni_and_session_ticket() {
        let (client_raw, mut wire) = tokio::io::duplex(4096);
        let mut client = ObfsTlsClientTransport::new("sni.example.com")
            .wrap(Box::new(client_raw))
            .await
            .unwrap();

        client.write_all(b"FIRST-CHUNK").await.unwrap();
        client.write_all(b"SECOND").await.unwrap();
        client.shutdown().await.unwrap();

        let mut on_wire = Vec::new();
        wire.read_to_end(&mut on_wire).await.unwrap();

        // First record: Handshake (0x16), TLS 1.0 (0x0301)
        assert_eq!(on_wire[0], TLS_CONTENT_HANDSHAKE);
        assert_eq!(&on_wire[1..3], &[0x03, 0x01]);
        let rec1_len = u16::from_be_bytes([on_wire[3], on_wire[4]]) as usize;
        let rec1_body = &on_wire[5..5 + rec1_len];
        assert_eq!(
            extract_session_ticket_from_client_hello(rec1_body).unwrap(),
            b"FIRST-CHUNK"
        );
        // SNI appears in the ClientHello record
        assert!(rec1_body.windows(15).any(|w| w == b"sni.example.com"));

        // Second record: ApplicationData (0x17), TLS 1.2 (0x0303)
        let rec2 = &on_wire[5 + rec1_len..];
        assert_eq!(rec2[0], TLS_CONTENT_APPLICATION_DATA);
        assert_eq!(&rec2[1..3], &[0x03, 0x03]);
        assert_eq!(u16::from_be_bytes([rec2[3], rec2[4]]), 6);
        assert_eq!(&rec2[5..11], b"SECOND");
    }

    #[tokio::test]
    async fn obfs_http_plus_ss_aead_aes128_full_tcp_roundtrip() {
        use crate::dialer::ProxyConnector;
        use crate::protocol::ss_aead::{SsAeadCipher, SsAeadConnector, SsAeadServer};
        use crate::target::ProxyTarget;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let password = "synthetic-obfs-ss-password";
        let server_ss = SsAeadServer::new(SsAeadCipher::Aes128Gcm, password);
        let client_ss = SsAeadConnector::new(SsAeadCipher::Aes128Gcm, password);

        // Large payload > 64 KiB to exercise multiple AEAD chunks after raw transition
        let client_payload: Vec<u8> = (0..80_000).map(|i| ((i * 5 + 3) % 251) as u8).collect();
        let server_payload: Vec<u8> = (0..72_000).map(|i| ((i * 13 + 7) % 251) as u8).collect();
        let expected_target = ProxyTarget::domain("target.example.com", 443).unwrap();

        let s_payload = server_payload.clone();
        let s_expected_target = expected_target.clone();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let obfs = ObfsHttpServerTransport::new()
                .wrap(Box::new(tcp))
                .await
                .unwrap();
            let (target, stream) = server_ss.accept(obfs).await.unwrap();
            assert_eq!(target, s_expected_target);

            let (mut rd, mut wr) = tokio::io::split(stream);
            let read_task = tokio::spawn(async move {
                let mut got = Vec::new();
                rd.read_to_end(&mut got).await.unwrap();
                got
            });
            let write_task = tokio::spawn(async move {
                wr.write_all(&s_payload[..29]).await.unwrap();
                wr.flush().await.unwrap();
                wr.write_all(&s_payload[29..]).await.unwrap();
                wr.shutdown().await.unwrap();
            });
            let (got, _) = tokio::join!(read_task, write_task);
            got.unwrap()
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let obfs = ObfsHttpClientTransport::new("cdn.example.com")
            .wrap(Box::new(tcp))
            .await
            .unwrap();
        let stream = client_ss.connect(obfs, &expected_target).await.unwrap();

        let (mut rd, mut wr) = tokio::io::split(stream);
        let c_payload = client_payload.clone();
        let c_write = tokio::spawn(async move {
            wr.write_all(&c_payload[..19]).await.unwrap();
            wr.flush().await.unwrap();
            wr.write_all(&c_payload[19..]).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let c_read = tokio::spawn(async move {
            let mut got = Vec::new();
            rd.read_to_end(&mut got).await.unwrap();
            got
        });

        let (cw, cr, sr) = tokio::join!(c_write, c_read, server_task);
        cw.unwrap();
        assert_eq!(sr.unwrap(), client_payload);
        assert_eq!(cr.unwrap(), server_payload);
    }

    #[tokio::test]
    async fn obfs_host_rejects_crlf_whitespace_empty_and_oversized_hosts() {
        assert!(validate_obfs_host("cdn.example.com").is_ok());
        assert!(validate_obfs_host("cdn.example.com:8443").is_ok());
        assert!(validate_obfs_host(&"a".repeat(253)).is_ok());

        // Empty
        assert!(validate_obfs_host("").is_err());
        // CRLF injection
        let crlf_host = "cdn.example.com\r\nX-Injected: evil";
        assert!(validate_obfs_host(crlf_host).is_err());
        assert!(validate_obfs_host("cdn.example.com\nX-Injected: 1").is_err());
        assert!(validate_obfs_host("cdn.example.com evil").is_err());
        // Oversized (>253 bytes)
        let oversized_host = "a".repeat(300);
        assert!(validate_obfs_host(&oversized_host).is_err());

        // Both HTTP and TLS transports enforce validation in wrap()
        let (a, _b) = tokio::io::duplex(64);
        assert!(
            ObfsHttpClientTransport::new(crlf_host)
                .wrap(Box::new(a))
                .await
                .is_err()
        );
        let (c, _d) = tokio::io::duplex(64);
        assert!(
            ObfsTlsClientTransport::new(&oversized_host)
                .wrap(Box::new(c))
                .await
                .is_err()
        );
    }
}
