use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};

use crate::error::{ProxyError, ProxyResult};
use crate::target::ProxyTarget;

/// Object-safe bidirectional async byte stream used across all proxy hops and transports.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Boxed bidirectional async byte stream.
pub type BoxStream = Box<dyn AsyncStream>;

/// Callback invoked on a newly created OS socket before `connect()`.
/// Allows EasyTier to inject `SO_MARK`, `SO_BINDTODEVICE`, `IP_BOUND_IF`, etc.
/// to bypass local TUN routing loops.
pub type SocketHook = Arc<dyn Fn(&Socket) -> io::Result<()> + Send + Sync>;

/// Options passed to [`TcpBaseDialer`] when establishing the first-hop TCP connection.
#[derive(Clone, Default)]
pub struct SocketContext {
    /// Optional pre-connect socket configuration hook (e.g. fwmark / bind-device).
    pub socket_hook: Option<SocketHook>,
    /// Optional TCP connect timeout.
    pub connect_timeout: Option<Duration>,
    /// Enable `TCP_NODELAY` on the connected stream (default: `true`).
    pub nodelay: bool,
}

impl SocketContext {
    pub fn new() -> Self {
        Self {
            socket_hook: None,
            connect_timeout: Some(Duration::from_secs(15)),
            nodelay: true,
        }
    }

    pub fn with_socket_hook(mut self, hook: SocketHook) -> Self {
        self.socket_hook = Some(hook);
        self
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    pub fn with_nodelay(mut self, nodelay: bool) -> Self {
        self.nodelay = nodelay;
        self
    }
}

impl fmt::Debug for SocketContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocketContext")
            .field("has_socket_hook", &self.socket_hook.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .field("nodelay", &self.nodelay)
            .finish()
    }
}

/// Establishes the underlying raw transport connection to the first hop in a proxy chain.
#[async_trait]
pub trait BaseDialer: Send + Sync {
    async fn dial(&self, target: &ProxyTarget) -> ProxyResult<BoxStream>;
}

/// Default TCP [`BaseDialer`] that supports [`SocketContext`] pre-connect hooks.
#[derive(Clone, Debug)]
pub struct TcpBaseDialer {
    ctx: SocketContext,
}

impl Default for TcpBaseDialer {
    fn default() -> Self {
        Self::new(SocketContext::new())
    }
}

impl TcpBaseDialer {
    pub fn new(ctx: SocketContext) -> Self {
        Self { ctx }
    }

    async fn connect_addr(&self, addr: SocketAddr) -> ProxyResult<TcpStream> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_nonblocking(true)?;
        if let Some(hook) = &self.ctx.socket_hook {
            hook(&sock)?;
        }

        let std_stream: std::net::TcpStream = sock.into();
        let tcp_socket = TcpSocket::from_std_stream(std_stream);
        let fut = tcp_socket.connect(addr);
        let stream = if let Some(timeout) = self.ctx.connect_timeout {
            tokio::time::timeout(timeout, fut)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"))??
        } else {
            fut.await?
        };
        let _ = stream.set_nodelay(self.ctx.nodelay);
        Ok(stream)
    }
}

#[async_trait]
impl BaseDialer for TcpBaseDialer {
    async fn dial(&self, target: &ProxyTarget) -> ProxyResult<BoxStream> {
        match target {
            ProxyTarget::SocketAddr(addr) => {
                let stream = self.connect_addr(*addr).await?;
                Ok(Box::new(stream))
            }
            ProxyTarget::Domain(host, port) => {
                let mut last_err = None;
                let addrs = tokio::net::lookup_host((host.as_str(), *port)).await?;
                for addr in addrs {
                    match self.connect_addr(addr).await {
                        Ok(stream) => return Ok(Box::new(stream)),
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap_or_else(|| {
                    ProxyError::InvalidTarget(format!("DNS resolved no addresses for {host}:{port}"))
                }))
            }
        }
    }
}

/// Upgrades an existing stream into a tunnel to `target` using a proxy protocol
/// (e.g., SOCKS5, HTTP CONNECT, Shadowsocks-2022, VLESS).
#[async_trait]
pub trait ProxyConnector: Send + Sync {
    async fn connect(&self, stream: BoxStream, target: &ProxyTarget) -> ProxyResult<BoxStream>;
}

/// Wraps a stream with already-read prefix bytes that are yielded before reading
/// from the underlying stream. Useful when protocol handshakes over-read bytes
/// (e.g., HTTP CONNECT header parsing or VLESS server fallback).
pub struct PrefixedStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let to_copy = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..to_copy]);
            self.prefix.advance(to_copy);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
