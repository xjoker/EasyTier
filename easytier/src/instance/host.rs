use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use async_trait::async_trait;
use easytier_core::{
    connectivity::{
        composite::{ConnectorEnvironment, ConnectorHostAdapter, ConnectorRuntime},
        transport::ConnectedByteStream,
    },
    socket::{
        NetNamespace, SocketContext,
        tcp::{
            TcpConnectOptions, TcpListenOptions, VirtualTcpListenerFactory, VirtualTcpSocketFactory,
        },
        udp::{PreferredIpv6Source, UdpBindOptions, VirtualUdpSocketFactory},
    },
    tunnel::Tunnel,
};

use crate::{
    common::global_ctx::ArcGlobalCtx,
    host_runtime::{NativeHostRuntime, native_host_runtime},
    proto::peer_rpc::GetIpListResponse,
    socket::{
        tcp::{RuntimeTcpListener, RuntimeTcpSocket},
        udp::RuntimeUdpSocket,
    },
    tunnel::proxy_connector::ProxyTunnelConnector,
};

pub type NativeInstanceHost =
    ConnectorHostAdapter<NativeInstanceConnectorRuntime, NativeInstanceEnvironment>;

/// Instance-scoped connector runtime that delegates raw socket I/O to the
/// process-wide [`NativeHostRuntime`] while wiring outbound proxy chains and
/// stealth tunnels (`?proxy=<profile>`, `ss2022://`, `vless://`) through
/// [`ProxyTunnelConnector`] with this instance's `SocketContext` and config.
pub struct NativeInstanceConnectorRuntime {
    runtime: Arc<NativeHostRuntime>,
    proxy_connector: ProxyTunnelConnector,
}

impl NativeInstanceConnectorRuntime {
    fn new(
        global_ctx: ArcGlobalCtx,
        runtime: Arc<NativeHostRuntime>,
        socket_context: SocketContext,
    ) -> Self {
        Self {
            runtime,
            proxy_connector: ProxyTunnelConnector::new(global_ctx, socket_context),
        }
    }
}

#[async_trait]
impl VirtualTcpSocketFactory for NativeInstanceConnectorRuntime {
    type Socket = RuntimeTcpSocket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        self.runtime.connect_tcp(options).await
    }
}

#[async_trait]
impl VirtualTcpListenerFactory for NativeInstanceConnectorRuntime {
    type Listener = RuntimeTcpListener;

    async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Self::Listener>> {
        self.runtime.bind_tcp(options).await
    }
}

#[async_trait]
impl VirtualUdpSocketFactory for NativeInstanceConnectorRuntime {
    type Socket = RuntimeUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        self.runtime.bind_udp(options).await
    }
}

#[async_trait]
impl ConnectorRuntime for NativeInstanceConnectorRuntime {
    fn supports_external_tunnel(&self, scheme: &str) -> bool {
        ProxyTunnelConnector::supports_scheme(scheme)
            || self.runtime.supports_external_tunnel(scheme)
    }

    async fn connect_external_tunnel(
        &self,
        url: &url::Url,
    ) -> anyhow::Result<Option<Box<dyn Tunnel>>> {
        if ProxyTunnelConnector::supports_url(url) {
            return Ok(Some(self.proxy_connector.connect(url).await?));
        }
        self.runtime.connect_external_tunnel(url).await
    }

    fn has_zone_proxy_for(&self, remote_zone: &str) -> bool {
        self.proxy_connector.has_zone_proxy_for(remote_zone)
    }

    fn zone_proxy_target_parallel(&self, remote_zone: &str) -> usize {
        self.proxy_connector.zone_proxy_target_parallel(remote_zone)
    }

    async fn connect_byte_stream(
        &self,
        url: &url::Url,
    ) -> anyhow::Result<ConnectedByteStream<Self::Socket>> {
        self.runtime.connect_byte_stream(url).await
    }

    async fn local_addr_for_remote(
        &self,
        remote_addr: SocketAddr,
        context: SocketContext,
    ) -> anyhow::Result<SocketAddr> {
        self.runtime
            .local_addr_for_remote(remote_addr, context)
            .await
    }

    async fn collect_ip_addrs(&self, context: &SocketContext) -> GetIpListResponse {
        self.runtime.collect_ip_addrs(context).await
    }

    async fn preferred_ipv6_source(
        &self,
        ip: Ipv6Addr,
        context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        self.runtime.preferred_ipv6_source(ip, context).await
    }
}

/// Instance facts queried by portable connector policy.
///
/// This Adapter never creates or operates sockets. Mechanical network I/O is
/// owned by the process-wide [`NativeHostRuntime`] composed beside it.
pub struct NativeInstanceEnvironment {
    global_ctx: ArcGlobalCtx,
    runtime: Arc<NativeHostRuntime>,
    socket_context: SocketContext,
}

impl NativeInstanceEnvironment {
    fn new(
        global_ctx: ArcGlobalCtx,
        runtime: Arc<NativeHostRuntime>,
        socket_context: SocketContext,
    ) -> Self {
        Self {
            global_ctx,
            runtime,
            socket_context,
        }
    }
}

pub(crate) fn native_instance_host(global_ctx: ArcGlobalCtx) -> Arc<NativeInstanceHost> {
    let runtime = native_host_runtime();
    let socket_context = SocketContext::default()
        .with_socket_mark(global_ctx.get_flags().socket_mark)
        .with_netns(global_ctx.net_ns.name().map(NetNamespace::new));
    let connector_runtime = Arc::new(NativeInstanceConnectorRuntime::new(
        global_ctx.clone(),
        runtime.clone(),
        socket_context.clone(),
    ));
    let environment = Arc::new(NativeInstanceEnvironment::new(
        global_ctx,
        runtime,
        socket_context,
    ));
    Arc::new(ConnectorHostAdapter::new(connector_runtime, environment))
}

impl ConnectorEnvironment for NativeInstanceEnvironment {
    fn socket_context(&self) -> SocketContext {
        self.socket_context.clone()
    }

    fn mapped_listeners(&self) -> Vec<url::Url> {
        self.global_ctx.runtime_mapped_listeners()
    }

    fn is_local_ip(&self, ip: &IpAddr) -> bool {
        self.global_ctx.is_ip_local_virtual_ip(ip)
            || self.runtime.is_local_ip(ip, &self.socket_context)
    }
}
