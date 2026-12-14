use std::{net::SocketAddr, sync::Arc};
#[cfg(unix)]
use std::path::PathBuf;

use anyhow::Context;
use async_trait::async_trait;
use cidr::IpCidr;
#[cfg(feature = "management")]
use easytier_core::management::ManagementServer;
use easytier_core::{
    connectivity::protocol::raw::TunnelDialer,
    management::ReadOnlyManagementServer,
    rpc::standalone::StandAloneClient,
    socket::SocketListener,
    tunnel::Tunnel,
};
use url::Url;

#[cfg(unix)]
use crate::rpc_service::uds::{
    UnixRpcDialer, UnixRpcListener, default_uds_socket_path, unix_path_to_url, url_to_unix_path,
};
#[cfg(feature = "management")]
use crate::{
    instance::config_storage::NativeConfigFileStorage, rpc_service::logger::NativeLoggerControl,
    web_client::DefaultHooks,
};
use crate::{
    instance::factory::NativeInstanceManager,
    proto::{
        rpc::standalone::{
            RuntimeRpcDialer, RuntimeRpcListener, runtime_rpc_dialer, runtime_rpc_listener,
        },
        rpc_types::error::Error,
    },
    tunnel::{IpScheme, TunnelScheme},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcPortalEndpoint {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

#[derive(Debug)]
pub enum RpcPortalListener {
    Tcp(RuntimeRpcListener),
    #[cfg(unix)]
    Unix(UnixRpcListener),
}

impl RpcPortalListener {
    pub fn from_endpoint(endpoint: RpcPortalEndpoint) -> anyhow::Result<Self> {
        match endpoint {
            RpcPortalEndpoint::Tcp(addr) => Ok(Self::Tcp(runtime_rpc_listener(addr))),
            #[cfg(unix)]
            RpcPortalEndpoint::Unix(path) => Ok(Self::Unix(UnixRpcListener::new(path)?)),
        }
    }
}

#[async_trait]
impl SocketListener for RpcPortalListener {
    type Accepted = Box<dyn Tunnel>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        match self {
            Self::Tcp(listener) => listener.listen().await,
            #[cfg(unix)]
            Self::Unix(listener) => listener.listen().await,
        }
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        match self {
            Self::Tcp(listener) => listener.accept().await,
            #[cfg(unix)]
            Self::Unix(listener) => listener.accept().await,
        }
    }

    fn local_url(&self) -> Url {
        match self {
            Self::Tcp(listener) => listener.local_url(),
            #[cfg(unix)]
            Self::Unix(listener) => listener.local_url(),
        }
    }
}

pub enum RpcPortalDialer {
    Tcp(RuntimeRpcDialer),
    #[cfg(unix)]
    Unix(UnixRpcDialer),
}

#[async_trait]
impl TunnelDialer for RpcPortalDialer {
    async fn connect(&self) -> anyhow::Result<Box<dyn Tunnel>> {
        match self {
            Self::Tcp(dialer) => dialer.connect().await,
            #[cfg(unix)]
            Self::Unix(dialer) => dialer.connect().await,
        }
    }

    fn remote_url(&self) -> Url {
        match self {
            Self::Tcp(dialer) => dialer.remote_url(),
            #[cfg(unix)]
            Self::Unix(dialer) => dialer.remote_url(),
        }
    }
}

pub type RpcPortalClient = StandAloneClient<RpcPortalDialer>;

pub fn rpc_portal_dialer(remote_url: Url) -> anyhow::Result<RpcPortalDialer> {
    match TunnelScheme::try_from(&remote_url) {
        Ok(TunnelScheme::Ip(IpScheme::Tcp)) => {
            Ok(RpcPortalDialer::Tcp(runtime_rpc_dialer(remote_url)))
        }
        #[cfg(unix)]
        Ok(TunnelScheme::Unix) => Ok(RpcPortalDialer::Unix(UnixRpcDialer::new(remote_url)?)),
        _ => anyhow::bail!("unsupported RPC portal URL scheme: {remote_url}"),
    }
}

pub fn rpc_portal_client(remote_url: Url) -> anyhow::Result<RpcPortalClient> {
    Ok(StandAloneClient::new(rpc_portal_dialer(remote_url)?))
}

/// Resolves the RPC portal URL for `easytier-cli`.
///
/// - When `explicit` is provided, accepts `unix:///...`, `tcp://...`, a bare port
///   (resolved to `127.0.0.1:<port>`), or a `SocketAddr`.
/// - When `explicit` is omitted on Unix, prefers the default UDS socket if it
///   exists, and falls back to `tcp://127.0.0.1:15888`.
pub fn resolve_cli_rpc_portal_url(explicit: Option<&str>) -> anyhow::Result<Url> {
    #[cfg(unix)]
    let default_uds = Some(default_uds_socket_path());
    #[cfg(not(unix))]
    let default_uds: Option<std::path::PathBuf> = None;

    resolve_cli_rpc_portal_url_with_default_uds(explicit, default_uds.as_deref())
}

fn resolve_cli_rpc_portal_url_with_default_uds(
    explicit: Option<&str>,
    default_uds_path: Option<&std::path::Path>,
) -> anyhow::Result<Url> {
    if let Some(raw) = explicit {
        if raw.starts_with("unix://") {
            #[cfg(unix)]
            {
                let url = Url::parse(raw).context("failed to parse unix:// rpc portal URL")?;
                let _ = url_to_unix_path(&url)?;
                return Ok(url);
            }
            #[cfg(not(unix))]
            {
                anyhow::bail!("unix:// RPC portal is only supported on Unix platforms");
            }
        }
        if raw.starts_with("tcp://") {
            let url = Url::parse(raw).context("failed to parse tcp:// rpc portal URL")?;
            return Ok(url);
        }
        if let Ok(port) = raw.parse::<u16>() {
            return Url::parse(&format!("tcp://127.0.0.1:{port}"))
                .context("failed to build tcp:// rpc portal URL");
        }
        let addr: SocketAddr = raw
            .parse()
            .with_context(|| format!("failed to parse rpc portal address: {raw}"))?;
        return Url::parse(&format!("tcp://{addr}"))
            .context("failed to build tcp:// rpc portal URL");
    }

    #[cfg(unix)]
    if let Some(uds_path) = default_uds_path
        && uds_path.exists()
    {
        return unix_path_to_url(uds_path);
    }
    #[cfg(not(unix))]
    let _ = default_uds_path;

    Ok("tcp://127.0.0.1:15888"
        .parse()
        .expect("default loopback RPC URL should be valid"))
}

#[cfg(feature = "management")]
pub struct ApiRpcServer<T>
where
    T: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    rpc_server: ManagementServer<T>,
}

#[cfg(feature = "management")]
impl ApiRpcServer<RpcPortalListener> {
    pub fn new(
        rpc_portal: Option<String>,
        rpc_portal_whitelist: Option<Vec<IpCidr>>,
        instance_manager: Arc<NativeInstanceManager>,
    ) -> anyhow::Result<Self> {
        let endpoint = parse_rpc_portal_endpoint(rpc_portal)?;
        let listener = RpcPortalListener::from_endpoint(endpoint)?;
        let mut server = Self::from_tunnel(listener, instance_manager);
        server.rpc_server.set_whitelist(rpc_portal_whitelist);

        Ok(server)
    }
}

#[cfg(feature = "management")]
impl<T> ApiRpcServer<T>
where
    T: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    pub fn from_tunnel(tunnel: T, instance_manager: Arc<NativeInstanceManager>) -> Self {
        let rpc_server = ManagementServer::new(
            tunnel,
            instance_manager,
            Arc::new(DefaultHooks),
            Arc::new(NativeConfigFileStorage),
            Arc::new(NativeLoggerControl),
        );
        Self { rpc_server }
    }
}

#[cfg(feature = "management")]
impl<T> ApiRpcServer<T>
where
    T: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    pub async fn serve(mut self) -> Result<Self, Error> {
        self.rpc_server.serve().await?;
        Ok(self)
    }

    pub fn with_rx_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.rpc_server.set_rx_timeout(timeout);
        self
    }
}

pub struct ReadOnlyApiRpcServer<T>
where
    T: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    rpc_server: ReadOnlyManagementServer<T>,
}

impl ReadOnlyApiRpcServer<RpcPortalListener> {
    pub fn new(
        rpc_portal: Option<String>,
        rpc_portal_whitelist: Option<Vec<IpCidr>>,
        instance_manager: Arc<NativeInstanceManager>,
    ) -> anyhow::Result<Self> {
        let endpoint = parse_rpc_portal_endpoint(rpc_portal)?;
        let listener = RpcPortalListener::from_endpoint(endpoint)?;
        let mut server = Self::from_tunnel(listener, instance_manager);
        server.rpc_server.set_whitelist(rpc_portal_whitelist);
        Ok(server)
    }
}

impl<T> ReadOnlyApiRpcServer<T>
where
    T: SocketListener<Accepted = Box<dyn Tunnel>> + 'static,
{
    pub fn from_tunnel(tunnel: T, instance_manager: Arc<NativeInstanceManager>) -> Self {
        Self {
            rpc_server: ReadOnlyManagementServer::new(tunnel, instance_manager),
        }
    }

    pub async fn serve(mut self) -> Result<Self, Error> {
        self.rpc_server.serve().await?;
        Ok(self)
    }

    pub fn with_rx_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.rpc_server.set_rx_timeout(timeout);
        self
    }
}

pub fn parse_rpc_portal_endpoint(rpc_portal: Option<String>) -> anyhow::Result<RpcPortalEndpoint> {
    let Some(raw) = rpc_portal else {
        #[cfg(unix)]
        {
            return Ok(RpcPortalEndpoint::Unix(default_uds_socket_path()));
        }
        #[cfg(not(unix))]
        {
            return Ok(RpcPortalEndpoint::Tcp(parse_rpc_portal(None)?));
        }
    };

    if raw.starts_with("unix://") {
        #[cfg(unix)]
        {
            let url = Url::parse(&raw).context("failed to parse unix:// rpc portal address")?;
            if !matches!(TunnelScheme::try_from(&url), Ok(TunnelScheme::Unix)) {
                anyhow::bail!("invalid unix:// RPC portal URL: {raw}");
            }
            let path = url_to_unix_path(&url)?;
            return Ok(RpcPortalEndpoint::Unix(path));
        }
        #[cfg(not(unix))]
        {
            anyhow::bail!("unix:// RPC portal is only supported on Unix platforms");
        }
    }

    if let Some(rest) = raw.strip_prefix("tcp://") {
        return Ok(RpcPortalEndpoint::Tcp(parse_rpc_portal(Some(
            rest.to_owned(),
        ))?));
    }

    Ok(RpcPortalEndpoint::Tcp(parse_rpc_portal(Some(raw))?))
}

fn parse_rpc_portal(rpc_portal: Option<String>) -> anyhow::Result<SocketAddr> {
    let mut rpc_addr = if let Some(Ok(port)) = rpc_portal.as_ref().map(|s| s.parse::<u16>()) {
        Some(SocketAddr::from(([127, 0, 0, 1], port)))
    } else {
        rpc_portal
            .map(|addr| {
                addr.parse::<SocketAddr>()
                    .context("failed to parse rpc portal address")
            })
            .transpose()?
    };
    select_proper_rpc_port(&mut rpc_addr)?;
    rpc_addr.ok_or_else(|| anyhow::anyhow!("failed to parse rpc portal address"))
}

fn select_proper_rpc_port(addr: &mut Option<SocketAddr>) -> anyhow::Result<()> {
    match addr {
        None => {
            *addr = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
            select_proper_rpc_port(addr)?;
            Ok(())
        }
        Some(addr) => {
            if addr.port() == 0 {
                let Some(port) = crate::utils::find_free_tcp_port(15888..15900) else {
                    tracing::warn!(
                        "No free port found for RPC portal, skipping setting RPC portal"
                    );
                    return Err(anyhow::anyhow!("No free port found for RPC portal"));
                };
                addr.set_port(port);
            }
            Ok(())
        }
    }
}

#[cfg(all(test, feature = "management"))]
mod tests {
    use std::{fmt, net::IpAddr, sync::Arc, time::Duration};

    use easytier_core::{
        rpc::bidirect::BidirectRpcManager,
        socket::SocketListener,
        tunnel::{Tunnel, ring::create_ring_tunnel_pair},
    };
    use tokio::sync::mpsc;

    use crate::{
        instance::factory::native_instance_manager,
        proto::{
            api::logger::{GetLoggerConfigRequest, LoggerRpc, LoggerRpcClientFactory},
            rpc_types::controller::BaseController,
        },
    };

    use super::{
        ApiRpcServer, RpcPortalEndpoint, parse_rpc_portal, parse_rpc_portal_endpoint,
        resolve_cli_rpc_portal_url_with_default_uds, rpc_portal_client,
    };

    #[test]
    fn zero_rpc_portal_is_resolved_before_listener_binding() {
        let addr = parse_rpc_portal(Some("0".to_owned())).unwrap();
        assert_ne!(addr.port(), 0);
        assert_eq!(addr.ip(), IpAddr::from([127, 0, 0, 1]));
    }

    #[test]
    fn default_and_bare_port_tcp_portal_always_binds_loopback() {
        let default_tcp = parse_rpc_portal(None).unwrap();
        assert_eq!(default_tcp.ip(), IpAddr::from([127, 0, 0, 1]));
        assert!(!default_tcp.ip().is_unspecified());
        assert_ne!(default_tcp.port(), 0);

        let bare_port = parse_rpc_portal(Some("15888".to_owned())).unwrap();
        assert_eq!(bare_port.ip(), IpAddr::from([127, 0, 0, 1]));
        assert_eq!(bare_port.port(), 15888);
    }

    #[cfg(unix)]
    #[test]
    fn default_rpc_portal_endpoint_uses_uds_on_unix() {
        let endpoint = parse_rpc_portal_endpoint(None).unwrap();
        assert!(matches!(endpoint, RpcPortalEndpoint::Unix(_)));

        let explicit_tcp =
            parse_rpc_portal_endpoint(Some("127.0.0.1:15888".to_owned())).unwrap();
        assert_eq!(
            explicit_tcp,
            RpcPortalEndpoint::Tcp("127.0.0.1:15888".parse().unwrap())
        );
    }

    #[cfg(unix)]
    #[test]
    fn cli_rpc_portal_discovery_prefers_existing_uds_and_falls_back_to_loopback_tcp() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("rpc.sock");

        // When default UDS socket does not exist, fall back to loopback TCP.
        let fallback =
            resolve_cli_rpc_portal_url_with_default_uds(None, Some(&sock_path)).unwrap();
        assert_eq!(fallback.as_str(), "tcp://127.0.0.1:15888");

        // When default UDS socket exists, prefer it automatically.
        std::fs::write(&sock_path, b"").unwrap();
        let discovered =
            resolve_cli_rpc_portal_url_with_default_uds(None, Some(&sock_path)).unwrap();
        assert_eq!(discovered.scheme(), "unix");
        assert_eq!(discovered.path(), sock_path.to_str().unwrap());

        // Explicit flag always overrides auto-discovery.
        let explicit = resolve_cli_rpc_portal_url_with_default_uds(
            Some("127.0.0.1:15999"),
            Some(&sock_path),
        )
        .unwrap();
        assert_eq!(explicit.as_str(), "tcp://127.0.0.1:15999");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn uds_rpc_server_and_client_roundtrip_with_0600_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let sock_dir = dir.path().join("et-rpc");
        let sock_path = sock_dir.join("rpc.sock");
        let sock_url = format!("unix://{}", sock_path.display());

        let server = ApiRpcServer::new(
            Some(sock_url.clone()),
            None,
            Arc::new(native_instance_manager()),
        )
        .unwrap()
        .with_rx_timeout(Some(Duration::from_secs(2)))
        .serve()
        .await
        .unwrap();

        let dir_mode = std::fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "UDS parent directory must be 0700");
        let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600, "UDS socket file must be 0600");

        let mut client = rpc_portal_client(sock_url.parse().unwrap()).unwrap();
        let logger = client
            .scoped_client::<LoggerRpcClientFactory<BaseController>>(String::new())
            .await
            .unwrap();

        tokio::time::timeout(
            Duration::from_secs(2),
            logger.get_logger_config(BaseController::default(), GetLoggerConfigRequest::default()),
        )
        .await
        .unwrap()
        .unwrap();

        drop(server);
        tokio::time::timeout(Duration::from_secs(1), async {
            while sock_path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("UDS socket file should be cleaned up on server drop");
    }

    struct RingListener {
        accepted: mpsc::Receiver<Box<dyn Tunnel>>,
    }

    impl fmt::Debug for RingListener {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.debug_struct("RingListener").finish()
        }
    }

    #[async_trait::async_trait]
    impl SocketListener for RingListener {
        type Accepted = Box<dyn Tunnel>;

        async fn listen(&mut self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
            self.accepted
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("ring test listener closed"))
        }

        fn local_url(&self) -> url::Url {
            "ring://management-test".parse().unwrap()
        }
    }

    #[tokio::test]
    async fn trusted_ring_management_transport_does_not_require_an_ip_host() {
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let (accepted, receiver) = mpsc::channel(1);
        accepted.send(server_tunnel).await.unwrap();
        let server = ApiRpcServer::from_tunnel(
            RingListener { accepted: receiver },
            Arc::new(native_instance_manager()),
        )
        .with_rx_timeout(Some(Duration::from_secs(1)))
        .serve()
        .await
        .unwrap();
        let client = BidirectRpcManager::new().set_rx_timeout(Some(Duration::from_secs(1)));
        client.run_with_tunnel(client_tunnel);
        let logger = client
            .rpc_client()
            .scoped_client::<LoggerRpcClientFactory<BaseController>>(1, 1, String::new());

        tokio::time::timeout(
            Duration::from_secs(1),
            logger.get_logger_config(BaseController::default(), GetLoggerConfigRequest::default()),
        )
        .await
        .unwrap()
        .unwrap();

        drop(server);
    }
}
