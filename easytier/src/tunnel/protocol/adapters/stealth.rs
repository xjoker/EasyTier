use std::{net::SocketAddr, num::NonZeroUsize, sync::Arc, time::Duration};

use anyhow::{Context, bail};
use async_trait::async_trait;
use dashmap::DashMap;
use easytier_core::{
    connectivity::protocol::{
        ServerProtocolAdmission, ServerProtocolUpgrade, ServerProtocolUpgrader,
    },
    socket::{tcp::VirtualTcpSocket as _, udp::UdpSession},
};
use easytier_proxy::protocol::{
    ss2022::Ss2022Server,
    vless::{VlessAcceptOutcome, VlessServer},
};
use url::Url;

use crate::{
    common::global_ctx::ArcGlobalCtx,
    socket::tcp::RuntimeTcpSocket,
    tunnel::proxy_connector::{
        parse_ss2022_url_credentials, parse_vless_url_uuid, wrap_box_stream_as_tunnel,
    },
};

use super::ServerAdapter;

const STEALTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn supports_scheme(scheme: &str) -> bool {
    matches!(scheme, "ss2022" | "vless")
}

/// Server-side protocol upgrader for censorship-resistant inbound listeners:
/// - `ss2022://<method>:<b64_key>@<bind_host>:<port>`
/// - `vless://<uuid>@<bind_host>:<port>[?fallback=<ip:port>]`
#[derive(Default)]
struct StealthServerAdapter {
    /// Cache `Ss2022Server` instances per listener URL so the SIP022 LRU salt
    /// replay filter persists across inbound connections.
    ss2022_servers: DashMap<String, Arc<Ss2022Server>>,
}

pub(super) fn server_adapter(_global_ctx: &ArcGlobalCtx) -> ServerAdapter {
    Arc::new(StealthServerAdapter::default())
}

impl StealthServerAdapter {
    fn get_or_create_ss2022_server(&self, local_url: &Url) -> anyhow::Result<Arc<Ss2022Server>> {
        let key = local_url.as_str().to_owned();
        if let Some(existing) = self.ss2022_servers.get(&key) {
            return Ok(existing.clone());
        }
        let (cipher, psk) = parse_ss2022_url_credentials(local_url)?;
        let server = Arc::new(Ss2022Server::from_base64(cipher, &psk)?);
        self.ss2022_servers.insert(key, server.clone());
        Ok(server)
    }

    async fn upgrade_stream(
        &self,
        socket: RuntimeTcpSocket,
        local_url: Url,
        remote_url: Option<Url>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        let peer_url = remote_url.unwrap_or_else(|| {
            socket
                .peer_addr()
                .ok()
                .and_then(|addr| format!("{}://{addr}", local_url.scheme()).parse().ok())
                .unwrap_or_else(|| local_url.clone())
        });

        match local_url.scheme() {
            "ss2022" => {
                let server = self.get_or_create_ss2022_server(&local_url)?;
                let (_target, decrypted_stream) = tokio::time::timeout(
                    STEALTH_HANDSHAKE_TIMEOUT,
                    server.accept(Box::new(socket)),
                )
                .await
                .context("SIP022 inbound handshake timed out")??;
                let tunnel = wrap_box_stream_as_tunnel(
                    decrypted_stream,
                    "ss2022".to_owned(),
                    Some(local_url),
                    peer_url,
                );
                Ok(ServerProtocolUpgrade::Tunnel(tunnel))
            }
            "vless" => {
                let uuid = parse_vless_url_uuid(&local_url)?;
                let mut server = VlessServer::new([uuid]);
                if let Some((_, fallback_raw)) =
                    local_url.query_pairs().find(|(k, _)| k == "fallback")
                    && !fallback_raw.is_empty()
                {
                    let fallback_addr: SocketAddr = fallback_raw
                        .parse()
                        .with_context(|| format!("invalid VLESS fallback addr: {fallback_raw}"))?;
                    server = server.with_fallback(fallback_addr);
                }

                // Note: if fallback is triggered, `VlessServer::accept` relays until the
                // fallback backend closes the TCP connection, so do not wrap fallback in a
                // short handshake timeout.
                match server.accept(Box::new(socket)).await? {
                    VlessAcceptOutcome::Proxy { stream, .. } => {
                        let tunnel = wrap_box_stream_as_tunnel(
                            stream,
                            "vless".to_owned(),
                            Some(local_url),
                            peer_url,
                        );
                        Ok(ServerProtocolUpgrade::Tunnel(tunnel))
                    }
                    VlessAcceptOutcome::Fallback { fallback_addr } => {
                        bail!(
                            "VLESS probe transparently forwarded to fallback backend {fallback_addr}"
                        )
                    }
                }
            }
            scheme => bail!("unsupported stealth listener scheme: {scheme}"),
        }
    }
}

#[async_trait]
impl ServerProtocolUpgrader<RuntimeTcpSocket> for StealthServerAdapter {
    fn supports_scheme(&self, scheme: &str) -> bool {
        supports_scheme(scheme)
    }

    fn max_pending_tcp_upgrades(&self, scheme: &str) -> Option<NonZeroUsize> {
        supports_scheme(scheme).then_some(NonZeroUsize::MIN)
    }

    async fn upgrade_tcp(
        &self,
        socket: RuntimeTcpSocket,
        local_url: Url,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        self.upgrade_stream(socket, local_url, None).await
    }

    async fn upgrade_udp(
        &self,
        _session: UdpSession,
        local_url: Url,
        _admission: Option<ServerProtocolAdmission>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        bail!("{} protocol requires a TCP transport", local_url.scheme())
    }

    async fn upgrade_byte_stream(
        &self,
        socket: RuntimeTcpSocket,
        local_url: Url,
        remote_url: Option<Url>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        self.upgrade_stream(socket, local_url, remote_url).await
    }
}
