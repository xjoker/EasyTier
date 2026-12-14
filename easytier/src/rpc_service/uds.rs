use std::{
    fmt,
    os::unix::fs::{FileTypeExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use anyhow::Context as _;
use async_trait::async_trait;
use easytier_core::{
    connectivity::protocol::raw::TunnelDialer,
    socket::SocketListener,
    tunnel::{Tunnel, tcp::TcpTunnelUpgrader},
};
use tokio::net::{UnixListener, UnixStream};
use url::Url;

use crate::{
    proto::common::TunnelInfo,
    socket::tcp::{RuntimeTcpSocket, url_from_unix_socket_addr},
};

/// Returns the default Unix Domain Socket path for the local RPC portal.
///
/// - When running as root (`euid == 0`) and `/run` is a writable directory,
///   returns `/run/easytier/rpc.sock`.
/// - Otherwise returns `${XDG_RUNTIME_DIR:-/tmp}/easytier-<uid>/rpc.sock`.
pub fn default_uds_socket_path() -> PathBuf {
    let euid = current_euid();
    let run_writable = is_dir_writable(Path::new("/run"));
    let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    resolve_default_uds_socket_path(euid, run_writable, xdg_runtime_dir.as_deref())
}

pub(crate) fn resolve_default_uds_socket_path(
    euid: u32,
    run_writable: bool,
    xdg_runtime_dir: Option<&Path>,
) -> PathBuf {
    if euid == 0 && run_writable {
        return PathBuf::from("/run/easytier/rpc.sock");
    }
    let base_dir = xdg_runtime_dir.unwrap_or_else(|| Path::new("/tmp"));
    base_dir.join(format!("easytier-{euid}")).join("rpc.sock")
}

pub fn unix_path_to_url(path: &Path) -> anyhow::Result<Url> {
    let path_str = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Unix socket path is not valid UTF-8: {}", path.display()))?;
    if !path_str.starts_with('/') {
        anyhow::bail!(
            "Unix socket path must be absolute (got {})",
            path.display()
        );
    }
    Url::parse(&format!("unix://{path_str}"))
        .with_context(|| format!("failed to build unix:// URL for {}", path.display()))
}

pub fn url_to_unix_path(url: &Url) -> anyhow::Result<PathBuf> {
    if url.scheme() != "unix" {
        anyhow::bail!("expected unix:// URL, got {url}");
    }
    if url.host_str().is_some_and(|host| !host.is_empty()) {
        anyhow::bail!(
            "unix:// RPC portal URL must use an absolute path without a host (e.g. unix:///run/easytier/rpc.sock), got {url}"
        );
    }
    let path = url.path();
    if path.is_empty() || !path.starts_with('/') {
        anyhow::bail!("unix:// RPC portal URL must contain an absolute path, got {url}");
    }
    Ok(PathBuf::from(path))
}

pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` is thread-safe and has no preconditions.
    unsafe { nix::libc::geteuid() }
}

fn is_dir_writable(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated string.
    unsafe { nix::libc::access(c_path.as_ptr(), nix::libc::W_OK) == 0 }
}

fn verify_peer_uid(peer_uid: u32, expected_uid: u32) -> anyhow::Result<()> {
    if peer_uid == expected_uid || peer_uid == 0 {
        return Ok(());
    }
    anyhow::bail!(
        "unauthorized UDS RPC peer UID {peer_uid} (expected daemon UID {expected_uid} or root)"
    );
}

fn verify_peer_cred(stream: &UnixStream, expected_uid: u32) -> anyhow::Result<u32> {
    let cred = stream
        .peer_cred()
        .context("failed to read peer credentials from Unix socket")?;
    let peer_uid = cred.uid();
    verify_peer_uid(peer_uid, expected_uid)?;
    Ok(peer_uid)
}

fn unix_remote_url(remote_addr: tokio::net::unix::SocketAddr, peer_uid: u32) -> Url {
    url_from_unix_socket_addr(remote_addr).unwrap_or_else(|| {
        format!("unix://peer/uid-{peer_uid}")
            .parse()
            .expect("synthetic Unix peer URL should be valid")
    })
}

fn prepare_parent_dir(path: &Path) -> anyhow::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(parent).with_context(|| {
        format!(
            "failed to create RPC Unix socket parent directory {}",
            parent.display()
        )
    })?;
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).with_context(
        || {
            format!(
                "failed to set 0700 permissions on RPC Unix socket directory {}",
                parent.display()
            )
        },
    )?;
    Ok(())
}

fn cleanup_stale_socket(path: &Path) -> anyhow::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to inspect existing RPC socket path {}", path.display())
            });
        }
    };

    if !meta.file_type().is_socket() {
        anyhow::bail!(
            "refusing to replace non-socket file at RPC portal path {}",
            path.display()
        );
    }

    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => {
            anyhow::bail!(
                "RPC Unix socket {} is already in use by another process",
                path.display()
            );
        }
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) =>
        {
            std::fs::remove_file(path).with_context(|| {
                format!("failed to remove stale RPC Unix socket {}", path.display())
            })?;
            Ok(())
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed to probe existing RPC Unix socket {}",
                path.display()
            )
        }),
    }
}

pub struct UnixRpcListener {
    path: PathBuf,
    url: Url,
    expected_uid: u32,
    inner: Option<UnixListener>,
}

impl UnixRpcListener {
    pub fn new(path: PathBuf) -> anyhow::Result<Self> {
        let url = unix_path_to_url(&path)?;
        Ok(Self {
            path,
            url,
            expected_uid: current_euid(),
            inner: None,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Debug for UnixRpcListener {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnixRpcListener")
            .field("path", &self.path)
            .field("url", &self.url)
            .field("expected_uid", &self.expected_uid)
            .field("listening", &self.inner.is_some())
            .finish()
    }
}

#[async_trait]
impl SocketListener for UnixRpcListener {
    type Accepted = Box<dyn Tunnel>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        if self.inner.is_some() {
            return Ok(());
        }
        prepare_parent_dir(&self.path)?;
        cleanup_stale_socket(&self.path)?;

        let listener = UnixListener::bind(&self.path).with_context(|| {
            format!(
                "failed to bind RPC Unix socket at {}",
                self.path.display()
            )
        })?;
        if let Err(err) =
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))
        {
            drop(listener);
            let _ = std::fs::remove_file(&self.path);
            return Err(err).with_context(|| {
                format!(
                    "failed to set 0600 permissions on RPC Unix socket {}",
                    self.path.display()
                )
            });
        }
        tracing::info!(path = %self.path.display(), "RPC portal listening on Unix socket");
        self.inner = Some(listener);
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        let listener = self
            .inner
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Unix RPC listener is not started"))?;
        loop {
            let (stream, remote_addr) = listener.accept().await?;
            let peer_uid = match verify_peer_cred(&stream, self.expected_uid) {
                Ok(uid) => uid,
                Err(error) => {
                    tracing::warn!(%error, path = %self.path.display(), "rejected unauthorized UDS RPC connection");
                    continue;
                }
            };
            let remote_url = unix_remote_url(remote_addr, peer_uid);
            let info = TunnelInfo {
                tunnel_type: "unix".to_owned(),
                local_addr: Some(self.url.clone().into()),
                remote_addr: Some(remote_url.clone().into()),
                resolved_remote_addr: Some(remote_url.into()),
            };
            let tunnel = TcpTunnelUpgrader::new(info).upgrade(RuntimeTcpSocket::from_unix(stream))?;
            return Ok(tunnel);
        }
    }

    fn local_url(&self) -> Url {
        self.url.clone()
    }
}

impl Drop for UnixRpcListener {
    fn drop(&mut self) {
        if self.inner.is_some() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug, Clone)]
pub struct UnixRpcDialer {
    path: PathBuf,
    url: Url,
}

impl UnixRpcDialer {
    pub fn new(url: Url) -> anyhow::Result<Self> {
        let path = url_to_unix_path(&url)?;
        Ok(Self { path, url })
    }
}

#[async_trait]
impl TunnelDialer for UnixRpcDialer {
    async fn connect(&self) -> anyhow::Result<Box<dyn Tunnel>> {
        let stream = UnixStream::connect(&self.path).await.with_context(|| {
            format!(
                "failed to connect to RPC Unix socket at {}",
                self.path.display()
            )
        })?;
        let local_addr = stream
            .local_addr()
            .ok()
            .and_then(url_from_unix_socket_addr)
            .map(Into::into);
        let info = TunnelInfo {
            tunnel_type: "unix".to_owned(),
            local_addr,
            remote_addr: Some(self.url.clone().into()),
            resolved_remote_addr: Some(self.url.clone().into()),
        };
        Ok(TcpTunnelUpgrader::new(info).upgrade(RuntimeTcpSocket::from_unix(stream))?)
    }

    fn remote_url(&self) -> Url {
        self.url.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_uds_path_uses_run_for_root_when_writable() {
        assert_eq!(
            resolve_default_uds_socket_path(0, true, Some(Path::new("/run/user/0"))),
            PathBuf::from("/run/easytier/rpc.sock")
        );
    }

    #[test]
    fn default_uds_path_uses_xdg_runtime_dir_or_tmp_for_non_root() {
        assert_eq!(
            resolve_default_uds_socket_path(1000, true, Some(Path::new("/run/user/1000"))),
            PathBuf::from("/run/user/1000/easytier-1000/rpc.sock")
        );
        assert_eq!(
            resolve_default_uds_socket_path(1000, true, None),
            PathBuf::from("/tmp/easytier-1000/rpc.sock")
        );
        assert_eq!(
            resolve_default_uds_socket_path(0, false, None),
            PathBuf::from("/tmp/easytier-0/rpc.sock")
        );
    }

    #[test]
    fn peer_uid_verification_allows_same_uid_and_root_only() {
        assert!(verify_peer_uid(1000, 1000).is_ok());
        assert!(verify_peer_uid(0, 1000).is_ok());
        assert!(verify_peer_uid(1001, 1000).is_err());
    }

    #[test]
    fn url_roundtrip_and_validation() {
        let path = Path::new("/tmp/easytier-test/rpc.sock");
        let url = unix_path_to_url(path).unwrap();
        assert_eq!(url.as_str(), "unix:///tmp/easytier-test/rpc.sock");
        assert_eq!(url_to_unix_path(&url).unwrap(), path);

        let bad_host: Url = "unix://host/tmp/rpc.sock".parse().unwrap();
        assert!(url_to_unix_path(&bad_host).is_err());
    }
}
