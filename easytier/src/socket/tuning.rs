//! Best-effort Linux high-BDP socket tuning helpers (BBR, `TCP_NOTSENT_LOWAT`,
//! `TCP_NODELAY`, and 8 MiB send/receive buffers). Never fails socket creation or
//! connection establishment if the kernel lacks BBR or caps socket buffers.

#[cfg(target_os = "linux")]
const HIGH_BDP_BUF_SIZE: nix::libc::c_int = 8 * 1024 * 1024;
#[cfg(target_os = "linux")]
const TCP_NOTSENT_LOWAT_BYTES: nix::libc::c_int = 128 * 1024;

#[cfg(target_os = "linux")]
pub(crate) fn apply_high_bdp_tcp_opts<S: std::os::fd::AsRawFd>(socket: &S) {
    use nix::libc;

    let fd = socket.as_raw_fd();

    let nodelay: libc::c_int = 1;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &nodelay as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        tracing::debug!(
            error = ?std::io::Error::last_os_error(),
            "best-effort TCP_NODELAY failed"
        );
    }

    let cc = b"bbr";
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            cc.as_ptr() as *const libc::c_void,
            cc.len() as libc::socklen_t,
        )
    };
    if ret != 0 {
        tracing::debug!(
            error = ?std::io::Error::last_os_error(),
            "best-effort TCP_CONGESTION=bbr failed"
        );
    }

    let lowat: libc::c_int = TCP_NOTSENT_LOWAT_BYTES;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NOTSENT_LOWAT,
            &lowat as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        tracing::debug!(
            error = ?std::io::Error::last_os_error(),
            "best-effort TCP_NOTSENT_LOWAT failed"
        );
    }

    apply_high_bdp_socket_bufs(fd);
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_high_bdp_tcp_opts<S>(_socket: &S) {}

#[cfg(target_os = "linux")]
pub(crate) fn apply_high_bdp_udp_opts<S: std::os::fd::AsRawFd>(socket: &S) {
    apply_high_bdp_socket_bufs(socket.as_raw_fd());
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_high_bdp_udp_opts<S>(_socket: &S) {}

#[cfg(target_os = "linux")]
fn apply_high_bdp_socket_bufs(fd: std::os::fd::RawFd) {
    use nix::libc;

    let buf_size: libc::c_int = HIGH_BDP_BUF_SIZE;
    for (opt, name) in [(libc::SO_SNDBUF, "SO_SNDBUF"), (libc::SO_RCVBUF, "SO_RCVBUF")] {
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                &buf_size as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret != 0 {
            tracing::debug!(
                option = name,
                error = ?std::io::Error::last_os_error(),
                "best-effort socket buffer resize failed"
            );
        }
    }
}
