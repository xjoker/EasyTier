use std::{
    os::fd::{AsFd, AsRawFd, BorrowedFd},
    sync::Arc,
};

use easytier_core::tunnel::{TransportSample, TransportStatsKind, TransportStatsProbe};
use nix::libc;

/// Builds a `TCP_INFO` stats probe for `socket`.
///
/// Note on FD usage: `VirtualTcpSocket::transport_stats_probe(&self)` only borrows the socket and
/// `RuntimeTcpSocket::into_split(self)` subsequently moves ownership of the `TcpStream` away from
/// the probe. To avoid raw-FD reuse UB after the stream is closed, we hold an `OwnedFd` via
/// `try_clone_to_owned()` (which uses `F_DUPFD_CLOEXEC`). Under `EMFILE` pressure, cloning returns
/// `Err` and this gracefully degrades to `None` without failing the TCP connection.
pub(super) fn probe(socket: &impl AsFd) -> Option<TransportStatsProbe> {
    let fd = socket.as_fd().try_clone_to_owned().ok()?;
    Some(Arc::new(move || read(fd.as_fd())))
}

fn read(fd: BorrowedFd<'_>) -> Option<TransportSample> {
    // Linux UAPI struct tcp_info through tcpi_delivery_rate. Older kernels may
    // return only a prefix, and libc's struct varies across targets.
    let mut raw = [0u8; 168];
    let mut len = raw.len() as libc::socklen_t;
    // SAFETY: fd is live and optval and optlen point to writable storage of the stated size.
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            raw.as_mut_ptr().cast(),
            &mut len,
        )
    } != 0
    {
        return None;
    }
    let bytes = raw.get(..len as usize)?;
    let u32_at = |offset| {
        let field = bytes.get(offset..)?.first_chunk::<4>()?;
        Some(u32::from_ne_bytes(*field))
    };
    let u64_at = |offset| {
        let field = bytes.get(offset..)?.first_chunk::<8>()?;
        Some(u64::from_ne_bytes(*field))
    };
    const APP_LIMITED: u8 = if cfg!(target_endian = "little") {
        1
    } else {
        128
    };
    Some(TransportSample {
        kind: TransportStatsKind::TcpInfo,
        rtt_us: u32_at(68)?,
        rttvar_us: u32_at(72)?,
        delivery_rate_bps: u64_at(160).map(|rate| rate as f64 * 8.0),
        app_limited: bytes[7] & APP_LIMITED != 0,
        bytes_acked: u64_at(120),
        bytes_received: u64_at(128),
        lost_packets: u32_at(100).map(u64::from),
        sent_packets: u32_at(156).map(u64::from),
    })
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        thread,
    };

    #[test]
    fn tcp_info_reports_delivery_on_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let probe = super::probe(&client).unwrap();
        let before = probe().unwrap().bytes_acked.unwrap();
        let reader = thread::spawn(move || {
            server.read_exact(&mut [0; 128 * 1024]).unwrap();
            server.write_all(&[1]).unwrap();
        });
        let mut client = client;
        client.write_all(&[0; 128 * 1024]).unwrap();
        client.read_exact(&mut [0]).unwrap();
        reader.join().unwrap();
        let sample = probe().unwrap();
        assert!(sample.bytes_acked.unwrap() >= before + 128 * 1024);
        assert!(sample.delivery_rate_bps.unwrap() > 0.0);
        assert!(sample.sent_packets.unwrap() > 0);
    }
}
