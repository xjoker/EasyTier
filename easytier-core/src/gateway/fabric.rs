//! Pure-Rust `easytier-fabric` L3 IPC seam for zero-dual-TUN sidecar bridges
//! (such as `easytier-contrib/easytier-tsnet`).
//!
//! Wire format (6-byte big-endian header + payload):
//! ```text
//! +----------+----------+-------------------------------+--------------------+
//! | version  |   kind   |        payload_len (u32)      |      payload       |
//! |  (1 B)   |  (1 B)   |            (4 B BE)           |  (payload_len B)   |
//! +----------+----------+-------------------------------+--------------------+
//! ```
//!
//! Kept 100% OS-free and WASM-compatible by parameterizing [`FabricBridgeChannel`]
//! over any `tokio::io::AsyncRead + AsyncWrite + Unpin` transport (e.g. Unix
//! domain socket on Unix hosts, named pipe on Windows, or in-memory duplex
//! streams in tests).

use std::net::IpAddr;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Current `easytier-fabric` wire protocol version.
pub const FABRIC_PROTOCOL_VERSION: u8 = 1;

/// Fixed frame header size: `version (1) + kind (1) + length (4)`.
pub const FABRIC_HEADER_LEN: usize = 6;

/// Default maximum payload length (IPv4/IPv6 max datagram size = 65535 bytes).
pub const FABRIC_MAX_MTU: usize = 65_535;

/// Frame kind discriminator for [`FabricFrame`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FabricFrameKind {
    /// Raw L3 IPv4 packet.
    DataV4 = 1,
    /// Raw L3 IPv6 packet.
    DataV6 = 2,
    /// JSON-encoded [`FabricPeerSyncPayload`] synchronizing external peer
    /// metadata (e.g. Tailnet IPs, hostnames, ACL tags, users) into EasyTier.
    ControlPeerSync = 3,
    /// Keepalive heartbeat frame (empty or optional opaque timestamp payload).
    Heartbeat = 4,
}

impl TryFrom<u8> for FabricFrameKind {
    type Error = FabricError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::DataV4),
            2 => Ok(Self::DataV6),
            3 => Ok(Self::ControlPeerSync),
            4 => Ok(Self::Heartbeat),
            other => Err(FabricError::UnknownFrameKind(other)),
        }
    }
}

/// Errors produced by [`FabricCodec`] and [`FabricBridgeChannel`].
#[derive(Debug, Error)]
pub enum FabricError {
    #[error("unsupported fabric protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("unknown fabric frame kind: {0}")]
    UnknownFrameKind(u8),

    #[error("fabric frame payload length {len} exceeds maximum MTU {max}")]
    FrameTooLarge { len: usize, max: usize },

    #[error("malformed IP packet payload: {0}")]
    MalformedIpPacket(&'static str),

    #[error("invalid fabric control JSON payload: {0}")]
    InvalidControlPayload(#[from] serde_json::Error),

    #[error("unexpected EOF while reading fabric frame")]
    UnexpectedEof,

    #[error("fabric transport I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Metadata for a single peer imported from an external overlay (e.g. Tailscale)
/// into EasyTier ACLs and MagicDNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricPeerMetadata {
    pub ip: IpAddr,
    pub hostname: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub user: Option<String>,
}

/// Payload carried inside [`FabricFrameKind::ControlPeerSync`] frames.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricPeerSyncPayload {
    pub peers: Vec<FabricPeerMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_suffix: Option<String>,
}

/// A single length-prefixed `easytier-fabric` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FabricFrame {
    pub version: u8,
    pub kind: u8,
    pub payload: Bytes,
}

impl FabricFrame {
    pub fn new(kind: FabricFrameKind, payload: impl Into<Bytes>) -> Self {
        Self {
            version: FABRIC_PROTOCOL_VERSION,
            kind: kind as u8,
            payload: payload.into(),
        }
    }

    pub fn data_v4(payload: impl Into<Bytes>) -> Self {
        Self::new(FabricFrameKind::DataV4, payload)
    }

    pub fn data_v6(payload: impl Into<Bytes>) -> Self {
        Self::new(FabricFrameKind::DataV6, payload)
    }

    pub fn from_ip_packet(packet: impl Into<Bytes>) -> Result<Self, FabricError> {
        let payload = packet.into();
        let Some(&first) = payload.first() else {
            return Err(FabricError::MalformedIpPacket("empty IP packet"));
        };
        match first >> 4 {
            4 => {
                if payload.len() < 20 {
                    return Err(FabricError::MalformedIpPacket(
                        "IPv4 packet shorter than 20-byte header",
                    ));
                }
                Ok(Self::data_v4(payload))
            }
            6 => {
                if payload.len() < 40 {
                    return Err(FabricError::MalformedIpPacket(
                        "IPv6 packet shorter than 40-byte header",
                    ));
                }
                Ok(Self::data_v6(payload))
            }
            _ => Err(FabricError::MalformedIpPacket(
                "unsupported IP version nibble",
            )),
        }
    }

    pub fn control_peer_sync(
        peers: Vec<FabricPeerMetadata>,
        dns_suffix: Option<String>,
    ) -> Result<Self, FabricError> {
        let body = FabricPeerSyncPayload { peers, dns_suffix };
        let encoded = serde_json::to_vec(&body)?;
        Ok(Self::new(FabricFrameKind::ControlPeerSync, encoded))
    }

    pub fn heartbeat() -> Self {
        Self::new(FabricFrameKind::Heartbeat, Bytes::new())
    }

    pub fn frame_kind(&self) -> Result<FabricFrameKind, FabricError> {
        FabricFrameKind::try_from(self.kind)
    }

    pub fn decode_peer_sync(&self) -> Result<FabricPeerSyncPayload, FabricError> {
        let kind = self.frame_kind()?;
        if kind != FabricFrameKind::ControlPeerSync {
            return Err(FabricError::UnknownFrameKind(self.kind));
        }
        Ok(serde_json::from_slice(&self.payload)?)
    }
}

/// Length-prefixed frame codec with configurable maximum MTU guard (default 65535).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FabricCodec {
    max_mtu: usize,
}

impl Default for FabricCodec {
    fn default() -> Self {
        Self {
            max_mtu: FABRIC_MAX_MTU,
        }
    }
}

impl FabricCodec {
    pub fn new(max_mtu: usize) -> Self {
        Self {
            max_mtu: max_mtu.min(FABRIC_MAX_MTU),
        }
    }

    pub fn max_mtu(&self) -> usize {
        self.max_mtu
    }

    /// Encodes `frame` into `dst`, validating protocol version, frame kind, and MTU.
    pub fn encode(&self, frame: &FabricFrame, dst: &mut BytesMut) -> Result<(), FabricError> {
        if frame.version != FABRIC_PROTOCOL_VERSION {
            return Err(FabricError::UnsupportedVersion(frame.version));
        }
        let _ = FabricFrameKind::try_from(frame.kind)?;
        let len = frame.payload.len();
        if len > self.max_mtu {
            return Err(FabricError::FrameTooLarge {
                len,
                max: self.max_mtu,
            });
        }
        dst.reserve(FABRIC_HEADER_LEN + len);
        dst.put_u8(frame.version);
        dst.put_u8(frame.kind);
        dst.put_u32(len as u32);
        dst.extend_from_slice(&frame.payload);
        Ok(())
    }

    /// Convenience encoder returning an owned [`Bytes`] buffer.
    pub fn encode_to_bytes(&self, frame: &FabricFrame) -> Result<Bytes, FabricError> {
        let mut buf = BytesMut::with_capacity(FABRIC_HEADER_LEN + frame.payload.len());
        self.encode(frame, &mut buf)?;
        Ok(buf.freeze())
    }

    /// Streaming decoder: returns `Ok(None)` when `src` does not yet hold a full
    /// frame without consuming any bytes. Rejects invalid version/kind/MTU
    /// immediately once the 6-byte header is available.
    pub fn decode(&self, src: &mut BytesMut) -> Result<Option<FabricFrame>, FabricError> {
        if src.len() < FABRIC_HEADER_LEN {
            return Ok(None);
        }
        let version = src[0];
        if version != FABRIC_PROTOCOL_VERSION {
            return Err(FabricError::UnsupportedVersion(version));
        }
        let kind = src[1];
        let _ = FabricFrameKind::try_from(kind)?;
        let payload_len = u32::from_be_bytes([src[2], src[3], src[4], src[5]]) as usize;
        if payload_len > self.max_mtu {
            return Err(FabricError::FrameTooLarge {
                len: payload_len,
                max: self.max_mtu,
            });
        }
        let total_len = FABRIC_HEADER_LEN + payload_len;
        if src.len() < total_len {
            return Ok(None);
        }
        src.advance(FABRIC_HEADER_LEN);
        let payload = src.split_to(payload_len).freeze();
        Ok(Some(FabricFrame {
            version,
            kind,
            payload,
        }))
    }
}

/// Async framed L3 IPC channel over any byte stream (`AsyncRead + AsyncWrite + Unpin`),
/// such as a Unix domain socket (`tokio::net::UnixStream`) or in-memory duplex pipe.
pub struct FabricBridgeChannel<S> {
    stream: S,
    codec: FabricCodec,
    read_buf: BytesMut,
    write_buf: BytesMut,
}

impl<S> FabricBridgeChannel<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(stream: S) -> Self {
        Self::with_codec(stream, FabricCodec::default())
    }

    pub fn with_codec(stream: S, codec: FabricCodec) -> Self {
        Self {
            stream,
            codec,
            read_buf: BytesMut::with_capacity(4096),
            write_buf: BytesMut::with_capacity(4096),
        }
    }

    pub fn codec(&self) -> FabricCodec {
        self.codec
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Encodes and flushes one [`FabricFrame`] onto the underlying stream.
    pub async fn send_frame(&mut self, frame: &FabricFrame) -> Result<(), FabricError> {
        self.write_buf.clear();
        self.codec.encode(frame, &mut self.write_buf)?;
        self.stream.write_all(&self.write_buf).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Sends a raw L3 IPv4 or IPv6 packet, automatically selecting
    /// [`FabricFrameKind::DataV4`] or [`FabricFrameKind::DataV6`].
    pub async fn send_ip_packet(&mut self, packet: impl Into<Bytes>) -> Result<(), FabricError> {
        let frame = FabricFrame::from_ip_packet(packet)?;
        self.send_frame(&frame).await
    }

    /// Sends a [`FabricFrameKind::ControlPeerSync`] frame with peer metadata.
    pub async fn send_peer_sync(
        &mut self,
        peers: Vec<FabricPeerMetadata>,
        dns_suffix: Option<String>,
    ) -> Result<(), FabricError> {
        let frame = FabricFrame::control_peer_sync(peers, dns_suffix)?;
        self.send_frame(&frame).await
    }

    /// Sends a [`FabricFrameKind::Heartbeat`] frame.
    pub async fn send_heartbeat(&mut self) -> Result<(), FabricError> {
        self.send_frame(&FabricFrame::heartbeat()).await
    }

    /// Reads the next complete [`FabricFrame`].
    ///
    /// Returns `Ok(None)` on a clean EOF at a frame boundary, or
    /// `Err(FabricError::UnexpectedEof)` if EOF occurs mid-frame.
    pub async fn recv_frame(&mut self) -> Result<Option<FabricFrame>, FabricError> {
        loop {
            if let Some(frame) = self.codec.decode(&mut self.read_buf)? {
                return Ok(Some(frame));
            }
            let n = self.stream.read_buf(&mut self.read_buf).await?;
            if n == 0 {
                if self.read_buf.is_empty() {
                    return Ok(None);
                }
                return Err(FabricError::UnexpectedEof);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sample_ipv4_packet() -> Bytes {
        Bytes::from_static(&[
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0x8e, 0x9a, 192, 0, 2, 1, 198, 51, 100, 2, 0x1f,
            0x90, 0x1f, 0x91, 0, 8, 0, 0,
        ])
    }

    fn sample_ipv6_packet() -> Bytes {
        Bytes::from_static(&[
            0x60, 0, 0, 0, 0, 8, 17, 64, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x1f, 0x90, 0x1f, 0x91, 0, 8,
            0x65, 0x48,
        ])
    }

    #[test]
    fn fabric_codec_round_trips_v4_v6_peer_sync_and_heartbeat() {
        let codec = FabricCodec::default();
        let peers = vec![
            FabricPeerMetadata {
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                hostname: "laptop".to_owned(),
                tags: vec!["tag:dev".to_owned(), "tag:ssh".to_owned()],
                user: Some("subject-1".to_owned()),
            },
            FabricPeerMetadata {
                ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                hostname: "server".to_owned(),
                tags: vec![],
                user: None,
            },
        ];

        let frames = vec![
            FabricFrame::data_v4(sample_ipv4_packet()),
            FabricFrame::data_v6(sample_ipv6_packet()),
            FabricFrame::control_peer_sync(peers.clone(), Some("tailnet.example".to_owned()))
                .unwrap(),
            FabricFrame::heartbeat(),
        ];

        let mut wire = BytesMut::new();
        for frame in &frames {
            codec.encode(frame, &mut wire).unwrap();
        }

        // Feed incrementally to verify partial-read buffering.
        let mut incoming = BytesMut::new();
        let mut decoded = Vec::new();
        for chunk in wire.chunks(7) {
            incoming.extend_from_slice(chunk);
            while let Some(frame) = codec.decode(&mut incoming).unwrap() {
                decoded.push(frame);
            }
        }

        assert!(incoming.is_empty());
        assert_eq!(decoded, frames);
        assert_eq!(decoded[0].frame_kind().unwrap(), FabricFrameKind::DataV4);
        assert_eq!(decoded[1].frame_kind().unwrap(), FabricFrameKind::DataV6);
        assert_eq!(
            decoded[2].frame_kind().unwrap(),
            FabricFrameKind::ControlPeerSync
        );
        let sync = decoded[2].decode_peer_sync().unwrap();
        assert_eq!(sync.peers, peers);
        assert_eq!(sync.dns_suffix.as_deref(), Some("tailnet.example"));
        assert_eq!(decoded[3].frame_kind().unwrap(), FabricFrameKind::Heartbeat);
    }

    #[test]
    fn fabric_codec_rejects_oversized_and_malformed_frames() {
        let codec = FabricCodec::default();

        // Oversized payload on encode (> 65535)
        let huge = FabricFrame::data_v4(vec![0u8; FABRIC_MAX_MTU + 1]);
        assert!(matches!(
            codec.encode_to_bytes(&huge),
            Err(FabricError::FrameTooLarge {
                len: 65536,
                max: 65535
            })
        ));

        // Oversized length header on decode
        let mut oversized_hdr = BytesMut::new();
        oversized_hdr.put_u8(FABRIC_PROTOCOL_VERSION);
        oversized_hdr.put_u8(FabricFrameKind::DataV4 as u8);
        oversized_hdr.put_u32((FABRIC_MAX_MTU + 1) as u32);
        assert!(matches!(
            codec.decode(&mut oversized_hdr),
            Err(FabricError::FrameTooLarge {
                len: 65536,
                max: 65535
            })
        ));

        // Unsupported version
        let mut bad_ver = BytesMut::from(&[99u8, 1, 0, 0, 0, 0][..]);
        assert!(matches!(
            codec.decode(&mut bad_ver),
            Err(FabricError::UnsupportedVersion(99))
        ));

        // Unknown frame kind
        let mut bad_kind = BytesMut::from(&[FABRIC_PROTOCOL_VERSION, 42, 0, 0, 0, 0][..]);
        assert!(matches!(
            codec.decode(&mut bad_kind),
            Err(FabricError::UnknownFrameKind(42))
        ));

        // Malformed IP packets
        assert!(matches!(
            FabricFrame::from_ip_packet(Bytes::new()),
            Err(FabricError::MalformedIpPacket(_))
        ));
        assert!(matches!(
            FabricFrame::from_ip_packet(Bytes::from_static(&[0x45, 0x00, 0x00])),
            Err(FabricError::MalformedIpPacket(_))
        ));
        assert!(matches!(
            FabricFrame::from_ip_packet(Bytes::from_static(&[0x30; 40])),
            Err(FabricError::MalformedIpPacket(_))
        ));
    }

    #[tokio::test]
    async fn fabric_bridge_channel_duplex_round_trip() {
        let (a, b) = tokio::io::duplex(4096);
        let mut tx = FabricBridgeChannel::new(a);
        let mut rx = FabricBridgeChannel::new(b);

        let v4 = sample_ipv4_packet();
        let v6 = sample_ipv6_packet();
        let peer = FabricPeerMetadata {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            hostname: "ts-exit".to_owned(),
            tags: vec!["tag:gateway".to_owned()],
            user: Some("subject-2".to_owned()),
        };

        tx.send_ip_packet(v4.clone()).await.unwrap();
        tx.send_ip_packet(v6.clone()).await.unwrap();
        tx.send_peer_sync(vec![peer.clone()], Some("tailnet.example".to_owned()))
            .await
            .unwrap();
        tx.send_heartbeat().await.unwrap();
        drop(tx);

        let f1 = rx.recv_frame().await.unwrap().unwrap();
        assert_eq!(f1.frame_kind().unwrap(), FabricFrameKind::DataV4);
        assert_eq!(f1.payload, v4);

        let f2 = rx.recv_frame().await.unwrap().unwrap();
        assert_eq!(f2.frame_kind().unwrap(), FabricFrameKind::DataV6);
        assert_eq!(f2.payload, v6);

        let f3 = rx.recv_frame().await.unwrap().unwrap();
        let sync = f3.decode_peer_sync().unwrap();
        assert_eq!(sync.peers, vec![peer]);
        assert_eq!(sync.dns_suffix.as_deref(), Some("tailnet.example"));

        let f4 = rx.recv_frame().await.unwrap().unwrap();
        assert_eq!(f4.frame_kind().unwrap(), FabricFrameKind::Heartbeat);

        // Clean EOF
        assert!(rx.recv_frame().await.unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fabric_bridge_channel_unix_socket_round_trip() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (socket, mut peer) = tokio::net::UnixStream::pair().unwrap();
            let mut bridge = FabricBridgeChannel::new(socket);

            // A framed control payload can fail JSON decoding without losing the next frame.
            peer.write_all(&[1, 3, 0, 0, 0, 1, b'{']).await.unwrap();
            let malformed = bridge.recv_frame().await.unwrap().unwrap();
            assert!(matches!(
                malformed.decode_peer_sync(),
                Err(FabricError::InvalidControlPayload(_))
            ));

            // Match the literal wire vectors in easytier-tsnet/main_test.go.
            for (header, packet) in [
                ([1, 1, 0, 0, 0, 28], sample_ipv4_packet()),
                ([1, 2, 0, 0, 0, 48], sample_ipv6_packet()),
            ] {
                let mut wire = header.to_vec();
                wire.extend_from_slice(&packet);
                peer.write_all(&wire).await.unwrap();

                let received = bridge.recv_frame().await.unwrap().unwrap();
                assert_eq!(received.version, header[0]);
                assert_eq!(received.kind, header[1]);
                assert_eq!(received.payload, packet);

                bridge.send_ip_packet(packet).await.unwrap();
                let mut reply = vec![0; wire.len()];
                peer.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, wire);
            }

            peer.shutdown().await.unwrap();
            assert!(bridge.recv_frame().await.unwrap().is_none());
            bridge.into_inner().shutdown().await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .expect("Unix socket packet exchange timed out");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fabric_bridge_channel_unix_socket_rejects_malformed_framing() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (socket, mut peer) = tokio::net::UnixStream::pair().unwrap();
            let mut bridge = FabricBridgeChannel::new(socket);
            peer.write_all(&[1, 1, 0, 1, 0, 0]).await.unwrap();
            assert!(matches!(
                bridge.recv_frame().await,
                Err(FabricError::FrameTooLarge {
                    len: 65536,
                    max: 65535
                })
            ));

            let (socket, mut peer) = tokio::net::UnixStream::pair().unwrap();
            let mut bridge = FabricBridgeChannel::new(socket);
            peer.write_all(&[1, 1, 0, 0, 0, 28, 0x45]).await.unwrap();
            peer.shutdown().await.unwrap();
            assert!(matches!(
                bridge.recv_frame().await,
                Err(FabricError::UnexpectedEof)
            ));
        })
        .await
        .expect("malformed Unix socket frame was not rejected");
    }
}
