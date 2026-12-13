use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::dialer::BoxStream;

use super::invalid;
use super::keys::{TAG_LEN, TrafficKey};

pub(super) const CCS: u8 = 20;
pub(super) const ALERT: u8 = 21;
pub(super) const HANDSHAKE: u8 = 22;
pub(super) const APPLICATION_DATA: u8 = 23;
const MAX_PLAINTEXT: usize = 1 << 14;
const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
const MAX_HANDSHAKE: usize = 256 * 1024;
const KEY_UPDATE: u8 = 24;
const NEW_SESSION_TICKET: u8 = 4;

pub(super) struct Record {
    pub(super) header: [u8; 5],
    pub(super) body: Vec<u8>,
}

impl Record {
    pub(super) fn kind(&self) -> u8 {
        self.header[0]
    }

    pub(super) fn decrypt(mut self, key: &mut TrafficKey) -> io::Result<(u8, Vec<u8>)> {
        if self.kind() != APPLICATION_DATA {
            return Err(invalid("expected a protected REALITY TLS record"));
        }
        key.open(&mut self)?;
        let end = self
            .body
            .iter()
            .rposition(|&byte| byte != 0)
            .ok_or_else(|| invalid("missing REALITY TLS inner content type"))?;
        if end > MAX_PLAINTEXT {
            return Err(invalid("oversized REALITY TLS plaintext"));
        }
        let kind = self.body[end];
        self.body.truncate(end);
        Ok((kind, self.body))
    }
}

pub(super) fn encode_record(
    out: &mut Vec<u8>,
    kind: u8,
    data: &[u8],
    key: Option<&mut TrafficKey>,
) -> io::Result<()> {
    if data.len() > MAX_PLAINTEXT {
        return Err(invalid("oversized outgoing REALITY TLS plaintext"));
    }
    let len = data.len() + if key.is_some() { 1 + TAG_LEN } else { 0 };
    let [hi, lo] = (len as u16).to_be_bytes();
    let header = [
        if key.is_some() {
            APPLICATION_DATA
        } else {
            kind
        },
        3,
        3,
        hi,
        lo,
    ];
    let start = out.len();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    if let Some(key) = key {
        out.push(kind);
        match key.seal(&mut out[start + header.len()..], &header) {
            Ok(tag) => out.extend_from_slice(&tag),
            Err(err) => {
                out.truncate(start);
                return Err(err);
            }
        }
    }
    Ok(())
}

// Read exactly one record so a Vision Direct frame cannot read ahead into the raw stream.
#[derive(Default)]
pub(super) struct RecordReader {
    header: [u8; 5],
    header_filled: usize,
    body: Vec<u8>,
    body_filled: usize,
}

impl RecordReader {
    pub(super) fn poll_record(
        &mut self,
        raw: &mut BoxStream,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Record>> {
        while self.header_filled < self.header.len() {
            let mut out = ReadBuf::new(&mut self.header[self.header_filled..]);
            ready!(Pin::new(&mut *raw).poll_read(cx, &mut out))?;
            if out.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.header_filled += out.filled().len();
        }
        if self.body.is_empty() {
            if self.header[1..3] != [3, 3] {
                return Poll::Ready(Err(invalid("invalid REALITY TLS record version")));
            }
            let len = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
            if len == 0 || len > MAX_CIPHERTEXT {
                return Poll::Ready(Err(invalid("invalid REALITY TLS record length")));
            }
            self.body.resize(len, 0);
        }
        while self.body_filled < self.body.len() {
            let mut out = ReadBuf::new(&mut self.body[self.body_filled..]);
            ready!(Pin::new(&mut *raw).poll_read(cx, &mut out))?;
            if out.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.body_filled += out.filled().len();
        }
        self.header_filled = 0;
        self.body_filled = 0;
        Poll::Ready(Ok(Record {
            header: self.header,
            body: std::mem::take(&mut self.body),
        }))
    }
}

pub(super) fn encode_handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(4 + body.len());
    message.push(kind);
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(body);
    message
}

pub(super) fn take_handshake(pending: &mut BytesMut) -> io::Result<Option<BytesMut>> {
    let [_, a, b, c] = match pending.get(..4) {
        Some(bytes) => <[u8; 4]>::try_from(bytes).unwrap(),
        None => return Ok(None),
    };
    let len = u32::from_be_bytes([0, a, b, c]) as usize;
    if len > MAX_HANDSHAKE {
        return Err(invalid("oversized REALITY TLS handshake message"));
    }
    Ok((pending.len() >= 4 + len).then(|| pending.split_to(4 + len)))
}

enum ReadState {
    Open,
    Closed,
    Failed,
}

#[derive(PartialEq, Eq)]
enum WriteState {
    Open,
    Closing,
    Failed,
}

pub(crate) struct RealityStream {
    pub(super) raw: BoxStream,
    reader: RecordReader,
    read_key: TrafficKey,
    plaintext: Bytes,
    post_handshake: BytesMut,
    read_state: ReadState,
    write_key: TrafficKey,
    write_pending: Vec<u8>,
    write_sent: usize,
    write_update: bool,
    write_state: WriteState,
}

impl RealityStream {
    pub(super) fn new(raw: BoxStream, read_key: TrafficKey, write_key: TrafficKey) -> Self {
        Self {
            raw,
            reader: RecordReader::default(),
            read_key,
            plaintext: Bytes::new(),
            post_handshake: BytesMut::new(),
            read_state: ReadState::Open,
            write_key,
            write_pending: Vec::new(),
            write_sent: 0,
            write_update: false,
            write_state: WriteState::Open,
        }
    }

    pub(super) fn read_buffered(&mut self, out: &mut ReadBuf<'_>) {
        let n = self.plaintext.len().min(out.remaining());
        out.put_slice(&self.plaintext[..n]);
        self.plaintext.advance(n);
    }

    fn receive_handshake(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Err(invalid("empty REALITY TLS handshake record"));
        }
        self.post_handshake.extend_from_slice(data);
        while let Some(message) = take_handshake(&mut self.post_handshake)? {
            match (message[0], &message[4..]) {
                // Tickets are unused because REALITY always authenticates a fresh ClientHello.
                (NEW_SESSION_TICKET, _) => (),
                (KEY_UPDATE, [request @ (0 | 1)]) if self.post_handshake.is_empty() => {
                    self.read_key.update();
                    self.write_update |= *request == 1;
                }
                _ => return Err(invalid("unexpected REALITY TLS post-handshake message")),
            }
        }
        Ok(())
    }

    fn poll_read_tls(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        for _ in 0..32 {
            let record = ready!(self.reader.poll_record(&mut self.raw, cx))?;
            let (kind, data) = record.decrypt(&mut self.read_key)?;
            if kind != HANDSHAKE && !self.post_handshake.is_empty() {
                return Poll::Ready(Err(invalid("interleaved REALITY TLS handshake")));
            }
            match kind {
                APPLICATION_DATA if data.is_empty() => (),
                APPLICATION_DATA => {
                    self.plaintext = data.into();
                    self.read_buffered(out);
                    return Poll::Ready(Ok(()));
                }
                HANDSHAKE => self.receive_handshake(&data)?,
                ALERT if matches!(data.as_slice(), [1 | 2, 0]) => {
                    self.read_state = ReadState::Closed;
                    return Poll::Ready(Ok(()));
                }
                ALERT => return Poll::Ready(Err(invalid("REALITY TLS peer sent an alert"))),
                _ => return Poll::Ready(Err(invalid("unexpected REALITY TLS content type"))),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_state == WriteState::Failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        while self.write_sent < self.write_pending.len() {
            match ready!(
                Pin::new(&mut self.raw).poll_write(cx, &self.write_pending[self.write_sent..])
            ) {
                Ok(0) => {
                    self.write_state = WriteState::Failed;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(n) => self.write_sent += n,
                Err(err) => {
                    self.write_state = WriteState::Failed;
                    return Poll::Ready(Err(err));
                }
            }
        }
        self.write_pending.clear();
        self.write_sent = 0;
        Poll::Ready(Ok(()))
    }

    fn queue_write(&mut self, kind: u8, data: &[u8]) -> io::Result<()> {
        if self.write_update || self.write_key.needs_update() {
            let update = encode_handshake(KEY_UPDATE, &[0]);
            encode_record(
                &mut self.write_pending,
                HANDSHAKE,
                &update,
                Some(&mut self.write_key),
            )?;
            self.write_key.update();
            self.write_update = false;
        }
        encode_record(
            &mut self.write_pending,
            kind,
            data,
            Some(&mut self.write_key),
        )
    }
}

impl AsyncRead for RealityStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match self.read_state {
            ReadState::Closed => return Poll::Ready(Ok(())),
            ReadState::Failed => return Poll::Ready(Err(invalid("REALITY TLS read failed"))),
            ReadState::Open => (),
        }
        if !self.plaintext.is_empty() {
            self.read_buffered(out);
            return Poll::Ready(Ok(()));
        }
        let result = self.poll_read_tls(cx, out);
        if matches!(result, Poll::Ready(Err(_))) {
            self.read_state = ReadState::Failed;
            self.write_state = WriteState::Failed;
        }
        result
    }
}

impl AsyncWrite for RealityStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_state != WriteState::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.poll_send(cx))?;
        let n = data.len().min(MAX_PLAINTEXT);
        self.queue_write(APPLICATION_DATA, &data[..n])?;
        let _ = self.poll_send(cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(&mut self.raw).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if self.write_state == WriteState::Open {
            self.queue_write(ALERT, &[1, 0])?;
            self.write_state = WriteState::Closing;
        }
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use rand::{RngCore, rngs::OsRng};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use zeroize::Zeroizing;

    use super::*;
    use crate::transport::{VisionIo, reality::keys::Suite};

    fn traffic_keys() -> (TrafficKey, TrafficKey) {
        let mut secret = Zeroizing::new(vec![0; 32]);
        OsRng.fill_bytes(&mut secret);
        (
            TrafficKey::new(Suite::Aes128, secret.clone()),
            TrafficKey::new(Suite::Aes128, secret),
        )
    }

    #[tokio::test]
    async fn direct_read_drains_tls_plaintext_then_reads_raw_wire() {
        let (raw, mut peer) = duplex(128);
        let (read_key, mut peer_key) = traffic_keys();
        let (write_key, _) = traffic_keys();
        let mut stream = RealityStream::new(Box::new(raw), read_key, write_key);
        let mut wire = Vec::new();
        encode_record(&mut wire, APPLICATION_DATA, b"outer", Some(&mut peer_key)).unwrap();
        wire.extend_from_slice(b"raw");
        peer.write_all(&wire).await.unwrap();

        assert_eq!(stream.read_u8().await.unwrap(), b'o');
        let mut buf = [0; 8];
        let mut out = ReadBuf::new(&mut buf);
        poll_fn(|cx| stream.poll_direct_read(cx, &mut out))
            .await
            .unwrap();
        assert_eq!(out.filled(), b"uter");
        poll_fn(|cx| stream.poll_direct_read(cx, &mut out))
            .await
            .unwrap();
        assert_eq!(out.filled(), b"uterraw");
    }

    #[tokio::test]
    async fn fragmented_key_update_changes_read_and_write_keys() {
        let (raw, peer) = duplex(6);
        let (read_key, mut peer_write) = traffic_keys();
        let (write_key, mut peer_read) = traffic_keys();
        let mut stream = RealityStream::new(Box::new(raw), read_key, write_key);
        let mut peer: BoxStream = Box::new(peer);

        let client = async {
            assert_eq!(stream.read_u8().await.unwrap(), b'r');
            stream.write_all(b"w").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let server = async {
            let mut wire = Vec::new();
            let update = encode_handshake(KEY_UPDATE, &[1]);
            for part in [&update[..2], &update[2..]] {
                encode_record(&mut wire, HANDSHAKE, part, Some(&mut peer_write)).unwrap();
            }
            peer_write.update();
            encode_record(&mut wire, APPLICATION_DATA, b"r", Some(&mut peer_write)).unwrap();
            peer.write_all(&wire).await.unwrap();

            let mut records = RecordReader::default();
            let record = poll_fn(|cx| records.poll_record(&mut peer, cx))
                .await
                .unwrap();
            assert_eq!(
                record.decrypt(&mut peer_read).unwrap(),
                (HANDSHAKE, encode_handshake(KEY_UPDATE, &[0]))
            );
            peer_read.update();
            let record = poll_fn(|cx| records.poll_record(&mut peer, cx))
                .await
                .unwrap();
            assert_eq!(
                record.decrypt(&mut peer_read).unwrap(),
                (APPLICATION_DATA, b"w".to_vec())
            );
            let record = poll_fn(|cx| records.poll_record(&mut peer, cx))
                .await
                .unwrap();
            assert_eq!(record.decrypt(&mut peer_read).unwrap(), (ALERT, vec![1, 0]));
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_record_authentication_cannot_expose_later_records() {
        let (raw, mut peer) = duplex(128);
        let (read_key, mut peer_key) = traffic_keys();
        let (write_key, _) = traffic_keys();
        let mut stream = RealityStream::new(Box::new(raw), read_key, write_key);
        let mut wire = Vec::new();
        encode_record(
            &mut wire,
            APPLICATION_DATA,
            b"modified",
            Some(&mut peer_key),
        )
        .unwrap();
        *wire.last_mut().unwrap() ^= 1;
        encode_record(&mut wire, APPLICATION_DATA, b"valid", Some(&mut peer_key)).unwrap();
        peer.write_all(&wire).await.unwrap();

        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            stream.write(b"blocked").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
