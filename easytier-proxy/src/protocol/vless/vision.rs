use std::io::{self, Read};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BufMut, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use crate::transport::VisionTlsStream;

use super::{ClientRespState, poll_fill};

const UUID_LEN: usize = 16;
const HEADER_LEN: usize = 5;
const MAX_FRAME_CONTENT: usize = 2048 - UUID_LEN - HEADER_LEN;
const FILTER_PACKETS: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Command {
    Continue = 0,
    End = 1,
    Direct = 2,
}

impl TryFrom<u8> for Command {
    type Error = io::Error;

    fn try_from(byte: u8) -> io::Result<Self> {
        match byte {
            0 => Ok(Self::Continue),
            1 => Ok(Self::End),
            2 => Ok(Self::Direct),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid XTLS Vision command",
            )),
        }
    }
}

fn pad_frame(out: &mut BytesMut, command: Command, payload: &[u8], long_padding: bool) {
    let mut rng = rand::thread_rng();
    let padding = if long_padding && payload.len() < 900 {
        rng.gen_range(900..1400) - payload.len()
    } else {
        rng.gen_range(0..256)
    }
    .min(MAX_FRAME_CONTENT - payload.len());
    out.put_u8(command as u8);
    out.put_u16(payload.len() as u16);
    out.put_u16(padding as u16);
    out.extend_from_slice(payload);
    out.put_bytes(0, padding);
}

enum ReadState {
    FrameHeader {
        buf: [u8; UUID_LEN + HEADER_LEN],
        filled: usize,
        first: bool,
    },
    FrameBody {
        command: Command,
        content: usize,
        padding: usize,
    },
    Tls,
    Direct,
}

impl ReadState {
    fn header(first: bool) -> Self {
        Self::FrameHeader {
            buf: [0; UUID_LEN + HEADER_LEN],
            filled: 0,
            first,
        }
    }
}

#[derive(PartialEq, Eq)]
enum WriteState {
    Padding,
    Tls,
    FlushBeforeDirect,
    Direct,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerHello {
    Pending,
    NonTls,
    Tls,
    DirectCapable,
}

// Vision shares the initial inner TLS observations across both halves of the stream.
struct Traffic {
    packets_left: u8,
    client_prefix: [u8; 6],
    client_prefix_len: usize,
    server_prefix: Vec<u8>,
    server_hello: ServerHello,
}

impl Traffic {
    fn new() -> Self {
        Self {
            packets_left: FILTER_PACKETS,
            client_prefix: [0; 6],
            client_prefix_len: 0,
            server_prefix: Vec::new(),
            server_hello: ServerHello::Pending,
        }
    }

    fn advance(&mut self) {
        self.packets_left = self.packets_left.saturating_sub(1);
    }

    fn observe_client(&mut self, bytes: &[u8]) {
        let start = self.client_prefix_len;
        let len = bytes.len().min(self.client_prefix.len() - start);
        self.client_prefix[start..start + len].copy_from_slice(&bytes[..len]);
        self.client_prefix_len += len;
    }

    fn observe_server(&mut self, mut bytes: &[u8]) {
        if self.server_hello != ServerHello::Pending {
            return;
        }
        if self.server_prefix.len() < 6 {
            let len = bytes.len().min(6 - self.server_prefix.len());
            self.server_prefix.extend_from_slice(&bytes[..len]);
            bytes = &bytes[len..];
            if self.server_prefix.len() < 6 {
                return;
            }
            if !self.server_prefix.starts_with(&[0x16, 0x03, 0x03]) || self.server_prefix[5] != 2 {
                self.server_hello = ServerHello::NonTls;
                return;
            }
        }
        let record_len =
            5 + u16::from_be_bytes([self.server_prefix[3], self.server_prefix[4]]) as usize;
        if !(44..=5 + 16384).contains(&record_len) {
            self.server_hello = ServerHello::Tls;
            return;
        }
        let remaining = record_len - self.server_prefix.len();
        self.server_prefix
            .extend_from_slice(&bytes[..bytes.len().min(remaining)]);
        if self.server_prefix.len() == record_len {
            let cipher_offset = 44 + self.server_prefix[43] as usize;
            let cipher = self.server_prefix.get(cipher_offset..cipher_offset + 2);
            let tls13 = self
                .server_prefix
                .windows(6)
                .any(|w| w == [0, 43, 0, 2, 3, 4]);
            self.server_hello = if tls13 && matches!(cipher, Some([0x13, 1..=4])) {
                ServerHello::DirectCapable
            } else {
                ServerHello::Tls
            };
            self.server_prefix = Vec::new();
        }
    }

    fn is_tls(&self) -> bool {
        matches!(
            self.server_hello,
            ServerHello::Tls | ServerHello::DirectCapable
        ) || (self.client_prefix.starts_with(&[0x16, 0x03]) && self.client_prefix[5] == 1)
    }

    fn command(&self, application_record: bool) -> Command {
        match self.server_hello {
            ServerHello::DirectCapable if application_record => Command::Direct,
            ServerHello::Tls if application_record => Command::End,
            ServerHello::Pending | ServerHello::NonTls if self.packets_left <= 1 => Command::End,
            _ => Command::Continue,
        }
    }
}

// Only switch the writer after a complete inner TLS application record.
fn application_record_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 6 || !bytes.starts_with(&[0x17, 0x03, 0x03]) {
        return None;
    }
    let body = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    let len = HEADER_LEN + body;
    (body > 0 && body <= 16384 + 256 && len <= bytes.len()).then_some(len)
}

pub(super) struct VisionStream {
    tls: VisionTlsStream,
    uuid: Uuid,
    response: ClientRespState,
    read_state: ReadState,
    write_state: WriteState,
    pending: BytesMut,
    traffic: Traffic,
}

impl VisionStream {
    pub(super) async fn start(
        mut tls: VisionTlsStream,
        uuid: Uuid,
        mut header: BytesMut,
    ) -> io::Result<Self> {
        // Xray uses an empty, long-padded frame when it sends the header before any payload.
        header.put_slice(uuid.as_bytes());
        pad_frame(&mut header, Command::Continue, &[], true);
        tls.write_all(&header).await?;
        tls.flush().await?;
        Ok(Self {
            tls,
            uuid,
            response: ClientRespState::new(),
            read_state: ReadState::header(true),
            write_state: WriteState::Padding,
            pending: BytesMut::new(),
            traffic: Traffic::new(),
        })
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = ready!(Pin::new(&mut self.tls).poll_write(cx, &self.pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(n);
        }
        if self.write_state == WriteState::FlushBeforeDirect {
            ready!(Pin::new(&mut self.tls).poll_flush(cx))?;
            self.write_state = WriteState::Direct;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        ready!(this.response.poll_ready(&mut this.tls, cx))?;
        loop {
            match &mut this.read_state {
                ReadState::FrameHeader { buf, filled, first } => {
                    let header = if *first {
                        &mut buf[..]
                    } else {
                        &mut buf[UUID_LEN..]
                    };
                    if !ready!(poll_fill(&mut this.tls, cx, header, filled))? {
                        return Poll::Ready(Ok(()));
                    }
                    if *first && &buf[..UUID_LEN] != this.uuid.as_bytes() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid XTLS Vision UUID",
                        )));
                    }
                    let [cmd, content_hi, content_lo, padding_hi, padding_lo] =
                        buf[UUID_LEN..].try_into().unwrap();
                    this.read_state = ReadState::FrameBody {
                        command: Command::try_from(cmd)?,
                        content: u16::from_be_bytes([content_hi, content_lo]) as usize,
                        padding: u16::from_be_bytes([padding_hi, padding_lo]) as usize,
                    };
                }
                ReadState::FrameBody {
                    command,
                    content,
                    padding,
                } => {
                    if *content != 0 {
                        let mut payload = ReadBuf::new(
                            out.initialize_unfilled_to((*content).min(out.remaining())),
                        );
                        ready!(Pin::new(&mut this.tls).poll_read(cx, &mut payload))?;
                        let bytes = payload.filled();
                        if bytes.is_empty() {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        this.traffic.observe_server(bytes);
                        let n = bytes.len();
                        *content -= n;
                        out.advance(n);
                        return Poll::Ready(Ok(()));
                    }

                    while *padding != 0 {
                        let mut scratch = [0; 1024];
                        let mut skip = ReadBuf::new(&mut scratch[..(*padding).min(1024)]);
                        ready!(Pin::new(&mut this.tls).poll_read(cx, &mut skip))?;
                        let n = skip.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        *padding -= n;
                    }
                    this.traffic.advance();
                    this.read_state = match command {
                        Command::Continue => ReadState::header(false),
                        Command::End => ReadState::Tls,
                        Command::Direct
                            if this.traffic.server_hello == ServerHello::DirectCapable =>
                        {
                            ReadState::Direct
                        }
                        Command::Direct => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "XTLS Vision direct copy without an inner TLS 1.3 handshake",
                            )));
                        }
                    };
                }
                ReadState::Tls => return Pin::new(&mut this.tls).poll_read(cx, out),
                ReadState::Direct => {
                    let (wire, session) = this.tls.get_mut();
                    match session.reader().read(out.initialize_unfilled()) {
                        Ok(n) if n > 0 => {
                            out.advance(n);
                            return Poll::Ready(Ok(()));
                        }
                        Ok(_) => (),
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => (),
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                    return Pin::new(&mut wire.raw).poll_read(cx, out);
                }
            }
        }
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_pending(cx))?;
        match self.write_state {
            WriteState::Tls => return Pin::new(&mut self.tls).poll_write(cx, buf),
            WriteState::Direct => {
                return Pin::new(&mut self.tls.get_mut().0.raw).poll_write(cx, buf);
            }
            WriteState::Padding => (),
            WriteState::FlushBeforeDirect => unreachable!("pending flush completed"),
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        self.traffic.observe_client(buf);
        self.traffic.advance();
        let record_len = application_record_len(buf);
        let command = self.traffic.command(record_len.is_some());
        let len = match (command, record_len) {
            (Command::Direct | Command::End, Some(len)) if self.traffic.is_tls() => len,
            _ => buf.len().min(MAX_FRAME_CONTENT),
        };
        let long_padding = self.traffic.is_tls();
        let mut chunks = buf[..len].chunks(MAX_FRAME_CONTENT).peekable();
        while let Some(chunk) = chunks.next() {
            let next = if chunks.peek().is_some() {
                Command::Continue
            } else {
                command
            };
            pad_frame(&mut self.pending, next, chunk, long_padding);
        }
        self.write_state = match command {
            Command::Continue => WriteState::Padding,
            Command::End => WriteState::Tls,
            Command::Direct => WriteState::FlushBeforeDirect,
        };
        let _ = self.poll_pending(cx)?;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_pending(cx))?;
        if self.write_state == WriteState::Direct {
            Pin::new(&mut self.tls.get_mut().0.raw).poll_flush(cx)
        } else {
            Pin::new(&mut self.tls).poll_flush(cx)
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if self.write_state == WriteState::Direct || matches!(self.read_state, ReadState::Direct) {
            Pin::new(&mut self.tls.get_mut().0.raw).poll_shutdown(cx)
        } else {
            Pin::new(&mut self.tls).poll_shutdown(cx)
        }
    }
}
