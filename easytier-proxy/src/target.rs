use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::{ProxyError, ProxyResult};

/// A proxy destination address that preserves raw domain names so remote
/// proxies perform DNS resolution instead of the local host.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ProxyTarget {
    /// Concrete IPv4 or IPv6 socket address.
    SocketAddr(SocketAddr),
    /// Unresolved domain name and port (remote DNS resolution).
    Domain(String, u16),
}

impl ProxyTarget {
    /// Validate that a domain host is 1..=255 bytes and contains only safe DNS hostname characters.
    pub fn validate_domain_host(host: &str) -> ProxyResult<()> {
        if host.is_empty() || host.len() > 255 {
            return Err(ProxyError::InvalidTarget(format!(
                "domain length must be 1..=255, got {}",
                host.len()
            )));
        }
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return Err(ProxyError::InvalidTarget(
                "domain contains disallowed characters".into(),
            ));
        }
        Ok(())
    }

    /// Construct a domain target, validating RFC-style length limits (1..=255 bytes)
    /// and strict hostname characters (rejecting whitespace, CRLF, and control chars).
    pub fn domain(host: impl Into<String>, port: u16) -> ProxyResult<Self> {
        let host = host.into();
        Self::validate_domain_host(&host)?;
        Ok(Self::Domain(host, port))
    }

    /// Construct a concrete socket address target.
    pub fn socket_addr(addr: SocketAddr) -> Self {
        Self::SocketAddr(addr)
    }

    /// Parse a `host:port` string, preserving domain names as `ProxyTarget::Domain`
    /// and IP literals as `ProxyTarget::SocketAddr`.
    pub fn parse_host_port(input: &str) -> ProxyResult<Self> {
        if let Ok(addr) = input.parse::<SocketAddr>() {
            return Ok(Self::SocketAddr(addr));
        }

        // Handle bracketed IPv6 or domain:port
        let (host, port_str) = if let Some(rest) = input.strip_prefix('[') {
            let (h, p) = rest.split_once("]:").ok_or_else(|| {
                ProxyError::InvalidTarget(format!("invalid bracketed address: {input}"))
            })?;
            (h, p)
        } else {
            input.rsplit_once(':').ok_or_else(|| {
                ProxyError::InvalidTarget(format!("missing port in target: {input}"))
            })?
        };

        let port: u16 = port_str
            .parse()
            .map_err(|_| ProxyError::InvalidTarget(format!("invalid port in target: {input}")))?;

        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::SocketAddr(SocketAddr::new(ip, port)));
        }

        Self::domain(host, port)
    }

    /// Return the host portion (IP string or domain name).
    pub fn host(&self) -> String {
        match self {
            Self::SocketAddr(addr) => addr.ip().to_string(),
            Self::Domain(host, _) => host.clone(),
        }
    }

    /// Return the destination port.
    pub fn port(&self) -> u16 {
        match self {
            Self::SocketAddr(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    /// Format as `host:port`, bracketing IPv6 addresses for HTTP/URI usage.
    pub fn to_authority(&self) -> String {
        match self {
            Self::SocketAddr(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            Self::SocketAddr(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            Self::Domain(host, port) => format!("{host}:{port}"),
        }
    }

    /// Encode into standard SOCKS5 / Shadowsocks ATYP + ADDR + PORT format:
    /// - `0x01`: IPv4 (4 bytes)
    /// - `0x03`: Domain (1 byte len + domain bytes)
    /// - `0x04`: IPv6 (16 bytes)
    /// followed by 2-byte big-endian port.
    pub fn write_socks_addr(&self, buf: &mut BytesMut) -> ProxyResult<()> {
        match self {
            Self::SocketAddr(SocketAddr::V4(v4)) => {
                buf.put_u8(0x01);
                buf.put_slice(&v4.ip().octets());
                buf.put_u16(v4.port());
            }
            Self::SocketAddr(SocketAddr::V6(v6)) => {
                buf.put_u8(0x04);
                buf.put_slice(&v6.ip().octets());
                buf.put_u16(v6.port());
            }
            Self::Domain(host, port) => {
                let bytes = host.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(ProxyError::InvalidTarget(format!(
                        "domain length out of range: {}",
                        bytes.len()
                    )));
                }
                buf.put_u8(0x03);
                buf.put_u8(bytes.len() as u8);
                buf.put_slice(bytes);
                buf.put_u16(*port);
            }
        }
        Ok(())
    }

    /// Decode standard SOCKS5 / Shadowsocks ATYP + ADDR + PORT from an in-memory slice,
    /// returning `(target, bytes_consumed)`.
    pub fn read_socks_addr_slice(data: &[u8]) -> ProxyResult<(Self, usize)> {
        if data.is_empty() {
            return Err(ProxyError::Protocol("truncated SOCKS address: empty".into()));
        }
        match data[0] {
            0x01 => {
                if data.len() < 1 + 4 + 2 {
                    return Err(ProxyError::Protocol("truncated IPv4 address".into()));
                }
                let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
                let port = u16::from_be_bytes([data[5], data[6]]);
                Ok((Self::SocketAddr(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            0x03 => {
                if data.len() < 2 {
                    return Err(ProxyError::Protocol("truncated domain length".into()));
                }
                let len = data[1] as usize;
                if len == 0 || data.len() < 2 + len + 2 {
                    return Err(ProxyError::Protocol("truncated domain address".into()));
                }
                let host = std::str::from_utf8(&data[2..2 + len])
                    .map_err(|_| ProxyError::Protocol("non-UTF8 domain name".into()))?
                    .to_string();
                let port = u16::from_be_bytes([data[2 + len], data[2 + len + 1]]);
                Ok((Self::domain(host, port)?, 2 + len + 2))
            }
            0x04 => {
                if data.len() < 1 + 16 + 2 {
                    return Err(ProxyError::Protocol("truncated IPv6 address".into()));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&data[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([data[17], data[18]]);
                Ok((Self::SocketAddr(SocketAddr::new(IpAddr::V6(ip), port)), 19))
            }
            atyp => Err(ProxyError::Protocol(format!("unsupported ATYP: 0x{atyp:02x}"))),
        }
    }

    /// Decode standard SOCKS5 / Shadowsocks ATYP + ADDR + PORT from an async reader.
    pub async fn read_socks_addr<R: AsyncRead + Unpin>(reader: &mut R) -> ProxyResult<Self> {
        let atyp = reader.read_u8().await?;
        match atyp {
            0x01 => {
                let mut ip = [0u8; 4];
                reader.read_exact(&mut ip).await?;
                let port = reader.read_u16().await?;
                Ok(Self::SocketAddr(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(ip)),
                    port,
                )))
            }
            0x03 => {
                let len = reader.read_u8().await? as usize;
                if len == 0 {
                    return Err(ProxyError::Protocol("empty domain name in ATYP=0x03".into()));
                }
                let mut domain = vec![0u8; len];
                reader.read_exact(&mut domain).await?;
                let host = String::from_utf8(domain)
                    .map_err(|_| ProxyError::Protocol("non-UTF8 domain name".into()))?;
                let port = reader.read_u16().await?;
                Self::domain(host, port)
            }
            0x04 => {
                let mut ip = [0u8; 16];
                reader.read_exact(&mut ip).await?;
                let port = reader.read_u16().await?;
                Ok(Self::SocketAddr(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(ip)),
                    port,
                )))
            }
            _ => Err(ProxyError::Protocol(format!("unsupported ATYP: 0x{atyp:02x}"))),
        }
    }
}

impl fmt::Display for ProxyTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_authority())
    }
}

impl From<SocketAddr> for ProxyTarget {
    fn from(addr: SocketAddr) -> Self {
        Self::SocketAddr(addr)
    }
}

impl FromStr for ProxyTarget {
    type Err = ProxyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_host_port(s)
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn domain_rejects_crlf_whitespace_and_control_chars() {
        for bad in [
            "evil.com\r\nX-Injected: 1",
            "evil.com\nHost: internal",
            "evil.com HTTP/1.1",
            "evil.com\t:443",
            "evil\x00.com",
            "evil.com/path",
        ] {
            assert!(
                ProxyTarget::domain(bad, 443).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
        assert!(ProxyTarget::domain("example-1.sub_domain.com", 443).is_ok());
    }

    #[test]
    fn read_socks_addr_slice_rejects_crlf_domain() {
        let bad = b"evil.com\r\nGET /";
        let mut wire = vec![0x03, bad.len() as u8];
        wire.extend_from_slice(bad);
        wire.extend_from_slice(&443u16.to_be_bytes());
        assert!(ProxyTarget::read_socks_addr_slice(&wire).is_err());
    }
}
