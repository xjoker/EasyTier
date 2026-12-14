//! Shadowsocks `ss://` URI parser supporting:
//! - SIP002 base64 userinfo (`ss://<base64(method:password)>@host:port`)
//! - Plain / percent-encoded userinfo (`ss://method:password@host:port`)
//! - Legacy full-URI base64 (`ss://<base64(method:password@host:port)>`)
//! - SIP003 `simple-obfs` / `obfs-local` plugin query (`?plugin=obfs-local;obfs=http;obfs-host=...`)
//! - SIP022 SS2022 single-user and multi-user EIH (`2022-blake3-aes-256-gcm:ipsk:upsk`)
//! - Optional `?uot=<u8>` query parameter (e.g. `?uot=2`)

use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_NO_PAD, URL_SAFE as B64_URL,
    URL_SAFE_NO_PAD as B64_URL_NO_PAD,
};

use crate::chain::{ProxyHopConfig, ProxyHopProtocolConfig, TransportConfig};
use crate::error::{ProxyError, ProxyResult};
use crate::protocol::ss_aead::SsAeadCipher;
use crate::protocol::ss2022::{Ss2022Cipher, decode_psk_chain};
use crate::target::ProxyTarget;
use crate::transport::ObfsMode;
use crate::transport::obfs::validate_obfs_host;

fn decode_base64_flexible(raw: &str) -> ProxyResult<Vec<u8>> {
    let trimmed = raw.trim();
    B64_STD
        .decode(trimmed)
        .or_else(|_| B64_STD_NO_PAD.decode(trimmed))
        .or_else(|_| B64_URL.decode(trimmed))
        .or_else(|_| B64_URL_NO_PAD.decode(trimmed))
        .map_err(|e| ProxyError::Config(format!("invalid base64 in ss:// URI: {e}")))
}

fn percent_decode(input: &str) -> ProxyResult<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|e| ProxyError::Config(format!("invalid UTF-8 in ss:// URI: {e}")))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Split a SIP003 plugin string on unescaped `;`, unescaping `\;` and `\\`.
fn split_sip003_plugin_opts(raw: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                cur.push(next);
            } else {
                cur.push('\\');
            }
        } else if c == ';' {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    parts.push(cur);
    parts
}

fn parse_cipher_and_protocol(method: &str, credential: String) -> ProxyResult<ProxyHopProtocolConfig> {
    match method {
        "2022-blake3-aes-128-gcm" => {
            decode_psk_chain(Ss2022Cipher::Aes128Gcm, &credential)?;
            Ok(ProxyHopProtocolConfig::Ss2022 {
                cipher: Ss2022Cipher::Aes128Gcm,
                psk: credential,
            })
        }
        "2022-blake3-aes-256-gcm" => {
            decode_psk_chain(Ss2022Cipher::Aes256Gcm, &credential)?;
            Ok(ProxyHopProtocolConfig::Ss2022 {
                cipher: Ss2022Cipher::Aes256Gcm,
                psk: credential,
            })
        }
        "2022-blake3-chacha20-poly1305" => {
            decode_psk_chain(Ss2022Cipher::ChaCha20Poly1305, &credential)?;
            Ok(ProxyHopProtocolConfig::Ss2022 {
                cipher: Ss2022Cipher::ChaCha20Poly1305,
                psk: credential,
            })
        }
        "aes-128-gcm" => Ok(ProxyHopProtocolConfig::Ss {
            cipher: SsAeadCipher::Aes128Gcm,
            password: credential,
        }),
        "aes-256-gcm" => Ok(ProxyHopProtocolConfig::Ss {
            cipher: SsAeadCipher::Aes256Gcm,
            password: credential,
        }),
        "chacha20-ietf-poly1305" => Ok(ProxyHopProtocolConfig::Ss {
            cipher: SsAeadCipher::ChaCha20Poly1305,
            password: credential,
        }),
        other => Err(ProxyError::Config(format!(
            "unsupported Shadowsocks cipher in ss:// URI: {other}"
        ))),
    }
}

/// Parse a Shadowsocks `ss://` URI into a [`ProxyHopConfig`].
pub fn parse_ss_uri(raw: &str) -> ProxyResult<ProxyHopConfig> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("ss://")
        .or_else(|| trimmed.strip_prefix("SS://"))
        .ok_or_else(|| ProxyError::Config("ss:// URI must start with 'ss://'".into()))?;

    // Strip optional #fragment
    let without_frag = rest.split('#').next().unwrap_or(rest);
    // Split optional ?query
    let (authority_raw, query_raw) = match without_frag.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (without_frag, None),
    };

    // Strip optional trailing `/` before `?` (SIP002 allows `host:port/?plugin=...`)
    let authority_trimmed = authority_raw.trim_end_matches('/');

    let (userinfo_raw, host_port_raw) = if let Some((u, hp)) = authority_trimmed.rsplit_once('@') {
        (u.to_owned(), hp.to_owned())
    } else {
        // Legacy full-URI base64: ss://<base64(method:password@host:port)>
        let decoded_bytes = decode_base64_flexible(authority_trimmed)?;
        let decoded = String::from_utf8(decoded_bytes)
            .map_err(|e| ProxyError::Config(format!("invalid UTF-8 in base64 ss:// URI: {e}")))?;
        let (u, hp) = decoded.rsplit_once('@').ok_or_else(|| {
            ProxyError::Config("ss:// URI missing '@' host separator".into())
        })?;
        (u.to_owned(), hp.trim_end_matches('/').to_owned())
    };

    let decoded_userinfo = percent_decode(&userinfo_raw)?;
    let (method, credential) = if let Some((m, c)) = decoded_userinfo.split_once(':') {
        (m.to_owned(), c.to_owned())
    } else {
        // SIP002 base64-encoded userinfo: base64(method:password) or base64(method:ipsk:upsk)
        let bytes = decode_base64_flexible(&decoded_userinfo)?;
        let text = String::from_utf8(bytes)
            .map_err(|e| ProxyError::Config(format!("invalid UTF-8 in ss:// userinfo: {e}")))?;
        let (m, c) = text.split_once(':').ok_or_else(|| {
            ProxyError::Config("ss:// userinfo missing ':' between method and password".into())
        })?;
        (m.to_owned(), c.to_owned())
    };

    let server = ProxyTarget::parse_host_port(&host_port_raw)?.to_string();
    let protocol = parse_cipher_and_protocol(&method, credential)?;

    let mut transport = TransportConfig::default();
    let mut uot: Option<u8> = None;

    if let Some(query) = query_raw {
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "plugin" => {
                    let opts = split_sip003_plugin_opts(&value);
                    let plugin_name = opts
                        .first()
                        .map(|s| s.trim())
                        .unwrap_or_default()
                        .rsplit('/')
                        .next()
                        .unwrap_or_default();
                    if plugin_name.is_empty() {
                        continue;
                    }
                    match plugin_name {
                        "obfs-local" | "simple-obfs" => {
                            for opt in opts.iter().skip(1) {
                                if let Some((k, v)) = opt.split_once('=') {
                                    match k.trim() {
                                        "obfs" => {
                                            transport.obfs_mode = Some(ObfsMode::parse(v)?);
                                        }
                                        "obfs-host" => {
                                            if !v.is_empty() {
                                                validate_obfs_host(v)?;
                                                transport.obfs_host = Some(v.to_owned());
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            if transport.obfs_mode.is_none() {
                                // simple-obfs defaults to http if obfs= is omitted
                                transport.obfs_mode = Some(ObfsMode::Http);
                            }
                        }
                        other => {
                            return Err(ProxyError::Config(format!(
                                "unsupported SIP003 plugin '{other}'"
                            )));
                        }
                    }
                }
                "obfs" | "obfs_mode" => {
                    if !value.trim().is_empty() {
                        transport.obfs_mode = Some(ObfsMode::parse(&value)?);
                    }
                }
                "obfs-host" | "obfs_host" => {
                    if !value.is_empty() {
                        validate_obfs_host(&value)?;
                        transport.obfs_host = Some(value.into_owned());
                    }
                }
                "uot" => {
                    let v = value.trim();
                    if !v.is_empty() {
                        let parsed = v.parse::<u8>().map_err(|_| {
                            ProxyError::Config(format!("invalid uot version '{v}' in ss:// URI"))
                        })?;
                        uot = Some(parsed);
                    }
                }
                _ => {}
            }
        }
    }

    Ok(ProxyHopConfig {
        server,
        protocol,
        transport,
        uot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sip002_ss_aead_with_obfs_http_plugin() {
        let userinfo = B64_STD.encode("aes-128-gcm:synthetic-test-pass-01");
        let uri = format!(
            "ss://{userinfo}@198.51.100.10:8388?plugin=obfs-local;obfs=http;obfs-host=cdn.example.com#Node-A"
        );
        let hop = parse_ss_uri(&uri).unwrap();
        assert_eq!(hop.server, "198.51.100.10:8388");
        assert_eq!(
            hop.protocol,
            ProxyHopProtocolConfig::Ss {
                cipher: SsAeadCipher::Aes128Gcm,
                password: "synthetic-test-pass-01".to_owned(),
            }
        );
        assert_eq!(hop.transport.obfs_mode, Some(ObfsMode::Http));
        assert_eq!(hop.transport.obfs_host.as_deref(), Some("cdn.example.com"));
        assert_eq!(hop.uot, None);
    }

    #[test]
    fn parse_sip002_percent_encoded_obfs_tls_plugin() {
        let userinfo = B64_URL_NO_PAD.encode("aes-256-gcm:pass:with:colons");
        let uri = format!(
            "ss://{userinfo}@edge.example.com:443/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dassets.example.com"
        );
        let hop = parse_ss_uri(&uri).unwrap();
        assert_eq!(hop.server, "edge.example.com:443");
        assert_eq!(
            hop.protocol,
            ProxyHopProtocolConfig::Ss {
                cipher: SsAeadCipher::Aes256Gcm,
                password: "pass:with:colons".to_owned(),
            }
        );
        assert_eq!(hop.transport.obfs_mode, Some(ObfsMode::Tls));
        assert_eq!(
            hop.transport.obfs_host.as_deref(),
            Some("assets.example.com")
        );
    }

    #[test]
    fn parse_sip022_multi_user_eih_base64_and_plain_with_uot2() {
        let ipsk = B64_STD.encode([0x11u8; 32]);
        let upsk = B64_STD.encode([0x22u8; 32]);
        let expected_psk = format!("{ipsk}:{upsk}");

        // 1. Base64-encoded userinfo form
        let b64_userinfo = B64_STD.encode(format!("2022-blake3-aes-256-gcm:{ipsk}:{upsk}"));
        let uri_b64 = format!("ss://{b64_userinfo}@203.0.113.5:9443?uot=2#SS2022-Node");
        let hop_b64 = parse_ss_uri(&uri_b64).unwrap();
        assert_eq!(hop_b64.server, "203.0.113.5:9443");
        assert_eq!(
            hop_b64.protocol,
            ProxyHopProtocolConfig::Ss2022 {
                cipher: Ss2022Cipher::Aes256Gcm,
                psk: expected_psk.clone(),
            }
        );
        assert_eq!(hop_b64.uot, Some(2));

        // 2. Plain / unencoded userinfo form (including `/` and `=` inside base64 PSKs)
        let uri_plain = format!("ss://2022-blake3-aes-256-gcm:{ipsk}:{upsk}@203.0.113.5:9443?uot=2");
        let hop_plain = parse_ss_uri(&uri_plain).unwrap();
        assert_eq!(hop_plain, hop_b64);
    }

    #[test]
    fn parse_plain_ss_uri_and_legacy_full_base64() {
        let hop = parse_ss_uri("ss://chacha20-ietf-poly1305:my%20pass@192.0.2.7:8388").unwrap();
        assert_eq!(hop.server, "192.0.2.7:8388");
        assert_eq!(
            hop.protocol,
            ProxyHopProtocolConfig::Ss {
                cipher: SsAeadCipher::ChaCha20Poly1305,
                password: "my pass".to_owned(),
            }
        );

        let full = B64_STD.encode("aes-128-gcm:legacy-pw@192.0.2.8:8388");
        let hop_legacy = parse_ss_uri(&format!("ss://{full}")).unwrap();
        assert_eq!(hop_legacy.server, "192.0.2.8:8388");
        assert_eq!(
            hop_legacy.protocol,
            ProxyHopProtocolConfig::Ss {
                cipher: SsAeadCipher::Aes128Gcm,
                password: "legacy-pw".to_owned(),
            }
        );
    }

    #[test]
    fn parse_ss_uri_rejects_crlf_and_oversized_obfs_host() {
        let userinfo = B64_STD.encode("aes-128-gcm:synthetic-test-pass-02");

        // CRLF injection via percent-encoded plugin option
        let crlf_plugin_uri = format!(
            "ss://{userinfo}@198.51.100.10:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com%0D%0AX-Evil%3A%201"
        );
        assert!(parse_ss_uri(&crlf_plugin_uri).is_err());

        // CRLF injection via direct query param
        let crlf_query_uri = format!(
            "ss://{userinfo}@198.51.100.10:8388?obfs=http&obfs-host=cdn.example.com%0D%0A"
        );
        assert!(parse_ss_uri(&crlf_query_uri).is_err());

        // Oversized 300-byte obfs-host (exceeds 253-byte SNI / RFC 1035 limit)
        let oversized = "a".repeat(300);
        let oversized_plugin_uri = format!(
            "ss://{userinfo}@198.51.100.10:8388?plugin=obfs-local;obfs=tls;obfs-host={oversized}"
        );
        assert!(parse_ss_uri(&oversized_plugin_uri).is_err());

        let oversized_query_uri = format!(
            "ss://{userinfo}@198.51.100.10:8388?obfs=tls&obfs_host={oversized}"
        );
        assert!(parse_ss_uri(&oversized_query_uri).is_err());
    }
}
