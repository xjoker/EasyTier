use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use easytier_proxy::chain::{
    ProxyChain, ProxyHopConfig, ProxyHopProtocolConfig, ProxyProfileConfig, TransportConfig,
};
use easytier_proxy::dialer::{BoxStream, ProxyConnector, SocketContext, TcpBaseDialer};
use easytier_proxy::error::ProxyError;
use easytier_proxy::protocol::http_connect::HttpConnectConnector;
use easytier_proxy::protocol::socks5::Socks5Connector;
use easytier_proxy::protocol::ss_aead::{SsAeadCipher, SsAeadConnector, SsAeadServer};
use easytier_proxy::protocol::ss2022::{Ss2022Cipher, Ss2022Connector, Ss2022Server};
use easytier_proxy::protocol::vless::{VlessAcceptOutcome, VlessConnector, VlessServer};
use easytier_proxy::target::ProxyTarget;
use easytier_proxy::transport::{
    LayeredTransport, TlsClientTransport, TlsServerTransport, WsClientTransport, WsServerTransport,
};

/// Spawn a loopback TCP echo server and return its bound address.
async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Spawn a minimal mock SOCKS5 server that validates optional RFC 1929 auth,
/// captures the requested [`ProxyTarget`], and connects to `override_backend`
/// (or the requested SocketAddr if `None`).
async fn spawn_mock_socks5_server(
    expected_auth: Option<(&'static str, &'static str)>,
    override_backend: Option<SocketAddr>,
) -> (SocketAddr, tokio::sync::mpsc::Receiver<ProxyTarget>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(8);

    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                // 1. Greeting
                let mut head = [0u8; 2];
                if client.read_exact(&mut head).await.is_err() || head[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }

                if let Some((exp_u, exp_p)) = expected_auth {
                    if !methods.contains(&0x02) {
                        let _ = client.write_all(&[0x05, 0xFF]).await;
                        return;
                    }
                    let _ = client.write_all(&[0x05, 0x02]).await;

                    let mut auth_ver = [0u8; 2];
                    if client.read_exact(&mut auth_ver).await.is_err() || auth_ver[0] != 0x01 {
                        return;
                    }
                    let mut user = vec![0u8; auth_ver[1] as usize];
                    if client.read_exact(&mut user).await.is_err() {
                        return;
                    }
                    let plen = match client.read_u8().await {
                        Ok(n) => n as usize,
                        Err(_) => return,
                    };
                    let mut pass = vec![0u8; plen];
                    if client.read_exact(&mut pass).await.is_err() {
                        return;
                    }
                    if user != exp_u.as_bytes() || pass != exp_p.as_bytes() {
                        let _ = client.write_all(&[0x01, 0x01]).await;
                        return;
                    }
                    let _ = client.write_all(&[0x01, 0x00]).await;
                } else {
                    let _ = client.write_all(&[0x05, 0x00]).await;
                }

                // 2. CONNECT request
                let mut req_head = [0u8; 3];
                if client.read_exact(&mut req_head).await.is_err()
                    || req_head[0] != 0x05
                    || req_head[1] != 0x01
                {
                    return;
                }
                let target = match ProxyTarget::read_socks_addr(&mut client).await {
                    Ok(t) => t,
                    Err(_) => return,
                };
                let _ = tx.send(target.clone()).await;

                let dest = match override_backend {
                    Some(b) => b,
                    None => match target {
                        ProxyTarget::SocketAddr(a) => a,
                        ProxyTarget::Domain(_, _) => return,
                    },
                };

                let mut upstream = match TcpStream::connect(dest).await {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = client
                            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        return;
                    }
                };

                // Reply success (BND = 0.0.0.0:0)
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }

                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    (addr, rx)
}

#[test]
fn config_toml_roundtrip_and_debug_redacts_credentials() {
    let psk = BASE64_STANDARD.encode([0x42u8; 32]);
    let secret_uuid = Uuid::new_v4();
    let cfg = ProxyProfileConfig {
        name: "multi-hop-gfw".into(),
        hops: vec![
            ProxyHopConfig {
                server: "127.0.0.1:1080".into(),
                protocol: ProxyHopProtocolConfig::Socks5 {
                    username: Some("alice".into()),
                    password: Some("super-secret-socks-pass".into()),
                },
                transport: TransportConfig::default(),
                uot: None,
            },
            ProxyHopConfig {
                server: "relay.example.com:8388".into(),
                protocol: ProxyHopProtocolConfig::Ss2022 {
                    cipher: Ss2022Cipher::Aes256Gcm,
                    psk: psk.clone(),
                },
                transport: TransportConfig::default(),
                uot: None,
            },
            ProxyHopConfig {
                server: "edge.example.com:443".into(),
                protocol: ProxyHopProtocolConfig::Vless {
                    uuid: secret_uuid,
                    flow: None,
                },
                transport: TransportConfig {
                    tls: true,
                    sni: Some("edge.example.com".into()),
                    ws: true,
                    ws_path: Some("/tunnel".into()),
                    ..Default::default()
                },
                uot: None,
            },
        ],
    };

    let toml_str = toml::to_string_pretty(&cfg).unwrap();
    let parsed: ProxyProfileConfig = toml::from_str(&toml_str).unwrap();
    assert_eq!(parsed, cfg);

    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("super-secret-socks-pass"));
    assert!(!dbg.contains(&psk));
    assert!(!dbg.contains(&secret_uuid.to_string()));
    assert!(dbg.contains("[REDACTED]"));
}

#[test]
fn reality_config_validates_and_redacts_key_and_short_id() {
    let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42; 32]);
    let config = |key: &str, short_id: &str| {
        toml::from_str::<ProxyProfileConfig>(&format!(
            r#"
name = "vision"
[[hops]]
server = "example.test:443"
protocol = "vless"
uuid = "00000000-0000-0000-0000-000000000001"
flow = "xtls-rprx-vision"
[hops.transport]
tls = true
pbk = "{key}"
sid = "{short_id}"
fp = "chrome"
"#
        ))
        .unwrap()
    };
    for (key, short_id, expected_error) in [
        (public_key.as_str(), "0123456789abcdef", None),
        (public_key.as_str(), "", None),
        (
            "invalid-key",
            "",
            Some("REALITY public key must be 32 bytes"),
        ),
        (
            public_key.as_str(),
            "abc",
            Some("REALITY short ID must be 0 to 8 bytes in hex"),
        ),
    ] {
        let profile = config(key, short_id);
        let debug = format!("{profile:?}");
        let chain = ProxyChain::from_config(&profile, Arc::new(TcpBaseDialer::default()));
        match (expected_error, chain) {
            (None, Ok(_)) => (),
            (Some(expected), Err(ProxyError::Config(message))) => {
                assert!(message.contains(expected), "{message}");
                assert!(!message.contains(key));
                assert!(short_id.is_empty() || !message.contains(short_id));
            }
            _ => panic!("unexpected REALITY configuration result"),
        }
        for value in [key, short_id]
            .into_iter()
            .filter(|value| !value.is_empty())
        {
            assert!(!debug.contains(value));
        }
    }
}

#[tokio::test]
async fn socks5h_domain_preservation_and_auth() {
    let echo_addr = spawn_echo_server().await;
    let (socks_addr, mut rx) =
        spawn_mock_socks5_server(Some(("alice", "wonderland")), Some(echo_addr)).await;

    let raw = TcpStream::connect(socks_addr).await.unwrap();
    let connector = Socks5Connector::with_auth("alice", "wonderland");
    let target = ProxyTarget::domain("internal.service.local", 9000).unwrap();

    let mut tunnel = connector
        .connect(Box::new(raw), &target)
        .await
        .expect("socks5h connect");

    // Verify raw domain name was transmitted (ATYP=0x03), not locally resolved
    let seen_target = rx.recv().await.unwrap();
    assert_eq!(seen_target, target);

    let msg = b"hello through socks5h with remote dns!";
    tunnel.write_all(msg).await.unwrap();
    tunnel.flush().await.unwrap();
    let mut reply = vec![0u8; msg.len()];
    tunnel.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, msg);

    // Wrong password must return AuthFailed
    let raw2 = TcpStream::connect(socks_addr).await.unwrap();
    let bad_connector = Socks5Connector::with_auth("alice", "wrong-pass");
    let err = bad_connector
        .connect(Box::new(raw2), &target)
        .await
        .err()
        .expect("expected auth failure");
    assert!(matches!(err, ProxyError::AuthFailed(_)));
}

#[tokio::test]
async fn http_connect_domain_basic_auth_and_early_bytes() {
    let echo_addr = spawn_echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();

    let expected_auth = format!(
        "Proxy-Authorization: Basic {}",
        BASE64_STANDARD.encode("bob:s3cr3t")
    );

    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let expected_auth = expected_auth.clone();
            tokio::spawn(async move {
                let mut req_buf = vec![0u8; 2048];
                let n = client.read(&mut req_buf).await.unwrap();
                let req = std::str::from_utf8(&req_buf[..n]).unwrap();

                if !req.contains(&expected_auth) {
                    let _ = client
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                    return;
                }

                assert!(
                    req.starts_with("CONNECT target.example.org:443 HTTP/1.1\r\n"),
                    "unexpected request line: {req}"
                );

                // Send 200 response + early server banner in a single write to test PrefixedStream
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nBANNER:")
                    .await;
                let mut upstream = TcpStream::connect(echo_addr).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    let target = ProxyTarget::domain("target.example.org", 443).unwrap();

    // 1. Valid Basic auth + early bytes preservation
    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let connector = HttpConnectConnector::with_auth("bob", "s3cr3t");
    let mut tunnel = connector.connect(Box::new(raw), &target).await.unwrap();

    let mut banner = [0u8; 7];
    tunnel.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"BANNER:");

    tunnel.write_all(b"ping-http-connect").await.unwrap();
    let mut echoed = [0u8; 17];
    tunnel.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping-http-connect");

    // 2. Missing auth -> 407 AuthFailed
    let raw2 = TcpStream::connect(proxy_addr).await.unwrap();
    let no_auth = HttpConnectConnector::new();
    let err = no_auth
        .connect(Box::new(raw2), &target)
        .await
        .err()
        .expect("expected 407");
    assert!(matches!(err, ProxyError::AuthFailed(_)));
}

async fn run_ss2022_echo_test(cipher: Ss2022Cipher) {
    let psk = [0xABu8; 32];
    let server = Arc::new(Ss2022Server::new(cipher, psk));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let srv_clone = server.clone();
    let server_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (target, mut stream) = srv_clone.accept(Box::new(sock)).await.unwrap();
        assert_eq!(
            target,
            ProxyTarget::domain("ss2022.target.test", 8443).unwrap()
        );
        let mut buf = vec![0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await.unwrap();
            stream.flush().await.unwrap();
        }
    });

    let raw = TcpStream::connect(server_addr).await.unwrap();
    let connector = Ss2022Connector::new(cipher, psk);
    let target = ProxyTarget::domain("ss2022.target.test", 8443).unwrap();
    let mut client = connector.connect(Box::new(raw), &target).await.unwrap();

    // Send > 16 KiB payload to exercise multi-chunk AEAD framing
    let payload: Vec<u8> = (0..25_000).map(|i| (i % 251) as u8).collect();
    client.write_all(&payload).await.unwrap();
    client.flush().await.unwrap();

    let mut received = vec![0u8; payload.len()];
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);

    client.shutdown().await.unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn ss2022_aes_256_gcm_echo() {
    run_ss2022_echo_test(Ss2022Cipher::Aes256Gcm).await;
}

#[tokio::test]
async fn ss2022_chacha20_poly1305_echo() {
    run_ss2022_echo_test(Ss2022Cipher::ChaCha20Poly1305).await;
}

#[tokio::test]
async fn ss2022_replay_and_expired_timestamp_rejection() {
    let psk = [0xCDu8; 32];
    let server = Arc::new(
        Ss2022Server::new(Ss2022Cipher::Aes256Gcm, psk)
            .with_drain_timeout(Duration::from_millis(150)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let target = ProxyTarget::domain("replay.test", 443).unwrap();

    // 1. First connection with fixed salt succeeds
    let fixed_salt = [0x11u8; 32];
    let srv1 = server.clone();
    let accept1 = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let res = srv1.accept(Box::new(sock)).await;
        (listener, res)
    });

    let c1 = Ss2022Connector::new(Ss2022Cipher::Aes256Gcm, psk).with_salt_override(fixed_salt);
    let raw1 = TcpStream::connect(server_addr).await.unwrap();
    let _s1 = c1.connect(Box::new(raw1), &target).await.unwrap();
    let (listener, res1) = accept1.await.unwrap();
    assert!(
        res1.is_ok(),
        "first connection with fresh salt must succeed"
    );

    // 2. Replayed salt must be rejected with ReplayDetected (after drain)
    let srv2 = server.clone();
    let accept2 = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let res = srv2.accept(Box::new(sock)).await;
        (listener, res)
    });

    let raw2 = TcpStream::connect(server_addr).await.unwrap();
    let mut s2 = c1.connect(Box::new(raw2), &target).await.unwrap();
    // Write probe data and close; server drains silently rather than RSTing immediately
    let _ = s2.write_all(b"replayed-payload").await;
    let _ = s2.shutdown().await;
    let (listener, res2) = accept2.await.unwrap();
    assert!(
        matches!(res2, Err(ProxyError::ReplayDetected)),
        "expected ReplayDetected, got {:?}",
        res2.err()
    );

    // 3. Expired timestamp (> 30s skew) must be rejected with TimestampExpired
    let srv3 = server.clone();
    let accept3 = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        srv3.accept(Box::new(sock)).await
    });

    let stale_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(120);
    let c3 = Ss2022Connector::new(Ss2022Cipher::Aes256Gcm, psk).with_timestamp_override(stale_ts);
    let raw3 = TcpStream::connect(server_addr).await.unwrap();
    let mut s3 = c3.connect(Box::new(raw3), &target).await.unwrap();
    let _ = s3.shutdown().await;
    let res3 = accept3.await.unwrap();
    assert!(
        matches!(res3, Err(ProxyError::TimestampExpired { .. })),
        "expected TimestampExpired, got {:?}",
        res3.err()
    );
}

#[tokio::test]
async fn vless_valid_uuid_echo_and_fallback_to_mock_web_server() {
    // Spawn mock HTTP fallback web server
    let web_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_addr = web_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = web_listener.accept().await {
            tokio::spawn(async move {
                let mut req = [0u8; 1024];
                let _ = sock.read(&mut req).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello-world")
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let valid_uuid = Uuid::new_v4();
    let vless_server = Arc::new(VlessServer::new([valid_uuid]).with_fallback(web_addr));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let srv = vless_server.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let srv = srv.clone();
            tokio::spawn(async move {
                match srv.accept(Box::new(sock)).await {
                    Ok(VlessAcceptOutcome::Proxy {
                        target,
                        uuid,
                        mut stream,
                    }) => {
                        assert_eq!(uuid, valid_uuid);
                        assert_eq!(target, ProxyTarget::domain("vless.echo.test", 443).unwrap());
                        let mut buf = [0u8; 1024];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let _ = stream.write_all(&buf[..n]).await;
                                }
                            }
                        }
                    }
                    Ok(VlessAcceptOutcome::Fallback { fallback_addr }) => {
                        assert_eq!(fallback_addr, web_addr);
                    }
                    Err(e) => panic!("unexpected VLESS server error: {e}"),
                }
            });
        }
    });

    // 1. Valid UUID echo
    let raw = TcpStream::connect(server_addr).await.unwrap();
    let connector = VlessConnector::new(valid_uuid);
    let target = ProxyTarget::domain("vless.echo.test", 443).unwrap();
    let mut client = connector.connect(Box::new(raw), &target).await.unwrap();
    client.write_all(b"vless-ok-payload").await.unwrap();
    let mut echoed = [0u8; 16];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"vless-ok-payload");

    // 2. Non-VLESS HTTP probe falls back seamlessly to mock web server
    let mut http_client = TcpStream::connect(server_addr).await.unwrap();
    http_client
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let mut http_resp = String::new();
    http_client.read_to_string(&mut http_resp).await.unwrap();
    assert!(
        http_resp.contains("HTTP/1.1 200 OK") && http_resp.ends_with("hello-world"),
        "unexpected fallback HTTP response: {http_resp}"
    );

    // 3. Invalid VLESS UUID also falls back to mock web server
    let bad_uuid = Uuid::new_v4();
    let raw_bad = TcpStream::connect(server_addr).await.unwrap();
    let bad_connector = VlessConnector::new(bad_uuid);
    // Send valid VLESS header with unauthorized UUID directly on raw TCP so we can read raw fallback response
    let mut bad_stream = bad_connector
        .connect(Box::new(raw_bad), &target)
        .await
        .unwrap();
    // VlessClientStream expects [0x00, 0x00], so it will fail with InvalidData on 'H' of HTTP/1.1;
    // verify the fallback actually served HTTP by reading raw bytes directly in a second check:
    let mut probe = [0u8; 4];
    assert!(bad_stream.read_exact(&mut probe).await.is_err());

    let mut raw_bad2 = TcpStream::connect(server_addr).await.unwrap();
    let mut bad_hdr = Vec::new();
    bad_hdr.push(0x00);
    bad_hdr.extend_from_slice(bad_uuid.as_bytes());
    bad_hdr.push(0x00);
    bad_hdr.push(0x01);
    bad_hdr.extend_from_slice(&443u16.to_be_bytes());
    bad_hdr.push(0x01);
    bad_hdr.extend_from_slice(&[127, 0, 0, 1]);
    raw_bad2.write_all(&bad_hdr).await.unwrap();
    let mut fallback_resp = String::new();
    raw_bad2.read_to_string(&mut fallback_resp).await.unwrap();
    assert!(fallback_resp.contains("hello-world"));
}

#[tokio::test]
async fn vless_over_wss_transport_echo() {
    // Generate self-signed cert for localhost
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let tls_server = TlsServerTransport::new(vec![cert_der], key_der, vec![]).unwrap();
    let ws_server = WsServerTransport::new();
    let uuid = Uuid::new_v4();
    let vless_server = VlessServer::new([uuid]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let tls_stream = tls_server.accept(Box::new(sock)).await.unwrap();
        let ws_stream = ws_server.accept(tls_stream).await.unwrap();
        match vless_server.accept(ws_stream).await.unwrap() {
            VlessAcceptOutcome::Proxy {
                target, mut stream, ..
            } => {
                assert_eq!(target, ProxyTarget::domain("wss.inner.test", 8080).unwrap());
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap();
                stream.write_all(&buf[..n]).await.unwrap();
                stream.flush().await.unwrap();
            }
            VlessAcceptOutcome::Fallback { .. } => panic!("unexpected fallback"),
        }
    });

    let tls_client = TlsClientTransport::new("localhost", vec![], vec![], true).unwrap();
    let ws_client = WsClientTransport::new("localhost", "/vless-ws");
    let wss = Arc::new(
        LayeredTransport::new()
            .push(Arc::new(tls_client))
            .push(Arc::new(ws_client)),
    );

    let raw: BoxStream = Box::new(TcpStream::connect(server_addr).await.unwrap());
    let connector = VlessConnector::new(uuid).with_transport(wss);
    let mut client = connector
        .connect(raw, &ProxyTarget::domain("wss.inner.test", 8080).unwrap())
        .await
        .unwrap();

    client.write_all(b"vless-over-wss-works!").await.unwrap();
    client.flush().await.unwrap();
    let mut resp = [0u8; 21];
    client.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"vless-over-wss-works!");

    server_task.await.unwrap();
}

#[tokio::test]
async fn two_hop_proxy_chain_socks5h_to_ss2022_to_target() {
    // Final target: TCP echo server
    let echo_addr = spawn_echo_server().await;

    // Hop 2: Shadowsocks-2022 server forwarding to the requested final target
    let psk = [0x77u8; 32];
    let psk_b64 = BASE64_STANDARD.encode(psk);
    let ss_server = Arc::new(Ss2022Server::new(Ss2022Cipher::Aes256Gcm, psk));
    let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ss_addr = ss_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((sock, _)) = ss_listener.accept().await {
            let ss_server = ss_server.clone();
            tokio::spawn(async move {
                let (target, mut client_stream) = ss_server.accept(Box::new(sock)).await.unwrap();
                let dest = match target {
                    ProxyTarget::SocketAddr(a) => a,
                    ProxyTarget::Domain(_, _) => panic!("expected SocketAddr echo target"),
                };
                let mut upstream = TcpStream::connect(dest).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
            });
        }
    });

    // Hop 1: SOCKS5 server forwarding to Hop 2 (ss_addr)
    let (socks_addr, mut socks_rx) =
        spawn_mock_socks5_server(Some(("chain-user", "chain-pass")), None).await;

    // Verify SocketContext pre-connect hook is called on Hop 1 dial
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let hook_calls_clone = hook_calls.clone();
    let dialer = Arc::new(TcpBaseDialer::new(SocketContext::new().with_socket_hook(
        Arc::new(move |_sock| {
            hook_calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
    )));

    let profile = ProxyProfileConfig {
        name: "socks5h-then-ss2022".into(),
        hops: vec![
            ProxyHopConfig {
                server: socks_addr.to_string(),
                protocol: ProxyHopProtocolConfig::Socks5 {
                    username: Some("chain-user".into()),
                    password: Some("chain-pass".into()),
                },
                transport: TransportConfig::default(),
                uot: None,
            },
            ProxyHopConfig {
                server: ss_addr.to_string(),
                protocol: ProxyHopProtocolConfig::Ss2022 {
                    cipher: Ss2022Cipher::Aes256Gcm,
                    psk: psk_b64,
                },
                transport: TransportConfig::default(),
                uot: None,
            },
        ],
    };

    let chain = ProxyChain::from_config(&profile, dialer).unwrap();
    let mut tunnel = chain
        .connect(&ProxyTarget::SocketAddr(echo_addr))
        .await
        .expect("2-hop chain connect");

    assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        socks_rx.recv().await.unwrap(),
        ProxyTarget::SocketAddr(ss_addr)
    );

    let msg = b"end-to-end through socks5h -> ss2022 -> echo target!";
    tunnel.write_all(msg).await.unwrap();
    tunnel.flush().await.unwrap();
    let mut reply = vec![0u8; msg.len()];
    tunnel.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, msg);
}

async fn run_ss_aead_echo_test(cipher: SsAeadCipher, target: ProxyTarget) {
    let server = Arc::new(SsAeadServer::new(cipher, "legacy-ss-password"));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let srv = server.clone();
    let expected = target.clone();
    let server_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (got, mut stream) = srv.accept(Box::new(sock)).await.unwrap();
        assert_eq!(got, expected);
        let mut buf = vec![0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await.unwrap();
            stream.flush().await.unwrap();
        }
    });

    let raw = TcpStream::connect(server_addr).await.unwrap();
    let connector = SsAeadConnector::new(cipher, "legacy-ss-password");
    let mut client = connector.connect(Box::new(raw), &target).await.unwrap();

    // > 2 * 0x3FFF bytes exercises multi-chunk framing and nonce counters.
    let payload: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8).collect();
    client.write_all(&payload).await.unwrap();
    client.flush().await.unwrap();
    let mut received = vec![0u8; payload.len()];
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);

    client.shutdown().await.unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn ss_aead_aes_256_gcm_echo() {
    let t = ProxyTarget::domain("ss.target.test", 8443).unwrap();
    run_ss_aead_echo_test(SsAeadCipher::Aes256Gcm, t).await;
}

#[tokio::test]
async fn ss_aead_aes_128_gcm_echo() {
    let t = ProxyTarget::socket_addr("10.1.2.3:80".parse().unwrap());
    run_ss_aead_echo_test(SsAeadCipher::Aes128Gcm, t).await;
}

#[tokio::test]
async fn ss_aead_chacha20_ietf_poly1305_echo() {
    let t = ProxyTarget::socket_addr("[2001:db8::1]:443".parse().unwrap());
    run_ss_aead_echo_test(SsAeadCipher::ChaCha20Poly1305, t).await;
}

#[tokio::test]
async fn ss_aead_wrong_password_is_rejected() {
    let server = SsAeadServer::new(SsAeadCipher::Aes256Gcm, "right");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        server.accept(Box::new(sock)).await.err()
    });
    let raw = TcpStream::connect(addr).await.unwrap();
    let target = ProxyTarget::domain("x.test", 1).unwrap();
    let _client = SsAeadConnector::new(SsAeadCipher::Aes256Gcm, "wrong")
        .connect(Box::new(raw), &target)
        .await
        .unwrap();
    let err = task.await.unwrap().expect("server must reject");
    assert!(matches!(err, ProxyError::AuthFailed(_)), "{err:?}");
}

#[tokio::test]
async fn ss_aead_chain_config_roundtrip_redacts_password() {
    let toml_str = r#"
name = "legacy"
[[hops]]
server = "127.0.0.1:8388"
protocol = "shadowsocks"
cipher = "chacha20-ietf-poly1305"
password = "hunter2-secret"
"#;
    let cfg: ProxyProfileConfig = toml::from_str(toml_str).unwrap();
    assert!(matches!(
        cfg.hops[0].protocol,
        ProxyHopProtocolConfig::Ss {
            cipher: SsAeadCipher::ChaCha20Poly1305,
            ..
        }
    ));
    assert!(!format!("{cfg:?}").contains("hunter2-secret"));
    let again: ProxyProfileConfig = toml::from_str(&toml::to_string(&cfg).unwrap()).unwrap();
    assert_eq!(again, cfg);

    let server = SsAeadServer::new(SsAeadCipher::ChaCha20Poly1305, "hunter2-secret");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (t, mut s) = server.accept(Box::new(sock)).await.unwrap();
        let mut b = [0u8; 5];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&b).await.unwrap();
        s.flush().await.unwrap();
        t
    });
    let mut cfg = cfg;
    cfg.hops[0].server = addr.to_string();
    let chain = ProxyChain::from_config(&cfg, Arc::new(TcpBaseDialer::default())).unwrap();
    let mut s = chain
        .connect(&ProxyTarget::domain("chain.test", 9).unwrap())
        .await
        .unwrap();
    s.write_all(b"hello").await.unwrap();
    s.flush().await.unwrap();
    let mut b = [0u8; 5];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"hello");
    assert_eq!(
        task.await.unwrap(),
        ProxyTarget::domain("chain.test", 9).unwrap()
    );
}
