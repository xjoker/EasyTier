use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use easytier_proxy::{
    BoxStream, ProxyChain, ProxyError, ProxyHopConfig, ProxyHopProtocolConfig, ProxyProfileConfig,
    ProxyTarget, StreamTransport, TcpBaseDialer, TlsClientTransport, TlsServerTransport,
    TransportConfig,
};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

const TEST_TIMEOUT: Duration = Duration::from_secs(15);
const WS_PATH: &str = "/xray-interop";
const WS_HOST: &str = "ws.example.test";

#[derive(Clone, Copy)]
enum VisionTarget {
    Plain,
    Tls,
}

struct EchoOptions {
    domain_target: bool,
    tls: bool,
}

struct EchoTls {
    client: TlsClientTransport,
    server: TlsServerTransport,
}

impl EchoTls {
    fn new() -> Result<Self> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let roots = vec![cert.cert.der().clone()];
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        Ok(Self {
            client: TlsClientTransport::new("localhost", vec![], roots.clone(), false)?,
            server: TlsServerTransport::new(roots, key.into(), vec![])?,
        })
    }
}

struct Xray {
    child: Child,
    log_path: PathBuf,
}

impl Xray {
    fn start(
        bin: &OsStr,
        dir: &Path,
        addr: SocketAddr,
        mut inbound: Value,
        relay: SocketAddr,
    ) -> Result<Self> {
        inbound["listen"] = json!(addr.ip());
        inbound["port"] = json!(addr.port());
        let config = json!({
            "log": { "loglevel": "debug" },
            "inbounds": [inbound],
            "outbounds": [{
                "protocol": "socks",
                "settings": { "address": relay.ip(), "port": relay.port() }
            }]
        });
        let config_path = dir.join("xray.json");
        fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;

        let log_path = dir.join("xray.log");
        let log = File::create(&log_path)?;
        let child = Command::new(bin)
            .arg("run")
            .arg("-c")
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .with_context(|| format!("could not start {}", bin.to_string_lossy()))?;
        Ok(Self { child, log_path })
    }

    async fn wait_until_listening(&mut self, addr: SocketAddr) -> Result<()> {
        timeout(TEST_TIMEOUT, async {
            loop {
                if let Some(status) = self.child.try_wait()? {
                    bail!("Xray exited during startup with {status}");
                }
                if TcpStream::connect(addr).await.is_ok() {
                    return Ok(());
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("waiting for Xray inbound")?
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

impl Drop for Xray {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn xray_bin() -> Option<OsString> {
    let bin = std::env::var_os("XRAY_BIN");
    if bin.is_none() {
        eprintln!("Skipping Xray interop test because XRAY_BIN is unset");
    }
    bin
}

// Xray's Freedom outbound blocks private targets for VLESS and Shadowsocks inbounds by default.
// A SOCKS outbound reaches loopback without relaxing that rule, and shows the address type,
// host and port that Xray decoded from our request.
async fn relay_to_echo(
    listener: TcpListener,
    target: &ProxyTarget,
    echo_addr: SocketAddr,
) -> Result<()> {
    let (mut xray, _) = listener.accept().await?;
    let mut header = [0; 3];
    xray.read_exact(&mut header).await?;
    ensure!(header == [5, 1, 0], "unexpected SOCKS greeting {header:?}");
    xray.write_all(&[5, 0]).await?;
    xray.read_exact(&mut header).await?;
    ensure!(header == [5, 1, 0], "unexpected SOCKS request {header:?}");
    let requested = ProxyTarget::read_socks_addr(&mut xray).await?;
    ensure!(
        requested == *target,
        "Xray forwarded {requested:?}, expected {target:?}"
    );
    let mut echo = TcpStream::connect(echo_addr).await?;
    xray.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    io::copy_bidirectional(&mut xray, &mut echo).await?;
    Ok(())
}

async fn echo_round_trip(
    case: &str,
    addr: SocketAddr,
    protocol: ProxyHopProtocolConfig,
    transport: TransportConfig,
    options: EchoOptions,
    relay: TcpListener,
    echo: TcpListener,
) -> Result<()> {
    let echo_addr = echo.local_addr()?;
    let target = if options.domain_target {
        ProxyTarget::domain("localhost", echo_addr.port())?
    } else {
        ProxyTarget::from(echo_addr)
    };
    let chain = ProxyChain::from_config(
        &ProxyProfileConfig {
            name: "xray-interop".into(),
            hops: vec![ProxyHopConfig {
                server: addr.to_string(),
                protocol,
                transport,
                uot: None,
            }],
        },
        Arc::new(TcpBaseDialer::default()),
    )?;
    let echo_tls = options.tls.then(EchoTls::new).transpose()?;

    let serve = async {
        let (stream, _) = echo
            .accept()
            .await
            .context("accepting the echo connection")?;
        let stream: BoxStream = match &echo_tls {
            Some(tls) => tls.server.accept(Box::new(stream)).await?,
            None => Box::new(stream),
        };
        let (mut reader, mut writer) = io::split(stream);
        io::copy(&mut reader, &mut writer)
            .await
            .context("echoing payload")?;
        Ok::<(), anyhow::Error>(())
    };
    let client = async {
        let stream = chain
            .connect(&target)
            .await
            .context("connecting through Xray")?;
        let stream = match &echo_tls {
            Some(tls) => tls
                .client
                .wrap(stream)
                .await
                .context("connecting to the TLS echo server")?,
            None => stream,
        };
        let (mut reader, mut writer) = io::split(stream);
        let mut rng = StdRng::seed_from_u64(2022);
        for size in [37, 64 * 1024, 1024 * 1024] {
            let mut sent = vec![0; size];
            rng.fill_bytes(&mut sent);
            let mut received = vec![0; size];
            tokio::try_join!(
                async {
                    writer.write_all(&sent).await?;
                    writer.flush().await
                },
                reader.read_exact(&mut received),
            )
            .with_context(|| format!("{size}-byte round trip"))?;
            ensure!(sent == received, "{size}-byte echo differed");
            eprintln!("PASS {case} target={target:?} bytes={size}");
        }
        Ok(())
    };

    tokio::select! {
        biased;
        result = client => result,
        result = relay_to_echo(relay, &target, echo_addr) => {
            result.context("relaying Xray's SOCKS outbound to the echo server")?;
            bail!("SOCKS relay closed before the round trip completed");
        }
        result = serve => {
            result?;
            bail!("echo connection closed before the round trip completed");
        }
    }
}

async fn run_case(
    case: &str,
    bin: OsString,
    dir: &Path,
    inbound: Value,
    protocol: Value,
    transport: TransportConfig,
    echo: EchoOptions,
) -> Result<()> {
    // Xray requires a port in its JSON config. Hold the reservation until the other listeners
    // are bound, so the OS cannot hand the same port to one of them.
    let reservation = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = reservation.local_addr()?;
    let relay = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    drop(reservation);
    let mut xray = Xray::start(&bin, dir, addr, inbound, relay.local_addr()?)?;
    let expect_direct = echo.tls;
    let result: Result<()> = async {
        xray.wait_until_listening(addr).await?;
        let protocol = serde_json::from_value(protocol).context("loading the client protocol")?;
        timeout(
            TEST_TIMEOUT,
            echo_round_trip(case, addr, protocol, transport, echo, relay, echo_listener),
        )
        .await
        .context("waiting for the echo round trip")??;
        if expect_direct {
            timeout(TEST_TIMEOUT, async {
                loop {
                    let log = xray.log();
                    let uplink = log.lines().any(|line| {
                        line.contains("Xtls Unpadding new block,") && line.ends_with(" command 2")
                    });
                    let downlink = log
                        .lines()
                        .any(|line| line.contains("XtlsPadding ") && line.ends_with(" 2"));
                    if uplink && downlink {
                        break;
                    }
                    sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .context("waiting for Xray's Vision Direct frames in both directions")?;
        }
        Ok(())
    }
    .await;
    result.with_context(|| format!("Xray log:\n{}", xray.log()))
}

async fn ss2022(method: &str, key_len: usize) -> Result<()> {
    let Some(bin) = xray_bin() else { return Ok(()) };
    let psk = STANDARD.encode(vec![0x42; key_len]);
    for domain_target in [true, false] {
        let dir = tempdir()?;
        let inbound = json!({
            "protocol": "shadowsocks",
            "settings": { "method": method, "password": psk, "network": "tcp" }
        });
        let protocol = json!({ "protocol": "ss2022", "cipher": method, "psk": psk });
        run_case(
            method,
            bin.clone(),
            dir.path(),
            inbound,
            protocol,
            TransportConfig::default(),
            EchoOptions {
                domain_target,
                tls: false,
            },
        )
        .await?;
    }
    Ok(())
}

/// `early_data` is the `?ed=N` limit appended to the client's WebSocket path.
async fn vless(
    case: &str,
    tls: bool,
    ws: bool,
    early_data: Option<usize>,
    vision: Option<VisionTarget>,
) -> Result<()> {
    let Some(bin) = xray_bin() else { return Ok(()) };
    for domain_target in [true, false] {
        let dir = tempdir()?;
        let uuid = Uuid::new_v4();
        let mut stream = json!({ "network": if ws { "ws" } else { "raw" } });
        let mut transport = TransportConfig::default();
        if tls {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
            let cert_path = dir.path().join("cert.pem");
            let key_path = dir.path().join("key.pem");
            fs::write(&cert_path, cert.cert.pem())?;
            fs::write(&key_path, cert.signing_key.serialize_pem())?;
            stream["security"] = json!("tls");
            stream["tlsSettings"] = json!({
                "rejectUnknownSni": true,
                "certificates": [{ "certificateFile": cert_path, "keyFile": key_path }]
            });
            if vision.is_some() {
                stream["tlsSettings"]["minVersion"] = json!("1.3");
                stream["tlsSettings"]["maxVersion"] = json!("1.3");
            }
            transport.tls = true;
            transport.insecure_skip_verify = true;
            transport.sni = Some("localhost".into());
        }
        if ws {
            stream["wsSettings"] = json!({ "path": WS_PATH, "host": WS_HOST });
            transport.ws = true;
            transport.ws_path = Some(match early_data {
                Some(limit) => format!("{WS_PATH}?ed={limit}"),
                None => WS_PATH.to_owned(),
            });
            transport.ws_host = Some(WS_HOST.into());
        }
        let mut client = json!({ "id": uuid });
        let mut protocol = json!({ "protocol": "vless", "uuid": uuid });
        if vision.is_some() {
            client["flow"] = json!("xtls-rprx-vision");
            protocol["flow"] = client["flow"].clone();
        }
        let inbound = json!({
            "protocol": "vless",
            "settings": { "clients": [client], "decryption": "none" },
            "streamSettings": stream
        });
        run_case(
            case,
            bin.clone(),
            dir.path(),
            inbound,
            protocol,
            transport,
            EchoOptions {
                domain_target,
                tls: matches!(vision, Some(VisionTarget::Tls)),
            },
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn ss2022_aes_128_gcm() -> Result<()> {
    ss2022("2022-blake3-aes-128-gcm", 16).await
}

#[tokio::test]
async fn ss2022_aes_256_gcm() -> Result<()> {
    ss2022("2022-blake3-aes-256-gcm", 32).await
}

#[tokio::test]
async fn ss2022_chacha20_poly1305() -> Result<()> {
    ss2022("2022-blake3-chacha20-poly1305", 32).await
}

#[tokio::test]
async fn vless_tcp() -> Result<()> {
    vless("vless-tcp", false, false, None, None).await
}

#[tokio::test]
async fn vless_tls() -> Result<()> {
    vless("vless-tls", true, false, None, None).await
}

#[tokio::test]
async fn vless_vision_tls13() -> Result<()> {
    vless(
        "vless-vision-tls13",
        true,
        false,
        None,
        Some(VisionTarget::Plain),
    )
    .await
}

#[tokio::test]
async fn vless_vision_tls13_to_tls_target() -> Result<()> {
    vless(
        "vless-vision-tls13-to-tls",
        true,
        false,
        None,
        Some(VisionTarget::Tls),
    )
    .await
}

#[tokio::test]
async fn vless_ws() -> Result<()> {
    vless("vless-ws", false, true, None, None).await
}

#[tokio::test]
async fn vless_ws_early_data() -> Result<()> {
    vless("vless-ws-ed256", false, true, Some(256), None).await
}

#[tokio::test]
async fn vless_wss() -> Result<()> {
    vless("vless-wss", true, true, None, None).await
}

fn xray_reality_keypair(bin: &OsStr) -> Result<(String, String)> {
    let output = Command::new(bin).arg("x25519").output()?;
    ensure!(output.status.success(), "Xray x25519 failed");
    let output = String::from_utf8(output.stdout)?;
    let key = |labels: &[&str]| {
        output
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(label, _)| labels.contains(&label.trim()))
            .map(|(_, value)| value.trim().to_owned())
            .context("Xray x25519 output is missing a key")
    };
    Ok((
        key(&["PrivateKey", "Private key"])?,
        key(&[
            "Password (PublicKey)",
            "PublicKey",
            "Public key",
            "Password",
        ])?,
    ))
}

struct RealityTarget {
    addr: SocketAddr,
    _tasks: JoinSet<()>,
}

impl RealityTarget {
    async fn start(suite: rustls::CipherSuite, hybrid: bool) -> Result<Self> {
        // Xray accepts a target that coalesces the encrypted handshake into a record over 512 B.
        let mut names = vec!["localhost".to_owned()];
        names.extend((0..12).map(|n| format!("tls-target-{n}.example.test")));
        let cert = rcgen::generate_simple_self_signed(names)?;
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        use rustls::crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
        provider.kx_groups = vec![if hybrid { X25519MLKEM768 } else { X25519 }];
        provider
            .cipher_suites
            .retain(|entry| entry.suite() == suite);
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())?;
        config.send_tls13_tickets = 0;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    result = listener.accept() => {
                        let Ok((stream, _)) = result else { break };
                        let acceptor = acceptor.clone();
                        connections.spawn(async move {
                            // Xray aborts an incomplete REALITY handshake if the target closes first.
                            if let Ok(mut tls) = acceptor.accept(stream).await {
                                let _ = io::copy(&mut tls, &mut io::sink()).await;
                            }
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Ok(Self {
            addr,
            _tasks: tasks,
        })
    }
}

fn reality_inbound(
    uuid: Uuid,
    vision: bool,
    target: SocketAddr,
    private_key: &str,
    short_id: &str,
) -> Value {
    let mut client = json!({ "id": uuid });
    if vision {
        client["flow"] = json!("xtls-rprx-vision");
    }
    json!({
        "protocol": "vless",
        "settings": { "clients": [client], "decryption": "none" },
        "streamSettings": {
            "network": "raw",
            "security": "reality",
            "realitySettings": {
                "target": target,
                "serverNames": ["localhost"],
                "privateKey": private_key,
                "shortIds": [short_id],
                "minClientVer": "26.11.9",
                "maxClientVer": "26.11.9",
                "maxTimeDiff": 15000
            }
        }
    })
}

fn random_short_id() -> String {
    let mut bytes = [0; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn reality_transport(public_key: String, short_id: String) -> TransportConfig {
    TransportConfig {
        sni: Some("localhost".into()),
        reality_public_key: Some(public_key),
        reality_short_id: Some(short_id),
        ..TransportConfig::default()
    }
}

async fn vless_reality(vision: Option<VisionTarget>) -> Result<()> {
    let Some(bin) = xray_bin() else { return Ok(()) };
    use rustls::CipherSuite::*;
    let (case, cases) = match vision {
        None => (
            "vless-reality",
            [
                (true, TLS13_AES_128_GCM_SHA256, false),
                (false, TLS13_AES_256_GCM_SHA384, true),
            ],
        ),
        Some(VisionTarget::Plain) => (
            "vless-reality-vision",
            [
                (true, TLS13_CHACHA20_POLY1305_SHA256, true),
                (false, TLS13_AES_128_GCM_SHA256, false),
            ],
        ),
        Some(VisionTarget::Tls) => (
            "vless-reality-vision-direct",
            [
                (true, TLS13_AES_256_GCM_SHA384, false),
                (false, TLS13_CHACHA20_POLY1305_SHA256, true),
            ],
        ),
    };
    for (domain_target, suite, hybrid) in cases {
        let dir = tempdir()?;
        let uuid = Uuid::new_v4();
        let short_id = random_short_id();
        let (private_key, public_key) = xray_reality_keypair(&bin)?;
        let target = RealityTarget::start(suite, hybrid).await?;
        let inbound = reality_inbound(uuid, vision.is_some(), target.addr, &private_key, &short_id);
        let mut protocol = json!({ "protocol": "vless", "uuid": uuid });
        if vision.is_some() {
            protocol["flow"] = json!("xtls-rprx-vision");
        }
        run_case(
            case,
            bin.clone(),
            dir.path(),
            inbound,
            protocol,
            reality_transport(public_key, short_id),
            EchoOptions {
                domain_target,
                tls: matches!(vision, Some(VisionTarget::Tls)),
            },
        )
        .await
        .with_context(|| {
            format!("{case} domain={domain_target} suite={suite:?} hybrid={hybrid}")
        })?;
    }
    Ok(())
}

#[tokio::test]
async fn vless_reality_tls13() -> Result<()> {
    vless_reality(None).await
}

#[tokio::test]
async fn vless_reality_vision_tls13() -> Result<()> {
    vless_reality(Some(VisionTarget::Plain)).await
}

#[tokio::test]
async fn vless_reality_vision_direct_tls13() -> Result<()> {
    vless_reality(Some(VisionTarget::Tls)).await
}

#[tokio::test]
async fn vless_reality_rejects_wrong_public_key_and_short_id() -> Result<()> {
    let Some(bin) = xray_bin() else { return Ok(()) };
    let dir = tempdir()?;
    let uuid = Uuid::new_v4();
    let short_id = random_short_id();
    let mut wrong_short_id = short_id.clone();
    wrong_short_id.replace_range(..1, if short_id.starts_with('0') { "1" } else { "0" });
    let (private_key, public_key) = xray_reality_keypair(&bin)?;
    let (_, wrong_key) = xray_reality_keypair(&bin)?;
    let target = RealityTarget::start(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256, false).await?;
    let reservation = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = reservation.local_addr()?;
    let relay = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let inbound = reality_inbound(uuid, false, target.addr, &private_key, &short_id);
    drop(reservation);
    let mut xray = Xray::start(&bin, dir.path(), addr, inbound, relay.local_addr()?)?;
    let result = async {
        xray.wait_until_listening(addr).await?;
        for (case, key, id) in [
            ("wrong public key", wrong_key, short_id),
            ("wrong short ID", public_key, wrong_short_id),
        ] {
            let mut transport = reality_transport(key, id);
            transport.insecure_skip_verify = true;
            let chain = ProxyChain::from_config(
                &ProxyProfileConfig {
                    name: "xray-interop".into(),
                    hops: vec![ProxyHopConfig {
                        server: addr.to_string(),
                        protocol: ProxyHopProtocolConfig::Vless { uuid, flow: None },
                        transport,
                        uot: None,
                    }],
                },
                Arc::new(TcpBaseDialer::default()),
            )?;
            let destination = ProxyTarget::domain("localhost", target.addr.port())?;
            let result = timeout(TEST_TIMEOUT, chain.connect(&destination)).await?;
            ensure!(
                matches!(result, Err(ProxyError::Tls(ref error))
                    if error.contains("REALITY server certificate authentication failed")),
                "{case} did not fail REALITY certificate authentication: {:?}",
                result.err()
            );
            eprintln!("PASS vless-reality {case} rejected");
        }
        Ok(())
    }
    .await;
    result.with_context(|| format!("Xray log:\n{}", xray.log()))
}

#[tokio::test]
async fn vless_wss_early_data() -> Result<()> {
    vless("vless-wss-ed256", true, true, Some(256), None).await
}

/// A limit smaller than the request header makes the client upgrade without early data.
#[tokio::test]
async fn vless_wss_early_data_over_limit() -> Result<()> {
    vless("vless-wss-ed1", true, true, Some(1), None).await
}
