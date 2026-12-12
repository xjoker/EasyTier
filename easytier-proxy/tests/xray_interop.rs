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
    BoxStream, ProxyChain, ProxyHopConfig, ProxyHopProtocolConfig, ProxyProfileConfig, ProxyTarget,
    StreamTransport, TcpBaseDialer, TlsClientTransport, TlsServerTransport, TransportConfig,
};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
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
            "log": { "loglevel": "info" },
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
    let result = async {
        xray.wait_until_listening(addr).await?;
        let protocol = serde_json::from_value(protocol).context("loading the client protocol")?;
        timeout(
            TEST_TIMEOUT,
            echo_round_trip(case, addr, protocol, transport, echo, relay, echo_listener),
        )
        .await
        .context("waiting for the echo round trip")?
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

#[tokio::test]
async fn vless_wss_early_data() -> Result<()> {
    vless("vless-wss-ed256", true, true, Some(256), None).await
}

/// A limit smaller than the request header makes the client upgrade without early data.
#[tokio::test]
async fn vless_wss_early_data_over_limit() -> Result<()> {
    vless("vless-wss-ed1", true, true, Some(1), None).await
}
