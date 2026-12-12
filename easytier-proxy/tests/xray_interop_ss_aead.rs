use std::{
    io::Write as _,
    net::SocketAddr,
    path::Path,
    process::{Child, Command},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use easytier_proxy::{
    ProxyConnector, ProxyTarget,
    protocol::ss_aead::{SsAeadCipher, SsAeadConnector},
};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

const PASSWORD: &str = "legacy-aead-xray-interop-test";
const DEADLINE: Duration = Duration::from_secs(10);

struct Xray(Child);

impl Drop for Xray {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Xray {
    async fn start(
        bin: &Path,
        cipher: SsAeadCipher,
        echo: SocketAddr,
    ) -> Result<(Self, SocketAddr)> {
        let reserved = TcpListener::bind("127.0.0.1:0").await?;
        let addr = reserved.local_addr()?;
        let dir = tempfile::tempdir()?;
        let config = dir.path().join("xray.json");
        std::fs::write(
            &config,
            format!(
                r#"{{
                    "log": {{ "loglevel": "warning" }},
                    "inbounds": [{{
                        "listen": "127.0.0.1",
                        "port": {},
                        "protocol": "shadowsocks",
                        "settings": {{
                            "method": "{cipher}",
                            "password": "{PASSWORD}",
                            "network": "tcp"
                        }}
                    }}],
                    "outbounds": [{{
                        "protocol": "freedom",
                        "streamSettings": {{ "sockopt": {{ "domainStrategy": "UseIPv4" }} }},
                        "settings": {{
                            "finalRules": [{{
                                "action": "allow",
                                "network": "tcp",
                                "ip": ["127.0.0.1/32"],
                                "port": {}
                            }}]
                        }}
                    }}]
                }}"#,
                addr.port(),
                echo.port()
            ),
        )?;
        drop(reserved);
        let mut xray = Self(
            Command::new(bin)
                .arg("run")
                .arg("-config")
                .arg(config)
                .spawn()
                .with_context(|| format!("start {}", bin.display()))?,
        );

        timeout(DEADLINE, async {
            loop {
                if let Some(status) = xray.0.try_wait()? {
                    bail!("Xray exited during startup with {status}");
                }
                if TcpStream::connect(addr).await.is_ok() {
                    return Ok(());
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("waiting for Xray to listen")??;

        Ok((xray, addr))
    }
}

async fn round_trip(
    proxy: SocketAddr,
    connector: &SsAeadConnector,
    target: &ProxyTarget,
    size: usize,
) -> Result<()> {
    let mut sent = vec![0; size];
    StdRng::seed_from_u64(size as u64).fill_bytes(&mut sent);
    let mut received = vec![0; size];
    timeout(DEADLINE, async {
        let tcp = TcpStream::connect(proxy).await?;
        let stream = connector.connect(Box::new(tcp), target).await?;
        let (mut reader, mut writer) = tokio::io::split(stream);
        tokio::try_join!(
            async {
                writer.write_all(&sent).await?;
                writer.flush().await
            },
            reader.read_exact(&mut received),
        )?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("round trip timed out")??;
    assert!(
        received == sent,
        "echo bytes differ at offset {:?}",
        received.iter().zip(&sent).position(|(a, b)| a != b)
    );
    Ok(())
}

async fn interop(cipher: SsAeadCipher) -> Result<()> {
    let Some(bin) = std::env::var_os("XRAY_BIN") else {
        let _ = writeln!(
            std::io::stderr().lock(),
            "Skipping Xray {cipher} interoperability test. Set XRAY_BIN to enable it."
        );
        return Ok(());
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo = listener.local_addr()?;
    let echo_task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    let (_xray, proxy) = Xray::start(Path::new(&bin), cipher, echo).await?;
    let connector = SsAeadConnector::new(cipher, PASSWORD);
    for target in [
        ProxyTarget::domain("localhost", echo.port())?,
        ProxyTarget::SocketAddr(echo),
    ] {
        for size in [16, 64 * 1024, 1024 * 1024] {
            round_trip(proxy, &connector, &target, size)
                .await
                .with_context(|| format!("{cipher}, {target:?}, {size} bytes"))?;
            eprintln!("PASS {cipher} {target:?} {size} bytes");
        }
    }
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn aes_128_gcm() -> Result<()> {
    interop(SsAeadCipher::Aes128Gcm).await
}

#[tokio::test]
async fn aes_256_gcm() -> Result<()> {
    interop(SsAeadCipher::Aes256Gcm).await
}

#[tokio::test]
async fn chacha20_ietf_poly1305() -> Result<()> {
    interop(SsAeadCipher::ChaCha20Poly1305).await
}
