use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use easytier_core::process_runtime::CoreProcessRuntime;

use crate::{
    common::config::{ConfigLoader, NetworkIdentity, PeerConfig, PortForwardRule, TomlConfigLoader},
    instance::test_instance::TestInstance as Instance,
    tunnel::common::tests::wait_for_condition,
};

fn reserve_udp_port() -> u16 {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
    sock.local_addr().unwrap().port()
}

fn reserve_tcp_port() -> u16 {
    let sock = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp port");
    sock.local_addr().unwrap().port()
}

#[derive(Clone, Copy, Debug)]
enum ProxyMode {
    Kcp,
    Quic,
}

fn build_chain_node(
    name: &str,
    net_name: &str,
    ipv4: &str,
    listen_udp_port: Option<u16>,
    peer_udp_port: Option<u16>,
    mode: ProxyMode,
    latency_first: bool,
    port_forward: Option<(u16, SocketAddr)>,
) -> TomlConfigLoader {
    let cfg = TomlConfigLoader::default();
    cfg.set_inst_name(name.to_owned());
    cfg.set_network_identity(NetworkIdentity::new(
        net_name.to_owned(),
        format!("{net_name}-sec"),
    ));
    cfg.set_ipv4(Some(ipv4.parse().unwrap()));
    cfg.set_ipv6(None);
    cfg.set_dhcp(false);
    cfg.set_socks5_portal(None);

    if let Some(port) = listen_udp_port {
        cfg.set_listeners(vec![format!("udp://127.0.0.1:{port}").parse().unwrap()]);
    } else {
        cfg.set_listeners(vec![]);
    }

    if let Some(port) = peer_udp_port {
        cfg.set_peers(vec![PeerConfig {
            uri: format!("udp://127.0.0.1:{port}").parse().unwrap(),
            peer_public_key: None,
        }]);
    } else {
        cfg.set_peers(vec![]);
    }

    if let Some((bind_port, dst_addr)) = port_forward {
        cfg.set_port_forwards(vec![
            PortForwardRule {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bind_port),
                dst_addr,
                proto: "tcp".to_owned(),
            }
            .into(),
        ]);
    }

    let mut flags = cfg.get_flags();
    flags.no_tun = true;
    flags.enable_ipv6 = false;
    flags.latency_first = latency_first;
    flags.private_mode = true;
    flags.disable_p2p = true;
    flags.disable_udp_hole_punching = true;
    flags.default_protocol = "udp".to_owned();
    flags.mtu = 1360;
    flags.enable_kcp_proxy = matches!(mode, ProxyMode::Kcp);
    flags.disable_kcp_input = false;
    flags.disable_relay_kcp = false;
    flags.enable_quic_proxy = matches!(mode, ProxyMode::Quic);
    flags.disable_quic_input = false;
    flags.disable_relay_quic = false;
    cfg.set_flags(flags);

    cfg
}

async fn run_chain_tcp_echo(hops: usize, mode: ProxyMode, latency_first: bool) {
    assert!(hops >= 2, "chain needs at least 2 hops (3 nodes)");
    let node_count = hops + 1;
    let net_name = format!("mh-{hops}-{mode:?}-{:08x}", rand::random::<u32>());

    // Start TCP echo server on localhost; destination node with no_tun=true
    // forwards virtual IP traffic to 127.0.0.1:<srv_port>.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let pf_port = reserve_tcp_port();
    let mut listen_ports: Vec<Option<u16>> = vec![None; node_count];
    for slot in listen_ports.iter_mut().skip(1) {
        *slot = Some(reserve_udp_port());
    }

    let dst_vip = Ipv4Addr::new(10, 199, 0, node_count as u8);
    let mut insts = Vec::with_capacity(node_count);

    // Start from destination back to source so listeners are ready before dialers.
    for idx in (0..node_count).rev() {
        let ipv4 = format!("10.199.0.{}/24", idx + 1);
        let peer_port = if idx + 1 < node_count {
            listen_ports[idx + 1]
        } else {
            None
        };
        let port_forward = if idx == 0 {
            Some((pf_port, SocketAddr::new(IpAddr::V4(dst_vip), srv_port)))
        } else {
            None
        };
        let cfg = build_chain_node(
            &format!("n{idx}"),
            &net_name,
            &ipv4,
            listen_ports[idx],
            peer_port,
            mode,
            latency_first,
            port_forward,
        );
        let mut inst = Instance::new_with_process_runtime(cfg, CoreProcessRuntime::new());
        inst.run().await.unwrap();
        insts.push(inst);
    }
    insts.reverse();

    // Wait for source node (insts[0]) to learn a route to destination node (insts[last]).
    let dst_peer_id = insts[node_count - 1].get_core_instance().peer_id();
    wait_for_condition(
        || {
            let src = &insts[0];
            async move {
                src.get_core_instance()
                    .route_snapshots()
                    .await
                    .iter()
                    .any(|r| r.peer_id == dst_peer_id && r.cost == hops as i32)
            }
        },
        Duration::from_secs(15),
    )
    .await;

    // Also wait for destination node to learn a route back to source node.
    let src_peer_id = insts[0].get_core_instance().peer_id();
    wait_for_condition(
        || {
            let dst = &insts[node_count - 1];
            async move {
                dst.get_core_instance()
                    .route_snapshots()
                    .await
                    .iter()
                    .any(|r| r.peer_id == src_peer_id && r.cost == hops as i32)
            }
        },
        Duration::from_secs(15),
    )
    .await;

    // Connect through port forward on source node and echo payload.
    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(("127.0.0.1", pf_port)),
    )
    .await
    .expect("tcp connect timed out")
    .expect("tcp connect failed");

    let payload = b"hello-multihop-wrapped-proxy";
    stream.write_all(payload).await.unwrap();
    let mut reply = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut reply))
        .await
        .expect("tcp echo read timed out")
        .expect("tcp echo read failed");
    assert_eq!(&reply, payload);

    // Verify wrapped transport actually carried the connection!
    match mode {
        ProxyMode::Kcp => {
            let dst_entries = insts[node_count - 1]
                .get_core_instance()
                .wrapped_tcp_proxy_entry_snapshots(
                    easytier_core::gateway::proxy::wrapped_transport::WrappedTransportKind::Kcp,
                    easytier_core::gateway::proxy::wrapped_transport::WrappedTransportRole::Destination,
                );
            assert!(
                !dst_entries.is_empty(),
                "expected active KCP destination entry on {hops}-hop path"
            );
        }
        ProxyMode::Quic => {
            let dst_entries = insts[node_count - 1]
                .get_core_instance()
                .wrapped_tcp_proxy_entry_snapshots(
                    easytier_core::gateway::proxy::wrapped_transport::WrappedTransportKind::Quic,
                    easytier_core::gateway::proxy::wrapped_transport::WrappedTransportRole::Destination,
                );
            assert!(
                !dst_entries.is_empty(),
                "expected active QUIC destination entry on {hops}-hop path"
            );
        }
    }

    drop(stream);
    echo_task.abort();
    for mut inst in insts {
        inst.clear_resources().await;
    }
}

#[cfg(feature = "kcp")]
#[tokio::test]
async fn multihop_3hop_kcp_proxy_tcp_echo() {
    run_chain_tcp_echo(3, ProxyMode::Kcp, true).await;
}

#[cfg(feature = "kcp")]
#[tokio::test]
async fn multihop_4hop_kcp_proxy_tcp_echo() {
    run_chain_tcp_echo(4, ProxyMode::Kcp, true).await;
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn multihop_3hop_quic_proxy_tcp_echo() {
    run_chain_tcp_echo(3, ProxyMode::Quic, true).await;
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn multihop_4hop_quic_proxy_tcp_echo() {
    run_chain_tcp_echo(4, ProxyMode::Quic, true).await;
}
