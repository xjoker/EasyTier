use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use cidr::Ipv4Cidr;
use tokio::sync::mpsc;

use crate::{
    bridge::{
        BridgeAcl, BridgeAclRuleConfig, BridgeAction, BridgeConfig, BridgeEndpoint, BridgeOutcome,
        BridgePacketMeta, BridgeProto, IP_PROTO_TCP, IP_PROTO_UDP, InProcessBridge, PortRange,
        TCP_FLAG_ACK, TCP_FLAG_SYN, compute_ipv4_header_checksum,
        decrement_ipv4_ttl_and_update_checksum,
    },
    config::toml::{ConfigLoader, TomlConfig},
    packet::ZCPacket,
};

fn build_ipv4_tcp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ttl: u8,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
) -> ZCPacket {
    let total_len: u16 = 20 + 20;
    let mut buf = vec![0u8; usize::from(total_len)];
    buf[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[8] = ttl;
    buf[9] = IP_PROTO_TCP;
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());
    let csum = compute_ipv4_header_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&csum.to_be_bytes());

    // Minimal 20-byte TCP header
    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    buf[32] = 0x50; // data offset = 5 words
    buf[33] = tcp_flags;

    ZCPacket::new_with_payload(&buf)
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ttl: u8,
    src_port: u16,
    dst_port: u16,
) -> ZCPacket {
    let total_len: u16 = 20 + 8;
    let mut buf = vec![0u8; usize::from(total_len)];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[8] = ttl;
    buf[9] = IP_PROTO_UDP;
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());
    let csum = compute_ipv4_header_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&csum.to_be_bytes());

    // 8-byte UDP header
    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    buf[24..26].copy_from_slice(&8u16.to_be_bytes());

    ZCPacket::new_with_payload(&buf)
}

fn setup_two_network_bridge(
    acl: BridgeAcl,
    channel_cap: usize,
) -> (
    InProcessBridge,
    mpsc::Receiver<ZCPacket>,
    mpsc::Receiver<ZCPacket>,
) {
    let bridge = InProcessBridge::with_acl(acl);
    let (cn_tx, cn_rx) = mpsc::channel(channel_cap);
    let (overseas_tx, overseas_rx) = mpsc::channel(channel_cap);

    bridge.register_endpoint(BridgeEndpoint {
        network_name: "cn".to_owned(),
        instance_id: uuid::Uuid::new_v4(),
        local_cidr: Some("10.0.5.0/24".parse::<Ipv4Cidr>().unwrap()),
        exposed_proxy_cidrs: vec!["10.0.4.0/24".parse::<Ipv4Cidr>().unwrap()],
        inject_tx: cn_tx,
        kcp_enabled: true,
        quic_enabled: true,
    });
    bridge.register_endpoint(BridgeEndpoint {
        network_name: "overseas".to_owned(),
        instance_id: uuid::Uuid::new_v4(),
        local_cidr: Some("10.0.4.0/24".parse::<Ipv4Cidr>().unwrap()),
        exposed_proxy_cidrs: vec!["10.0.5.0/24".parse::<Ipv4Cidr>().unwrap()],
        inject_tx: overseas_tx,
        kcp_enabled: true,
        quic_enabled: false,
    });

    (bridge, cn_rx, overseas_rx)
}

#[test]
fn in_process_forwarding_decrements_ttl_preserves_checksum_and_drops_ttl_le_1() {
    let (bridge, _cn_rx, mut overseas_rx) = setup_two_network_bridge(BridgeAcl::allow_all(), 16);

    // 1. Forward valid packet cn -> overseas
    let pkt = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        51234,
        443,
        TCP_FLAG_SYN,
    );
    let outcome = bridge.try_forward_ipv4("cn", pkt).unwrap();
    assert_eq!(
        outcome,
        BridgeOutcome::Forwarded {
            dst_network: "overseas".to_owned()
        }
    );

    let forwarded = overseas_rx.try_recv().expect("packet should arrive in overseas");
    let hdr = &forwarded.payload()[..20];
    assert_eq!(hdr[8], 63, "TTL must be decremented from 64 to 63");
    let embedded_csum = u16::from_be_bytes([hdr[10], hdr[11]]);
    let expected_csum = compute_ipv4_header_checksum(hdr);
    assert_eq!(
        embedded_csum, expected_csum,
        "incremental IPv4 header checksum must match full RFC 1071 checksum"
    );

    // 2. Drop TTL == 1 packet (zero loop guarantee)
    let ttl1 = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        1,
        51235,
        443,
        TCP_FLAG_SYN,
    );
    let outcome = bridge.try_forward_ipv4("cn", ttl1).unwrap();
    assert_eq!(
        outcome,
        BridgeOutcome::DroppedTtlExpired {
            dst_network: "overseas".to_owned()
        }
    );
    assert!(overseas_rx.try_recv().is_err());

    // 3. Drop TTL == 0 packet
    let ttl0 = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        0,
        51236,
        443,
        TCP_FLAG_SYN,
    );
    let outcome = bridge.try_forward_ipv4("cn", ttl0).unwrap();
    assert_eq!(
        outcome,
        BridgeOutcome::DroppedTtlExpired {
            dst_network: "overseas".to_owned()
        }
    );

    let stats = bridge.stats();
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.ttl_expired_drops, 2);
}

#[test]
fn incremental_ipv4_checksum_matches_full_checksum_across_edge_values() {
    for ttl in [2u8, 3, 64, 128, 255] {
        for last_octet in 1u8..=254 {
            let mut pkt = build_ipv4_tcp_packet(
                Ipv4Addr::new(10, 0, 5, last_octet),
                Ipv4Addr::new(10, 0, 4, 255 - last_octet),
                ttl,
                10000 + u16::from(last_octet),
                443,
                TCP_FLAG_SYN,
            );
            assert!(decrement_ipv4_ttl_and_update_checksum(pkt.mut_payload()));
            let hdr = &pkt.payload()[..20];
            assert_eq!(hdr[8], ttl - 1);
            assert_eq!(
                u16::from_be_bytes([hdr[10], hdr[11]]),
                compute_ipv4_header_checksum(hdr),
                "checksum mismatch for ttl={ttl}, last_octet={last_octet}"
            );
        }
    }
}

#[test]
fn directional_stateful_acl_allows_forward_and_return_blocks_unsolicited_reverse_and_unauthorized() {
    let acl = BridgeAcl::new(vec![
        BridgeAclRuleConfig {
            src_network: Some("cn".to_owned()),
            dst_network: Some("overseas".to_owned()),
            src_cidr: Some("10.0.5.0/24".parse().unwrap()),
            dst_cidr: Some("10.0.4.0/24".parse().unwrap()),
            proto: BridgeProto::Tcp,
            dst_ports: vec![PortRange::single(443), PortRange::range(8000, 8080)],
            action: BridgeAction::Allow,
            stateful: true,
        },
        BridgeAclRuleConfig {
            src_network: Some("cn".to_owned()),
            dst_network: Some("overseas".to_owned()),
            src_cidr: Some("10.0.5.0/24".parse().unwrap()),
            dst_cidr: Some("10.0.4.0/24".parse().unwrap()),
            proto: BridgeProto::Udp,
            dst_ports: vec![PortRange::single(53)],
            action: BridgeAction::Allow,
            stateful: true,
        },
    ]);
    let (bridge, mut cn_rx, mut overseas_rx) = setup_two_network_bridge(acl, 16);

    // 1. Unsolicited overseas -> cn SYN must be blocked (fail-closed).
    let unsolicited_syn = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 4, 20),
        Ipv4Addr::new(10, 0, 5, 10),
        64,
        443,
        51234,
        TCP_FLAG_SYN,
    );
    assert_eq!(
        bridge.try_forward_ipv4("overseas", unsolicited_syn).unwrap(),
        BridgeOutcome::DroppedAcl {
            dst_network: "cn".to_owned()
        }
    );
    assert!(cn_rx.try_recv().is_err());

    // 2. Authorized cn -> overseas SYN on port 443 is allowed and tracked.
    let fwd_syn = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        51234,
        443,
        TCP_FLAG_SYN,
    );
    assert_eq!(
        bridge.try_forward_ipv4("cn", fwd_syn).unwrap(),
        BridgeOutcome::Forwarded {
            dst_network: "overseas".to_owned()
        }
    );
    assert!(overseas_rx.try_recv().is_ok());

    // 3. Return overseas -> cn SYN-ACK and ACK are allowed via stateful flow table.
    let ret_syn_ack = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 4, 20),
        Ipv4Addr::new(10, 0, 5, 10),
        64,
        443,
        51234,
        TCP_FLAG_SYN | TCP_FLAG_ACK,
    );
    assert_eq!(
        bridge.try_forward_ipv4("overseas", ret_syn_ack).unwrap(),
        BridgeOutcome::Forwarded {
            dst_network: "cn".to_owned()
        }
    );
    assert!(cn_rx.try_recv().is_ok());

    let ret_ack = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 4, 20),
        Ipv4Addr::new(10, 0, 5, 10),
        64,
        443,
        51234,
        TCP_FLAG_ACK,
    );
    assert_eq!(
        bridge.try_forward_ipv4("overseas", ret_ack).unwrap(),
        BridgeOutcome::Forwarded {
            dst_network: "cn".to_owned()
        }
    );
    assert!(cn_rx.try_recv().is_ok());

    // 4. Reverse SYN (without ACK) even on the same 5-tuple must STILL be blocked!
    let reverse_syn_only = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 4, 20),
        Ipv4Addr::new(10, 0, 5, 10),
        64,
        443,
        51234,
        TCP_FLAG_SYN,
    );
    assert_eq!(
        bridge.try_forward_ipv4("overseas", reverse_syn_only).unwrap(),
        BridgeOutcome::DroppedAcl {
            dst_network: "cn".to_owned()
        }
    );

    // 5. Unauthorized port (22) from cn -> overseas must be blocked.
    let bad_port = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        51235,
        22,
        TCP_FLAG_SYN,
    );
    assert_eq!(
        bridge.try_forward_ipv4("cn", bad_port).unwrap(),
        BridgeOutcome::DroppedAcl {
            dst_network: "overseas".to_owned()
        }
    );

    // 6. Unauthorized source CIDR (10.0.9.5) from cn -> overseas must be blocked.
    let bad_src_cidr = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 9, 5),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        51236,
        443,
        TCP_FLAG_SYN,
    );
    assert_eq!(
        bridge.try_forward_ipv4("cn", bad_src_cidr).unwrap(),
        BridgeOutcome::DroppedAcl {
            dst_network: "overseas".to_owned()
        }
    );

    // 7. Unsolicited reverse UDP blocked; forward UDP allowed + return UDP allowed.
    let unsolicited_udp = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 0, 4, 20),
        Ipv4Addr::new(10, 0, 5, 10),
        64,
        53,
        40000,
    );
    assert_eq!(
        bridge.try_forward_ipv4("overseas", unsolicited_udp).unwrap(),
        BridgeOutcome::DroppedAcl {
            dst_network: "cn".to_owned()
        }
    );

    let fwd_udp = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        40000,
        53,
    );
    assert_eq!(
        bridge.try_forward_ipv4("cn", fwd_udp).unwrap(),
        BridgeOutcome::Forwarded {
            dst_network: "overseas".to_owned()
        }
    );
    let ret_udp = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 0, 4, 20),
        Ipv4Addr::new(10, 0, 5, 10),
        64,
        53,
        40000,
    );
    assert_eq!(
        bridge.try_forward_ipv4("overseas", ret_udp).unwrap(),
        BridgeOutcome::Forwarded {
            dst_network: "cn".to_owned()
        }
    );
}

#[test]
fn bounded_flow_table_evicts_lru_and_expired_entries() {
    let acl = BridgeAcl::with_config(
        vec![BridgeAclRuleConfig {
            src_network: Some("cn".to_owned()),
            dst_network: Some("overseas".to_owned()),
            src_cidr: None,
            dst_cidr: None,
            proto: BridgeProto::Tcp,
            dst_ports: vec![PortRange::single(443)],
            action: BridgeAction::Allow,
            stateful: true,
        }],
        BridgeAction::Deny,
        8,
        Duration::from_secs(60),
    );

    let t0 = Instant::now();
    for i in 0u16..32 {
        let meta = BridgePacketMeta {
            src_ip: Ipv4Addr::new(10, 0, 5, 10),
            dst_ip: Ipv4Addr::new(10, 0, 4, 20),
            ttl: 64,
            proto: IP_PROTO_TCP,
            src_port: 10_000 + i,
            dst_port: 443,
            tcp_flags: TCP_FLAG_SYN,
        };
        assert!(acl.check_at("cn", "overseas", &meta, t0));
    }

    assert_eq!(acl.active_flow_count(), 8, "flow table must stay bounded at max_flows");
    assert_eq!(acl.flow_evictions(), 24, "24 oldest flows should have been evicted");

    // Oldest flow (port 10_000) was evicted -> return ACK must be denied.
    let evicted_return = BridgePacketMeta {
        src_ip: Ipv4Addr::new(10, 0, 4, 20),
        dst_ip: Ipv4Addr::new(10, 0, 5, 10),
        ttl: 64,
        proto: IP_PROTO_TCP,
        src_port: 443,
        dst_port: 10_000,
        tcp_flags: TCP_FLAG_ACK,
    };
    assert!(!acl.check_at("overseas", "cn", &evicted_return, t0));

    // Most recent flow (port 10_031) is still tracked -> return ACK allowed.
    let recent_return = BridgePacketMeta {
        src_ip: Ipv4Addr::new(10, 0, 4, 20),
        dst_ip: Ipv4Addr::new(10, 0, 5, 10),
        ttl: 64,
        proto: IP_PROTO_TCP,
        src_port: 443,
        dst_port: 10_031,
        tcp_flags: TCP_FLAG_ACK,
    };
    assert!(acl.check_at("overseas", "cn", &recent_return, t0));

    // After idle TTL (61s > 60s), all entries expire -> return ACK denied.
    let t_expired = t0 + Duration::from_secs(61);
    assert!(!acl.check_at("overseas", "cn", &recent_return, t_expired));
    assert_eq!(acl.active_flow_count(), 0);
}

#[test]
fn non_blocking_queue_full_drops_without_deadlock_and_kcp_check_works() {
    let (bridge, _cn_rx, _overseas_rx) = setup_two_network_bridge(BridgeAcl::allow_all(), 1);

    // Cross-network KCP/QUIC capability checks
    assert!(bridge.check_allow_kcp_to_dst("cn", Ipv4Addr::new(10, 0, 4, 20)));
    assert!(!bridge.check_allow_quic_to_dst("cn", Ipv4Addr::new(10, 0, 4, 20)));
    assert!(bridge.check_allow_kcp_to_dst("overseas", Ipv4Addr::new(10, 0, 5, 10)));
    assert!(bridge.check_allow_quic_to_dst("overseas", Ipv4Addr::new(10, 0, 5, 10)));
    assert!(!bridge.check_allow_kcp_to_dst("cn", Ipv4Addr::new(10, 0, 99, 1)));

    // First packet fills channel of capacity 1; second drops non-blockingly.
    let p1 = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        50001,
        443,
        TCP_FLAG_SYN,
    );
    let p2 = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        50002,
        443,
        TCP_FLAG_SYN,
    );
    assert_eq!(
        bridge.try_forward_ipv4("cn", p1).unwrap(),
        BridgeOutcome::Forwarded {
            dst_network: "overseas".to_owned()
        }
    );
    assert_eq!(
        bridge.try_forward_ipv4("cn", p2).unwrap(),
        BridgeOutcome::DroppedQueueFull {
            dst_network: "overseas".to_owned()
        }
    );
    assert_eq!(bridge.stats().queue_full_drops, 1);

    // Unrouted destination returns Err(packet) so normal TUN/peer handling continues.
    let local_pkt = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 5, 1),
        64,
        50003,
        443,
        TCP_FLAG_SYN,
    );
    assert!(bridge.try_forward_ipv4("cn", local_pkt).is_err());
}

#[test]
fn toml_bridge_and_bridge_acl_parsing_is_backward_compatible() {
    // Empty / legacy TOML without [bridge] or [[bridge_acl]] still parses cleanly.
    let legacy = TomlConfig::new_from_str(
        r#"
        instance_name = "cn"
        ipv4 = "10.0.5.1/24"
        "#,
    )
    .unwrap();
    assert!(legacy.get_bridge_config().is_none());
    assert!(legacy.get_bridge_acl().is_empty());

    // TOML with [bridge] and [[bridge_acl]] parses accurately.
    let with_bridge = TomlConfig::new_from_str(
        r#"
        instance_name = "cn"
        ipv4 = "10.0.5.1/24"

        [bridge]
        enabled = true
        max_flows = 4096
        flow_ttl_secs = 90

        [[bridge_acl]]
        src_network = "cn"
        dst_network = "overseas"
        src_cidr = "10.0.5.0/24"
        dst_cidr = "10.0.4.0/24"
        proto = "tcp"
        dst_ports = [443, "8000-8080"]
        action = "allow"
        stateful = true
        "#,
    )
    .unwrap();

    let cfg = with_bridge.get_bridge_config().unwrap();
    assert_eq!(
        cfg,
        BridgeConfig {
            enabled: true,
            default_action: None,
            max_flows: 4096,
            flow_ttl_secs: 90,
        }
    );
    let rules = with_bridge.get_bridge_acl();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].src_network.as_deref(), Some("cn"));
    assert_eq!(rules[0].dst_network.as_deref(), Some("overseas"));
    assert_eq!(rules[0].proto, BridgeProto::Tcp);
    assert_eq!(
        rules[0].dst_ports,
        vec![PortRange::single(443), PortRange::range(8000, 8080)]
    );
    assert_eq!(rules[0].action, BridgeAction::Allow);
    assert!(rules[0].stateful);
}
