use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

use cidr::Ipv4Cidr;
use tokio::sync::mpsc;

use crate::{
    bridge::{
        BridgeAcl, BridgeAclRuleConfig, BridgeAction, BridgeConfig, BridgeEndpoint, BridgeOutcome,
        BridgePacketMeta, BridgeProto, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, InProcessBridge,
        PortRange, TCP_FLAG_ACK, TCP_FLAG_SYN, cidrs_overlap, compute_ipv4_header_checksum,
        decrement_ipv4_ttl_and_update_checksum, parse_ipv4_meta,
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

fn build_ipv4_fragment_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ttl: u8,
    proto: u8,
    mf: bool,
    frag_offset: u16,
    l4_payload: &[u8],
) -> ZCPacket {
    let total_len = (20 + l4_payload.len()) as u16;
    let mut buf = vec![0u8; usize::from(total_len)];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    let frag_field = ((u16::from(mf)) << 13) | (frag_offset & 0x1fff);
    buf[6..8].copy_from_slice(&frag_field.to_be_bytes());
    buf[8] = ttl;
    buf[9] = proto;
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());
    let csum = compute_ipv4_header_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&csum.to_be_bytes());
    buf[20..].copy_from_slice(l4_payload);
    ZCPacket::new_with_payload(&buf)
}

#[test]
fn ipv4_non_first_and_tiny_first_fragments_are_rejected_without_poisoning_flow_table() {
    let acl = BridgeAcl::new(vec![BridgeAclRuleConfig {
        src_network: Some("cn".to_owned()),
        dst_network: Some("overseas".to_owned()),
        src_cidr: Some("10.0.5.0/24".parse().unwrap()),
        dst_cidr: Some("10.0.4.0/24".parse().unwrap()),
        proto: BridgeProto::Any,
        dst_ports: vec![],
        action: BridgeAction::Allow,
        stateful: true,
    }]);
    let (bridge, _cn_rx, mut overseas_rx) = setup_two_network_bridge(acl, 16);

    // 1. Non-first fragment (offset = 1) whose payload starts with [0x00, 0x16, 0x11, 0x5c] (ports 22, 4444).
    let non_first = build_ipv4_fragment_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        IP_PROTO_UDP,
        false,
        1,
        &[0x00, 0x16, 0x11, 0x5c, 0x00, 0x08, 0x00, 0x00],
    );
    assert!(parse_ipv4_meta(non_first.payload()).is_none());
    assert_eq!(
        bridge.try_forward_ipv4("cn", non_first).unwrap(),
        BridgeOutcome::DroppedFragment {
            dst_network: "overseas".to_owned()
        }
    );
    assert_eq!(
        bridge.acl().active_flow_count(),
        0,
        "non-first fragment must never insert into FlowTable"
    );

    // 2. Tiny first TCP fragment (offset = 0, MF = 1, l4 len = 8 < 20).
    let tiny_tcp = build_ipv4_fragment_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        IP_PROTO_TCP,
        true,
        0,
        &[0xc3, 0x50, 0x01, 0xbb, 0, 0, 0, 0],
    );
    assert!(parse_ipv4_meta(tiny_tcp.payload()).is_none());
    assert_eq!(
        bridge.try_forward_ipv4("cn", tiny_tcp).unwrap(),
        BridgeOutcome::DroppedFragment {
            dst_network: "overseas".to_owned()
        }
    );

    // 3. Tiny first UDP fragment (offset = 0, MF = 1, l4 len = 4 < 8).
    let tiny_udp = build_ipv4_fragment_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        IP_PROTO_UDP,
        true,
        0,
        &[0xc3, 0x50, 0x00, 0x35],
    );
    assert!(parse_ipv4_meta(tiny_udp.payload()).is_none());
    assert_eq!(
        bridge.try_forward_ipv4("cn", tiny_udp).unwrap(),
        BridgeOutcome::DroppedFragment {
            dst_network: "overseas".to_owned()
        }
    );

    // 4. Tiny first ICMP fragment (offset = 0, MF = 1, l4 len = 4 < 8).
    let tiny_icmp = build_ipv4_fragment_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        IP_PROTO_ICMP,
        true,
        0,
        &[8, 0, 0, 0],
    );
    assert!(parse_ipv4_meta(tiny_icmp.payload()).is_none());
    assert_eq!(
        bridge.try_forward_ipv4("cn", tiny_icmp).unwrap(),
        BridgeOutcome::DroppedFragment {
            dst_network: "overseas".to_owned()
        }
    );

    // 5. Full-header first TCP fragment (offset = 0, MF = 1, l4 len = 20) parses cleanly.
    let mut full_tcp_hdr = [0u8; 20];
    full_tcp_hdr[0..2].copy_from_slice(&51234u16.to_be_bytes());
    full_tcp_hdr[2..4].copy_from_slice(&443u16.to_be_bytes());
    full_tcp_hdr[12] = 0x50;
    full_tcp_hdr[13] = TCP_FLAG_SYN;
    let valid_first_frag = build_ipv4_fragment_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        IP_PROTO_TCP,
        true,
        0,
        &full_tcp_hdr,
    );
    let parsed = parse_ipv4_meta(valid_first_frag.payload()).expect("valid first fragment should parse");
    assert_eq!(parsed.src_port, 51234);
    assert_eq!(parsed.dst_port, 443);
    assert_eq!(parsed.tcp_flags, TCP_FLAG_SYN);

    // Reverse spoofed UDP packet to port 22 from overseas -> cn must still be denied.
    let reverse_attack = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 0, 4, 20),
        Ipv4Addr::new(10, 0, 5, 10),
        64,
        4444,
        22,
    );
    assert_eq!(
        bridge.try_forward_ipv4("overseas", reverse_attack).unwrap(),
        BridgeOutcome::DroppedAcl {
            dst_network: "cn".to_owned()
        }
    );
    assert!(overseas_rx.try_recv().is_err());
}

#[test]
fn urpf_rejects_spoofed_and_special_src_ips_even_under_allow_all() {
    let (bridge, _cn_rx, mut overseas_rx) = setup_two_network_bridge(BridgeAcl::allow_all(), 16);

    let bad_sources = [
        Ipv4Addr::new(10, 0, 4, 99),     // belongs to dst_ep.local_cidr (overseas)
        Ipv4Addr::new(10, 0, 99, 1),     // outside src_ep.local_cidr (cn)
        Ipv4Addr::UNSPECIFIED,           // 0.0.0.0
        Ipv4Addr::new(169, 254, 1, 1),   // link-local
        Ipv4Addr::new(224, 0, 0, 1),     // multicast
        Ipv4Addr::BROADCAST,             // 255.255.255.255
        Ipv4Addr::LOCALHOST,             // 127.0.0.1
    ];

    for bad_src in bad_sources {
        let pkt = build_ipv4_tcp_packet(
            bad_src,
            Ipv4Addr::new(10, 0, 4, 20),
            64,
            51234,
            443,
            TCP_FLAG_SYN,
        );
        assert_eq!(
            bridge.try_forward_ipv4("cn", pkt).unwrap(),
            BridgeOutcome::DroppedAcl {
                dst_network: "overseas".to_owned()
            },
            "spoofed/special src_ip {bad_src} must be rejected by uRPF"
        );
    }
    assert!(overseas_rx.try_recv().is_err());

    // Valid src_ip inside cn's local_cidr is forwarded.
    let valid = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        51234,
        443,
        TCP_FLAG_SYN,
    );
    assert_eq!(
        bridge.try_forward_ipv4("cn", valid).unwrap(),
        BridgeOutcome::Forwarded {
            dst_network: "overseas".to_owned()
        }
    );
    assert!(overseas_rx.try_recv().is_ok());
}

#[test]
fn bridge_config_enabled_false_is_sticky_and_rules_dedup_by_source() {
    let bridge = InProcessBridge::new();
    let rule_cn = BridgeAclRuleConfig {
        src_network: Some("cn".to_owned()),
        dst_network: Some("overseas".to_owned()),
        src_cidr: None,
        dst_cidr: None,
        proto: BridgeProto::Tcp,
        dst_ports: vec![PortRange::single(443)],
        action: BridgeAction::Allow,
        stateful: true,
    };
    let rule_overseas = BridgeAclRuleConfig {
        src_network: Some("overseas".to_owned()),
        dst_network: Some("dmz".to_owned()),
        src_cidr: None,
        dst_cidr: None,
        proto: BridgeProto::Udp,
        dst_ports: vec![PortRange::single(53)],
        action: BridgeAction::Allow,
        stateful: true,
    };

    // First config disables bridge and installs rule_cn.
    let cfg_disabled = BridgeConfig {
        enabled: false,
        default_action: None,
        max_flows: 4096,
        flow_ttl_secs: 60,
    };
    bridge.apply_config_for_source("cn.toml", Some(&cfg_disabled), std::slice::from_ref(&rule_cn));
    assert!(!bridge.is_enabled());
    assert_eq!(bridge.acl().rules().len(), 1);

    // Second config leaves enabled = true (default) and sets max_flows = 8192;
    // sticky enabled = false MUST NOT be clobbered!
    let cfg_enabled = BridgeConfig {
        enabled: true,
        default_action: None,
        max_flows: 8192,
        flow_ttl_secs: 120,
    };
    bridge.apply_config_for_source(
        "overseas.toml",
        Some(&cfg_enabled),
        std::slice::from_ref(&rule_overseas),
    );
    assert!(
        !bridge.is_enabled(),
        "[bridge] enabled = false must remain sticky across subsequent configs"
    );
    assert_eq!(bridge.acl().rules().len(), 2);

    // Reloading cn.toml and overseas.toml repeatedly must replace rules, never append duplicates.
    for _ in 0..3 {
        bridge.apply_config_for_source(
            "cn.toml",
            Some(&cfg_disabled),
            std::slice::from_ref(&rule_cn),
        );
        bridge.apply_config_for_source(
            "overseas.toml",
            Some(&cfg_enabled),
            std::slice::from_ref(&rule_overseas),
        );
    }
    assert_eq!(bridge.acl().rules().len(), 2);
    assert!(!bridge.is_enabled());
}

#[test]
fn overlapping_exposed_proxy_cidrs_are_rejected_on_register_and_update() {
    assert!(cidrs_overlap(
        "10.0.5.0/24".parse().unwrap(),
        "10.0.5.0/24".parse().unwrap()
    ));
    assert!(cidrs_overlap(
        "10.0.5.0/24".parse().unwrap(),
        "10.0.5.128/25".parse().unwrap()
    ));
    assert!(cidrs_overlap(
        "10.0.5.0/24".parse().unwrap(),
        "10.0.0.0/16".parse().unwrap()
    ));
    assert!(!cidrs_overlap(
        "10.0.5.0/24".parse().unwrap(),
        "10.0.4.0/24".parse().unwrap()
    ));

    let bridge = InProcessBridge::new();
    let (tx, _rx) = mpsc::channel(8);
    let inst_id = uuid::Uuid::new_v4();
    bridge.register_endpoint(BridgeEndpoint {
        network_name: "cn".to_owned(),
        instance_id: inst_id,
        local_cidr: Some("10.0.5.0/24".parse().unwrap()),
        exposed_proxy_cidrs: vec![
            "10.0.5.0/24".parse().unwrap(),
            "10.0.5.0/25".parse().unwrap(),
            "10.0.0.0/16".parse().unwrap(),
            "10.0.4.0/24".parse().unwrap(),
        ],
        inject_tx: tx,
        kcp_enabled: false,
        quic_enabled: false,
    });

    let valid_only: Vec<Ipv4Cidr> = vec!["10.0.4.0/24".parse().unwrap()];
    assert_eq!(
        bridge.table.load().endpoints()[0].exposed_proxy_cidrs,
        valid_only
    );

    bridge.update_endpoint_routes(
        inst_id,
        Some("10.0.5.0/24".parse().unwrap()),
        vec![
            "10.0.5.128/25".parse().unwrap(),
            "10.0.6.0/24".parse().unwrap(),
        ],
        false,
        false,
    );
    assert_eq!(
        bridge.table.load().endpoints()[0].exposed_proxy_cidrs,
        vec!["10.0.6.0/24".parse::<Ipv4Cidr>().unwrap()]
    );
}

fn build_ipv4_tcp_packet_with_mss(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ttl: u8,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    mss: u16,
) -> ZCPacket {
    let total_len: u16 = 20 + 24;
    let mut buf = vec![0u8; usize::from(total_len)];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[8] = ttl;
    buf[9] = IP_PROTO_TCP;
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = compute_ipv4_header_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let tcp = &mut buf[20..];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x60; // data offset = 6 words (24 bytes)
    tcp[13] = tcp_flags;
    tcp[20] = 2; // MSS kind
    tcp[21] = 4; // MSS len
    tcp[22..24].copy_from_slice(&mss.to_be_bytes());

    // Compute TCP checksum with IPv4 pseudo-header
    let mut sum: u32 = 0;
    for chunk in src_ip.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst_ip.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    sum += u32::from(IP_PROTO_TCP);
    sum += tcp.len() as u32;
    for (idx, chunk) in tcp.chunks_exact(2).enumerate() {
        if idx != 8 {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let tcp_csum = !(sum as u16);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

    ZCPacket::new_with_payload(&buf)
}

#[test]
fn bridge_clamps_tcp_mss_bidirectionally_on_syn_and_syn_ack() {
    let (bridge, mut cn_rx, mut overseas_rx) = setup_two_network_bridge(BridgeAcl::allow_all(), 16);
    assert!(bridge.is_mss_clamp_enabled());

    // Forward SYN cn -> overseas with MSS 1460 -> clamped to 1240.
    let syn = build_ipv4_tcp_packet_with_mss(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        51234,
        443,
        TCP_FLAG_SYN,
        1460,
    );
    assert_eq!(
        bridge.try_forward_ipv4("cn", syn).unwrap(),
        BridgeOutcome::Forwarded {
            dst_network: "overseas".to_owned()
        }
    );
    let fwd_syn = overseas_rx.try_recv().unwrap();
    assert_eq!(
        u16::from_be_bytes([fwd_syn.payload()[42], fwd_syn.payload()[43]]),
        crate::packet::mss::DEFAULT_IPV4_MAX_MSS
    );

    // Return SYN-ACK overseas -> cn with MSS 1460 -> clamped to 1240.
    let syn_ack = build_ipv4_tcp_packet_with_mss(
        Ipv4Addr::new(10, 0, 4, 20),
        Ipv4Addr::new(10, 0, 5, 10),
        64,
        443,
        51234,
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        1460,
    );
    assert_eq!(
        bridge.try_forward_ipv4("overseas", syn_ack).unwrap(),
        BridgeOutcome::Forwarded {
            dst_network: "cn".to_owned()
        }
    );
    let ret_syn_ack = cn_rx.try_recv().unwrap();
    assert_eq!(
        u16::from_be_bytes([ret_syn_ack.payload()[42], ret_syn_ack.payload()[43]]),
        crate::packet::mss::DEFAULT_IPV4_MAX_MSS
    );
    assert_eq!(bridge.stats().mss_clamped_packets, 2);

    // When disabled, MSS is preserved untouched.
    bridge.set_mss_clamp_enabled(false);
    let syn_unclamped = build_ipv4_tcp_packet_with_mss(
        Ipv4Addr::new(10, 0, 5, 10),
        Ipv4Addr::new(10, 0, 4, 20),
        64,
        51235,
        443,
        TCP_FLAG_SYN,
        1460,
    );
    assert_eq!(
        bridge.try_forward_ipv4("cn", syn_unclamped).unwrap(),
        BridgeOutcome::Forwarded {
            dst_network: "overseas".to_owned()
        }
    );
    let fwd_unclamped = overseas_rx.try_recv().unwrap();
    assert_eq!(
        u16::from_be_bytes([fwd_unclamped.payload()[42], fwd_unclamped.payload()[43]]),
        1460
    );
    assert_eq!(bridge.stats().mss_clamped_packets, 2);
}

#[test]
fn removing_bridge_config_from_source_clears_its_old_acl_rules() {
    let bridge = InProcessBridge::new();
    let rule_a = BridgeAclRuleConfig {
        src_network: Some("cn".to_owned()),
        dst_network: Some("overseas".to_owned()),
        src_cidr: None,
        dst_cidr: None,
        proto: BridgeProto::Tcp,
        dst_ports: vec![PortRange::single(443)],
        action: BridgeAction::Allow,
        stateful: true,
    };
    let rule_b = BridgeAclRuleConfig {
        src_network: Some("overseas".to_owned()),
        dst_network: Some("dmz".to_owned()),
        src_cidr: None,
        dst_cidr: None,
        proto: BridgeProto::Udp,
        dst_ports: vec![PortRange::single(53)],
        action: BridgeAction::Allow,
        stateful: true,
    };
    let cfg_enabled = BridgeConfig {
        enabled: true,
        default_action: None,
        max_flows: 4096,
        flow_ttl_secs: 60,
    };

    // Load source A + source B -> 2 rules present.
    bridge.apply_config_for_source("source_a.toml", Some(&cfg_enabled), std::slice::from_ref(&rule_a));
    bridge.apply_config_for_source("source_b.toml", Some(&cfg_enabled), std::slice::from_ref(&rule_b));
    assert_eq!(bridge.acl().rules().len(), 2);

    // Updating an unrelated unknown source with empty config is a no-op.
    bridge.apply_config_for_source("unknown.toml", None, &[]);
    assert_eq!(bridge.acl().rules().len(), 2);

    // Update source A with empty bridge config -> source A's rule is cleanly removed,
    // leaving only source B's rule.
    bridge.apply_config_for_source("source_a.toml", None, &[]);
    assert_eq!(bridge.acl().rules(), std::slice::from_ref(&rule_b));
    assert!(bridge.is_enabled());

    // Update source B with enabled=false and empty rules -> source B's rule is removed
    // and bridge becomes disabled.
    let cfg_disabled = BridgeConfig {
        enabled: false,
        default_action: None,
        max_flows: 4096,
        flow_ttl_secs: 60,
    };
    bridge.apply_config_for_source("source_b.toml", Some(&cfg_disabled), &[]);
    assert!(bridge.acl().rules().is_empty());
    assert!(!bridge.is_enabled());
}

fn compute_ipv6_tcp_checksum_for_test(src: Ipv6Addr, dst: Ipv6Addr, tcp: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    let tcp_len = (tcp.len() as u32).to_be_bytes();
    for chunk in tcp_len.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    sum += u32::from(IP_PROTO_TCP);
    for (idx, chunk) in tcp.chunks_exact(2).enumerate() {
        if idx != 8 {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
    }
    if tcp.len() % 2 == 1 {
        sum += u32::from(*tcp.last().unwrap()) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv6_tcp_packet_with_mss(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    mss: u16,
) -> ZCPacket {
    let tcp_len: u16 = 24;
    let mut buf = vec![0u8; 40 + usize::from(tcp_len)];
    buf[0] = 0x60; // IPv6
    buf[4..6].copy_from_slice(&tcp_len.to_be_bytes());
    buf[6] = IP_PROTO_TCP;
    buf[7] = 64; // hop limit
    buf[8..24].copy_from_slice(&src_ip.octets());
    buf[24..40].copy_from_slice(&dst_ip.octets());

    let tcp = &mut buf[40..];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x60; // data offset = 6 words (24 bytes)
    tcp[13] = tcp_flags;
    tcp[20] = 2; // MSS kind
    tcp[21] = 4; // MSS len
    tcp[22..24].copy_from_slice(&mss.to_be_bytes());

    let tcp_csum = compute_ipv6_tcp_checksum_for_test(src_ip, dst_ip, tcp);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

    ZCPacket::new_with_payload(&buf)
}

#[test]
fn bridge_clamps_ipv6_tcp_mss_on_syn_and_syn_ack() {
    let (bridge, _cn_rx, _overseas_rx) = setup_two_network_bridge(BridgeAcl::allow_all(), 16);
    let src: Ipv6Addr = "fd00:5::10".parse().unwrap();
    let dst: Ipv6Addr = "fd00:4::20".parse().unwrap();

    // Forward IPv6 TCP SYN with MSS 1440 -> clamped to DEFAULT_IPV6_MAX_MSS (1220).
    let syn_v6 = build_ipv6_tcp_packet_with_mss(src, dst, 51234, 443, TCP_FLAG_SYN, 1440);
    let returned_syn = bridge
        .try_forward_ipv4("cn", syn_v6)
        .expect_err("IPv6 packet continues normal forwarding after in-place MSS clamping");
    let p = returned_syn.payload();
    assert_eq!(
        u16::from_be_bytes([p[62], p[63]]),
        crate::packet::mss::DEFAULT_IPV6_MAX_MSS
    );
    assert_eq!(
        u16::from_be_bytes([p[56], p[57]]),
        compute_ipv6_tcp_checksum_for_test(src, dst, &p[40..])
    );
    assert_eq!(bridge.stats().mss_clamped_packets, 1);

    // Return IPv6 TCP SYN-ACK with MSS 1440 -> clamped to DEFAULT_IPV6_MAX_MSS (1220).
    let syn_ack_v6 =
        build_ipv6_tcp_packet_with_mss(dst, src, 443, 51234, TCP_FLAG_SYN | TCP_FLAG_ACK, 1440);
    let returned_syn_ack = bridge
        .try_forward_ipv4("overseas", syn_ack_v6)
        .expect_err("IPv6 packet continues normal forwarding after in-place MSS clamping");
    let p2 = returned_syn_ack.payload();
    assert_eq!(
        u16::from_be_bytes([p2[62], p2[63]]),
        crate::packet::mss::DEFAULT_IPV6_MAX_MSS
    );
    assert_eq!(
        u16::from_be_bytes([p2[56], p2[57]]),
        compute_ipv6_tcp_checksum_for_test(dst, src, &p2[40..])
    );
    assert_eq!(bridge.stats().mss_clamped_packets, 2);

    // When disabled, IPv6 MSS is preserved untouched.
    bridge.set_mss_clamp_enabled(false);
    let unclamped_v6 = build_ipv6_tcp_packet_with_mss(src, dst, 51235, 443, TCP_FLAG_SYN, 1440);
    let returned_unclamped = bridge.try_forward_ipv4("cn", unclamped_v6).unwrap_err();
    assert_eq!(
        u16::from_be_bytes([
            returned_unclamped.payload()[62],
            returned_unclamped.payload()[63]
        ]),
        1440
    );
    assert_eq!(bridge.stats().mss_clamped_packets, 2);
}
