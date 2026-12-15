//! Bidirectional TCP MSS clamping for IPv4 and IPv6 SYN / SYN-ACK packets.
//!
//! Clamping TCP MSS downward prevents PMTUD blackholes across encapsulated
//! paths (PeerManager + SecureDatagram AEAD + Relay/ForeignNetwork +
//! SS2022/VLESS/WS/obfs/OpenWrt).
//!
//! Safety invariants:
//! - Clamps **downward only** (`existing_mss > max_mss`).
//! - Only modifies TCP segments with the `SYN` flag set (SYN and SYN-ACK).
//! - Skips non-first IPv4 fragments (`frag_offset != 0`) and non-first IPv6
//!   Fragment extension headers (`frag_offset != 0`).
//! - Skips IPsec Authentication Header (`AH`, protocol / next-header `51`),
//!   because modifying TCP options would invalidate the AH ICV.
//! - Aborts safely on malformed TCP options (`opt_len < 2` or out-of-bounds)
//!   to prevent infinite-loop DoS.
//! - Updates the TCP checksum incrementally per RFC 1624 (handling both even-
//!   and odd-aligned MSS option offsets).

/// Conservative inner MTU floor safe across SS2022 / PQC / obfs / OpenWrt paths.
pub const DEFAULT_SAFE_INNER_MTU: u16 = 1280;

/// Conservative IPv4 TCP MSS (`1280 - 20 IPv4 - 20 TCP = 1240`).
pub const DEFAULT_IPV4_MAX_MSS: u16 = DEFAULT_SAFE_INNER_MTU - 40;

/// Conservative IPv6 TCP MSS (`1280 - 40 IPv6 - 20 TCP = 1220`).
pub const DEFAULT_IPV6_MAX_MSS: u16 = DEFAULT_SAFE_INNER_MTU - 60;

const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_AH: u8 = 51;

const IPV6_EXT_HOP_BY_HOP: u8 = 0;
const IPV6_EXT_ROUTING: u8 = 43;
const IPV6_EXT_FRAGMENT: u8 = 44;
const IPV6_EXT_DEST_OPTS: u8 = 60;
const MAX_IPV6_EXT_HEADERS: usize = 16;

const TCP_FLAG_SYN: u8 = 0x02;
const TCP_OPT_END: u8 = 0;
const TCP_OPT_NOP: u8 = 1;
const TCP_OPT_MSS: u8 = 2;
const TCP_OPT_MSS_LEN: u8 = 4;

/// Computes the maximum IPv4 TCP MSS for a given inner MTU.
pub const fn max_mss_for_ipv4_mtu(inner_mtu: u16) -> u16 {
    inner_mtu.saturating_sub(40)
}

/// Computes the maximum IPv6 TCP MSS for a given inner MTU.
pub const fn max_mss_for_ipv6_mtu(inner_mtu: u16) -> u16 {
    inner_mtu.saturating_sub(60)
}

/// Clamps the TCP MSS option in an IPv4 or IPv6 packet downward to fit `inner_mtu`.
///
/// Returns `true` if the packet was modified, or `false` if it was left untouched.
pub fn clamp_tcp_mss(ip_packet: &mut [u8], inner_mtu: u16) -> bool {
    let Some(&first_byte) = ip_packet.first() else {
        return false;
    };
    match first_byte >> 4 {
        4 => clamp_ipv4_tcp_mss(ip_packet, max_mss_for_ipv4_mtu(inner_mtu)),
        6 => clamp_ipv6_tcp_mss(ip_packet, max_mss_for_ipv6_mtu(inner_mtu)),
        _ => false,
    }
}

/// Clamps the TCP MSS option in an IPv4 SYN / SYN-ACK packet downward to `max_mss`.
///
/// Returns `true` if the MSS was clamped and the TCP checksum updated.
pub fn clamp_ipv4_tcp_mss(packet: &mut [u8], max_mss: u16) -> bool {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return false;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl {
        return false;
    }

    // Skip non-first IPv4 fragments (frag_offset != 0).
    let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
    let frag_offset = frag_field & 0x1fff;
    if frag_offset != 0 {
        return false;
    }

    // Skip IPsec AH (proto == 51) and any non-TCP protocol.
    let proto = packet[9];
    if proto == IP_PROTO_AH || proto != IP_PROTO_TCP {
        return false;
    }

    // Bound TCP slice to IPv4 total_length when valid so trailing padding is ignored.
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let end = if total_len >= ihl && total_len <= packet.len() {
        total_len
    } else {
        packet.len()
    };

    clamp_tcp_segment_mss(&mut packet[ihl..end], max_mss)
}

/// Clamps the TCP MSS option in an IPv6 SYN / SYN-ACK packet downward to `max_mss`.
///
/// Walks IPv6 extension headers safely, skipping IPsec AH (`51`) and non-first
/// fragments (`Fragment` header `44` with `frag_offset != 0`).
///
/// Returns `true` if the MSS was clamped and the TCP checksum updated.
pub fn clamp_ipv6_tcp_mss(packet: &mut [u8], max_mss: u16) -> bool {
    if packet.len() < 40 || (packet[0] >> 4) != 6 {
        return false;
    }

    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let end = if 40usize.saturating_add(payload_len) <= packet.len() {
        40 + payload_len
    } else {
        packet.len()
    };

    let mut next_header = packet[6];
    let mut offset = 40usize;

    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match next_header {
            IP_PROTO_TCP => {
                if offset >= end {
                    return false;
                }
                return clamp_tcp_segment_mss(&mut packet[offset..end], max_mss);
            }
            IP_PROTO_AH => {
                // Never modify payloads protected by IPsec AH.
                return false;
            }
            IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_DEST_OPTS => {
                if offset + 2 > end {
                    return false;
                }
                let ext_len = (usize::from(packet[offset + 1]) + 1) * 8;
                if offset + ext_len > end {
                    return false;
                }
                next_header = packet[offset];
                offset += ext_len;
            }
            IPV6_EXT_FRAGMENT => {
                if offset + 8 > end {
                    return false;
                }
                let frag_field = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                let frag_offset = frag_field >> 3;
                if frag_offset != 0 {
                    return false;
                }
                next_header = packet[offset];
                offset += 8;
            }
            _ => return false,
        }
    }

    false
}

/// Clamps the MSS option inside a raw TCP segment slice and updates the TCP
/// checksum incrementally per RFC 1624.
fn clamp_tcp_segment_mss(tcp: &mut [u8], max_mss: u16) -> bool {
    if tcp.len() < 20 || max_mss == 0 {
        return false;
    }

    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset < 20 || data_offset > tcp.len() {
        return false;
    }

    // Only clamp TCP SYN / SYN-ACK packets.
    let tcp_flags = tcp[13];
    if (tcp_flags & TCP_FLAG_SYN) == 0 {
        return false;
    }

    let mut opt_idx = 20usize;
    while opt_idx < data_offset {
        let kind = tcp[opt_idx];
        match kind {
            TCP_OPT_END => break,
            TCP_OPT_NOP => {
                opt_idx += 1;
            }
            _ => {
                if opt_idx + 1 >= data_offset {
                    return false;
                }
                let opt_len = usize::from(tcp[opt_idx + 1]);
                // Abort safely on malformed option length < 2 (prevents infinite-loop DoS)
                // or option extending past TCP header.
                if opt_len < 2 || opt_idx + opt_len > data_offset {
                    return false;
                }

                if kind == TCP_OPT_MSS {
                    if opt_len != usize::from(TCP_OPT_MSS_LEN) {
                        return false;
                    }
                    let val_off = opt_idx + 2;
                    let old_mss = u16::from_be_bytes([tcp[val_off], tcp[val_off + 1]]);
                    if old_mss <= max_mss {
                        // Clamp downward only.
                        return false;
                    }

                    tcp[val_off..val_off + 2].copy_from_slice(&max_mss.to_be_bytes());

                    let old_csum = u16::from_be_bytes([tcp[16], tcp[17]]);
                    let (old_word, new_word) = if (val_off & 1) == 0 {
                        (old_mss, max_mss)
                    } else {
                        // Odd-aligned 2-byte field spans the low byte of word (val_off - 1)
                        // and the high byte of word (val_off + 1); in one's-complement sum
                        // this equals swapping the bytes of old_mss / max_mss.
                        (old_mss.swap_bytes(), max_mss.swap_bytes())
                    };
                    let new_csum = rfc1624_update_checksum(old_csum, old_word, new_word);
                    tcp[16..18].copy_from_slice(&new_csum.to_be_bytes());
                    return true;
                }

                opt_idx += opt_len;
            }
        }
    }

    false
}

/// Incremental 16-bit one's-complement checksum update per RFC 1624 Eq. 3:
/// `HC' = ~(~HC + ~m + m')`.
#[inline]
fn rfc1624_update_checksum(old_csum: u16, old_word: u16, new_word: u16) -> u16 {
    let mut sum = u32::from(!old_csum) + u32::from(!old_word) + u32::from(new_word);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn ones_complement_sum(mut sum: u32, data: &[u8]) -> u32 {
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
            i += 2;
        }
        if i < data.len() {
            sum += u32::from(data[i]) << 8;
        }
        sum
    }

    fn fold_checksum(mut sum: u32) -> u16 {
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn compute_ipv4_tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        sum = ones_complement_sum(sum, &src.octets());
        sum = ones_complement_sum(sum, &dst.octets());
        sum += u32::from(IP_PROTO_TCP);
        sum += tcp.len() as u32;

        // Sum TCP segment with checksum field zeroed.
        let mut i = 0;
        while i + 1 < tcp.len() {
            if i != 16 {
                sum += u32::from(u16::from_be_bytes([tcp[i], tcp[i + 1]]));
            }
            i += 2;
        }
        if i < tcp.len() {
            sum += u32::from(tcp[i]) << 8;
        }
        fold_checksum(sum)
    }

    fn compute_ipv6_tcp_checksum(src: Ipv6Addr, dst: Ipv6Addr, tcp: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        sum = ones_complement_sum(sum, &src.octets());
        sum = ones_complement_sum(sum, &dst.octets());
        let tcp_len = (tcp.len() as u32).to_be_bytes();
        sum = ones_complement_sum(sum, &tcp_len);
        sum += u32::from(IP_PROTO_TCP);

        let mut i = 0;
        while i + 1 < tcp.len() {
            if i != 16 {
                sum += u32::from(u16::from_be_bytes([tcp[i], tcp[i + 1]]));
            }
            i += 2;
        }
        if i < tcp.len() {
            sum += u32::from(tcp[i]) << 8;
        }
        fold_checksum(sum)
    }

    fn build_ipv4_tcp_syn(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        tcp_flags: u8,
        options: &[u8],
        frag_field: u16,
        proto: u8,
    ) -> Vec<u8> {
        let padded_opts_len = (options.len() + 3) & !3;
        let tcp_hdr_len = 20 + padded_opts_len;
        let total_len = (20 + tcp_hdr_len) as u16;
        let mut pkt = vec![0u8; usize::from(total_len)];

        // IPv4 header
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[6..8].copy_from_slice(&frag_field.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());

        // TCP header
        let tcp = &mut pkt[20..];
        tcp[0..2].copy_from_slice(&54321u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
        tcp[13] = tcp_flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..20 + options.len()].copy_from_slice(options);

        let csum = compute_ipv4_tcp_checksum(src, dst, tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    fn build_ipv6_tcp_syn(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        tcp_flags: u8,
        options: &[u8],
        ext_headers: &[(u8, Vec<u8>)],
    ) -> Vec<u8> {
        let padded_opts_len = (options.len() + 3) & !3;
        let tcp_hdr_len = 20 + padded_opts_len;
        let ext_total_len: usize = ext_headers.iter().map(|(_, b)| b.len()).sum();
        let payload_len = (ext_total_len + tcp_hdr_len) as u16;

        let mut pkt = vec![0u8; 40 + usize::from(payload_len)];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
        pkt[6] = ext_headers
            .first()
            .map_or(IP_PROTO_TCP, |(nh, _)| *nh);
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());

        let mut off = 40;
        for (_, bytes) in ext_headers {
            pkt[off..off + bytes.len()].copy_from_slice(bytes);
            off += bytes.len();
        }

        let tcp = &mut pkt[off..];
        tcp[0..2].copy_from_slice(&51234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0xdead_beefu32.to_be_bytes());
        tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
        tcp[13] = tcp_flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..20 + options.len()].copy_from_slice(options);

        let csum = compute_ipv6_tcp_checksum(src, dst, tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    #[test]
    fn ipv4_syn_and_syn_ack_clamped_downward_with_exact_rfc1624_checksum() {
        let src = Ipv4Addr::new(10, 0, 5, 10);
        let dst = Ipv4Addr::new(10, 0, 4, 20);

        for flags in [TCP_FLAG_SYN, TCP_FLAG_SYN | 0x10] {
            // Even-aligned MSS option: [2, 4, hi, lo] at offset 20 (value at 22)
            let mut pkt = build_ipv4_tcp_syn(
                src,
                dst,
                flags,
                &[2, 4, 0x05, 0xb4], // MSS = 1460
                0x4000,              // DF
                IP_PROTO_TCP,
            );
            assert!(clamp_tcp_mss(&mut pkt, DEFAULT_SAFE_INNER_MTU));
            let clamped_mss = u16::from_be_bytes([pkt[42], pkt[43]]);
            assert_eq!(clamped_mss, DEFAULT_IPV4_MAX_MSS);
            let embedded = u16::from_be_bytes([pkt[36], pkt[37]]);
            let expected = compute_ipv4_tcp_checksum(src, dst, &pkt[20..]);
            assert_eq!(embedded, expected);

            // Second clamp must be a no-op (downward only).
            assert!(!clamp_tcp_mss(&mut pkt, DEFAULT_SAFE_INNER_MTU));
        }

        // Odd-aligned MSS option: preceded by NOP [1, 2, 4, hi, lo, 0] (value at offset 23)
        let mut odd_pkt = build_ipv4_tcp_syn(
            src,
            dst,
            TCP_FLAG_SYN,
            &[1, 2, 4, 0x05, 0xb4, 0, 0, 0],
            0,
            IP_PROTO_TCP,
        );
        assert!(clamp_ipv4_tcp_mss(&mut odd_pkt, 1240));
        assert_eq!(u16::from_be_bytes([odd_pkt[43], odd_pkt[44]]), 1240);
        let embedded = u16::from_be_bytes([odd_pkt[36], odd_pkt[37]]);
        let expected = compute_ipv4_tcp_checksum(src, dst, &odd_pkt[20..]);
        assert_eq!(embedded, expected, "odd-aligned MSS RFC 1624 checksum mismatch");

        // Smaller MSS must NOT be raised upward.
        let mut small_mss = build_ipv4_tcp_syn(
            src,
            dst,
            TCP_FLAG_SYN,
            &[2, 4, 0x04, 0xb0], // MSS = 1200 < 1240
            0,
            IP_PROTO_TCP,
        );
        let before = small_mss.clone();
        assert!(!clamp_ipv4_tcp_mss(&mut small_mss, 1240));
        assert_eq!(small_mss, before);

        // Non-SYN ACK packet must NOT be modified.
        let mut ack_only = build_ipv4_tcp_syn(
            src,
            dst,
            0x10, // ACK only
            &[2, 4, 0x05, 0xb4],
            0,
            IP_PROTO_TCP,
        );
        let before_ack = ack_only.clone();
        assert!(!clamp_ipv4_tcp_mss(&mut ack_only, 1240));
        assert_eq!(ack_only, before_ack);
    }

    #[test]
    fn ipv6_syn_and_syn_ack_clamped_with_extension_headers_and_exact_checksum() {
        let src: Ipv6Addr = "fd00:1::10".parse().unwrap();
        let dst: Ipv6Addr = "fd00:2::20".parse().unwrap();

        // Plain IPv6 SYN
        let mut pkt = build_ipv6_tcp_syn(
            src,
            dst,
            TCP_FLAG_SYN,
            &[2, 4, 0x05, 0xa0], // MSS = 1440
            &[],
        );
        assert!(clamp_tcp_mss(&mut pkt, DEFAULT_SAFE_INNER_MTU));
        assert_eq!(u16::from_be_bytes([pkt[62], pkt[63]]), DEFAULT_IPV6_MAX_MSS);
        assert_eq!(
            u16::from_be_bytes([pkt[56], pkt[57]]),
            compute_ipv6_tcp_checksum(src, dst, &pkt[40..])
        );

        // IPv6 SYN-ACK behind Hop-by-Hop extension header + odd-aligned MSS
        let hbh = vec![IP_PROTO_TCP, 0, 0, 0, 0, 0, 0, 0]; // 8 bytes, next = TCP
        let mut pkt_hbh = build_ipv6_tcp_syn(
            src,
            dst,
            TCP_FLAG_SYN | 0x10,
            &[1, 2, 4, 0x05, 0xa0, 0, 0, 0],
            &[(IPV6_EXT_HOP_BY_HOP, hbh)],
        );
        assert!(clamp_tcp_mss(&mut pkt_hbh, DEFAULT_SAFE_INNER_MTU));
        assert_eq!(u16::from_be_bytes([pkt_hbh[71], pkt_hbh[72]]), DEFAULT_IPV6_MAX_MSS);
        assert_eq!(
            u16::from_be_bytes([pkt_hbh[64], pkt_hbh[65]]),
            compute_ipv6_tcp_checksum(src, dst, &pkt_hbh[48..])
        );
    }

    #[test]
    fn skips_non_first_fragments_ipsec_ah_and_aborts_on_malformed_tcp_options() {
        let src = Ipv4Addr::new(10, 0, 5, 10);
        let dst = Ipv4Addr::new(10, 0, 4, 20);

        // 1. Non-first IPv4 fragment (frag_offset = 1) must be skipped.
        let mut non_first_v4 = build_ipv4_tcp_syn(
            src,
            dst,
            TCP_FLAG_SYN,
            &[2, 4, 0x05, 0xb4],
            1, // frag_offset = 1
            IP_PROTO_TCP,
        );
        let before = non_first_v4.clone();
        assert!(!clamp_ipv4_tcp_mss(&mut non_first_v4, 1240));
        assert_eq!(non_first_v4, before);

        // 2. IPv4 IPsec AH (proto == 51) must be skipped.
        let mut ah_v4 = build_ipv4_tcp_syn(
            src,
            dst,
            TCP_FLAG_SYN,
            &[2, 4, 0x05, 0xb4],
            0,
            IP_PROTO_AH,
        );
        let before = ah_v4.clone();
        assert!(!clamp_ipv4_tcp_mss(&mut ah_v4, 1240));
        assert_eq!(ah_v4, before);

        // 3. IPv6 IPsec AH (next_header == 51) must be skipped.
        let v6_src: Ipv6Addr = "fd00:1::10".parse().unwrap();
        let v6_dst: Ipv6Addr = "fd00:2::20".parse().unwrap();
        let ah_ext = vec![IP_PROTO_TCP, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut ah_v6 = build_ipv6_tcp_syn(
            v6_src,
            v6_dst,
            TCP_FLAG_SYN,
            &[2, 4, 0x05, 0xa0],
            &[(IP_PROTO_AH, ah_ext)],
        );
        let before = ah_v6.clone();
        assert!(!clamp_ipv6_tcp_mss(&mut ah_v6, 1220));
        assert_eq!(ah_v6, before);

        // 4. IPv6 non-first fragment (Fragment header 44 with offset != 0) must be skipped.
        let mut frag_ext = vec![IP_PROTO_TCP, 0, 0, 0, 0, 0, 0, 1];
        frag_ext[2..4].copy_from_slice(&(1u16 << 3).to_be_bytes());
        let mut frag_v6 = build_ipv6_tcp_syn(
            v6_src,
            v6_dst,
            TCP_FLAG_SYN,
            &[2, 4, 0x05, 0xa0],
            &[(IPV6_EXT_FRAGMENT, frag_ext)],
        );
        let before = frag_v6.clone();
        assert!(!clamp_ipv6_tcp_mss(&mut frag_v6, 1220));
        assert_eq!(frag_v6, before);

        // 5. Malformed TCP option with opt_len == 0 or opt_len == 1 must abort safely (no infinite loop!).
        for bad_len in [0u8, 1u8] {
            let mut malformed = build_ipv4_tcp_syn(
                src,
                dst,
                TCP_FLAG_SYN,
                &[4, bad_len, 2, 4, 0x05, 0xb4, 0, 0],
                0,
                IP_PROTO_TCP,
            );
            let before = malformed.clone();
            assert!(!clamp_ipv4_tcp_mss(&mut malformed, 1240));
            assert_eq!(malformed, before);
        }

        // 6. Malformed MSS option with wrong length (len != 4) must abort safely.
        let mut bad_mss_len = build_ipv4_tcp_syn(
            src,
            dst,
            TCP_FLAG_SYN,
            &[2, 3, 0x05, 0xb4],
            0,
            IP_PROTO_TCP,
        );
        let before = bad_mss_len.clone();
        assert!(!clamp_ipv4_tcp_mss(&mut bad_mss_len, 1240));
        assert_eq!(bad_mss_len, before);
    }
}
