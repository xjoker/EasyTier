use std::collections::BTreeMap;

use prost::{Message as _, length_delimiter_len};

use crate::{
    config::PeerId,
    packet::{CompressorAlgo, PacketType, TAIL_RESERVED_SIZE, ZCPacket, ZCPacketType},
    proto::{
        common::{CompressionAlgoPb, RpcCompressionInfo, RpcDescriptor, RpcPacket},
        rpc_types::error::Error,
    },
};

use super::RpcTransactId;

const RPC_PACKET_UDP_PAYLOAD_BUDGET: usize = 1300;

pub(crate) fn accepted_compression_algo() -> CompressionAlgoPb {
    if CompressorAlgo::ZstdDefault.is_available() {
        CompressionAlgoPb::Zstd
    } else {
        CompressionAlgoPb::None
    }
}

pub async fn compress_packet(
    accepted_compression_algo: CompressionAlgoPb,
    content: &[u8],
) -> Result<(Vec<u8>, CompressionAlgoPb), Error> {
    let algo = CompressorAlgo::try_from(accepted_compression_algo)
        .ok()
        .filter(|algo| algo.is_available())
        .unwrap_or(CompressorAlgo::None);
    let compressed = crate::packet::compressor::DefaultCompressor::new()
        .compress_raw(content, algo)
        .await
        .map_err(Error::from)?;
    if compressed.len() >= content.len() {
        Ok((content.to_vec(), CompressionAlgoPb::None))
    } else {
        Ok((
            compressed,
            CompressionAlgoPb::try_from(algo).expect("CompressorAlgo should map to protobuf"),
        ))
    }
}

pub async fn decompress_packet(
    compression_algo: CompressionAlgoPb,
    content: &[u8],
) -> Result<Vec<u8>, Error> {
    let algo = CompressorAlgo::try_from(compression_algo).map_err(anyhow::Error::from)?;
    crate::packet::compressor::DefaultCompressor::new()
        .decompress_raw(content, algo)
        .await
        .map_err(Error::from)
}

pub(crate) struct PacketMerger {
    first_piece: Option<RpcPacket>,
    total_pieces: u32,
    pieces: BTreeMap<u32, RpcPacket>,
    buffered_bytes: usize,
    last_updated: std::time::Instant,
}

impl Default for PacketMerger {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketMerger {
    pub fn new() -> Self {
        Self {
            first_piece: None,
            total_pieces: 0,
            pieces: BTreeMap::new(),
            buffered_bytes: 0,
            last_updated: std::time::Instant::now(),
        }
    }

    fn try_merge_pieces(&self) -> Option<RpcPacket> {
        if self.first_piece.is_none()
            || self.total_pieces == 0
            || self.pieces.len() != self.total_pieces as usize
        {
            return None;
        }

        let first = self.pieces.get(&0)?;
        let mut body = Vec::with_capacity(self.buffered_bytes);
        for p in self.pieces.values() {
            body.extend_from_slice(&p.body);
        }

        let mut tmpl_packet = first.clone();
        tmpl_packet.total_pieces = 1;
        tmpl_packet.piece_idx = 0;
        tmpl_packet.body = body;

        Some(tmpl_packet)
    }

    pub fn feed(&mut self, rpc_packet: RpcPacket) -> Result<Option<RpcPacket>, Error> {
        let total_pieces = rpc_packet.total_pieces;
        let piece_idx = rpc_packet.piece_idx;

        if total_pieces == 0 && piece_idx == 0 {
            return Ok(Some(rpc_packet));
        }

        if rpc_packet.piece_idx == 0 && rpc_packet.descriptor.is_none() {
            return Err(Error::MalformatRpcPacket(
                "descriptor is missing".to_owned(),
            ));
        }

        if total_pieces > 32 * 1024 || total_pieces == 0 {
            return Err(Error::MalformatRpcPacket(format!(
                "total_pieces is invalid: {}",
                total_pieces
            )));
        }

        if piece_idx >= total_pieces {
            return Err(Error::MalformatRpcPacket(
                "piece_idx >= total_pieces".to_owned(),
            ));
        }

        let is_new_tx = self.first_piece.is_none()
            || self.first_piece.as_ref().unwrap().transaction_id != rpc_packet.transaction_id
            || self.first_piece.as_ref().unwrap().from_peer != rpc_packet.from_peer;
        if is_new_tx {
            self.first_piece = Some(rpc_packet.clone());
            self.total_pieces = total_pieces;
            self.pieces.clear();
            self.buffered_bytes = 0;
            tracing::trace!(?rpc_packet, "got first piece");
        } else if self.total_pieces != total_pieces {
            return Err(Error::MalformatRpcPacket(format!(
                "inconsistent total_pieces: expected {}, got {}",
                self.total_pieces, total_pieces
            )));
        }

        let new_len = rpc_packet.body.len();
        if let Some(prev) = self.pieces.insert(piece_idx, rpc_packet) {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(prev.body.len());
        }
        self.buffered_bytes = self.buffered_bytes.saturating_add(new_len);

        self.last_updated = std::time::Instant::now();

        Ok(self.try_merge_pieces())
    }

    pub(crate) fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    pub(crate) fn last_updated(&self) -> std::time::Instant {
        self.last_updated
    }
}

pub struct BuildRpcPacketArgs<'a> {
    pub from_peer: PeerId,
    pub to_peer: PeerId,
    pub rpc_desc: RpcDescriptor,
    pub transaction_id: RpcTransactId,
    pub is_req: bool,
    pub content: &'a [u8],
    pub trace_id: i32,
    pub compression_info: RpcCompressionInfo,
}

fn udp_rpc_tunnel_overhead() -> usize {
    ZCPacketType::UDP.get_packet_offsets().payload_offset + TAIL_RESERVED_SIZE
}

fn max_rpc_packet_encoded_len_for_udp() -> usize {
    RPC_PACKET_UDP_PAYLOAD_BUDGET.saturating_sub(udp_rpc_tunnel_overhead())
}

fn build_rpc_piece(
    args: &BuildRpcPacketArgs<'_>,
    total_pieces: u32,
    piece_idx: u32,
    body: &[u8],
) -> RpcPacket {
    RpcPacket {
        from_peer: args.from_peer,
        to_peer: args.to_peer,
        descriptor: if piece_idx == 0
            || args.compression_info.algo == CompressionAlgoPb::None as i32
        {
            Some(args.rpc_desc.clone())
        } else {
            None
        },
        is_request: args.is_req,
        total_pieces,
        piece_idx,
        transaction_id: args.transaction_id,
        body: body.to_vec(),
        trace_id: args.trace_id,
        compression_info: if piece_idx == 0 {
            Some(args.compression_info)
        } else {
            None
        },
    }
}

fn pick_piece_len_for_budget(
    base_encoded_len_without_body: usize,
    remaining: usize,
    max_encoded_len: usize,
) -> usize {
    if remaining == 0 {
        return 0;
    }

    if base_encoded_len_without_body + 3 > max_encoded_len {
        tracing::warn!(
            base_encoded_len_without_body,
            max_encoded_len,
            "rpc metadata exceeds udp payload budget; falling back to a minimal piece"
        );
        return 1;
    }

    let budget = max_encoded_len - base_encoded_len_without_body;
    let reserved_for_body_header = 1 + length_delimiter_len(budget);
    remaining
        .min(budget.saturating_sub(reserved_for_body_header))
        .max(1)
}

fn split_rpc_content_for_udp_budget(args: &BuildRpcPacketArgs<'_>) -> Vec<(usize, usize)> {
    if args.content.is_empty() {
        return vec![(0, 0)];
    }

    let max_encoded_len = max_rpc_packet_encoded_len_for_udp().max(1);
    let first_piece_base_len = build_rpc_piece(args, u32::MAX, 0, &[]).encoded_len();
    let other_piece_base_len = build_rpc_piece(args, u32::MAX, u32::MAX, &[]).encoded_len();

    let mut pieces = Vec::new();
    let mut offset = 0usize;
    while offset < args.content.len() {
        let base_len = if pieces.is_empty() {
            first_piece_base_len
        } else {
            other_piece_base_len
        };
        let piece_len =
            pick_piece_len_for_budget(base_len, args.content.len() - offset, max_encoded_len);
        pieces.push((offset, piece_len));
        offset += piece_len;
    }

    pieces
}

pub fn build_rpc_packet(args: BuildRpcPacketArgs<'_>) -> Vec<ZCPacket> {
    let mut ret = Vec::new();
    let pieces = split_rpc_content_for_udp_budget(&args);
    let total_pieces = pieces.len() as u32;
    for (piece_idx, (offset, len)) in pieces.into_iter().enumerate() {
        let cur_packet = build_rpc_piece(
            &args,
            total_pieces,
            piece_idx as u32,
            &args.content[offset..offset + len],
        );

        let packet_type = if args.is_req {
            PacketType::RpcReq
        } else {
            PacketType::RpcResp
        };

        let mut buf = Vec::new();
        cur_packet.encode(&mut buf).unwrap();
        let mut zc_packet = ZCPacket::new_with_payload(&buf);
        zc_packet.fill_peer_manager_hdr(args.from_peer, args.to_peer, packet_type as u8);
        ret.push(zc_packet);
    }

    ret
}

#[cfg(test)]
mod tests {
    use crate::proto::common::CompressionAlgoPb;

    use super::accepted_compression_algo;
    #[cfg(not(feature = "zstd"))]
    use super::compress_packet;

    #[test]
    fn accepted_compression_matches_build_capabilities() {
        #[cfg(feature = "zstd")]
        assert_eq!(accepted_compression_algo(), CompressionAlgoPb::Zstd);

        #[cfg(not(feature = "zstd"))]
        assert_eq!(accepted_compression_algo(), CompressionAlgoPb::None);
    }

    #[cfg(not(feature = "zstd"))]
    #[tokio::test]
    async fn compression_negotiation_falls_back_when_zstd_is_unavailable() {
        assert_eq!(accepted_compression_algo(), CompressionAlgoPb::None);

        let (content, algorithm) = compress_packet(CompressionAlgoPb::Zstd, b"rpc body")
            .await
            .unwrap();

        assert_eq!(content, b"rpc body");
        assert_eq!(algorithm, CompressionAlgoPb::None);
    }

    #[test]
    fn packet_merger_stores_pieces_sparsely_and_merges_out_of_order() {
        use super::PacketMerger;
        use crate::proto::common::{RpcDescriptor, RpcPacket};

        let mut merger = PacketMerger::new();
        // Single fragment advertising 32768 total pieces must only store 1 entry sparsely.
        let p = RpcPacket {
            from_peer: 1,
            to_peer: 2,
            descriptor: None,
            is_request: true,
            total_pieces: 32 * 1024,
            piece_idx: 32 * 1024 - 1,
            transaction_id: 99,
            body: b"tail".to_vec(),
            trace_id: 0,
            compression_info: None,
        };
        assert!(merger.feed(p).unwrap().is_none());
        assert_eq!(merger.pieces.len(), 1);
        assert_eq!(merger.buffered_bytes(), 4);

        // Out-of-order 2-piece reassembly succeeds and resets on new tx.
        let mut merger2 = PacketMerger::new();
        let piece1 = RpcPacket {
            from_peer: 1,
            to_peer: 2,
            descriptor: None,
            is_request: true,
            total_pieces: 2,
            piece_idx: 1,
            transaction_id: 100,
            body: b"world".to_vec(),
            trace_id: 0,
            compression_info: None,
        };
        let piece0 = RpcPacket {
            from_peer: 1,
            to_peer: 2,
            descriptor: Some(RpcDescriptor::default()),
            is_request: true,
            total_pieces: 2,
            piece_idx: 0,
            transaction_id: 100,
            body: b"hello ".to_vec(),
            trace_id: 0,
            compression_info: None,
        };
        assert!(merger2.feed(piece1).unwrap().is_none());
        let merged = merger2.feed(piece0).unwrap().expect("merged packet");
        assert_eq!(merged.body, b"hello world");
        assert_eq!(merged.total_pieces, 1);
        assert_eq!(merged.piece_idx, 0);
    }
}
