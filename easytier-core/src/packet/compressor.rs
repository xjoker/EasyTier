use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hash},
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
};

use zerocopy::{AsBytes as _, FromBytes as _};

use super::{COMPRESSOR_TAIL_SIZE, CompressorAlgo, CompressorTail, ZCPacket, flow};

mod lzo;
mod zstd;

type Error = anyhow::Error;

/// Number of slots in the lock-free adaptive compression table (`256 * 4 B = 1 KiB`).
const ADAPTIVE_TABLE_SIZE: usize = 256;
const ADAPTIVE_TABLE_MASK: usize = ADAPTIVE_TABLE_SIZE - 1;

/// Payloads shorter than this threshold are skipped without probing or mutating flow state.
pub(crate) const MIN_COMPRESS_PAYLOAD_LEN: usize = 96;

/// Compression is only applied if it saves at least this many net bytes (after `CompressorTail`).
pub(crate) const MIN_NET_SAVINGS_BYTES: usize = 16;

/// Consecutive incompressible packets on a flow slot before entering skip mode.
const INCOMPRESSIBLE_STREAK_THRESHOLD: u32 = 3;

/// Number of packets skipped per flow slot before reprobing compressibility.
const SKIP_WINDOW_PACKETS: u32 = 16;

/// High bit set indicates skip mode; lower 31 bits hold `skip_remaining` (`1..=16`).
/// High bit clear indicates probe mode; lower 31 bits hold `consecutive_misses` (`0..=2`).
const SKIP_MODE_BIT: u32 = 1 << 31;

/// Lock-free 256-slot (`1 KiB`, `mipsel`-safe `AtomicU32`) adaptive compression skip table.
struct AdaptiveSkipTable {
    slots: [AtomicU32; ADAPTIVE_TABLE_SIZE],
    hasher: RandomState,
}

impl AdaptiveSkipTable {
    fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicU32::new(0)),
            hasher: RandomState::new(),
        }
    }

    fn slot_for_packet(&self, zc_packet: &ZCPacket) -> usize {
        if let Some(flow_key) = zc_packet
            .flow_key
            .or_else(|| flow::parse_flow_key(zc_packet))
        {
            return (self.hash_value(&flow_key) as usize) & ADAPTIVE_TABLE_MASK;
        }
        let pm = zc_packet.peer_manager_header();
        let fallback_key = pm.map_or((0u32, 0u32, 0u8), |hdr| {
            (hdr.from_peer_id.get(), hdr.to_peer_id.get(), hdr.packet_type)
        });
        (self.hash_value(&fallback_key) as usize) & ADAPTIVE_TABLE_MASK
    }

    fn hash_value<T: Hash>(&self, val: &T) -> u64 {
        self.hasher.hash_one(val)
    }

    /// Returns `true` if compression should be skipped for this packet on `slot`.
    fn should_skip(&self, slot: usize) -> bool {
        let cell = &self.slots[slot & ADAPTIVE_TABLE_MASK];
        let mut cur = cell.load(Ordering::Relaxed);
        loop {
            if (cur & SKIP_MODE_BIT) == 0 {
                return false;
            }
            let remaining = cur & !SKIP_MODE_BIT;
            let next = if remaining > 1 {
                SKIP_MODE_BIT | (remaining - 1)
            } else {
                // Finished skipping 16 packets; next packet on this slot will reprobe.
                // Start reprobe at (threshold - 1) so a still-incompressible flow
                // immediately re-enters skip mode, while a compressible packet resets to 0.
                INCOMPRESSIBLE_STREAK_THRESHOLD - 1
            };
            match cell.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }

    fn record_compressible(&self, slot: usize) {
        self.slots[slot & ADAPTIVE_TABLE_MASK].store(0, Ordering::Relaxed);
    }

    fn record_incompressible(&self, slot: usize) {
        let cell = &self.slots[slot & ADAPTIVE_TABLE_MASK];
        let mut cur = cell.load(Ordering::Relaxed);
        loop {
            if (cur & SKIP_MODE_BIT) != 0 {
                return;
            }
            let streak = cur.saturating_add(1);
            let next = if streak >= INCOMPRESSIBLE_STREAK_THRESHOLD {
                SKIP_MODE_BIT | SKIP_WINDOW_PACKETS
            } else {
                streak
            };
            match cell.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return,
                Err(observed) => cur = observed,
            }
        }
    }
}

fn global_adaptive_table() -> &'static AdaptiveSkipTable {
    static TABLE: OnceLock<AdaptiveSkipTable> = OnceLock::new();
    TABLE.get_or_init(AdaptiveSkipTable::new)
}

#[async_trait::async_trait]
pub trait Compressor {
    async fn compress(
        &self,
        packet: &mut ZCPacket,
        compress_algo: CompressorAlgo,
    ) -> Result<(), Error>;
    async fn decompress(&self, packet: &mut ZCPacket) -> Result<(), Error>;
}

pub struct DefaultCompressor {}

impl Default for DefaultCompressor {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultCompressor {
    pub fn new() -> Self {
        DefaultCompressor {}
    }

    pub async fn compress_raw(
        &self,
        data: &[u8],
        compress_algo: CompressorAlgo,
    ) -> Result<Vec<u8>, Error> {
        match compress_algo {
            CompressorAlgo::ZstdDefault => zstd::compress(data, compress_algo),
            CompressorAlgo::Lzo => lzo::compress(data, compress_algo),
            CompressorAlgo::None => Ok(data.to_vec()),
        }
    }

    pub async fn decompress_raw(
        &self,
        data: &[u8],
        compress_algo: CompressorAlgo,
    ) -> Result<Vec<u8>, Error> {
        match compress_algo {
            CompressorAlgo::ZstdDefault => zstd::decompress(data, compress_algo),
            CompressorAlgo::Lzo => lzo::decompress(data, compress_algo),
            CompressorAlgo::None => Ok(data.to_vec()),
        }
    }
}

#[async_trait::async_trait]
impl Compressor for DefaultCompressor {
    async fn compress(
        &self,
        zc_packet: &mut ZCPacket,
        compress_algo: CompressorAlgo,
    ) -> Result<(), Error> {
        // Short-circuit CompressorAlgo::None first before touching headers or flow table.
        if matches!(compress_algo, CompressorAlgo::None) {
            return Ok(());
        }

        let pm_header = zc_packet.peer_manager_header().unwrap();
        if pm_header.is_compressed() {
            return Ok(());
        }

        let orig_len = pm_header.len.get() as usize;
        if zc_packet.payload().len() < MIN_COMPRESS_PAYLOAD_LEN || orig_len < MIN_COMPRESS_PAYLOAD_LEN
        {
            return Ok(());
        }

        let table = global_adaptive_table();
        let slot = table.slot_for_packet(zc_packet);
        if table.should_skip(slot) {
            return Ok(());
        }

        let tail = CompressorTail::new(compress_algo);
        let buf = self
            .compress_raw(zc_packet.payload(), compress_algo)
            .await?;

        let compressed_wire_len = buf.len() + COMPRESSOR_TAIL_SIZE;
        if orig_len.saturating_sub(compressed_wire_len) < MIN_NET_SAVINGS_BYTES {
            // Saved fewer than 16 B net: keep uncompressed and record incompressible attempt.
            table.record_incompressible(slot);
            return Ok(());
        }

        table.record_compressible(slot);

        zc_packet
            .mut_peer_manager_header()
            .unwrap()
            .set_compressed(true);

        let payload_offset = zc_packet.payload_offset();
        zc_packet.mut_inner().truncate(payload_offset);
        zc_packet.mut_inner().extend_from_slice(&buf);
        zc_packet.mut_inner().extend_from_slice(tail.as_bytes());

        Ok(())
    }

    async fn decompress(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        let pm_header = zc_packet.peer_manager_header().unwrap();
        if !pm_header.is_compressed() {
            return Ok(());
        }

        let payload_len = zc_packet.payload().len();
        if payload_len < COMPRESSOR_TAIL_SIZE {
            return Err(anyhow::anyhow!("Packet too short: {}", payload_len));
        }

        let text_len = payload_len - COMPRESSOR_TAIL_SIZE;

        let tail = CompressorTail::ref_from_suffix(zc_packet.payload())
            .unwrap()
            .clone();

        let algo = tail
            .get_algo()
            .ok_or(anyhow::anyhow!("Unknown algo: {:?}", tail))?;

        let buf = self
            .decompress_raw(&zc_packet.payload()[..text_len], algo)
            .await?;

        if buf.len() != pm_header.len.get() as usize {
            anyhow::bail!(
                "Decompressed length mismatch: decompressed len {} != pm header len {}",
                buf.len(),
                pm_header.len.get()
            );
        }

        zc_packet
            .mut_peer_manager_header()
            .unwrap()
            .set_compressed(false);

        let payload_offset = zc_packet.payload_offset();
        zc_packet.mut_inner().truncate(payload_offset);
        zc_packet.mut_inner().extend_from_slice(&buf);

        Ok(())
    }
}

pub(super) fn zstd_available() -> bool {
    zstd::AVAILABLE
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[cfg(any(feature = "zstd", feature = "lzo"))]
    async fn test_compress_algo(compress_algo: CompressorAlgo) {
        let text = vec![b'a'; 4096];
        let mut packet = ZCPacket::new_with_payload(&text);
        packet.fill_peer_manager_hdr(0, 0, 0);

        let compressor = DefaultCompressor {};

        println!(
            "Uncompressed packet: {:?}, len: {}",
            packet,
            packet.payload_len()
        );

        compressor
            .compress(&mut packet, compress_algo)
            .await
            .unwrap();
        println!(
            "Compressed packet: {:?}, len: {}",
            packet,
            packet.payload_len()
        );
        assert!(packet.peer_manager_header().unwrap().is_compressed());

        compressor.decompress(&mut packet).await.unwrap();
        assert_eq!(packet.payload(), text);
        assert!(!packet.peer_manager_header().unwrap().is_compressed());
    }

    #[cfg(any(feature = "zstd", feature = "lzo"))]
    async fn test_short_text_compress_algo(compress_algo: CompressorAlgo) {
        let text = b"1234";
        let mut packet = ZCPacket::new_with_payload(text);
        packet.fill_peer_manager_hdr(0, 0, 0);

        let compressor = DefaultCompressor {};

        // short text can't be compressed
        compressor
            .compress(&mut packet, compress_algo)
            .await
            .unwrap();
        assert!(!packet.peer_manager_header().unwrap().is_compressed());

        compressor.decompress(&mut packet).await.unwrap();
        assert_eq!(packet.payload(), text);
        assert!(!packet.peer_manager_header().unwrap().is_compressed());
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn test_zstd_compress() {
        test_compress_algo(CompressorAlgo::ZstdDefault).await;
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn test_zstd_short_text_compress() {
        test_short_text_compress_algo(CompressorAlgo::ZstdDefault).await;
    }

    #[cfg(feature = "lzo")]
    #[tokio::test]
    async fn test_lzo_compress() {
        test_compress_algo(CompressorAlgo::Lzo).await;
    }

    #[cfg(feature = "lzo")]
    #[tokio::test]
    async fn test_lzo_short_text_compress() {
        test_short_text_compress_algo(CompressorAlgo::Lzo).await;
    }

    #[cfg(not(feature = "zstd"))]
    #[tokio::test]
    async fn unavailable_zstd_returns_an_explicit_error() {
        let error = DefaultCompressor::new()
            .compress_raw(b"payload", CompressorAlgo::ZstdDefault)
            .await
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            "compression algorithm is unavailable in this build: ZstdDefault"
        );
    }

    #[cfg(not(feature = "lzo"))]
    #[tokio::test]
    async fn unavailable_lzo_returns_an_explicit_error() {
        let compressor = DefaultCompressor::new();
        for result in [
            compressor
                .compress_raw(b"payload", CompressorAlgo::Lzo)
                .await,
            compressor
                .decompress_raw(b"payload", CompressorAlgo::Lzo)
                .await,
        ] {
            assert_eq!(
                result.unwrap_err().to_string(),
                "compression algorithm is unavailable in this build: Lzo"
            );
        }
    }

    #[cfg(feature = "lzo")]
    #[tokio::test]
    async fn test_lzo_decompress_output_limit() {
        let compressor = DefaultCompressor::new();
        for size in [64 * 1024, 64 * 1024 + 1] {
            let text = vec![b'a'; size];
            let compressed = compressor
                .compress_raw(&text, CompressorAlgo::Lzo)
                .await
                .unwrap();
            assert!(compressed.len() * 32 < 64 * 1024);

            let result = compressor
                .decompress_raw(&compressed, CompressorAlgo::Lzo)
                .await;
            if size == 64 * 1024 {
                assert_eq!(result.unwrap(), text);
            } else {
                assert!(matches!(
                    result.unwrap_err().downcast_ref::<lzokay_native::Error>(),
                    Some(lzokay_native::Error::OutputOverrun)
                ));
            }
        }
    }

    #[test]
    fn adaptive_skip_table_size_and_state_machine() {
        assert_eq!(
            std::mem::size_of::<[AtomicU32; ADAPTIVE_TABLE_SIZE]>(),
            1024
        );
        let table = AdaptiveSkipTable::new();
        let slot = 42;

        // First 3 incompressible packets are probed, not skipped.
        for _ in 0..3 {
            assert!(!table.should_skip(slot));
            table.record_incompressible(slot);
        }

        // Next 16 packets are skipped.
        for i in 0..16 {
            assert!(
                table.should_skip(slot),
                "packet {} in skip window should be skipped",
                i + 1
            );
        }

        // 17th packet reprobes!
        assert!(!table.should_skip(slot), "should reprobe after 16 skipped packets");

        // If reprobe is still incompressible, immediately re-enters 16-packet skip window.
        table.record_incompressible(slot);
        for _ in 0..16 {
            assert!(table.should_skip(slot));
        }

        // Next reprobe succeeds (compressible) -> resets streak to 0.
        assert!(!table.should_skip(slot));
        table.record_compressible(slot);
        assert!(!table.should_skip(slot));
        table.record_incompressible(slot);
        assert!(!table.should_skip(slot));
    }

    #[cfg(any(feature = "zstd", feature = "lzo"))]
    fn high_entropy_payload(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            // xorshift64* PRNG produces incompressible TLS-like ciphertext bytes.
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let v = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
            out.push((v >> 56) as u8);
        }
        out
    }

    #[cfg(any(feature = "zstd", feature = "lzo"))]
    #[tokio::test]
    async fn adaptive_compression_skips_high_entropy_tls_flow_then_reprobes() {
        let algo = if cfg!(feature = "zstd") {
            CompressorAlgo::ZstdDefault
        } else {
            CompressorAlgo::Lzo
        };
        let compressor = DefaultCompressor::new();
        let flow = flow::FlowKey {
            src: "10.99.1.10:54321".parse().unwrap(),
            dst: "10.99.2.20:443".parse().unwrap(),
            protocol: 6,
        };
        let make_pkt = |data: &[u8]| {
            let mut pkt = ZCPacket::new_with_payload(data);
            pkt.fill_peer_manager_hdr(9001, 9002, 1);
            pkt.flow_key = Some(flow);
            pkt
        };

        // Reset slot for this flow to guarantee deterministic starting state.
        let probe_pkt = make_pkt(&vec![b'x'; 256]);
        let slot = global_adaptive_table().slot_for_packet(&probe_pkt);
        global_adaptive_table().record_compressible(slot);

        // 3 consecutive high-entropy TLS payloads fail to save >= 16 B -> enter skip mode.
        for i in 0..3u64 {
            let mut pkt = make_pkt(&high_entropy_payload(1024, i + 1));
            compressor.compress(&mut pkt, algo).await.unwrap();
            assert!(!pkt.peer_manager_header().unwrap().is_compressed());
        }

        // Next 16 packets on the same flow are skipped WITHOUT running compressor,
        // even if the payload is highly compressible text!
        let compressible = vec![b'A'; 1024];
        for i in 0..16 {
            let mut pkt = make_pkt(&compressible);
            compressor.compress(&mut pkt, algo).await.unwrap();
            assert!(
                !pkt.peer_manager_header().unwrap().is_compressed(),
                "packet {} in 16-packet skip window must be skipped",
                i + 1
            );
        }

        // 17th packet reprobes and compresses the compressible text!
        let mut reprobe = make_pkt(&compressible);
        compressor.compress(&mut reprobe, algo).await.unwrap();
        assert!(
            reprobe.peer_manager_header().unwrap().is_compressed(),
            "flow should reprobe and compress after 16 skipped packets"
        );
        compressor.decompress(&mut reprobe).await.unwrap();
        assert_eq!(reprobe.payload(), compressible.as_slice());

        // Subsequent compressible packet continues compressing normally.
        let mut next_text = make_pkt(&compressible);
        compressor.compress(&mut next_text, algo).await.unwrap();
        assert!(next_text.peer_manager_header().unwrap().is_compressed());
    }

    #[cfg(any(feature = "zstd", feature = "lzo"))]
    #[tokio::test]
    async fn compressor_skips_none_algo_and_payloads_under_96_bytes() {
        let algo = if cfg!(feature = "zstd") {
            CompressorAlgo::ZstdDefault
        } else {
            CompressorAlgo::Lzo
        };
        let compressor = DefaultCompressor::new();

        // CompressorAlgo::None short-circuits even for highly compressible payloads.
        let big_text = vec![b'z'; 1024];
        let mut none_pkt = ZCPacket::new_with_payload(&big_text);
        none_pkt.fill_peer_manager_hdr(7001, 7002, 1);
        compressor
            .compress(&mut none_pkt, CompressorAlgo::None)
            .await
            .unwrap();
        assert!(!none_pkt.peer_manager_header().unwrap().is_compressed());
        assert_eq!(none_pkt.payload(), big_text.as_slice());

        // Payloads < 96 bytes are skipped even if highly repetitive.
        let short_text = vec![b'z'; MIN_COMPRESS_PAYLOAD_LEN - 1];
        let mut short_pkt = ZCPacket::new_with_payload(&short_text);
        short_pkt.fill_peer_manager_hdr(7003, 7004, 1);
        compressor.compress(&mut short_pkt, algo).await.unwrap();
        assert!(!short_pkt.peer_manager_header().unwrap().is_compressed());
        assert_eq!(short_pkt.payload(), short_text.as_slice());
    }
}
