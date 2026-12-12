# EasyTier Fork Benchmark & Upstream-Sync Suite (`tests/bench-fork/`)

Permanent, zero-upstream-conflict benchmark harness and upstream-sync invariant checker for the EasyTier PQC + Proxy Gateway fork.

## Contents

- `Dockerfile`: Lightweight `ubuntu:24.04` image (`easytier-e2e:local`) with `iproute2`, `iputils-ping`, `curl`, `python3`, `python3-cryptography`, `netcat-openbsd`, `iperf3`, `iptables`, `procps`, `ca-certificates`.
- `check-upstream-sync.sh`: Audits `main..HEAD` (or `<base>..HEAD`) for fork-only vs modified upstream files, total upstream line delta, and mechanically enforces:
  1. All added Proto3 field numbers in `easytier-proto/proto/` are `>= 100`.
  2. All added `PacketType` enum variants in `easytier-core/src/packet/mod.rs` are `< 64`.
  3. `ml-kem` in `easytier-core/Cargo.toml` has `default-features = false` (no `getrandom 0.4`).
- `run-bench.sh` / `bench.py`: Multi-container Docker benchmark harness comparing `upstream` vs `fork` (plus `raw` wire ceiling) in alternating `A/B/A/B` order with `--cap-add=NET_ADMIN`, `--device=/dev/net/tun`, `--cpus=2` pinned per container, and automatic cleanup traps.
- `proxy_server.py`: Standalone VLESS v0 & Shadowsocks-2022 (`2022-blake3-aes-256-gcm`) TCP proxy server used inside containers for Track B4.
- `.gitignore`: Ignores `bin/`, `results/`, and Python bytecode caches.

## Upstream-Sync Audit

```bash
./tests/bench-fork/check-upstream-sync.sh
# Or against a custom base ref:
./tests/bench-fork/check-upstream-sync.sh origin/main
```

## Running Benchmarks

```bash
# Full suite (5 alternating A/B runs per track)
./tests/bench-fork/run-bench.sh

# Fast hillclimb iteration (3 runs, 5s iperf3) on selected tracks
./tests/bench-fork/run-bench.sh --quick --tracks B1,B2

# Include B7 soak track
./tests/bench-fork/run-bench.sh --tracks B1,B2 --soak --soak-duration 300

# Compare against a previous baseline JSON (prints green/red delta scoreboard)
./tests/bench-fork/run-bench.sh --quick --tracks B1,B2 \
  --compare tests/bench-fork/results/bench-20260101T000000Z.json

# Supply pre-built binaries explicitly
./tests/bench-fork/run-bench.sh \
  --fork-bin tests/bench-fork/bin/fork \
  --upstream-bin tests/bench-fork/bin/upstream
```

If `tests/bench-fork/bin/{fork,upstream}/{easytier-core,easytier-cli}` are missing, `bench.py` auto-builds both with identical flags via:

```bash
cargo +1.95.0 zigbuild --release --target aarch64-unknown-linux-gnu.2.31 \
  --bin easytier-core --bin easytier-cli
```

## Benchmark Tracks

| Track | Scope |
|---|---|
| **B1** | Peak throughput: `B1a` direct P2P (1 & 8 streams + raw ceiling), `B1b` IX `no_tun=true` zero-copy transit (1 & 8 streams), `B1c` exit/subnet proxy (`smoltcp` vs `proxy_forward_by_system=true` @ 100ms RTT). |
| **B2** | High-BDP weak net & bufferbloat: `B2a` 100ms RTT + 0%/1%/2% loss, `B2b` 180ms RTT + `loss 2% 25%` burst, `B2c` 8-stream saturated bulk + concurrent 20Hz ping (`p50/p95/p99`). |
| **B3** | Hidden UDP QoS / CAR policer: `B3a` 15ms + `tbf rate 5mbit burst 16kb limit 16kb` vs 30ms clean BGP relay + 30s idle flap check, `B3b` 15ms/5% loss/5mbit UDP vs 30ms relay. |
| **B4** | Standalone SS-2022 & VLESS proxies: `B4a` single proxy (100ms RTT, forward CN->OS & reverse OS->CN), `B4b` 3x 50mbit proxies with 25ms/50ms RTT skew (`replay_rejected` check), `B4c` SYN-blackhole failover time. |
| **B5** | Multi-IX, Multi-Exit & NodeZone: `B5a` dual-IX (`ix-hk`/`ix-jp`) failover time, `B5b` multi-exit with real external target container, `B5c` `NodeZone` `fail_closed=true` zero direct-packet leak. |
| **B6** | PQC handshake & handoff: `B6a` cold handshake latency (TCP & UDP MTU 1280, median of 10), `B6b` active-flow relay -> direct handoff zero-disconnect check. |
| **B7** | Soak (`--soak`): sustained multi-stream transfer + RSS delta check. |

Every measurement records `median`, `min`, `max`, `runs`, `retransmits`, `error_count`, `easytier_cpu_pct`, and `tunnel_tx_rx_verified` (via `easytier-cli peer` byte delta), written to JSON and Markdown under `tests/bench-fork/results/`.
