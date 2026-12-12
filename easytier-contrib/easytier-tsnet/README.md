# `easytier-tsnet` — Optional Zero-Dual-TUN Tailscale Sidecar (Stage 2)

`easytier-tsnet` is a standalone, optional Go sidecar built on `tailscale.com/tsnet` (`v1.106.3`). It lives completely outside the Rust Cargo workspace so `easytier-core` stays 100% pure Rust with zero Go toolchain dependency.

## Architecture

```text
  EasyTier Core (Rust)                        easytier-tsnet (Go sidecar)
  easytier_core::gateway::fabric              fabricTun (wireguard-go tun.Device)
        |                                            |
        |<==== Unix Domain Socket (L3 IPC) =========>|
        |      v1 length-prefixed frames:            |
        |      - DataV4 (1) / DataV6 (2)             |---> tsnet.Server (Tailnet)
        |      - ControlPeerSync (3, JSON)           |       |
        |      - Heartbeat (4)                       |       v (DERP / Control)
        |                                            |   ALL_PROXY=socks5h://127.0.0.1:1080
        +<------ EasyTier local SOCKS5 -> [[zone_proxy]] ----+
```

## Wire Protocol (`easytier-fabric` v1)

Every frame sent over the Unix domain socket uses a 6-byte big-endian header:

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | 1 B | `version` | Protocol version (`1`) |
| `1` | 1 B | `kind` | `1` = `DataV4`, `2` = `DataV6`, `3` = `ControlPeerSync`, `4` = `Heartbeat` |
| `2` | 4 B | `payload_len` | Big-endian unsigned length (`<= 65535`) |
| `6` | `N` B | `payload` | Raw IPv4/IPv6 packet or UTF-8 JSON (`FabricPeerSyncPayload`) |

This wire format matches `easytier-core/src/gateway/fabric.rs` (`FabricCodec` / `FabricBridgeChannel`).

## Building & Running

```bash
cd easytier-contrib/easytier-tsnet
go mod tidy
go build -o easytier-tsnet .

# Run with DERP/Control routed through EasyTier's local SOCKS5 -> [[zone_proxy]]:
TS_AUTHKEY="tskey-auth-..." \
ALL_PROXY="socks5h://127.0.0.1:1080" \
./easytier-tsnet \
  -socket /run/easytier/fabric.sock \
  -hostname easytier-bridge \
  -state-dir /var/lib/easytier-tsnet
```
