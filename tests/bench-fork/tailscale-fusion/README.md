# Tailscale <-> EasyTier Multi-Network Fusion (Stage 1 Linux Subnet Router Kit)

This kit automates **Stage 1 true-L3, zero-NAT fusion** between an EasyTier mesh network (e.g. `10.126.126.0/24`) and a Tailscale Tailnet (`100.64.0.0/10`) on a single Linux bridge gateway node.

## Architecture

```text
  EasyTier Mesh (10.126.126.0/24)                  Tailscale Tailnet (100.64.0.0/10)
  [node-a.et.net]                                  [laptop.tailnet.ts.net]
        |                                                    |
        |  EasyTier encrypted mesh                           |  WireGuard / DERP
        v                                                    v
  +----------------------- Linux Bridge Gateway -----------------------+
  |  easytier-core (tun0)  <=== Pure L3 Forward ===>  tailscaled (tailscale0)
  |  --proxy-networks 100.64.0.0/10                   --snat-subnet-routes=false
  |  ET_MAGIC_DNS_IP=100.100.100.253                  --advertise-routes=10.126.126.0/24
  |  ET_MAGIC_DNS_FORWARDS=ts.net=100.100.100.100:53                   |
  |  --socks5-portal socks5://127.0.0.1:1080  <---- ALL_PROXY (optional DERP proxy)
  +--------------------------------------------------------------------+
        |
        |  fwmark 0x40000 -> ip rule prio 5200 -> table 520 (physical WAN)
        v
   Physical WAN (anti-loop underlay)
```

## Key Features

1. **Zero Double-NAT True L3**:
   - `tailscale set --snat-subnet-routes=false --advertise-routes=<ET_CIDR>` preserves original EasyTier source IPs across the Tailnet.
   - `easytier-core --proxy-networks 100.64.0.0/10` routes all Tailnet CGNAT traffic through the bridge without masquerading.
2. **MagicDNS Split-Horizon & Fake-IP Parameterization**:
   - EasyTier's default MagicDNS fake IP (`100.100.100.101`) sits inside Tailscale's `100.64.0.0/10` CGNAT range.
   - Set `ET_MAGIC_DNS_IP=100.100.100.253` (or a private IP such as `10.254.0.53`) to avoid any CGNAT collision.
   - Set `ET_MAGIC_DNS_FORWARDS="ts.net=100.100.100.100:53"` so EasyTier nodes resolve `*.ts.net` through Tailscale MagicDNS (`100.100.100.100:53`) with 2s timeout and loop protection, while continuing to resolve `*.et.net` natively.
3. **DERP & Control Plane via EasyTier SOCKS5 (`[[zone_proxy]]`)**:
   - Setting `ENABLE_DERP_SOCKS5=1` writes a `tailscaled.service` systemd drop-in with `ALL_PROXY=socks5h://127.0.0.1:1080` and `HTTPS_PROXY=socks5h://127.0.0.1:1080`, allowing `tailscaled` control/DERP connections to traverse EasyTier's local SOCKS5 portal and `[[zone_proxy]]` egress rules.
4. **Anti-Loop Isolation (`fwmark` + `ip rule`)**:
   - Marks EasyTier (`11010/udp`) and Tailscale (`41641/udp`) encrypted underlay packets with `0x40000` and pins them to routing table `520` (default physical WAN gateway) so encrypted tunnel traffic can never loop back into `tun0` or `tailscale0`.

## Quick Start

```bash
# Preview changes without modifying the host
./setup-tailscale-bridge.sh up --dry-run

# Apply bridge configuration
sudo ET_CIDR=10.126.126.0/24 \
     ET_MAGIC_DNS_IP=10.254.0.53 \
     ET_MAGIC_DNS_FORWARDS="ts.net=100.100.100.100:53" \
     ENABLE_DERP_SOCKS5=1 \
     ./setup-tailscale-bridge.sh up

# Inspect state
sudo ./setup-tailscale-bridge.sh status

# Clean teardown
sudo ./setup-tailscale-bridge.sh down
```

## Verification

```bash
# From an EasyTier node:
dig @10.254.0.53 laptop.tailnet.ts.net A
dig @10.254.0.53 node-a.et.net A
ping -c 3 100.64.x.y

# From a Tailscale node (after approving 10.126.126.0/24 in Tailscale Admin):
ping -c 3 10.126.126.2
```

For zero-dual-TUN Stage 2 integration (running Tailscale in userspace via `tsnet` bridged directly to EasyTier over a Unix domain socket), see [`easytier-contrib/easytier-tsnet/README.md`](../../../easytier-contrib/easytier-tsnet/README.md).
