#!/usr/bin/env python3
"""EasyTier Fork Permanent Multi-Container Benchmark Harness.

Compares `upstream` vs `fork` (plus `raw` wire ceiling) in alternating A/B/A/B
order across isolated Docker containers with `--cap-add=NET_ADMIN`,
`--device=/dev/net/tun`, and `--cpus=2` pinned per container.

Tracks:
  B1  Peak Throughput (B1a P2P 1/8 streams, B1b IX no_tun=true, B1c exit smoltcp vs system)
  B2  High-BDP Weak Net & Bufferbloat (B2a 100ms 0/1/2% loss, B2b 180ms burst, B2c loaded RTT)
  B3  Hidden UDP QoS / CAR Policer (B3a 5mbit CAR vs 30ms BGP relay + 30s idle flap, B3b 5% loss)
  B4  SS-2022 & VLESS Proxies + Multi-Proxy + Reverse Tunnel (B4a, B4b, B4c)
  B5  Multi-IX, Multi-Exit & NodeZone (B5a dual-IX failover, B5b multi-exit ext-target, B5c fail_closed)
  B6  PQC Handshake & Handoff (B6a cold TCP & UDP MTU 1280 median of 10, B6b relay->direct handoff)
  B7  Soak (--soak)
  B8  Real OSPF multi-hop via ix-* relays, NodeZone gating, failover, ET_REQUIRE_PQC (fork-only, asserts)
"""

from __future__ import annotations

import argparse
import atexit
import base64
import datetime as dt
import json
import math
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
DEFAULT_FORK_BIN = SCRIPT_DIR / "bin" / "fork"
DEFAULT_UPSTREAM_BIN = SCRIPT_DIR / "bin" / "upstream"
DEFAULT_RESULTS_DIR = SCRIPT_DIR / "results"
DEFAULT_TARGET = "aarch64-unknown-linux-gnu.2.31"
DEFAULT_IMAGE = "easytier-e2e:local"

ALL_TRACKS = ["B1", "B2", "B3", "B4", "B5", "B6", "B8"]

# ANSI colors for terminal delta scoreboard
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
BOLD = "\033[1m"
RESET = "\033[0m"


# ---------------------------------------------------------------------------
# Subprocess & Build Helpers
# ---------------------------------------------------------------------------

def run_cmd(
    cmd: Sequence[str],
    *,
    check: bool = True,
    capture: bool = True,
    timeout: Optional[int] = None,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        check=check,
        text=True,
        capture_output=capture,
        timeout=timeout,
        cwd=str(cwd) if cwd else None,
        env=env,
    )


def git_rev_short(ref: str = "HEAD") -> str:
    try:
        return run_cmd(["git", "rev-parse", "--short", ref], cwd=REPO_ROOT).stdout.strip()
    except Exception:
        return ref


def ensure_binaries(
    bin_dir: Path,
    *,
    label: str,
    target: str,
    source_dir: Optional[Path] = None,
    git_ref: Optional[str] = None,
) -> Path:
    """Ensure `easytier-core` and `easytier-cli` exist in `bin_dir`.

    If missing, builds both binaries with identical flags:
      `cargo +1.95.0 zigbuild --release --target <target> --bin easytier-core --bin easytier-cli`
    """
    core_bin = bin_dir / "easytier-core"
    cli_bin = bin_dir / "easytier-cli"
    if core_bin.is_file() and cli_bin.is_file():
        return bin_dir

    bin_dir.mkdir(parents=True, exist_ok=True)
    tmp_worktree: Optional[Path] = None
    build_dir = source_dir or REPO_ROOT

    try:
        if git_ref is not None:
            tmp_worktree = Path(tempfile.mkdtemp(prefix=f"et-bench-wt-{label}-"))
            print(f"[build] Creating temporary git worktree for {label} ({git_ref}) at {tmp_worktree}")
            run_cmd(
                ["git", "worktree", "add", "--detach", str(tmp_worktree), git_ref],
                cwd=REPO_ROOT,
                capture=False,
            )
            build_dir = tmp_worktree

        cargo_target_triple = target.split(".")[0]
        build_cmd = [
            "cargo",
            "+1.95.0",
            "zigbuild",
            "--release",
            "--target",
            target,
            "--bin",
            "easytier-core",
            "--bin",
            "easytier-cli",
        ]
        print(f"[build] Compiling {label} ({target}) in {build_dir} ...")
        run_cmd(build_cmd, cwd=build_dir, capture=False)

        out_dir = build_dir / "target" / cargo_target_triple / "release"
        for name in ("easytier-core", "easytier-cli"):
            src = out_dir / name
            if not src.is_file():
                raise FileNotFoundError(f"Expected built binary missing: {src}")
            dst = bin_dir / name
            shutil.copy2(src, dst)
            os.chmod(dst, 0o755)
    finally:
        if tmp_worktree is not None:
            run_cmd(
                ["git", "worktree", "remove", "--force", str(tmp_worktree)],
                cwd=REPO_ROOT,
                check=False,
            )
            shutil.rmtree(tmp_worktree, ignore_errors=True)

    return bin_dir


# ---------------------------------------------------------------------------
# Statistics & Measurement Models
# ---------------------------------------------------------------------------

def percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(s[int(k)])
    return float(s[f] * (c - k) + s[c] * (k - f))


@dataclass
class RunSample:
    value: float
    retransmits: int = 0
    error_count: int = 0
    easytier_cpu_pct: float = 0.0
    tunnel_tx_rx_verified: bool = False
    extra: Dict[str, Any] = field(default_factory=dict)


def aggregate_samples(
    samples: List[RunSample],
    *,
    unit: str,
    higher_is_better: bool,
) -> Dict[str, Any]:
    vals = [s.value for s in samples]
    if not vals:
        return {
            "unit": unit,
            "higher_is_better": higher_is_better,
            "median": 0.0,
            "min": 0.0,
            "max": 0.0,
            "runs": [],
            "retransmits": 0,
            "error_count": 0,
            "easytier_cpu_pct": 0.0,
            "tunnel_tx_rx_verified": False,
        }
    return {
        "unit": unit,
        "higher_is_better": higher_is_better,
        "median": round(statistics.median(vals), 3),
        "min": round(min(vals), 3),
        "max": round(max(vals), 3),
        "runs": [round(v, 3) for v in vals],
        "retransmits": int(statistics.median([s.retransmits for s in samples])),
        "error_count": sum(s.error_count for s in samples),
        "easytier_cpu_pct": round(statistics.median([s.easytier_cpu_pct for s in samples]), 2),
        "tunnel_tx_rx_verified": all(s.tunnel_tx_rx_verified for s in samples),
        "extra": [s.extra for s in samples if s.extra],
    }


# ---------------------------------------------------------------------------
# Docker Multi-Container Orchestrator with Trap Cleanup
# ---------------------------------------------------------------------------

class DockerEnv:
    """Manages isolated Docker networks, containers, tc netem, and EasyTier processes."""

    def __init__(self, image: str, run_id: str, cpus: str = "2") -> None:
        self.image = image
        self.run_id = run_id
        self.cpus = cpus
        self.networks: List[str] = []
        self.containers: List[str] = []
        self.temp_dirs: List[Path] = []
        self._lock = threading.Lock()
        self._cleaned = False

    def cleanup(self) -> None:
        with self._lock:
            if self._cleaned:
                return
            self._cleaned = True
            for c in reversed(self.containers):
                run_cmd(["docker", "rm", "-f", c], check=False)
            for n in reversed(self.networks):
                run_cmd(["docker", "network", "rm", n], check=False)
            for d in reversed(self.temp_dirs):
                shutil.rmtree(d, ignore_errors=True)
            self.containers.clear()
            self.networks.clear()
            self.temp_dirs.clear()

    def reset_topology(self) -> None:
        """Tear down current containers and networks between benchmark cases."""
        with self._lock:
            for c in reversed(self.containers):
                run_cmd(["docker", "rm", "-f", c], check=False)
            for n in reversed(self.networks):
                run_cmd(["docker", "network", "rm", n], check=False)
            self.containers.clear()
            self.networks.clear()

    def create_network(self, name: str, subnet: str) -> str:
        full = f"et-bench-{self.run_id}-{name}"
        run_cmd(["docker", "network", "create", "--driver=bridge", f"--subnet={subnet}", full])
        with self._lock:
            self.networks.append(full)
        return full

    def start_container(
        self,
        name: str,
        network: str,
        ip: str,
        *,
        bin_dir: Optional[Path] = None,
        env_vars: Optional[Dict[str, str]] = None,
        extra_mounts: Optional[List[Tuple[Path, str]]] = None,
    ) -> str:
        full = f"et-bench-{self.run_id}-{name}"
        cmd = [
            "docker",
            "run",
            "-d",
            "--name",
            full,
            "--hostname",
            name,
            "--network",
            network,
            "--ip",
            ip,
            "--cap-add=NET_ADMIN",
            "--device=/dev/net/tun",
            f"--cpus={self.cpus}",
            "--sysctl",
            "net.ipv4.ip_forward=1",
        ]
        if bin_dir is not None:
            cmd += ["-v", f"{bin_dir.resolve()}:/opt/easytier:ro"]
        cmd += ["-v", f"{(SCRIPT_DIR / 'proxy_server.py').resolve()}:/bench/proxy_server.py:ro"]
        if extra_mounts:
            for host_p, cont_p in extra_mounts:
                cmd += ["-v", f"{host_p.resolve()}:{cont_p}"]
        if env_vars:
            for k, v in env_vars.items():
                cmd += ["-e", f"{k}={v}"]
        cmd += [self.image, "sleep", "infinity"]
        run_cmd(cmd)
        with self._lock:
            self.containers.append(full)
        return full

    def connect_network(self, container: str, network: str, ip: str) -> None:
        run_cmd(["docker", "network", "connect", "--ip", ip, network, container])

    def exec(
        self,
        container: str,
        cmd: Sequence[str] | str,
        *,
        check: bool = True,
        timeout: Optional[int] = 60,
        detach: bool = False,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> subprocess.CompletedProcess[str]:
        docker_cmd = ["docker", "exec"]
        if detach:
            docker_cmd.append("-d")
        if env_vars:
            for k, v in env_vars.items():
                docker_cmd += ["-e", f"{k}={v}"]
        docker_cmd.append(container)
        if isinstance(cmd, str):
            docker_cmd += ["bash", "-lc", cmd]
        else:
            docker_cmd += list(cmd)
        return run_cmd(docker_cmd, check=check, timeout=timeout)

    def write_container_file(self, container: str, dest_path: str, content: str) -> None:
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        self.exec(container, f"echo '{encoded}' | base64 -d > '{dest_path}'")

    def apply_tc(self, container: str, dev: str, tc_cmds: List[str]) -> None:
        self.clear_tc(container, dev)
        for cmd in tc_cmds:
            self.exec(container, cmd)

    def clear_tc(self, container: str, dev: str = "eth0") -> None:
        self.exec(container, f"tc qdisc del dev {dev} root 2>/dev/null || true", check=False)

    def get_iface_for_ip(self, container: str, ip: str) -> str:
        res = self.exec(
            container,
            f"ip -o -4 addr show | awk '$4 ~ /^{re.escape(ip)}\\// {{print $2; exit}}'",
        )
        return res.stdout.strip() or "eth0"

    def start_easytier(
        self,
        container: str,
        toml_content: str,
        *,
        env_vars: Optional[Dict[str, str]] = None,
        log_path: str = "/tmp/easytier.log",
    ) -> None:
        self.write_container_file(container, "/tmp/easytier.toml", toml_content)
        self.exec(
            container,
            f"nohup /opt/easytier/easytier-core -c /tmp/easytier.toml > {log_path} 2>&1 &",
            env_vars=env_vars,
        )

    def wait_peer_connected(
        self,
        container: str,
        target_vpn_ip: str,
        *,
        timeout_s: float = 25.0,
    ) -> float:
        t0 = time.monotonic()
        deadline = t0 + timeout_s
        while time.monotonic() < deadline:
            res = self.exec(
                container,
                "/opt/easytier/easytier-cli peer 2>/dev/null || true",
                check=False,
            )
            if target_vpn_ip in res.stdout:
                return (time.monotonic() - t0) * 1000.0
            time.sleep(0.25)
        raise TimeoutError(
            f"Peer {target_vpn_ip} did not appear in `easytier-cli peer` on {container} within {timeout_s}s"
        )

    def get_peer_tx_rx_bytes(self, container: str) -> Tuple[int, int]:
        """Parse total TX + RX bytes across peers from `easytier-cli peer`."""
        res = self.exec(
            container,
            "/opt/easytier/easytier-cli -o json peer 2>/dev/null || /opt/easytier/easytier-cli peer 2>/dev/null || true",
            check=False,
        )
        out = res.stdout.strip()
        if not out:
            return (0, 0)
        # Try JSON format first
        try:
            data = json.loads(out)
            tx = 0
            rx = 0
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        tx += int(item.get("tx_bytes", 0) or 0)
                        rx += int(item.get("rx_bytes", 0) or 0)
                        for conn in item.get("conns", []) or []:
                            stats = conn.get("stats", {}) or {}
                            tx += int(stats.get("tx_bytes", 0) or 0)
                            rx += int(stats.get("rx_bytes", 0) or 0)
            if tx > 0 or rx > 0:
                return (tx, rx)
        except Exception:
            pass
        # Fallback: parse human-readable table sizes (e.g. "12.34 MB", "512.00 KB", "1234 B")
        unit_mult = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3, "KIB": 1024, "MIB": 1024**2, "GIB": 1024**3}
        total = 0
        for m in re.finditer(r"(\d+(?:\.\d+)?)\s*(B|KB|MB|GB|KiB|MiB|GiB)\b", out, re.IGNORECASE):
            val = float(m.group(1))
            mult = unit_mult.get(m.group(2).upper(), 1)
            total += int(val * mult)
        return (total // 2, total - total // 2)

    def get_easytier_cpu_jiffies(self, container: str) -> Tuple[int, float]:
        """Return (utime+stime ticks, wall_time) for easytier-core process."""
        res = self.exec(
            container,
            "pid=$(pgrep -x easytier-core | head -n1); "
            "if [ -n \"$pid\" ] && [ -r /proc/$pid/stat ]; then "
            "awk '{print $14+$15}' /proc/$pid/stat; else echo 0; fi",
            check=False,
        )
        try:
            ticks = int(res.stdout.strip() or "0")
        except ValueError:
            ticks = 0
        return ticks, time.monotonic()

    def compute_cpu_pct(self, before: Tuple[int, float], after: Tuple[int, float]) -> float:
        dt_s = max(after[1] - before[1], 1e-6)
        # Linux USER_HZ is 100 ticks/sec
        cpu_s = max(after[0] - before[0], 0) / 100.0
        return (cpu_s / dt_s) * 100.0

    def start_iperf3_server(self, container: str, bind_ip: Optional[str] = None, port: int = 5201) -> None:
        bind_arg = f"-B {bind_ip}" if bind_ip else ""
        self.exec(container, f"nohup iperf3 -s {bind_arg} -p {port} >/tmp/iperf3-s.log 2>&1 &")
        time.sleep(0.3)

    def run_iperf3_client(
        self,
        container: str,
        target_ip: str,
        *,
        streams: int = 1,
        duration: int = 10,
        port: int = 5201,
        reverse: bool = False,
        udp: bool = False,
        bitrate: Optional[str] = None,
    ) -> Tuple[float, int, int]:
        """Run iperf3 client and return (mbps, retransmits, error_count)."""
        args = [
            "iperf3",
            "-c",
            target_ip,
            "-p",
            str(port),
            "-P",
            str(streams),
            "-t",
            str(duration),
            "-J",
        ]
        if reverse:
            args.append("-R")
        if udp:
            args.append("-u")
            if bitrate:
                args += ["-b", bitrate]
        res = self.exec(container, args, check=False, timeout=duration + 45)
        try:
            data = json.loads(res.stdout)
        except Exception:
            return (0.0, 0, 1)
        if "error" in data:
            return (0.0, 0, 1)
        end = data.get("end", {})
        if udp:
            s = end.get("sum", {})
            bps = float(s.get("bits_per_second", 0.0))
            retrans = int(s.get("lost_packets", 0))
        else:
            s = end.get("sum_received" if reverse else "sum_sent", {})
            bps = float(s.get("bits_per_second", 0.0))
            retrans = int(end.get("sum_sent", {}).get("retransmits", 0))
        return (bps / 1e6, retrans, 0)

    def run_ping_20hz(
        self,
        container: str,
        target_ip: str,
        *,
        count: int = 100,
    ) -> Dict[str, float]:
        """Run 20Hz ping (`-i 0.05`) and return p50/p95/p99 RTT ms and loss %."""
        res = self.exec(
            container,
            ["ping", "-i", "0.05", "-c", str(count), "-W", "2", target_ip],
            check=False,
            timeout=int(count * 0.1 + 15),
        )
        rtts = [float(m.group(1)) for m in re.finditer(r"time=([0-9.]+)\s*ms", res.stdout)]
        loss_m = re.search(r"([0-9.]+)%\s*packet loss", res.stdout)
        loss_pct = float(loss_m.group(1)) if loss_m else (100.0 if not rtts else 0.0)
        return {
            "p50_ms": round(percentile(rtts, 50), 2),
            "p95_ms": round(percentile(rtts, 95), 2),
            "p99_ms": round(percentile(rtts, 99), 2),
            "loss_pct": round(loss_pct, 2),
            "received": len(rtts),
        }


# ---------------------------------------------------------------------------
# TOML Config Builders
# ---------------------------------------------------------------------------

def make_base_toml(
    *,
    hostname: str,
    ipv4: str,
    network_name: str = "bench-net",
    network_secret: str = "bench-secret-1234",
    listeners: Optional[List[str]] = None,
    peers: Optional[List[str]] = None,
    flags: Optional[Dict[str, Any]] = None,
    exit_nodes: Optional[List[str]] = None,
    extra_sections: str = "",
) -> str:
    lines = [
        f'hostname = "{hostname}"',
        f'ipv4 = "{ipv4}"',
        "dhcp = false",
        f'listeners = {json.dumps(listeners or [])}',
    ]
    if exit_nodes:
        lines.append(f"exit_nodes = {json.dumps(exit_nodes)}")
    lines += [
        "",
        "[network_identity]",
        f'network_name = "{network_name}"',
        f'network_secret = "{network_secret}"',
        "",
    ]
    for p in peers or []:
        lines += ["[[peer]]", f'uri = "{p}"', ""]
    if flags:
        lines.append("[flags]")
        for k, v in flags.items():
            if isinstance(v, bool):
                lines.append(f"{k} = {'true' if v else 'false'}")
            elif isinstance(v, (int, float)):
                lines.append(f"{k} = {v}")
            else:
                lines.append(f'{k} = "{v}"')
        lines.append("")
    if extra_sections:
        lines.append(extra_sections.strip())
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Benchmark Tracks Implementation
# ---------------------------------------------------------------------------

class BenchmarkSuite:
    def __init__(
        self,
        env: DockerEnv,
        *,
        fork_bin: Path,
        upstream_bin: Path,
        runs: int,
        iperf_time: int,
        soak_duration: int,
    ) -> None:
        self.env = env
        self.fork_bin = fork_bin
        self.upstream_bin = upstream_bin
        self.runs = runs
        self.iperf_time = iperf_time
        self.soak_duration = soak_duration
        self.results: Dict[str, Any] = {}
        self.assertion_failures: List[str] = []

    def _bin_for(self, variant: str) -> Path:
        return self.fork_bin if variant == "fork" else self.upstream_bin

    def _alternating_ab(
        self,
        case_id: str,
        *,
        unit: str,
        higher_is_better: bool,
        run_variant: Callable[[str, int], RunSample],
        run_raw: Optional[Callable[[], RunSample]] = None,
        fork_only: bool = False,
    ) -> None:
        print(f"\n=== [{case_id}] ===")
        entry: Dict[str, Any] = {}
        if run_raw is not None:
            try:
                raw_s = run_raw()
                entry["raw"] = aggregate_samples([raw_s], unit=unit, higher_is_better=higher_is_better)
                print(f"  raw      : {entry['raw']['median']} {unit}")
            except Exception as exc:
                print(f"  raw      : ERROR ({exc})")
                entry["raw"] = aggregate_samples(
                    [RunSample(0.0, error_count=1, extra={"error": str(exc)})],
                    unit=unit,
                    higher_is_better=higher_is_better,
                )

        variants = ["fork"] if fork_only else ["upstream", "fork"]
        collected: Dict[str, List[RunSample]] = {v: [] for v in variants}

        # Alternating A/B/A/B/A/B order to cancel host thermal/CPU drift
        for run_idx in range(self.runs):
            for variant in variants:
                try:
                    sample = run_variant(variant, run_idx)
                except Exception as exc:
                    print(f"  {variant:<8} run {run_idx + 1}/{self.runs}: ERROR ({exc})")
                    sample = RunSample(0.0, error_count=1, extra={"error": str(exc)})
                else:
                    print(
                        f"  {variant:<8} run {run_idx + 1}/{self.runs}: "
                        f"{sample.value:.2f} {unit} "
                        f"(retrans={sample.retransmits}, cpu={sample.easytier_cpu_pct:.1f}%, "
                        f"tun_ok={sample.tunnel_tx_rx_verified})"
                    )
                collected[variant].append(sample)

        for variant in variants:
            entry[variant] = aggregate_samples(
                collected[variant], unit=unit, higher_is_better=higher_is_better
            )
        self.results[case_id] = entry

    # ----- Helper: Basic 2-node P2P setup -----
    def _setup_2node_p2p(
        self,
        variant: str,
        *,
        netem_args: Optional[str] = None,
        extra_flags: Optional[Dict[str, Any]] = None,
        proto: str = "udp",
    ) -> Tuple[str, str]:
        self.env.reset_topology()
        net = self.env.create_network("p2p", "172.30.10.0/24")
        bdir = self._bin_for(variant)
        c_a = self.env.start_container("node-a", net, "172.30.10.2", bin_dir=bdir)
        c_b = self.env.start_container("node-b", net, "172.30.10.3", bin_dir=bdir)
        if netem_args:
            for c in (c_a, c_b):
                self.env.apply_tc(c, "eth0", [f"tc qdisc add dev eth0 root netem {netem_args}"])

        flags = dict(extra_flags or {})
        toml_a = make_base_toml(
            hostname="node-a",
            ipv4="10.144.0.1",
            listeners=[f"{proto}://0.0.0.0:11010"],
            flags=flags,
        )
        toml_b = make_base_toml(
            hostname="node-b",
            ipv4="10.144.0.2",
            listeners=[f"{proto}://0.0.0.0:11010"],
            peers=[f"{proto}://172.30.10.2:11010"],
            flags=flags,
        )
        self.env.start_easytier(c_a, toml_a)
        self.env.start_easytier(c_b, toml_b)
        self.env.wait_peer_connected(c_b, "10.144.0.1")
        self.env.start_iperf3_server(c_a, bind_ip="10.144.0.1")
        return c_a, c_b

    def _measure_iperf_over_tunnel(
        self,
        client_c: str,
        target_ip: str,
        *,
        streams: int,
        duration: int,
        reverse: bool = False,
        cpu_container: Optional[str] = None,
    ) -> RunSample:
        mon_c = cpu_container or client_c
        tx0, rx0 = self.env.get_peer_tx_rx_bytes(client_c)
        cpu0 = self.env.get_easytier_cpu_jiffies(mon_c)
        mbps, retrans, errs = self.env.run_iperf3_client(
            client_c, target_ip, streams=streams, duration=duration, reverse=reverse
        )
        cpu1 = self.env.get_easytier_cpu_jiffies(mon_c)
        tx1, rx1 = self.env.get_peer_tx_rx_bytes(client_c)
        verified = (tx1 - tx0) > 1024 or (rx1 - rx0) > 1024
        return RunSample(
            value=mbps,
            retransmits=retrans,
            error_count=errs,
            easytier_cpu_pct=self.env.compute_cpu_pct(cpu0, cpu1),
            tunnel_tx_rx_verified=verified,
        )

    # ------------------------------------------------------------------
    # Track B1: Peak Throughput
    # ------------------------------------------------------------------
    def run_b1(self) -> None:
        # B1a: Direct P2P (1 & 8 streams) + raw wire ceiling
        for streams in (1, 8):
            def _raw(s: int = streams) -> RunSample:
                self.env.reset_topology()
                net = self.env.create_network("raw", "172.30.11.0/24")
                c_a = self.env.start_container("raw-a", net, "172.30.11.2")
                c_b = self.env.start_container("raw-b", net, "172.30.11.3")
                self.env.start_iperf3_server(c_a, bind_ip="172.30.11.2")
                mbps, retrans, errs = self.env.run_iperf3_client(
                    c_b, "172.30.11.2", streams=s, duration=self.iperf_time
                )
                return RunSample(mbps, retrans, errs, 0.0, True)

            def _run_p2p(variant: str, _i: int, s: int = streams) -> RunSample:
                _a, c_b = self._setup_2node_p2p(variant)
                return self._measure_iperf_over_tunnel(
                    c_b, "10.144.0.1", streams=s, duration=self.iperf_time
                )

            self._alternating_ab(
                f"B1a_p2p_{streams}s",
                unit="Mbps",
                higher_is_better=True,
                run_variant=_run_p2p,
                run_raw=_raw,
            )

        # B1b: IX no_tun=true zero-copy transit (1 & 8 streams)
        for streams in (1, 8):
            def _run_ix(variant: str, _i: int, s: int = streams) -> RunSample:
                self.env.reset_topology()
                net_l = self.env.create_network("ix-left", "172.30.12.0/24")
                net_r = self.env.create_network("ix-right", "172.30.13.0/24")
                bdir = self._bin_for(variant)
                c_a = self.env.start_container("ix-a", net_l, "172.30.12.2", bin_dir=bdir)
                c_ix = self.env.start_container("ix-hub", net_l, "172.30.12.3", bin_dir=bdir)
                self.env.connect_network(c_ix, net_r, "172.30.13.3")
                c_b = self.env.start_container("ix-b", net_r, "172.30.13.2", bin_dir=bdir)

                self.env.start_easytier(
                    c_ix,
                    make_base_toml(
                        hostname="ix-hub",
                        ipv4="10.144.0.10",
                        listeners=["udp://0.0.0.0:11010", "tcp://0.0.0.0:11010"],
                        flags={"no_tun": True},
                    ),
                )
                self.env.start_easytier(
                    c_a,
                    make_base_toml(
                        hostname="ix-a",
                        ipv4="10.144.0.1",
                        peers=["udp://172.30.12.3:11010"],
                        flags={"disable_p2p": True},
                    ),
                )
                self.env.start_easytier(
                    c_b,
                    make_base_toml(
                        hostname="ix-b",
                        ipv4="10.144.0.2",
                        peers=["udp://172.30.13.3:11010"],
                        flags={"disable_p2p": True},
                    ),
                )
                self.env.wait_peer_connected(c_b, "10.144.0.1")
                self.env.start_iperf3_server(c_a, bind_ip="10.144.0.1")
                return self._measure_iperf_over_tunnel(
                    c_b, "10.144.0.1", streams=s, duration=self.iperf_time, cpu_container=c_ix
                )

            self._alternating_ab(
                f"B1b_ix_notun_{streams}s",
                unit="Mbps",
                higher_is_better=True,
                run_variant=_run_ix,
            )

        # B1c: Exit/subnet proxy (smoltcp default vs proxy_forward_by_system=true @ 100ms RTT)
        for mode_name, fwd_sys in (("smoltcp", False), ("system", True)):
            def _run_exit(variant: str, _i: int, sys_fwd: bool = fwd_sys) -> RunSample:
                self.env.reset_topology()
                net_wan = self.env.create_network("exit-wan", "172.30.14.0/24")
                net_ext = self.env.create_network("exit-ext", "172.30.15.0/24")
                bdir = self._bin_for(variant)
                c_cli = self.env.start_container("exit-cli", net_wan, "172.30.14.2", bin_dir=bdir)
                c_gw = self.env.start_container("exit-gw", net_wan, "172.30.14.3", bin_dir=bdir)
                self.env.connect_network(c_gw, net_ext, "172.30.15.3")
                c_tgt = self.env.start_container("ext-target", net_ext, "172.30.15.10")

                # 100ms RTT across WAN link (50ms each direction)
                self.env.apply_tc(c_cli, "eth0", ["tc qdisc add dev eth0 root netem delay 50ms"])
                gw_wan_if = self.env.get_iface_for_ip(c_gw, "172.30.14.3")
                self.env.apply_tc(c_gw, gw_wan_if, [f"tc qdisc add dev {gw_wan_if} root netem delay 50ms"])

                if sys_fwd:
                    # proxy_forward_by_system injects raw 10.144.0.0/24 packets into the
                    # gateway kernel stack; enable MASQUERADE on the external egress NIC
                    # so ext-target replies return cleanly through the gateway.
                    gw_ext_if = self.env.get_iface_for_ip(c_gw, "172.30.15.3")
                    self.env.exec(
                        c_gw,
                        f"iptables -t nat -A POSTROUTING -s 10.144.0.0/24 -o {gw_ext_if} -j MASQUERADE",
                    )

                self.env.start_easytier(
                    c_gw,
                    make_base_toml(
                        hostname="exit-gw",
                        ipv4="10.144.0.1",
                        listeners=["udp://0.0.0.0:11010"],
                        flags={
                            "enable_exit_node": True,
                            "proxy_forward_by_system": sys_fwd,
                        },
                        extra_sections='[[proxy_network]]\ncidr = "172.30.15.0/24"',
                    ),
                )
                self.env.start_easytier(
                    c_cli,
                    make_base_toml(
                        hostname="exit-cli",
                        ipv4="10.144.0.2",
                        peers=["udp://172.30.14.3:11010"],
                        exit_nodes=["10.144.0.1"],
                    ),
                )
                self.env.wait_peer_connected(c_cli, "10.144.0.1")
                self.env.start_iperf3_server(c_tgt, bind_ip="172.30.15.10")
                return self._measure_iperf_over_tunnel(
                    c_cli, "172.30.15.10", streams=4, duration=self.iperf_time, cpu_container=c_gw
                )

            self._alternating_ab(
                f"B1c_exit_{mode_name}_100ms",
                unit="Mbps",
                higher_is_better=True,
                run_variant=_run_exit,
            )

    # ------------------------------------------------------------------
    # Track B2: High-BDP Weak Net & Bufferbloat
    # ------------------------------------------------------------------
    def run_b2(self) -> None:
        # B2a: 100ms RTT + 0% / 1% / 2% loss
        for loss_pct in (0, 1, 2):
            netem = f"delay 50ms loss {loss_pct}%" if loss_pct > 0 else "delay 50ms"

            def _run_b2a(variant: str, _i: int, ne: str = netem) -> RunSample:
                _a, c_b = self._setup_2node_p2p(variant, netem_args=ne)
                return self._measure_iperf_over_tunnel(
                    c_b, "10.144.0.1", streams=4, duration=self.iperf_time
                )

            self._alternating_ab(
                f"B2a_100ms_loss{loss_pct}pct",
                unit="Mbps",
                higher_is_better=True,
                run_variant=_run_b2a,
            )

        # B2b: 180ms RTT + correlated burst loss (loss 2% 25%)
        def _run_b2b(variant: str, _i: int) -> RunSample:
            _a, c_b = self._setup_2node_p2p(variant, netem_args="delay 90ms loss 2% 25%")
            return self._measure_iperf_over_tunnel(
                c_b, "10.144.0.1", streams=4, duration=self.iperf_time
            )

        self._alternating_ab(
            "B2b_180ms_burst_loss2pct_25corr",
            unit="Mbps",
            higher_is_better=True,
            run_variant=_run_b2b,
        )

        # B2c: 8-stream saturated bulk + concurrent 20Hz ping measuring loaded RTT p50/p95/p99
        def _run_b2c(variant: str, _i: int) -> RunSample:
            _a, c_b = self._setup_2node_p2p(variant, netem_args="delay 50ms")
            tx0, rx0 = self.env.get_peer_tx_rx_bytes(c_b)
            cpu0 = self.env.get_easytier_cpu_jiffies(c_b)

            bulk_res: Dict[str, Any] = {}

            def _bulk() -> None:
                bulk_res["out"] = self.env.run_iperf3_client(
                    c_b, "10.144.0.1", streams=8, duration=self.iperf_time + 2
                )

            t = threading.Thread(target=_bulk, daemon=True)
            t.start()
            time.sleep(1.0)
            ping_stats = self.env.run_ping_20hz(c_b, "10.144.0.1", count=max(40, self.iperf_time * 15))
            t.join()

            cpu1 = self.env.get_easytier_cpu_jiffies(c_b)
            tx1, rx1 = self.env.get_peer_tx_rx_bytes(c_b)
            mbps, retrans, errs = bulk_res.get("out", (0.0, 0, 1))
            return RunSample(
                value=ping_stats["p99_ms"],
                retransmits=retrans,
                error_count=errs,
                easytier_cpu_pct=self.env.compute_cpu_pct(cpu0, cpu1),
                tunnel_tx_rx_verified=(tx1 - tx0) > 1024 or (rx1 - rx0) > 1024,
                extra={"bulk_mbps": round(mbps, 2), **ping_stats},
            )

        self._alternating_ab(
            "B2c_loaded_rtt_p99_8s",
            unit="ms",
            higher_is_better=False,
            run_variant=_run_b2c,
        )

    # ------------------------------------------------------------------
    # Track B3: Hidden UDP QoS / CAR Policer
    # ------------------------------------------------------------------
    def _run_b3_scenario(self, variant: str, *, car_mode: str) -> RunSample:
        self.env.reset_topology()
        net_direct = self.env.create_network("b3-direct", "172.30.20.0/24")
        net_r1 = self.env.create_network("b3-r1", "172.30.21.0/24")
        net_r2 = self.env.create_network("b3-r2", "172.30.22.0/24")
        bdir = self._bin_for(variant)

        c_a = self.env.start_container("b3-a", net_direct, "172.30.20.2", bin_dir=bdir)
        c_b = self.env.start_container("b3-b", net_direct, "172.30.20.3", bin_dir=bdir)
        c_relay = self.env.start_container("b3-relay", net_r1, "172.30.21.3", bin_dir=bdir)
        self.env.connect_network(c_a, net_r1, "172.30.21.2")
        self.env.connect_network(c_relay, net_r2, "172.30.22.3")
        self.env.connect_network(c_b, net_r2, "172.30.22.2")

        # Apply QoS / CAR policer on direct 15ms link
        for c, ip in ((c_a, "172.30.20.2"), (c_b, "172.30.20.3")):
            iface = self.env.get_iface_for_ip(c, ip)
            if car_mode == "tbf":
                # 15ms RTT (7.5ms each way) + hardware CAR 5mbit burst 16kb limit 16kb
                self.env.apply_tc(
                    c,
                    iface,
                    [
                        f"tc qdisc add dev {iface} root handle 1: netem delay 7.5ms",
                        f"tc qdisc add dev {iface} parent 1: handle 2: tbf rate 5mbit burst 16kb limit 16kb",
                    ],
                )
            else:
                # 15ms RTT + 5% loss + 5mbit policer
                self.env.apply_tc(
                    c,
                    iface,
                    [
                        f"tc qdisc add dev {iface} root handle 1: netem delay 7.5ms loss 5%",
                        f"tc qdisc add dev {iface} parent 1: handle 2: tbf rate 5mbit burst 16kb limit 16kb",
                    ],
                )

        # Clean 30ms BGP relay path (7.5ms per leg -> 30ms RTT total)
        for c, ip in (
            (c_a, "172.30.21.2"),
            (c_relay, "172.30.21.3"),
            (c_relay, "172.30.22.3"),
            (c_b, "172.30.22.2"),
        ):
            iface = self.env.get_iface_for_ip(c, ip)
            self.env.apply_tc(c, iface, [f"tc qdisc add dev {iface} root netem delay 7.5ms"])

        self.env.start_easytier(
            c_relay,
            make_base_toml(
                hostname="b3-relay",
                ipv4="10.144.0.10",
                listeners=["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"],
                flags={"no_tun": True},
            ),
        )
        self.env.start_easytier(
            c_a,
            make_base_toml(
                hostname="b3-a",
                ipv4="10.144.0.1",
                listeners=["udp://0.0.0.0:11010"],
                peers=["tcp://172.30.21.3:11010"],
                flags={"latency_first": True, "bind_device": False},
            ),
        )
        self.env.start_easytier(
            c_b,
            make_base_toml(
                hostname="b3-b",
                ipv4="10.144.0.2",
                listeners=["udp://0.0.0.0:11010"],
                peers=["udp://172.30.20.2:11010", "tcp://172.30.22.3:11010"],
                flags={"latency_first": True, "bind_device": False},
            ),
        )
        self.env.wait_peer_connected(c_b, "10.144.0.1")
        # Allow initial OSPF/PeerCenter cost convergence before starting traffic
        time.sleep(2.5)
        self.env.start_iperf3_server(c_a, bind_ip="10.144.0.1")
        sample = self._measure_iperf_over_tunnel(
            c_b, "10.144.0.1", streams=4, duration=self.iperf_time
        )

        # In B3a, also verify 30s idle flap stability (count route changes in logs)
        if car_mode == "tbf":
            log_before = self.env.exec(c_b, "wc -l < /tmp/easytier.log", check=False).stdout.strip()
            time.sleep(min(30, max(5, self.iperf_time * 3)))
            flaps = self.env.exec(
                c_b,
                f"tail -n +{int(log_before or 0) + 1} /tmp/easytier.log | grep -ciE 'switch|flap|reroute' || true",
                check=False,
            ).stdout.strip()
            sample.extra["idle_flap_events"] = int(flaps or 0)

        return sample

    def run_b3(self) -> None:
        self._alternating_ab(
            "B3a_car_5mbit_vs_30ms_relay",
            unit="Mbps",
            higher_is_better=True,
            run_variant=lambda v, _i: self._run_b3_scenario(v, car_mode="tbf"),
        )
        self._alternating_ab(
            "B3b_udp_5pct_loss_5mbit_vs_30ms_relay",
            unit="Mbps",
            higher_is_better=True,
            run_variant=lambda v, _i: self._run_b3_scenario(v, car_mode="loss"),
        )

    # ------------------------------------------------------------------
    # Track B4: SS-2022 & VLESS Proxies + Multi-Proxy + Reverse Tunnel
    # ------------------------------------------------------------------
    def _start_standalone_proxy(
        self, container: str, proto: str, port: int, *, uuid_str: str, psk_b64: str
    ) -> None:
        if proto == "vless":
            cmd = f"nohup python3 /bench/proxy_server.py --protocol vless --listen 0.0.0.0:{port} --uuid {uuid_str} >/tmp/proxy-{port}.log 2>&1 &"
        else:
            cmd = f"nohup python3 /bench/proxy_server.py --protocol ss2022 --listen 0.0.0.0:{port} --psk {psk_b64} >/tmp/proxy-{port}.log 2>&1 &"
        self.env.exec(container, cmd)
        time.sleep(0.4)

    def run_b4(self) -> None:
        test_uuid = "550e8400-e29b-41d4-a716-446655440000"
        test_psk = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")

        # B4a: Single standalone SS-2022 & VLESS proxy (100ms RTT, forward CN->OS & reverse OS->CN)
        for proto in ("ss2022", "vless"):
            for direction, is_rev in (("fwd_cn_to_os", False), ("rev_os_to_cn", True)):
                def _run_b4a(
                    variant: str, _i: int, p: str = proto, rev: bool = is_rev
                ) -> RunSample:
                    self.env.reset_topology()
                    net_cn = self.env.create_network("b4-cn", "172.30.30.0/24")
                    net_os = self.env.create_network("b4-os", "172.30.31.0/24")
                    bdir = self._bin_for(variant)

                    c_cn = self.env.start_container("cn-node", net_cn, "172.30.30.2", bin_dir=bdir)
                    c_px = self.env.start_container("proxy-box", net_cn, "172.30.30.3")
                    self.env.connect_network(c_px, net_os, "172.30.31.3")
                    c_os = self.env.start_container("os-node", net_os, "172.30.31.2", bin_dir=bdir)

                    # 100ms RTT across CN <-> proxy
                    self.env.apply_tc(c_cn, "eth0", ["tc qdisc add dev eth0 root netem delay 50ms"])
                    px_cn_if = self.env.get_iface_for_ip(c_px, "172.30.30.3")
                    self.env.apply_tc(c_px, px_cn_if, [f"tc qdisc add dev {px_cn_if} root netem delay 50ms"])

                    self._start_standalone_proxy(c_px, p, 8443, uuid_str=test_uuid, psk_b64=test_psk)

                    if p == "vless":
                        hop_toml = (
                            f'[[proxy_profile]]\nname = "px1"\n'
                            f'[[proxy_profile.hops]]\nserver = "172.30.30.3:8443"\n'
                            f'protocol = "vless"\nuuid = "{test_uuid}"\n'
                        )
                    else:
                        hop_toml = (
                            f'[[proxy_profile]]\nname = "px1"\n'
                            f'[[proxy_profile.hops]]\nserver = "172.30.30.3:8443"\n'
                            f'protocol = "ss2022"\ncipher = "2022-blake3-aes-256-gcm"\npsk = "{test_psk}"\n'
                        )

                    self.env.start_easytier(
                        c_os,
                        make_base_toml(
                            hostname="os-node",
                            ipv4="10.144.0.1",
                            listeners=["tcp://0.0.0.0:11010"],
                        ),
                        env_vars={"ET_NODE_ZONE": "overseas"},
                    )
                    self.env.start_easytier(
                        c_cn,
                        make_base_toml(
                            hostname="cn-node",
                            ipv4="10.144.0.2",
                            peers=["tcp://172.30.31.2:11010"],
                            flags={"disable_p2p": True},
                            extra_sections=hop_toml
                            + '\n[[zone_proxy]]\ntarget_zone = "*"\nprofiles = ["px1"]\n',
                        ),
                        env_vars={"ET_NODE_ZONE": "cn", "ET_ZONE_FAIL_CLOSED": "true"},
                    )
                    self.env.wait_peer_connected(c_cn, "10.144.0.1")
                    self.env.start_iperf3_server(c_os, bind_ip="10.144.0.1")
                    return self._measure_iperf_over_tunnel(
                        c_cn, "10.144.0.1", streams=4, duration=self.iperf_time, reverse=rev
                    )

                self._alternating_ab(
                    f"B4a_{proto}_{direction}_100ms",
                    unit="Mbps",
                    higher_is_better=True,
                    run_variant=_run_b4a,
                    fork_only=True,
                )

        # B4b: 3x 50mbit proxies with 25ms/50ms RTT skew (replay_rejected check)
        def _run_b4b(variant: str, _i: int) -> RunSample:
            self.env.reset_topology()
            net_cn = self.env.create_network("b4b-cn", "172.30.32.0/24")
            net_os = self.env.create_network("b4b-os", "172.30.33.0/24")
            bdir = self._bin_for(variant)

            c_cn = self.env.start_container("cn-node", net_cn, "172.30.32.2", bin_dir=bdir)
            c_os = self.env.start_container("os-node", net_os, "172.30.33.2", bin_dir=bdir)

            delays = [0, 25, 50]
            profiles_toml = []
            for idx, d_ms in enumerate(delays, start=1):
                c_px = self.env.start_container(f"px-{idx}", net_cn, f"172.30.32.{10 + idx}")
                self.env.connect_network(c_px, net_os, f"172.30.33.{10 + idx}")
                px_if = self.env.get_iface_for_ip(c_px, f"172.30.32.{10 + idx}")
                self.env.apply_tc(
                    c_px,
                    px_if,
                    [
                        f"tc qdisc add dev {px_if} root handle 1: netem delay {d_ms}ms",
                        f"tc qdisc add dev {px_if} parent 1: handle 2: tbf rate 50mbit burst 64kb limit 256kb",
                    ],
                )
                self._start_standalone_proxy(c_px, "vless", 8443, uuid_str=test_uuid, psk_b64=test_psk)
                profiles_toml.append(
                    f'[[proxy_profile]]\nname = "px{idx}"\n'
                    f'[[proxy_profile.hops]]\nserver = "172.30.32.{10 + idx}:8443"\n'
                    f'protocol = "vless"\nuuid = "{test_uuid}"\n'
                )

            self.env.start_easytier(
                c_os,
                make_base_toml(
                    hostname="os-node",
                    ipv4="10.144.0.1",
                    listeners=["tcp://0.0.0.0:11010"],
                ),
            )
            self.env.start_easytier(
                c_cn,
                make_base_toml(
                    hostname="cn-node",
                    ipv4="10.144.0.2",
                    peers=["tcp://172.30.33.2:11010"],
                    flags={"disable_p2p": True},
                    extra_sections="\n".join(profiles_toml)
                    + '\n[[zone_proxy]]\ntarget_zone = "*"\nprofiles = ["px1", "px2", "px3"]\n',
                ),
            )
            self.env.wait_peer_connected(c_cn, "10.144.0.1")
            self.env.start_iperf3_server(c_os, bind_ip="10.144.0.1")
            sample = self._measure_iperf_over_tunnel(
                c_cn, "10.144.0.1", streams=6, duration=self.iperf_time
            )
            replays = self.env.exec(
                c_os, "grep -ci 'replay_rejected' /tmp/easytier.log || true", check=False
            ).stdout.strip()
            sample.extra["replay_rejected"] = int(replays or 0)
            return sample

        self._alternating_ab(
            "B4b_3x50mbit_skew_replay",
            unit="Mbps",
            higher_is_better=True,
            run_variant=_run_b4b,
            fork_only=True,
        )

        # B4c: SYN-blackhole failover time to backup proxy
        def _run_b4c(variant: str, _i: int) -> RunSample:
            self.env.reset_topology()
            net_cn = self.env.create_network("b4c-cn", "172.30.34.0/24")
            net_os = self.env.create_network("b4c-os", "172.30.35.0/24")
            bdir = self._bin_for(variant)

            c_cn = self.env.start_container("cn-node", net_cn, "172.30.34.2", bin_dir=bdir)
            c_os = self.env.start_container("os-node", net_os, "172.30.35.2", bin_dir=bdir)
            c_px1 = self.env.start_container("px-primary", net_cn, "172.30.34.11")
            self.env.connect_network(c_px1, net_os, "172.30.35.11")
            c_px2 = self.env.start_container("px-backup", net_cn, "172.30.34.12")
            self.env.connect_network(c_px2, net_os, "172.30.35.12")

            self._start_standalone_proxy(c_px1, "vless", 8443, uuid_str=test_uuid, psk_b64=test_psk)
            self._start_standalone_proxy(c_px2, "vless", 8443, uuid_str=test_uuid, psk_b64=test_psk)

            extra = (
                f'[[proxy_profile]]\nname = "px1"\n'
                f'[[proxy_profile.hops]]\nserver = "172.30.34.11:8443"\nprotocol = "vless"\nuuid = "{test_uuid}"\n'
                f'[[proxy_profile]]\nname = "px2"\n'
                f'[[proxy_profile.hops]]\nserver = "172.30.34.12:8443"\nprotocol = "vless"\nuuid = "{test_uuid}"\n'
                f'[[zone_proxy]]\ntarget_zone = "*"\nprofiles = ["px1", "px2"]\n'
            )
            self.env.start_easytier(
                c_os,
                make_base_toml(hostname="os-node", ipv4="10.144.0.1", listeners=["tcp://0.0.0.0:11010"]),
            )
            self.env.start_easytier(
                c_cn,
                make_base_toml(
                    hostname="cn-node",
                    ipv4="10.144.0.2",
                    peers=["tcp://172.30.35.2:11010"],
                    flags={"disable_p2p": True},
                    extra_sections=extra,
                ),
            )
            self.env.wait_peer_connected(c_cn, "10.144.0.1")

            # SYN-blackhole primary proxy and measure recovery via ping
            t0 = time.monotonic()
            self.env.exec(c_px1, "iptables -A INPUT -p tcp --dport 8443 -j DROP")
            self.env.exec(c_px1, "iptables -A OUTPUT -p tcp --sport 8443 -j DROP")
            recovered_ms = 0.0
            deadline = t0 + 30.0
            saw_drop = False
            while time.monotonic() < deadline:
                r = self.env.exec(c_cn, "ping -c 1 -W 1 10.144.0.1", check=False)
                if r.returncode != 0:
                    saw_drop = True
                elif saw_drop or (time.monotonic() - t0) > 1.5:
                    recovered_ms = (time.monotonic() - t0) * 1000.0
                    break
                time.sleep(0.2)
            err = 0 if recovered_ms > 0 else 1
            return RunSample(
                value=recovered_ms,
                error_count=err,
                tunnel_tx_rx_verified=(err == 0),
            )

        self._alternating_ab(
            "B4c_syn_blackhole_failover",
            unit="ms",
            higher_is_better=False,
            run_variant=_run_b4c,
            fork_only=True,
        )

    # ------------------------------------------------------------------
    # Track B5: Multi-IX, Multi-Exit & NodeZone
    # ------------------------------------------------------------------
    def run_b5(self) -> None:
        # B5a: Dual-IX (ix-hk / ix-jp) failover time
        def _run_b5a(variant: str, _i: int) -> RunSample:
            self.env.reset_topology()
            net_hk = self.env.create_network("b5a-hk", "172.30.40.0/24")
            net_jp = self.env.create_network("b5a-jp", "172.30.41.0/24")
            bdir = self._bin_for(variant)

            c_hk = self.env.start_container("ix-hk", net_hk, "172.30.40.3", bin_dir=bdir)
            c_jp = self.env.start_container("ix-jp", net_jp, "172.30.41.3", bin_dir=bdir)
            c_a = self.env.start_container("node-a", net_hk, "172.30.40.2", bin_dir=bdir)
            self.env.connect_network(c_a, net_jp, "172.30.41.2")
            c_b = self.env.start_container("node-b", net_hk, "172.30.40.4", bin_dir=bdir)
            self.env.connect_network(c_b, net_jp, "172.30.41.4")

            # Make ix-hk lower latency so it is preferred initially
            self.env.apply_tc(c_jp, "eth0", ["tc qdisc add dev eth0 root netem delay 20ms"])

            for c, name, ip in ((c_hk, "ix-hk", "10.144.0.11"), (c_jp, "ix-jp", "10.144.0.12")):
                self.env.start_easytier(
                    c,
                    make_base_toml(
                        hostname=name,
                        ipv4=ip,
                        listeners=["tcp://0.0.0.0:11010"],
                        flags={"no_tun": True},
                    ),
                )
            for c, name, ip in ((c_a, "node-a", "10.144.0.1"), (c_b, "node-b", "10.144.0.2")):
                self.env.start_easytier(
                    c,
                    make_base_toml(
                        hostname=name,
                        ipv4=ip,
                        peers=["tcp://172.30.40.3:11010", "tcp://172.30.41.3:11010"],
                        flags={"disable_p2p": True},
                    ),
                )
            self.env.wait_peer_connected(c_b, "10.144.0.1")

            t0 = time.monotonic()
            self.env.exec(c_hk, "pkill -9 easytier-core || true", check=False)
            recovered_ms = 0.0
            deadline = t0 + 30.0
            while time.monotonic() < deadline:
                r = self.env.exec(c_b, "ping -c 1 -W 1 10.144.0.1", check=False)
                if r.returncode == 0 and (time.monotonic() - t0) > 0.5:
                    recovered_ms = (time.monotonic() - t0) * 1000.0
                    break
                time.sleep(0.2)
            err = 0 if recovered_ms > 0 else 1
            return RunSample(recovered_ms, error_count=err, tunnel_tx_rx_verified=(err == 0))

        self._alternating_ab(
            "B5a_dual_ix_failover",
            unit="ms",
            higher_is_better=False,
            run_variant=_run_b5a,
        )

        # B5b: Multi-exit (exit-hk / exit-jp) with real external target container (NOT lo!)
        def _run_b5b(variant: str, _i: int) -> RunSample:
            self.env.reset_topology()
            net_wan = self.env.create_network("b5b-wan", "172.30.42.0/24")
            net_ext = self.env.create_network("b5b-ext", "172.30.43.0/24")
            bdir = self._bin_for(variant)

            c_cli = self.env.start_container("exit-cli", net_wan, "172.30.42.2", bin_dir=bdir)
            c_hk = self.env.start_container("exit-hk", net_wan, "172.30.42.3", bin_dir=bdir)
            self.env.connect_network(c_hk, net_ext, "172.30.43.3")
            c_jp = self.env.start_container("exit-jp", net_wan, "172.30.42.4", bin_dir=bdir)
            self.env.connect_network(c_jp, net_ext, "172.30.43.4")
            c_ext = self.env.start_container("ext-target", net_ext, "172.30.43.10")

            for c, name, ip in ((c_hk, "exit-hk", "10.144.0.11"), (c_jp, "exit-jp", "10.144.0.12")):
                self.env.start_easytier(
                    c,
                    make_base_toml(
                        hostname=name,
                        ipv4=ip,
                        listeners=["udp://0.0.0.0:11010"],
                        flags={"enable_exit_node": True},
                        extra_sections='[[proxy_network]]\ncidr = "172.30.43.0/24"',
                    ),
                )
            self.env.start_easytier(
                c_cli,
                make_base_toml(
                    hostname="exit-cli",
                    ipv4="10.144.0.2",
                    peers=["udp://172.30.42.3:11010", "udp://172.30.42.4:11010"],
                    exit_nodes=["10.144.0.11", "10.144.0.12"],
                ),
            )
            self.env.wait_peer_connected(c_cli, "10.144.0.11")
            self.env.start_iperf3_server(c_ext, bind_ip="172.30.43.10")
            return self._measure_iperf_over_tunnel(
                c_cli, "172.30.43.10", streams=4, duration=self.iperf_time
            )

        self._alternating_ab(
            "B5b_multi_exit_ext_target",
            unit="Mbps",
            higher_is_better=True,
            run_variant=_run_b5b,
        )

        # B5c: NodeZone fail_closed=true zero direct-packet leak
        def _run_b5c(variant: str, _i: int) -> RunSample:
            self.env.reset_topology()
            net = self.env.create_network("b5c-zone", "172.30.44.0/24")
            bdir = self._bin_for(variant)

            c_cn = self.env.start_container("zone-cn", net, "172.30.44.2", bin_dir=bdir)
            c_jp = self.env.start_container("zone-jp", net, "172.30.44.3", bin_dir=bdir)
            c_gw = self.env.start_container("border-hk", net, "172.30.44.4", bin_dir=bdir)

            # Count any direct packets sent from zone-cn -> zone-jp:11010
            self.env.exec(c_cn, "iptables -I OUTPUT 1 -d 172.30.44.3 -p udp --dport 11010 -j ACCEPT")
            self.env.exec(c_cn, "iptables -I OUTPUT 1 -d 172.30.44.3 -p tcp --dport 11010 -j ACCEPT")

            self.env.start_easytier(
                c_gw,
                make_base_toml(
                    hostname="border-hk",
                    ipv4="10.144.0.10",
                    listeners=["tcp://0.0.0.0:11010"],
                    flags={"no_tun": True},
                ),
                env_vars={"ET_NODE_ZONE": "border-hk"},
            )
            self.env.start_easytier(
                c_jp,
                make_base_toml(
                    hostname="zone-jp",
                    ipv4="10.144.0.1",
                    listeners=["udp://0.0.0.0:11010", "tcp://0.0.0.0:11010"],
                    peers=["tcp://172.30.44.4:11010"],
                ),
                env_vars={"ET_NODE_ZONE": "jp", "ET_ZONE_FAIL_CLOSED": "true"},
            )
            self.env.start_easytier(
                c_cn,
                make_base_toml(
                    hostname="zone-cn",
                    ipv4="10.144.0.2",
                    listeners=["udp://0.0.0.0:11010"],
                    peers=["tcp://172.30.44.4:11010"],
                ),
                env_vars={"ET_NODE_ZONE": "cn", "ET_ZONE_FAIL_CLOSED": "true"},
            )
            self.env.wait_peer_connected(c_cn, "10.144.0.1")
            # Generate traffic for 5s so auto-P2P would trigger if zone gate failed
            self.env.exec(c_cn, "ping -c 10 -i 0.5 10.144.0.1", check=False)

            out = self.env.exec(c_cn, "iptables -L OUTPUT -v -n -x", check=False).stdout
            leaked_pkts = 0
            for line in out.splitlines():
                if "172.30.44.3" in line:
                    parts = line.split()
                    if parts and parts[0].isdigit():
                        leaked_pkts += int(parts[0])
            return RunSample(
                value=float(leaked_pkts),
                error_count=1 if leaked_pkts > 0 else 0,
                tunnel_tx_rx_verified=True,
                extra={"direct_leaked_packets": leaked_pkts},
            )

        self._alternating_ab(
            "B5c_nodezone_fail_closed_leaks",
            unit="pkts",
            higher_is_better=False,
            run_variant=_run_b5c,
            fork_only=True,
        )

    # ------------------------------------------------------------------
    # Track B6: PQC Handshake & Handoff
    # ------------------------------------------------------------------
    def run_b6(self) -> None:
        # B6a: Cold handshake latency (TCP & UDP MTU 1280, median of 10)
        for proto, mtu in (("tcp", 1500), ("udp", 1280)):
            def _run_b6a(variant: str, _i: int, p: str = proto, link_mtu: int = mtu) -> RunSample:
                latencies: List[float] = []
                errs = 0
                for _trial in range(10):
                    self.env.reset_topology()
                    net = self.env.create_network("b6a", "172.30.50.0/24")
                    bdir = self._bin_for(variant)
                    c_a = self.env.start_container("pqc-a", net, "172.30.50.2", bin_dir=bdir)
                    c_b = self.env.start_container("pqc-b", net, "172.30.50.3", bin_dir=bdir)
                    if link_mtu != 1500:
                        self.env.exec(c_a, f"ip link set dev eth0 mtu {link_mtu}")
                        self.env.exec(c_b, f"ip link set dev eth0 mtu {link_mtu}")
                    self.env.start_easytier(
                        c_a,
                        make_base_toml(
                            hostname="pqc-a",
                            ipv4="10.144.0.1",
                            listeners=[f"{p}://0.0.0.0:11010"],
                        ),
                    )
                    time.sleep(0.5)
                    t0 = time.monotonic()
                    self.env.start_easytier(
                        c_b,
                        make_base_toml(
                            hostname="pqc-b",
                            ipv4="10.144.0.2",
                            peers=[f"{p}://172.30.50.2:11010"],
                        ),
                    )
                    try:
                        self.env.wait_peer_connected(c_b, "10.144.0.1", timeout_s=15.0)
                        latencies.append((time.monotonic() - t0) * 1000.0)
                    except TimeoutError:
                        errs += 1
                med = statistics.median(latencies) if latencies else 0.0
                return RunSample(
                    value=med,
                    error_count=errs,
                    tunnel_tx_rx_verified=(len(latencies) > 0),
                    extra={"trials_ms": [round(x, 1) for x in latencies]},
                )

            self._alternating_ab(
                f"B6a_pqc_cold_handshake_{proto}_mtu{mtu}",
                unit="ms",
                higher_is_better=False,
                run_variant=_run_b6a,
            )

        # B6b: Active-flow relay -> direct handoff zero-disconnect check
        def _run_b6b(variant: str, _i: int) -> RunSample:
            self.env.reset_topology()
            net = self.env.create_network("b6b", "172.30.51.0/24")
            bdir = self._bin_for(variant)

            c_r = self.env.start_container("handoff-relay", net, "172.30.51.10", bin_dir=bdir)
            c_a = self.env.start_container("handoff-a", net, "172.30.51.2", bin_dir=bdir)
            c_b = self.env.start_container("handoff-b", net, "172.30.51.3", bin_dir=bdir)

            # Initially block direct UDP between A and B so flow starts over relay
            self.env.exec(c_b, "iptables -I OUTPUT 1 -d 172.30.51.2 -j DROP")

            self.env.start_easytier(
                c_r,
                make_base_toml(
                    hostname="handoff-relay",
                    ipv4="10.144.0.10",
                    listeners=["tcp://0.0.0.0:11010"],
                    flags={"no_tun": True},
                ),
            )
            self.env.start_easytier(
                c_a,
                make_base_toml(
                    hostname="handoff-a",
                    ipv4="10.144.0.1",
                    listeners=["udp://0.0.0.0:11010"],
                    peers=["tcp://172.30.51.10:11010"],
                ),
            )
            self.env.start_easytier(
                c_b,
                make_base_toml(
                    hostname="handoff-b",
                    ipv4="10.144.0.2",
                    listeners=["udp://0.0.0.0:11010"],
                    peers=["tcp://172.30.51.10:11010"],
                ),
            )
            self.env.wait_peer_connected(c_b, "10.144.0.1")
            self.env.start_iperf3_server(c_a, bind_ip="10.144.0.1")

            # Unblock direct path mid-flow to trigger relay -> direct handoff
            def _unblock_later() -> None:
                time.sleep(3.0)
                self.env.exec(c_b, "iptables -D OUTPUT -d 172.30.51.2 -j DROP", check=False)

            threading.Thread(target=_unblock_later, daemon=True).start()
            return self._measure_iperf_over_tunnel(
                c_b, "10.144.0.1", streams=2, duration=max(10, self.iperf_time)
            )

        self._alternating_ab(
            "B6b_relay_to_direct_handoff",
            unit="Mbps",
            higher_is_better=True,
            run_variant=_run_b6b,
        )

    # ------------------------------------------------------------------
    # Track B8: Real OSPF multi-hop, NodeZone gating, failover, strict PQC
    #
    #   home(cn) -- tencent(cn) -- ix-jp / ix-hk (no_tun) -- jp-node / hk-node
    #   home also shares a network with ix-jp: only policy may keep it off.
    # ------------------------------------------------------------------

    # link name -> (subnet octet, end A, end B, one-way netem delay ms).
    # End A is host .2, end B is host .3.
    B8_LINKS: Dict[str, Tuple[int, str, str, int]] = {
        "home-tc": (80, "home", "tencent", 5),
        "home-ixjp": (81, "home", "ix-jp", 1),
        "tc-ixjp": (82, "tencent", "ix-jp", 10),
        "tc-ixhk": (83, "tencent", "ix-hk", 10),
        "ixjp-jp": (84, "ix-jp", "jp-node", 5),
        "ixjp-hk": (85, "ix-jp", "hk-node", 40),
        "ixhk-jp": (86, "ix-hk", "jp-node", 40),
        "ixhk-hk": (87, "ix-hk", "hk-node", 5),
    }
    # name -> (vpn ip, zone, manually dialed [(link, peer end)], extra flags)
    B8_NODES: Dict[str, Tuple[str, str, List[Tuple[str, str]], Dict[str, Any]]] = {
        "tencent": ("10.144.0.2", "cn", [("tc-ixjp", "ix-jp"), ("tc-ixhk", "ix-hk")], {}),
        "ix-jp": ("10.144.0.11", "ix-jp", [], {"no_tun": True}),
        "ix-hk": ("10.144.0.12", "ix-hk", [], {"no_tun": True}),
        "jp-node": ("10.144.0.21", "jp", [("ixjp-jp", "ix-jp"), ("ixhk-jp", "ix-hk")], {}),
        "hk-node": ("10.144.0.22", "hk", [("ixjp-hk", "ix-jp"), ("ixhk-hk", "ix-hk")], {}),
        "home": ("10.144.0.1", "cn", [("home-tc", "tencent")], {}),
    }
    B8_SECURE = "[secure_mode]\nenabled = true"
    B8_PREFERRED_IX = {"jp-node": "ix-jp", "hk-node": "ix-hk"}
    B8_CASES: Dict[str, Tuple[str, bool]] = {
        "B8a_home_reach_jp_hk_rtt": ("ms", False),
        "B8b_home_ix_underlay_packets": ("pkts", False),
        "B8c_path_via_expected_ix": ("pass", True),
        "B8d_ixjp_kill_failover": ("ms", False),
        "B8e_multihop_throughput": ("Mbps", True),
        "B8f_require_pqc_rejects_upstream": ("rejected", True),
    }

    @classmethod
    def _b8_ip(cls, link: str, node: str) -> str:
        octet, a, b, _ = cls.B8_LINKS[link]
        host = {a: 2, b: 3}[node]
        return f"172.30.{octet}.{host}"

    def _b8_cli(self, container: str, what: str) -> Dict[str, Dict[str, Any]]:
        """`easytier-cli -o json <what>` rows keyed by hostname."""
        res = self.env.exec(
            container, f"/opt/easytier/easytier-cli -o json {what} 2>/dev/null", check=False
        )
        try:
            data = json.loads(res.stdout)
        except ValueError:
            return {}
        if not isinstance(data, list):
            return {}
        return {r["hostname"]: r for r in data if isinstance(r, dict) and "hostname" in r}

    def _b8_hops(
        self, c: Dict[str, str], targets: Sequence[str]
    ) -> Dict[str, Dict[str, str]]:
        destinations = {"home": targets, "tencent": targets,
                        **{target: ("home",) for target in targets}}
        hops = {}
        for src, peers in destinations.items():
            routes = self._b8_cli(c[src], "route")
            hops[src] = {dst: routes.get(dst, {}).get("next_hop_hostname", "-") for dst in peers}
        return hops

    @staticmethod
    def _b8_expected_hops(ixes: Dict[str, str]) -> Dict[str, Dict[str, str]]:
        return {
            "home": dict.fromkeys(ixes, "tencent"),
            "tencent": ixes,
            **{target: {"home": ix} for target, ix in ixes.items()},
        }

    def _b8_wait(self, what: str, probe: Callable[[], bool], timeout_s: float) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if probe():
                return True
            time.sleep(0.5)
        print(f"  [b8] timed out after {timeout_s:.0f}s waiting for {what}")
        return False

    def _b8_uplink_counters(self, tencent: str) -> Dict[Tuple[str, str], int]:
        paths = {}
        for ix, link in (("ix-jp", "tc-ixjp"), ("ix-hk", "tc-ixhk")):
            dev = self.env.get_iface_for_ip(tencent, self._b8_ip(link, "tencent"))
            for direction in ("tx", "rx"):
                paths[ix, direction] = f"/sys/class/net/{dev}/statistics/{direction}_bytes"
        values = self.env.exec(tencent, ["cat", *paths.values()]).stdout.split()
        return dict(zip(paths, map(int, values), strict=True))

    def _b8_uplink_deltas(
        self, tencent: str, before: Dict[Tuple[str, str], int]
    ) -> Dict[str, Dict[str, int]]:
        after = self._b8_uplink_counters(tencent)
        return {
            ix: {d: after[ix, d] - before[ix, d] for d in ("tx", "rx")}
            for ix in ("ix-jp", "ix-hk")
        }

    def _b8_packets(self, container: str, chain: str, ip: str) -> int:
        out = self.env.exec(container, ["iptables-save", "-c", "-t", "filter"]).stdout
        direction = "-s" if chain == "INPUT" else "-d"
        rule = re.search(
            rf"^\[(\d+):\d+\] -A {chain} {direction} {re.escape(ip)}/32(?: |$)",
            out, re.MULTILINE,
        )
        if rule is None:
            raise RuntimeError(f"Missing packet counter on {container} {chain} {ip}")
        return int(rule[1])

    def _b8_build(self) -> Dict[str, str]:
        self.env.reset_topology()
        nets = {
            link: self.env.create_network(f"b8-{link}", f"172.30.{spec[0]}.0/24")
            for link, spec in self.B8_LINKS.items()
        }
        c: Dict[str, str] = {}
        for link, (_octet, a, b, delay) in self.B8_LINKS.items():
            for node in (a, b):
                ip = self._b8_ip(link, node)
                if node not in c:
                    c[node] = self.env.start_container(node, nets[link], ip, bin_dir=self.fork_bin)
                else:
                    self.env.connect_network(c[node], nets[link], ip)
                dev = self.env.get_iface_for_ip(c[node], ip)
                self.env.exec(c[node], f"tc qdisc add dev {dev} root netem delay {delay}ms")

        # Some docker hosts (OrbStack) route between bridge networks through the default
        # gateway. Drop it so only the links above exist.
        for cont in c.values():
            self.env.exec(cont, "while ip route del default 2>/dev/null; do :; done")

        # Preconditions: only the links above exist, and home really can reach ix-jp.
        far = self._b8_ip("ixjp-jp", "jp-node")
        if self.env.exec(c["home"], f"ping -c 1 -W 1 {far}", check=False).returncode == 0:
            raise RuntimeError("home reaches jp-node's underlay directly; networks not isolated")
        ix_direct = self._b8_ip("home-ixjp", "ix-jp")
        self.env.exec(c["home"], f"ping -c 1 -W 1 {ix_direct}")
        # Installed before any easytier process starts, so the counters see every packet.
        self.env.exec(c["home"], f"iptables -A OUTPUT -d {ix_direct}")
        self.env.exec(c["home"], f"iptables -A INPUT -s {ix_direct}")

        for node, (vpn_ip, zone, dials, flags) in self.B8_NODES.items():
            env = {"ET_NODE_ZONE": zone}
            if node == "home":
                env["ET_ZONE_FAIL_CLOSED"] = "true"
                env["ET_ALLOW_BORDER_P2P"] = "false"
            if node in ("home", "tencent"):
                env["ET_REQUIRE_PQC"] = "true"
            self.env.start_easytier(
                c[node],
                make_base_toml(
                    hostname=node,
                    ipv4=vpn_ip,
                    listeners=["udp://0.0.0.0:11010"],
                    peers=[f"udp://{self._b8_ip(link, end)}:11010" for link, end in dials],
                    flags=flags,
                    extra_sections=self.B8_SECURE,
                ),
                env_vars=env,
            )
        return c

    def _b8_failover(self, c: Dict[str, str], target_ip: str) -> RunSample:
        """Measure from the kill request to the first reply to a post-kill probe."""
        home = c["home"]
        self.env.exec(
            home, f"exec stdbuf -oL ping -D -i 0.05 -w 180 {target_ip} >/tmp/failover.log 2>&1",
            detach=True,
        )

        def replies() -> List[Tuple[float, float]]:
            log = self.env.exec(home, "cat /tmp/failover.log", check=False).stdout
            return [(float(ts), float(rtt)) for ts, rtt in re.findall(
                r"^\[([0-9.]+)\] .*icmp_seq=\d+ ttl=\d+ time=([0-9.]+) ms$",
                log, re.MULTILINE,
            )]

        target = ("jp-node",)
        before = self._b8_expected_hops({"jp-node": "ix-jp"})

        def _active_jp_path() -> bool:
            if self._b8_hops(c, target) != before:
                return False
            last_replies = replies()
            now = float(self.env.exec(home, "date +%s.%N").stdout)
            return bool(last_replies and now - last_replies[-1][0] < 1.0)

        try:
            if not self._b8_wait("live jp-node path via ix-jp", _active_jp_path, 45.0):
                return RunSample(0.0, error_count=1, extra={
                    "next_hops_before": self._b8_hops(c, target),
                    "error": "preferred path unavailable before kill",
                })

            t_kill = float(self.env.exec(home, "date +%s.%N").stdout)
            run_cmd(["docker", "kill", c["ix-jp"]])
            t_stopped = float(self.env.exec(home, "date +%s.%N").stdout)
            resumed: List[Tuple[float, float]] = []

            def _resumed() -> bool:
                # A reply to an in-flight pre-kill request does not prove failover.
                resumed[:] = [(ts, rtt) for ts, rtt in replies() if ts - rtt / 1000 > t_stopped]
                return bool(resumed)

            recovered = self._b8_wait("reply to a post-kill probe", _resumed, 120.0)
            after = self._b8_expected_hops({"jp-node": "ix-hk"})
            rerouted = self._b8_wait(
                "jp-node path via ix-hk", lambda: self._b8_hops(c, target) == after, 30.0
            )
            ts, rtt = resumed[0] if recovered else (t_kill, 0.0)
            ok = recovered and rerouted
            return RunSample((ts - t_kill) * 1000, error_count=int(not ok),
                             tunnel_tx_rx_verified=ok, extra={
                "next_hops_before": before,
                "next_hops_after": self._b8_hops(c, target),
                "first_reply_rtt_ms": rtt,
                "probe_interval_ms": 50,
            })
        finally:
            self.env.exec(home, "pkill -x ping", check=False)

    def _b8_topology_run(self, out: Dict[str, RunSample]) -> None:
        def record(case: str, value: float, ok: bool, **extra: Any) -> None:
            out[case] = RunSample(
                value, error_count=int(not ok), tunnel_tx_rx_verified=ok, extra=extra
            )

        preferred = self.B8_PREFERRED_IX
        targets = tuple(preferred)
        c = self._b8_build()
        vpn = {n: spec[0] for n, spec in self.B8_NODES.items()}
        # Give the background auto-connect tasks time to try the shared underlay.
        time.sleep(15.0)
        expected = self._b8_expected_hops(preferred)
        converged = self._b8_wait(
            "preferred routes in both directions", lambda: self._b8_hops(c, targets) == expected, 90.0
        )

        pings = {n: self.env.run_ping_20hz(c["home"], vpn[n], count=40) for n in targets}
        record(
            "B8a_home_reach_jp_hk_rtt",
            pings["jp-node"]["p50_ms"],
            all(p["received"] == 40 and p["loss_pct"] == 0 for p in pings.values()),
            pings=pings,
        )

        # (c) Route tables and traffic counters confirm both directions of each path.
        hops = self._b8_hops(c, targets)
        link_bytes = {}
        for node in targets:
            before = self._b8_uplink_counters(c["tencent"])
            self.env.exec(c["home"], f"ping -q -i 0.01 -c 400 -s 1172 -W 2 {vpn[node]}", check=False)
            link_bytes[node] = self._b8_uplink_deltas(c["tencent"], before)
        ok = (
            converged
            and hops == expected
            and all(
                all(value > 400_000 for value in counts.values()) if ix == preferred[node]
                else all(value < 100_000 for value in counts.values())
                for node, uplinks in link_bytes.items()
                for ix, counts in uplinks.items()
            )
        )
        record(
            "B8c_path_via_expected_ix", float(ok), ok,
            next_hops=hops, tencent_link_bytes=link_bytes,
        )

        routes = self._b8_cli(c["home"], "route")
        peers = self._b8_cli(c["home"], "peer")
        seen = {
            n: {
                "next_hop": routes.get(n, {}).get("next_hop_hostname", "-"),
                "next_hop_lat_first": routes.get(n, {}).get("next_hop_hostname_lat_first", "-"),
                "cost": peers.get(n, {}).get("cost", "-"),
                "tunnel": peers.get(n, {}).get("tunnel_proto", "-"),
            }
            for n in ("ix-jp", "ix-hk", "jp-node", "hk-node")
        }
        ix_direct = self._b8_ip("home-ixjp", "ix-jp")
        underlay = sum(self._b8_packets(c["home"], chain, ix_direct) for chain in ("INPUT", "OUTPUT"))
        ok = underlay == 0 and all(
            v["next_hop"] == v["next_hop_lat_first"] == "tencent"
            and v["cost"].startswith("relay") and not v["tunnel"]
            for v in seen.values()
        )
        record("B8b_home_ix_underlay_packets", float(underlay), ok, home_view=seen)

        out["B8d_ixjp_kill_failover"] = self._b8_failover(c, vpn["jp-node"])

    def _b8_throughput(self) -> RunSample:
        # Bulk traffic changes link-quality costs. Measure it on a fresh topology so
        # failover starts on the preferred path.
        c = self._b8_build()
        dst = "jp-node"
        vpn_ip = self.B8_NODES[dst][0]
        expected = self._b8_expected_hops({dst: "ix-jp"})
        if not self._b8_wait("throughput path", lambda: self._b8_hops(c, (dst,)) == expected, 90.0):
            return RunSample(0.0, error_count=1, extra={"next_hops": self._b8_hops(c, (dst,))})

        self.env.start_iperf3_server(c[dst], bind_ip=vpn_ip)
        before = self._b8_uplink_counters(c["tencent"])
        sample = self._measure_iperf_over_tunnel(
            c["home"], vpn_ip, streams=4, duration=self.iperf_time, cpu_container=c["tencent"]
        )
        link_bytes = self._b8_uplink_deltas(c["tencent"], before)
        sent_bytes = sample.value * 1e6 * self.iperf_time / 8
        via_tencent = sum(link["tx"] for link in link_bytes.values()) > sent_bytes / 2
        sample.tunnel_tx_rx_verified &= via_tencent
        if sample.value <= 0 or not sample.tunnel_tx_rx_verified:
            sample.error_count += 1
        sample.extra["tencent_link_bytes"] = link_bytes
        return sample

    def _b8_hub_dial(self, *, strict: bool, hub_secure: bool) -> Tuple[Dict[str, bool], Dict[str, int]]:
        """Fork and stock upstream nodes dial a fork hub named tencent.

        Record peer visibility and UDP dial packets received by the hub for each dialer.
        """
        self.env.reset_topology()
        net = self.env.create_network("b8-up", "172.30.88.0/24")
        hub = self.env.start_container("tencent", net, "172.30.88.2", bin_dir=self.fork_bin)
        dialers = {"up-legacy": (self.upstream_bin, False)}
        if hub_secure:
            dialers["fork-peer"] = (self.fork_bin, True)
            dialers["up-noise"] = (self.upstream_bin, True)
        ips = {name: f"172.30.88.{3 + i}" for i, name in enumerate(dialers)}
        conts = {
            name: self.env.start_container(name, net, ips[name], bin_dir=bdir)
            for name, (bdir, _) in dialers.items()
        }
        for address in ips.values():
            self.env.exec(hub, f"iptables -A INPUT -s {address} -p udp --dport 11010")
        self.env.start_easytier(
            hub,
            make_base_toml(
                hostname="tencent", ipv4="10.144.0.2", listeners=["udp://0.0.0.0:11010"],
                extra_sections=self.B8_SECURE if hub_secure else "",
            ),
            env_vars={"ET_REQUIRE_PQC": str(strict).lower()},
        )
        for i, (name, (_, secure)) in enumerate(dialers.items()):
            self.env.start_easytier(
                conts[name],
                make_base_toml(
                    hostname=name, ipv4=f"10.144.0.{31 + i}",
                    peers=["udp://172.30.88.2:11010"], flags={"disable_p2p": True},
                    extra_sections=self.B8_SECURE if secure else "",
                ),
            )

        def peer_views() -> Dict[str, Dict[str, Dict[str, Any]]]:
            return {
                name: self._b8_cli(container, "peer")
                for name, container in {"tencent": hub, **conts}.items()
            }

        expected = {"fork-peer"} if hub_secure else set()
        if not strict:
            expected.add("up-noise" if hub_secure else "up-legacy")

        def ready() -> bool:
            views = peer_views()
            return all(views[n].get(n, {}).get("cost") == "Local" for n in views) and all(
                n in views["tencent"] and "tencent" in views[n] for n in expected
            )

        if not self._b8_wait("PQC dialers and expected peers", ready, 30.0):
            raise RuntimeError(f"PQC peer views did not converge (strict={strict}, secure={hub_secure})")
        if strict:
            time.sleep(15.0)
        views = peer_views()
        if any(views[n].get(n, {}).get("cost") != "Local" for n in views):
            raise RuntimeError(f"PQC peer CLI unavailable (strict={strict}, secure={hub_secure})")
        connected = {
            name: name in views["tencent"] or "tencent" in views[name] for name in dialers
        }
        packets = {name: self._b8_packets(hub, "INPUT", address) for name, address in ips.items()}
        return connected, packets

    def _b8_pqc_run(self) -> RunSample:
        # Controls (strict off) prove each upstream config can connect to that hub at all.
        observations = {
            f"{'strict' if strict else 'control'}_{'secure' if secure else 'plain'}_hub":
                self._b8_hub_dial(strict=strict, hub_secure=secure)
            for secure in (True, False)
            for strict in (False, True)
        }
        want = {
            "control_secure_hub": {"up-legacy": False, "fork-peer": True, "up-noise": True},
            "strict_secure_hub": {"up-legacy": False, "fork-peer": True, "up-noise": False},
            "control_plain_hub": {"up-legacy": True},
            "strict_plain_hub": {"up-legacy": False},
        }
        got = {case: connected for case, (connected, _) in observations.items()}
        dial_packets = {case: packets for case, (_, packets) in observations.items()}
        rejected = sum(
            dial_packets[case][name] > 0 and not got[case][name]
            for case, name in (("strict_secure_hub", "up-noise"), ("strict_plain_hub", "up-legacy"))
        )
        ok = got == want and all(count > 0 for packets in dial_packets.values() for count in packets.values())
        return RunSample(float(rejected), error_count=int(not ok), tunnel_tx_rx_verified=ok,
                         extra={**got, "dial_packets": dial_packets})

    def run_b8(self) -> None:
        collected: Dict[str, List[RunSample]] = {case: [] for case in self.B8_CASES}
        for run_idx in range(self.runs):
            print(f"\n=== [B8] run {run_idx + 1}/{self.runs} ===")
            results: Dict[str, RunSample] = {}
            try:
                self._b8_topology_run(results)
            except Exception as exc:
                print(f"  topology ERROR ({exc})")
                if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                    print(exc.stderr.strip())
            try:
                results["B8e_multihop_throughput"] = self._b8_throughput()
            except Exception as exc:
                print(f"  throughput ERROR ({exc})")
                if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                    print(exc.stderr.strip())
            try:
                results["B8f_require_pqc_rejects_upstream"] = self._b8_pqc_run()
            except Exception as exc:
                print(f"  pqc ERROR ({exc})")
                if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                    print(exc.stderr.strip())
            for case, (unit, _) in self.B8_CASES.items():
                sample = results.get(case) or RunSample(0.0, error_count=1, extra={"error": "not run"})
                collected[case].append(sample)
                verdict = "FAIL" if sample.error_count else "ok"
                print(f"  {verdict:<4} {case}: {sample.value:.2f} {unit} {sample.extra}")
                if sample.error_count:
                    self.assertion_failures.append(f"{case} run {run_idx + 1}")
        for case, (unit, higher) in self.B8_CASES.items():
            self.results[case] = {
                "fork": aggregate_samples(collected[case], unit=unit, higher_is_better=higher)
            }

    # ------------------------------------------------------------------
    # Track B7: Soak (--soak)
    # ------------------------------------------------------------------
    def run_b7_soak(self) -> None:
        def _run_soak(variant: str, _i: int) -> RunSample:
            _a, c_b = self._setup_2node_p2p(variant, netem_args="delay 25ms loss 0.5%")
            rss_before = int(
                self.env.exec(
                    c_b,
                    "pid=$(pgrep -x easytier-core | head -n1); ps -o rss= -p $pid 2>/dev/null || echo 0",
                    check=False,
                ).stdout.strip()
                or 0
            )
            sample = self._measure_iperf_over_tunnel(
                c_b, "10.144.0.1", streams=4, duration=self.soak_duration
            )
            rss_after = int(
                self.env.exec(
                    c_b,
                    "pid=$(pgrep -x easytier-core | head -n1); ps -o rss= -p $pid 2>/dev/null || echo 0",
                    check=False,
                ).stdout.strip()
                or 0
            )
            sample.extra["rss_kb_before"] = rss_before
            sample.extra["rss_kb_after"] = rss_after
            sample.extra["rss_kb_delta"] = rss_after - rss_before
            return sample

        self._alternating_ab(
            f"B7_soak_{self.soak_duration}s",
            unit="Mbps",
            higher_is_better=True,
            run_variant=_run_soak,
        )


# ---------------------------------------------------------------------------
# Scoreboard Rendering & Comparison
# ---------------------------------------------------------------------------

def render_markdown_scoreboard(payload: Dict[str, Any]) -> str:
    meta = payload["meta"]
    lines = [
        "# EasyTier Fork Benchmark Scoreboard",
        "",
        f"- **Timestamp**: `{meta['timestamp']}`",
        f"- **Fork Commit**: `{meta['fork_commit']}`",
        f"- **Upstream Ref**: `{meta['upstream_ref']}` (`{meta['upstream_commit']}`)",
        f"- **Runs per Variant**: `{meta['runs']}` (alternating A/B/A/B)",
        f"- **Tracks**: `{', '.join(meta['tracks'])}`",
        "",
        "| Case | Unit | Raw | Upstream (med [min..max]) | Fork (med [min..max]) | Delta | Retrans (U/F) | CPU% (U/F) | Tun OK |",
        "|---|---|---:|---:|---:|---:|---:|---:|:---:|",
    ]
    for case_id, entry in payload["cases"].items():
        ref = entry.get("fork") or entry.get("upstream") or {}
        unit = ref.get("unit", "")
        higher = ref.get("higher_is_better", True)
        raw_s = f"{entry['raw']['median']:.2f}" if "raw" in entry else "-"
        up = entry.get("upstream")
        fk = entry.get("fork")
        up_s = f"{up['median']:.2f} [{up['min']:.2f}..{up['max']:.2f}]" if up else "-"
        fk_s = f"{fk['median']:.2f} [{fk['min']:.2f}..{fk['max']:.2f}]" if fk else "-"

        if up and fk and up["median"] > 0:
            pct = ((fk["median"] - up["median"]) / up["median"]) * 100.0
            good = pct >= 0 if higher else pct <= 0
            delta_s = f"{pct:+.1f}% {'✅' if good else '⚠️'}"
        else:
            delta_s = "-"

        ret_s = f"{up['retransmits'] if up else '-'}/{fk['retransmits'] if fk else '-'}"
        cpu_s = f"{up['easytier_cpu_pct'] if up else '-'}/{fk['easytier_cpu_pct'] if fk else '-'}"
        ok_flags = [v["tunnel_tx_rx_verified"] for k, v in entry.items() if k in ("upstream", "fork")]
        tun_s = "✅" if ok_flags and all(ok_flags) else "❌"
        lines.append(
            f"| `{case_id}` | {unit} | {raw_s} | {up_s} | {fk_s} | {delta_s} | {ret_s} | {cpu_s} | {tun_s} |"
        )
    lines.append("")
    return "\n".join(lines)


def print_compare_scoreboard(current: Dict[str, Any], prev_path: Path) -> None:
    prev = json.loads(prev_path.read_text(encoding="utf-8"))
    prev_cases = prev.get("cases", {})
    curr_cases = current.get("cases", {})

    print(f"\n{BOLD}{CYAN}=== Delta Scoreboard vs {prev_path.name} ==={RESET}")
    print(f"{'Case':<38} {'Prev Fork':>12} {'Curr Fork':>12} {'Delta':>12}")
    print("-" * 78)
    for case_id, entry in curr_cases.items():
        fk = entry.get("fork")
        p_fk = prev_cases.get(case_id, {}).get("fork")
        if not fk or not p_fk:
            continue
        prev_v = float(p_fk.get("median", 0.0))
        curr_v = float(fk.get("median", 0.0))
        higher = bool(fk.get("higher_is_better", True))
        if prev_v > 0:
            pct = ((curr_v - prev_v) / prev_v) * 100.0
            improved = (pct >= 0) if higher else (pct <= 0)
            color = GREEN if improved else RED
            delta_s = f"{color}{pct:+.1f}%{RESET}"
        else:
            delta_s = f"{YELLOW}n/a{RESET}"
        print(f"{case_id:<38} {prev_v:>12.2f} {curr_v:>12.2f} {delta_s:>21}")


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="EasyTier Fork Multi-Container Benchmark Harness (upstream vs fork)"
    )
    p.add_argument("--runs", type=int, default=5, help="Runs per variant in A/B/A/B order (default: 5)")
    p.add_argument(
        "--quick",
        action="store_true",
        help="Fast hillclimb shortcut: --runs 3 and 5s iperf3 duration",
    )
    p.add_argument("--iperf-time", type=int, default=10, help="iperf3 duration in seconds (default: 10)")
    p.add_argument(
        "--tracks",
        default="all",
        help="Comma-separated tracks from B1,B2,B3,B4,B5,B6,B8 or 'all' (default: all)",
    )
    p.add_argument("--soak", action="store_true", help="Also run Track B7 soak test")
    p.add_argument("--soak-duration", type=int, default=300, help="Soak duration in seconds (default: 300)")
    p.add_argument("--fork-bin", type=Path, default=DEFAULT_FORK_BIN, help="Directory with fork binaries")
    p.add_argument(
        "--upstream-bin", type=Path, default=DEFAULT_UPSTREAM_BIN, help="Directory with upstream binaries"
    )
    p.add_argument("--upstream-ref", default="main", help="Git ref for auto-building upstream (default: main)")
    p.add_argument(
        "--target",
        default=DEFAULT_TARGET,
        help=f"Rust zigbuild target triple (default: {DEFAULT_TARGET})",
    )
    p.add_argument("--image", default=DEFAULT_IMAGE, help=f"Docker image tag (default: {DEFAULT_IMAGE})")
    p.add_argument("--output-dir", type=Path, default=DEFAULT_RESULTS_DIR, help="Results output directory")
    p.add_argument("--compare", type=Path, default=None, help="Compare against a previous results JSON file")
    return p.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.quick:
        args.runs = 3
        args.iperf_time = 5

    if args.tracks.lower() == "all":
        selected_tracks = list(ALL_TRACKS)
    else:
        selected_tracks = [t.strip().upper() for t in args.tracks.split(",") if t.strip()]
        invalid = [t for t in selected_tracks if t not in ALL_TRACKS]
        if invalid:
            print(f"ERROR: unknown track(s): {', '.join(invalid)}", file=sys.stderr)
            return 2

    if args.soak:
        selected_tracks.append("B7")

    fork_bin = ensure_binaries(args.fork_bin, label="fork", target=args.target, source_dir=REPO_ROOT)
    upstream_bin = ensure_binaries(
        args.upstream_bin, label="upstream", target=args.target, git_ref=args.upstream_ref
    )

    run_id = uuid.uuid4().hex[:8]
    docker_env = DockerEnv(image=args.image, run_id=run_id, cpus="2")
    atexit.register(docker_env.cleanup)

    def _sig_handler(signum: int, _frame: Any) -> None:
        docker_env.cleanup()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    suite = BenchmarkSuite(
        docker_env,
        fork_bin=fork_bin,
        upstream_bin=upstream_bin,
        runs=args.runs,
        iperf_time=args.iperf_time,
        soak_duration=args.soak_duration,
    )

    try:
        track_dispatch: Dict[str, Callable[[], None]] = {
            "B1": suite.run_b1,
            "B2": suite.run_b2,
            "B3": suite.run_b3,
            "B4": suite.run_b4,
            "B5": suite.run_b5,
            "B6": suite.run_b6,
            "B8": suite.run_b8,
            "B7": suite.run_b7_soak,
        }
        for track in selected_tracks:
            track_dispatch[track]()
    finally:
        docker_env.cleanup()

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    payload = {
        "meta": {
            "timestamp": ts,
            "fork_commit": git_rev_short("HEAD"),
            "upstream_ref": args.upstream_ref,
            "upstream_commit": git_rev_short(args.upstream_ref),
            "runs": args.runs,
            "iperf_time": args.iperf_time,
            "tracks": selected_tracks,
            "target": args.target,
        },
        "cases": suite.results,
    }

    args.output_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.output_dir / f"bench-{ts}.json"
    md_path = args.output_dir / f"bench-{ts}.md"
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    md_text = render_markdown_scoreboard(payload)
    md_path.write_text(md_text, encoding="utf-8")

    print(f"\n[results] Wrote JSON     : {json_path}")
    print(f"[results] Wrote Markdown : {md_path}\n")
    print(md_text)

    if args.compare is not None:
        print_compare_scoreboard(payload, args.compare)

    if suite.assertion_failures:
        print("\n[FAIL] " + "\n[FAIL] ".join(suite.assertion_failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
