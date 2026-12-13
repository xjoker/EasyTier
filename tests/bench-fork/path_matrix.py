#!/usr/bin/env python3
"""Compare EasyTier's forwarding decisions with the shaped-path oracle."""

from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
from itertools import pairwise, product
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import statistics
import subprocess
import time
from uuid import uuid4

from bench import (
    DEFAULT_FORK_BIN, DEFAULT_IMAGE, DEFAULT_RESULTS_DIR, DEFAULT_TARGET,
    DEFAULT_UPSTREAM_BIN, REPO_ROOT, DockerEnv, make_base_toml, percentile, run_cmd,
)

PORT = 11010
MSS = 1280
IDLE_SECONDS = 60
POLL_SECONDS = 1
BINARIES = ("easytier-core", "easytier-cli")
UPSTREAM_SOURCE = Path.home() / "Developer/Repos/EasyTier/tests/bench-fork/bin/upstream"
VPN_IP = {
    "src": "10.144.0.2", "dst": "10.144.0.1", "relay-a": "10.144.0.3",
    "relay-b": "10.144.0.4", "relay-c": "10.144.0.5",
}
METRICS = ("latency", "bulk", "bulk_1")


@dataclass(frozen=True)
class Profile:
    combo: str
    rtt_ms: float
    mbps: float
    loss_pct: float = 0
    jitter_ms: float = 0

    def scores(self) -> dict[str, float]:
        loss = self.loss_pct / 100
        mathis = 1.22 * MSS * 8 / (self.rtt_ms * 1000 * math.sqrt(loss)) if loss else math.inf
        return {
            "latency": self.rtt_ms / (1 - loss) ** 2,
            "bulk": min(self.mbps, 4 * mathis),
            "bulk_1": min(self.mbps, mathis),
        }


COMBOS = {
    name: Profile(name, rtt, rate)
    for name, rtt, rate in (("LL", 15, 5), ("LH", 15, 500), ("HL", 120, 5), ("HH", 120, 500))
}


@dataclass(frozen=True)
class Candidate:
    name: str
    relays: tuple[str, ...]
    profile: Profile

    @property
    def hops(self) -> tuple[tuple[str, str], ...]:
        return tuple(pairwise(("src", *self.relays, "dst")))


@dataclass(frozen=True)
class Scenario:
    name: str
    paths: tuple[Candidate, ...]
    degraded_direct: Profile | None = None


def candidates(
    direct: Profile, a: Profile, b: Profile | None = None, *, chain: bool = False,
) -> tuple[Candidate, ...]:
    paths = [Candidate("direct", (), direct), Candidate("relay-a", ("relay-a",), a)]
    if b is not None:
        relays = ("relay-b", "relay-c") if chain else ("relay-b",)
        paths.append(Candidate("relay-b-chain" if chain else "relay-b", relays, b))
    return tuple(paths)


def scenarios() -> list[Scenario]:
    cases = []
    for direct, relay in product(COMBOS.values(), repeat=2):
        name = f"direct-{direct.combo}-relay-{relay.combo}"
        cases.append(Scenario(name, candidates(direct, relay)))
        # Select the lower-RTT path. Prefer the higher rate on a latency tie.
        fast = min((0, 1), key=lambda i: ((direct, relay)[i].rtt_ms, -(direct, relay)[i].mbps))
        for loss, jitter in product((0, 1, 5), (0, 20)):
            if loss or jitter:
                paths = list(candidates(direct, relay))
                paths[fast] = replace(paths[fast], profile=replace(
                    paths[fast].profile, loss_pct=loss, jitter_ms=jitter,
                ))
                cases.append(Scenario(f"{name}-loss{loss}-jitter{jitter}", tuple(paths)))

    for combos in product(COMBOS.values(), repeat=3):
        if len({p.combo for p in combos}) < 2:
            continue
        suffix = "-".join(p.combo for p in combos)
        cases.append(Scenario(f"three-{suffix}", candidates(*combos)))
        cases.append(Scenario(f"chain-{suffix}", candidates(*combos, chain=True)))

    direct = COMBOS["LH"]
    relay = replace(COMBOS["HH"], mbps=100)
    # Keep an observable cost difference before either relay has carried data.
    backup = replace(COMBOS["HL"], rtt_ms=240)
    paths = candidates(direct, relay, backup)
    cases.extend([
        Scenario("dynamic-rate2", paths, replace(direct, mbps=2)),
        Scenario("dynamic-loss10", paths, replace(direct, loss_pct=10)),
    ])
    return cases


QUICK = (
    "direct-LL-relay-HH",
    "direct-HH-relay-LH-loss5-jitter20",
    "chain-HL-LL-LH",
    "dynamic-rate2",
    "dynamic-loss10",
)


def oracle(paths: tuple[Candidate, ...]) -> dict:
    by_path = {path.name: path.profile.scores() for path in paths}
    result = {}
    for metric in METRICS:
        values = {name: scores[metric] for name, scores in by_path.items()}
        best = (min if metric == "latency" else max)(values.values())
        result[metric] = {
            "winners": [name for name, value in values.items() if math.isclose(value, best)],
            "best": best,
            "values": values,
        }
    return result


@dataclass(frozen=True)
class Endpoint:
    container: str
    interface: str


class Topology:
    def __init__(self, env: DockerEnv, paths: tuple[Candidate, ...], bin_dir: Path):
        self.env = env
        self.nodes = {}
        self.links: dict[str, list[tuple[Endpoint, Endpoint]]] = {}
        self.first_hops = {"DIRECT": "direct"}
        listeners = defaultdict(list)
        peers = defaultdict(list)
        attachments = defaultdict(list)
        block = int(env.run_id, 16) % 64 * 8
        hop_index = 0
        for path in paths:
            if path.relays:
                self.first_hops[path.relays[0]] = path.name
            for left, right in path.hops:
                slot = block + hop_index
                subnet = f"198.{18 + slot // 256}.{slot % 256}"
                network = env.create_network(f"hop{hop_index}", f"{subnet}.0/24")
                hop_index += 1
                endpoints = []
                for node, host in ((left, 2), (right, 3)):
                    ip = f"{subnet}.{host}"
                    if node in self.nodes:
                        env.connect_network(self.nodes[node], network, ip)
                    else:
                        self.nodes[node] = env.start_container(node, network, ip, bin_dir=bin_dir)
                    endpoints.append((node, ip))
                attachments[path.name].append(tuple(endpoints))
                listeners[right].append(f"udp://{subnet}.3:{PORT}")
                peers[left].append(f"udp://{subnet}.3:{PORT}")

        # Docker can renumber interfaces as networks are attached.
        devices = {}
        for node, container in self.nodes.items():
            addresses = json.loads(env.exec(container, ["ip", "-j", "-4", "addr"]).stdout)
            devices.update({
                (node, addr["local"]): Endpoint(container, dev["ifname"])
                for dev in addresses for addr in dev["addr_info"]
            })
        for path in paths:
            self.links[path.name] = [(devices[a], devices[b]) for a, b in attachments[path.name]]
            self.shape(path.name, path.profile)

        for node, container in reversed(list(self.nodes.items())):
            env.exec(container, ["sysctl", "-qw", "net.ipv4.ip_forward=0"])
            env.start_easytier(container, make_base_toml(
                hostname=node, ipv4=VPN_IP[node], network_name=f"path-matrix-{env.run_id}",
                listeners=listeners[node], peers=peers[node],
                flags={
                    "latency_first": True,
                    "bind_device": False,
                    "disable_p2p": True,
                    "disable_udp_hole_punching": True,
                    "disable_tcp_hole_punching": True,
                    "no_tun": node not in ("src", "dst"),
                },
            ))

    def shape(self, path: str, profile: Profile, *, operation="replace") -> None:
        hops = self.links[path]
        delay_ms = profile.rtt_ms / (2 * len(hops))
        jitter_ms = profile.jitter_ms / (2 * len(hops))
        loss_pct = 100 * (1 - (1 - profile.loss_pct / 100) ** (1 / len(hops)))
        # Keep roughly 30 ms of queue headroom beyond netem's delay.
        limit = max(32, math.ceil(profile.mbps * (delay_ms + jitter_ms + 30) * 1000 / (1300 * 8)))
        burst = max(4096, math.ceil(profile.mbps * 125))
        for hop in hops:
            for endpoint in hop:
                tc = ["tc", "qdisc", operation, "dev", endpoint.interface]
                self.env.exec(endpoint.container, [
                    *tc, "root", "handle", "1:", "tbf", "rate", f"{profile.mbps}mbit",
                    "burst", str(burst), "latency", "30ms",
                ])
                netem = [*tc, "parent", "1:1", "handle", "10:", "netem",
                         "limit", str(limit), "delay", f"{delay_ms:.6f}ms"]
                if jitter_ms:
                    netem.append(f"{jitter_ms:.6f}ms")
                self.env.exec(endpoint.container, [*netem, "loss", f"{loss_pct:.6f}%"])

    def routes(self, node: str) -> list[dict]:
        result = self.env.exec(
            self.nodes[node], ["/opt/easytier/easytier-cli", "-o", "json", "route", "list"],
            timeout=8,
        )
        return json.loads(result.stdout)

    def ready(self, settle: float) -> None:
        neighbors = {container: set() for container in self.nodes.values()}
        for hops in self.links.values():
            for a, b in hops:
                neighbors[a.container].add(b.container)
                neighbors[b.container].add(a.container)
        hostnames = {container: node for node, container in self.nodes.items()}
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            try:
                for node, container in self.nodes.items():
                    expected = {hostnames[c] for c in neighbors[container]}
                    direct = {
                        row["hostname"] for row in self.routes(node)
                        if row["next_hop_hostname"] == "DIRECT"
                    }
                    if direct - expected:
                        raise RuntimeError(f"{node} has unexpected direct peers {sorted(direct - expected)}")
                    if expected != direct:
                        break
                else:
                    time.sleep(settle)
                    self.env.exec(self.nodes["dst"], [
                        "iperf3", "-s", "-B", VPN_IP["dst"], "--rcv-timeout", "12000",
                    ], detach=True)
                    time.sleep(0.3)
                    return
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                pass
            time.sleep(1)
        logs = {
            node: self.env.exec(container, ["tail", "-n", "12", "/tmp/easytier.log"], check=False).stdout
            for node, container in self.nodes.items()
        }
        raise RuntimeError(f"Topology failed to connect all configured hops: {logs}")

    def route(self) -> str | None:
        row = next((row for row in self.routes("src") if row["hostname"] == "dst"), {})
        next_hop = row.get("next_hop_hostname_lat_first")
        if next_hop and next_hop not in self.first_hops:
            raise RuntimeError(f"Unexpected advertised next hop {next_hop!r}")
        return self.first_hops.get(next_hop)

    def counters(self) -> dict[str, list[int]]:
        devices = {}
        for hops in self.links.values():
            for endpoint, _ in hops:
                devices.setdefault(endpoint.container, []).append(endpoint.interface)
        values = {}
        for container, interfaces in devices.items():
            result = self.env.exec(container, [
                "cat", *(f"/sys/class/net/{dev}/statistics/tx_bytes" for dev in interfaces)
            ])
            values.update({
                Endpoint(container, dev): int(count)
                for dev, count in zip(interfaces, result.stdout.split(), strict=True)
            })
        return {path: [values[a] for a, _ in hops] for path, hops in self.links.items()}

    def ping(self) -> dict:
        count = 50
        # Large echo requests make ICMP distinguishable from idle peer chatter.
        result = self.env.exec(self.nodes["src"], [
            "ping", "-n", "-c", str(count), "-i", "0.05", "-s", "1200", "-W", "2", VPN_IP["dst"],
        ], check=False, timeout=10)
        rtts = [float(ms) for ms in re.findall(r"time=([0-9.]+)\s*ms", result.stdout)]
        if not rtts:
            return {"p50_ms": None, "p95_ms": None, "received": 0, "loss_pct": 100,
                    "error": result.stderr.strip() or "No ping replies"}
        return {
            "p50_ms": percentile(rtts, 50), "p95_ms": percentile(rtts, 95),
            "received": len(rtts), "loss_pct": (count - len(rtts)) * 100 / count,
        }

    def iperf(self, streams: int, seconds: int, *, rate_mbps: int | None = None) -> dict:
        pacing = ["-b", f"{rate_mbps}M"] if rate_mbps is not None else []
        result = self.env.exec(self.nodes["src"], [
            "timeout", "-k", "1s", f"{seconds + 20}s",
            "iperf3", "-c", VPN_IP["dst"], "-M", str(MSS), "-C", "reno", "-P", str(streams),
            *pacing, "-t", str(seconds), "-J", "--connect-timeout", "5000", "--snd-timeout", "12000",
        ], check=False, timeout=seconds + 25)
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            data = {}
        error = data.get("error")
        received = data.get("end", {}).get("sum_received", {})
        if result.returncode or not received.get("bytes") or error:
            if result.returncode in (124, 137):
                error = f"iperf3 did not finish after {seconds + 20}s"
            return {"mbps": None, "error": error or result.stderr.strip() or "No TCP payload received"}
        return {
            "mbps": received["bits_per_second"] / 1e6,
            "received_bytes": received["bytes"],
            "retransmits": data["end"]["sum_sent"]["retransmits"],
        }


def observe(before: dict, after: dict, min_bytes: int) -> dict:
    deltas = {
        path: [b - a for a, b in zip(before[path], counts, strict=True)]
        for path, counts in after.items()
    }
    # The source interface gives the share. Require evidence at each relay too.
    starts = {path: hops[0] for path, hops in deltas.items()}
    top = max(starts, key=starts.get)
    total = sum(starts.values())
    path = top if min(deltas[top]) >= min_bytes and starts[top] >= 0.8 * total else None
    return {"path": path, "tx_bytes_by_hop": deltas}


def measure(topology: Topology, seconds: int, expected: dict) -> dict:
    before = topology.counters()
    ping = topology.ping()
    result = {"latency": {**ping, **observe(before, topology.counters(), 16_000)}}
    for metric, streams in (("bulk", 4), ("bulk_1", 1)):
        before = topology.counters()
        sample = topology.iperf(streams, seconds)
        sample.update(observe(before, topology.counters(), 8_192))
        sample["oracle_fraction"] = (
            sample["mbps"] / expected[metric]["best"] if sample["mbps"] is not None else None
        )
        result[metric] = sample
    for metric, sample in result.items():
        if "error" in sample:
            sample["path"] = None
        sample["match"] = sample["path"] in expected[metric]["winners"] if sample["path"] else None
    return result


def idle_routes(topology: Topology) -> dict:
    start = time.monotonic()
    samples = []
    for offset in range(0, IDLE_SECONDS + 1, POLL_SECONDS):
        time.sleep(max(0, start + offset - time.monotonic()))
        try:
            path = topology.route()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            path = None
        samples.append({"at_s": round(time.monotonic() - start, 3), "path": path})
    observed = (sample["path"] for sample in samples if sample["path"])
    changes = sum(a != b for a, b in pairwise(observed))
    return {"switches": changes, "missing_samples": sum(s["path"] is None for s in samples),
            "samples": samples}


def dynamic(topology: Topology, scenario: Scenario, window: int) -> dict:
    direct, *others = scenario.paths
    degraded = replace(direct, profile=scenario.degraded_direct)
    phases = (
        ("baseline", direct, 6),
        ("degraded", degraded, window),
        ("restored", direct, window),
    )
    results = {}
    previous = None
    with ThreadPoolExecutor(max_workers=1) as pool:
        # Keep the offered load below the healthy relay's capacity during failover.
        traffic = pool.submit(topology.iperf, 4, 2 * window + 14, rate_mbps=8)
        while_running = time.monotonic()
        for phase, path, duration in phases:
            if phase != "baseline":
                topology.shape("direct", path.profile, operation="change")
            start = time.monotonic()
            before = topology.counters()
            expected = oracle((path, *others))["bulk"]
            samples = []
            stable = previous
            transitions = []
            reached = None
            confirmed_at = None
            last = None
            for offset in range(1, duration + 1, POLL_SECONDS):
                time.sleep(max(0, start + offset - time.monotonic()))
                after = topology.counters()
                sample = observe(before, after, 8_192)
                sample["at_s"] = round(time.monotonic() - start, 3)
                before = after
                candidate = sample["path"]
                if candidate and candidate == last:
                    confirmed_at = sample["at_s"]
                    if candidate != stable:
                        transitions.append({"at_s": sample["at_s"], "path": candidate})
                        stable = candidate
                    if reached is None and candidate in expected["winners"]:
                        reached = sample["at_s"]
                last = candidate
                samples.append(sample)
            final = stable if confirmed_at is not None and sample["at_s"] - confirmed_at <= 2 else None
            switches = len(transitions) - (1 if previous is None and transitions else 0)
            results[phase] = {
                "started_at_s": round(start - while_running, 3),
                "oracle": expected, "final_path": final, "oracle_reached_s": reached,
                "match": final in expected["winners"] if final else None,
                "switches": switches,
                "flaps": max(0, switches - (phase != "baseline")),
                "transitions": transitions, "samples": samples,
            }
            previous = stable
        transfer = traffic.result()
    if "error" in transfer:
        for sample in results.values():
            sample["match"] = None
    return {"phases": results, "iperf": transfer}


def variant_run(variant: str, bin_dir: Path, scenario: Scenario, args, expected: dict) -> dict:
    env = DockerEnv(args.image, uuid4().hex[:12])
    try:
        topology = Topology(env, scenario.paths, bin_dir)
        topology.ready(settle=3 if args.quick else 8)
        print(f"  {variant} measuring ping and TCP", flush=True)
        result = measure(topology, 5 if args.quick else 10, expected)
        event = None
        if scenario.degraded_direct:
            env.reset_topology()
            topology = Topology(env, scenario.paths, bin_dir)
            topology.ready(settle=3 if args.quick else 8)
            print(f"  {variant} degrading and restoring direct link", flush=True)
            event = dynamic(topology, scenario, 25 if args.quick else 60)
        print(f"  {variant} sampling idle route for {IDLE_SECONDS}s", flush=True)
        return {"traffic": result, "dynamic": event, "idle": idle_routes(topology)}
    finally:
        env.cleanup()
        prefix = f"et-bench-{env.run_id}-"
        for listing, removal in ((["ps", "-a"], ["rm", "-f"]), (["network", "ls"], ["network", "rm"])):
            command = ["docker", *listing, "--filter", f"name={prefix}", "-q"]
            leftover = run_cmd(command).stdout.split()
            if leftover:
                run_cmd(["docker", *removal, *leftover])
            if run_cmd(command).stdout.strip():
                raise RuntimeError(f"Docker cleanup left resources with prefix {prefix}")


def summarize(rows: list[dict]) -> dict:
    summary = {}
    for variant in ("fork", "upstream"):
        results = [row["runs"][variant] for row in rows if variant in row["runs"]]
        scores = {}
        for metric in METRICS:
            samples = [run["traffic"][metric] for run in results]
            fractions = [s["oracle_fraction"] for s in samples if s.get("oracle_fraction") is not None]
            scores[metric] = {
                "matches": sum(s["match"] is True for s in samples),
                "scenarios": len(samples),
                "unclassified": sum(s["match"] is None for s in samples),
                "errors": sum("error" in s for s in samples),
                "mean_oracle_fraction": statistics.mean(fractions) if fractions else None,
            }
        summary[variant] = scores
    return summary


def number(value, digits=2):
    return "—" if value is None else f"{value:.{digits}f}"


def percent(fraction):
    return "—" if fraction is None else f"{100 * fraction:.1f}%"


def match_label(match: bool | None) -> str:
    return {True: "yes", False: "no", None: "unknown"}[match]


def scoreboard(summary: dict) -> list[str]:
    lines = [
        "| Build | Traffic | Oracle match | Mean throughput / oracle | Unclassified | Errors |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    labels = {"latency": "Ping", "bulk": "TCP ×4", "bulk_1": "TCP ×1"}
    for variant, metrics in summary.items():
        for metric, score in metrics.items():
            matched, total = score["matches"], score["scenarios"]
            ratio = percent(matched / total if total else None)
            lines.append(f"| {variant} | {labels[metric]} | {matched}/{total} ({ratio}) | "
                         f"{percent(score['mean_oracle_fraction'])} | "
                         f"{score['unclassified']} | {score['errors']} |")
    return lines


def wrong_paths(rows: list[dict]) -> list[str]:
    wrong = []
    for row in rows:
        for variant, run in row["runs"].items():
            for name, sample in run["traffic"].items():
                if sample["match"] is False:
                    expected = "/".join(row["oracle"][name]["winners"])
                    wrong.append(f"{row['name']} · {variant} {name} · {sample['path']} → expected {expected}")
            if run["dynamic"]:
                for phase, sample in run["dynamic"]["phases"].items():
                    if sample["match"] is False:
                        expected = "/".join(sample["oracle"]["winners"])
                        wrong.append(f"{row['name']} · {variant} {phase} · {sample['final_path']} → expected {expected}")
    return wrong


def markdown(payload: dict) -> str:
    lines = [
        "# EasyTier path-selection matrix", "",
        f"Mode **{payload['mode']}** · worktree **{payload['worktree_head']}** · "
        f"{len(payload['scenarios'])}/{payload['requested_scenarios']} scenarios", "",
        *scoreboard(payload["scoreboard"]), "",
        "TCP columns show receiver Mbit/s and the fraction of the oracle-best rate. "
        "Each build's paths are shown in ping / TCP ×4 / TCP ×1 order. "
        "The match-score denominator includes unclassified scenarios. Each variant "
        f"runs once per scenario with {payload['iperf_seconds']} seconds per TCP test.", "",
        "The oracle uses base RTT divided by round-trip delivery probability for ping. "
        "The TCP Reno oracle multiplies the per-stream estimate by the stream count "
        "and caps the result at the bottleneck rate. The oracle uses nominal RTT "
        "and accepts ties. [Mathis et al.](https://www.cs.utexas.edu/~lam/395t/papers/Mathis1998.pdf)", "",
        "All nodes use UDP tunnels and latency-first routing. Path attribution uses "
        "forward egress counters at each hop, with an 80% share threshold at the source. "
        "Idle switches are changes in the source's advertised latency-first next hop, "
        f"sampled every second for {payload['idle_seconds']} s. Dynamic switch times "
        "require two consecutive data-plane observations. A blank time means the "
        "oracle path was never confirmed during that phase.", "",
        "| Scenario | Profiles (RTT ms / Mbit/s / loss % / jitter ms) | Oracle ping / ×4 / ×1 | "
        "Fork paths and matches | Fork TCP ×4 / ×1 | Fork RTT p50 / p95 ms | Fork idle switches | "
        "Upstream paths and matches | Upstream TCP ×4 / ×1 | Upstream RTT p50 / p95 ms | Upstream idle switches |",
        "| " + " | ".join(["---"] * 11) + " |",
    ]
    for row in payload["scenarios"]:
        profiles = " · ".join(
            f"{path['name']} {p['combo']} ({p['rtt_ms']}/{p['mbps']}/{p['loss_pct']}/{p['jitter_ms']})"
            for path in row["paths"] for p in (path["profile"],)
        )
        cells = [row["name"], profiles, " / ".join("+".join(row["oracle"][m]["winners"]) for m in METRICS)]
        for variant in ("fork", "upstream"):
            if variant not in row["runs"]:
                cells.extend(["—"] * 4)
                continue
            run = row["runs"][variant]
            metrics = run["traffic"]
            cells += [
                " / ".join(f"{s['path'] or '—'} ({match_label(s['match'])})"
                           for s in (metrics[m] for m in METRICS)),
                " / ".join(f"{number(s['mbps'])} ({percent(s['oracle_fraction'])})"
                           for s in (metrics[m] for m in ("bulk", "bulk_1"))),
                " / ".join(number(metrics["latency"][key]) for key in ("p50_ms", "p95_ms")),
                str(run["idle"]["switches"]),
            ]
        lines.append("| " + " | ".join(cells) + " |")

    lines += ["", "## Dynamic TCP forwarding", "",
                "| Scenario | Build | Phase | Oracle | Final path | Match | Time to oracle (s) | Switches | Flaps |",
                "| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |"]
    errors = []
    for row in payload["scenarios"]:
        for variant, run in row["runs"].items():
            if run["dynamic"]:
                if error := run["dynamic"]["iperf"].get("error"):
                    errors.append(f"- {row['name']} · {variant} · {error}")
                for phase, s in run["dynamic"]["phases"].items():
                    lines.append(f"| {row['name']} | {variant} | {phase} | {'+'.join(s['oracle']['winners'])} | "
                                 f"{s['final_path'] or '—'} | {match_label(s['match'])} | "
                                 f"{number(s['oracle_reached_s'])} | "
                                 f"{s['switches']} | {s['flaps']} |")
    if errors:
        lines += ["", "Dynamic transfer errors", "", *errors]
    lines += ["", "## Oracle mismatches", "", *([f"- {s}" for s in wrong_paths(payload["scenarios"])] or ["None."])]
    return "\n".join(lines) + "\n"


def save(payload: dict, base: Path) -> None:
    payload["scoreboard"] = summarize(payload["scenarios"])
    for suffix, data in ((".json", json.dumps(payload, indent=2) + "\n"), (".md", markdown(payload))):
        target = base.with_suffix(suffix)
        tmp = target.with_suffix(suffix + ".tmp")
        tmp.write_text(data, encoding="utf-8")
        tmp.replace(target)


def prepare_bins(args) -> dict[str, Path]:
    fork = args.fork_bin or DEFAULT_FORK_BIN
    upstream = args.upstream_bin or DEFAULT_UPSTREAM_BIN
    if args.fork_bin is None and not all((fork / name).is_file() for name in BINARIES):
        print(f"Building fork from {REPO_ROOT}", flush=True)
        run_cmd(["cargo", "+1.95.0", "zigbuild", "--offline", "--release", "--target",
                 DEFAULT_TARGET, "-p", "easytier", "--bins"], cwd=REPO_ROOT, capture=False)
        target = REPO_ROOT / "target" / DEFAULT_TARGET.split(".")[0] / "release"
        fork.mkdir(parents=True, exist_ok=True)
        for name in BINARIES:
            shutil.copy2(target / name, fork / name)
    if args.upstream_bin is None and not all((upstream / name).is_file() for name in BINARIES):
        upstream.mkdir(parents=True, exist_ok=True)
        for name in BINARIES:
            shutil.copy2(UPSTREAM_SOURCE / name, upstream / name)
    for directory in (fork, upstream):
        for name in BINARIES:
            if not (directory / name).is_file():
                raise FileNotFoundError(directory / name)
    return {"fork": fork.resolve(), "upstream": upstream.resolve()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="run five representative scenarios")
    parser.add_argument("--scenario", action="append", default=[], help="run only this scenario (repeatable)")
    parser.add_argument("--list", action="store_true", help="list selected scenarios without Docker")
    parser.add_argument("--fork-bin", type=Path, help="directory containing fork easytier-core and easytier-cli")
    parser.add_argument("--upstream-bin", type=Path, help="directory containing upstream binaries")
    parser.add_argument("--image", default=os.environ.get("EASYTIER_BENCH_IMAGE", DEFAULT_IMAGE))
    parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    args = parser.parse_args()
    all_cases = {case.name: case for case in scenarios()}
    names = args.scenario or (QUICK if args.quick else list(all_cases))
    if unknown := set(names) - all_cases.keys():
        parser.error(f"unknown scenarios: {', '.join(sorted(unknown))}")
    if args.list:
        print("\n".join(names))
        return 0

    bins = prepare_bins(args)
    image = run_cmd(["docker", "image", "inspect", "--format", "{{.Id}}", args.image], check=False)
    if image.returncode:
        run_cmd(["docker", "build", "-t", args.image, str(DEFAULT_RESULTS_DIR.parent)], capture=False)
        image = run_cmd(["docker", "image", "inspect", "--format", "{{.Id}}", args.image])
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    args.results_dir.mkdir(parents=True, exist_ok=True)
    base = args.results_dir / f"path-matrix-{timestamp}"
    payload = {
        "timestamp_utc": timestamp,
        "mode": "quick" if args.quick else ("selected" if args.scenario else "full"),
        "worktree_head": run_cmd(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT).stdout.strip(),
        "image": args.image,
        "image_id": image.stdout.strip(),
        "docker_server": run_cmd(["docker", "info", "--format",
                                  "{{.ServerVersion}} {{.Architecture}} {{.KernelVersion}}"]).stdout.strip(),
        "iperf_seconds": 5 if args.quick else 10,
        "idle_seconds": IDLE_SECONDS,
        "binaries": {
            variant: {"directory": str(directory), "sha256": {
                name: sha256((directory / name).read_bytes()).hexdigest() for name in BINARIES
            }}
            for variant, directory in bins.items()
        },
        "requested_scenarios": len(names),
        "scenarios": [],
    }
    try:
        for index, name in enumerate(names):
            scenario = all_cases[name]
            order = tuple(bins) if index % 2 == 0 else tuple(reversed(bins))
            expected = oracle(scenario.paths)
            row = {**asdict(scenario), "oracle": expected, "order": order, "runs": {}}
            payload["scenarios"].append(row)
            print(f"[{index + 1}/{len(names)}] {name} ({' → '.join(order)})", flush=True)
            for variant in order:
                row["runs"][variant] = variant_run(variant, bins[variant], scenario, args, expected)
                save(payload, base)
    finally:
        save(payload, base)
        print(f"Reports: {base.with_suffix('.json')} and {base.with_suffix('.md')}", flush=True)
    print("\n".join(scoreboard(payload["scoreboard"])))
    print("\nOracle mismatches")
    print("\n".join(wrong_paths(payload["scenarios"])) or "None.")
    return 0


def terminate(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
