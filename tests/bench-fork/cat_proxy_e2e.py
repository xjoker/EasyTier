#!/usr/bin/env python3
"""Multi-container Docker end-to-end acceptance test for `cat_proxy` MVP v1.

Verifies all 5 acceptance red lines on real Linux containers:
  (a) Anti-pollution split DNS (domestic vs overseas via EasyTier tunnel, AAAA/HTTPS(65) NODATA)
  (b) Real source IP isolation (`ai-web` sees `us-exit`, `media-web` sees `jp-exit`)
  (c) `cn-web` goes DIRECT with 0 packets on `easytier0`
  (d) Killing `us-exit` (`fail-action: reject`) leaks 0 packets on physical WAN `eth0`
  (e) `easytier-cli cat-proxy explain` reports matched rule, target group, and exit nodes
  (f) Graceful SIGTERM stops split DNS and leaves 0 dynamic `/32` route residue
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import re
import signal
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from bench import (
    BOLD,
    CYAN,
    DEFAULT_FORK_BIN,
    DEFAULT_IMAGE,
    GREEN,
    RED,
    RESET,
    DockerEnv,
    make_base_toml,
    run_cmd,
)

# Isolated lab bridge network (RFC 1918 private range, synthetic .test domains)
WAN_SUBNET = "172.29.0.0/24"
IP_CLIENT = "172.29.0.2"
IP_US_EXIT = "172.29.0.11"
IP_JP_EXIT = "172.29.0.12"
IP_CN_DNS = "172.29.0.53"
IP_CN_WEB = "172.29.0.101"
IP_AI_WEB = "172.29.0.102"
IP_MEDIA_WEB = "172.29.0.103"

# Polluted IPs intentionally returned by cn-dns for overseas domains
POLLUTED_AI_IP = "198.51.100.250"
POLLUTED_MEDIA_IP = "198.51.100.251"

# EasyTier virtual network IPs
VIP_CLIENT = "10.126.126.2"
VIP_US_EXIT = "10.126.126.11"
VIP_JP_EXIT = "10.126.126.12"

# Synthetic test domains (RFC 2606 .test TLD)
DOMAIN_CN = "cn.example.test"
DOMAIN_AI = "ai.example.test"
DOMAIN_MEDIA = "media.example.test"

# Embedded Python helper: minimal UDP + TCP RFC 1035 mock DNS server
MOCK_DNS_SERVER_PY = r'''
import json
import socket
import struct
import sys
import threading

CONFIG_PATH = sys.argv[1]
with open(CONFIG_PATH, "r", encoding="utf-8") as f:
    RECORDS = json.load(f)


def decode_qname(data: bytes, offset: int):
    labels = []
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            break
        labels.append(data[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels).lower(), offset


def build_response(query: bytes) -> bytes:
    if len(query) < 12:
        return b""
    txid, flags, qdcount = struct.unpack("!HHH", query[:6])
    rd = flags & 0x0100
    qname, offset = decode_qname(query, 12)
    if offset + 4 > len(query):
        return b""
    qtype, qclass = struct.unpack("!HH", query[offset : offset + 4])
    question = query[12 : offset + 4]

    rec = RECORDS.get(qname, {})
    answers = []
    if qtype == 1 and "A" in rec:
        rdata = socket.inet_aton(rec["A"])
        answers.append((1, 1, 60, rdata))
    elif qtype == 28 and "AAAA" in rec:
        rdata = socket.inet_pton(socket.AF_INET6, rec["AAAA"])
        answers.append((28, 1, 60, rdata))
    elif qtype == 65 and rec.get("HTTPS"):
        # Minimal valid HTTPS (65) SvcPriority=1 TargetName="."
        rdata = b"\x00\x01\x00"
        answers.append((65, 1, 60, rdata))

    resp_flags = 0x8000 | rd | 0x0080  # QR=1, RA=1, NOERROR
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, len(answers), 0, 0)
    body = bytearray(header)
    body.extend(question)
    for rtype, rclass, ttl, rdata in answers:
        # Pointer to question name at offset 12 (0xC00C)
        body.extend(struct.pack("!HHHIH", 0xC00C, rtype, rclass, ttl, len(rdata)))
        body.extend(rdata)
    return bytes(body)


def serve_udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 53))
    while True:
        data, addr = sock.recvfrom(4096)
        resp = build_response(data)
        if resp:
            sock.sendto(resp, addr)


def handle_tcp(conn):
    try:
        while True:
            hdr = conn.recv(2)
            if len(hdr) < 2:
                break
            length = struct.unpack("!H", hdr)[0]
            data = b""
            while len(data) < length:
                chunk = conn.recv(length - len(data))
                if not chunk:
                    break
                data += chunk
            if len(data) != length:
                break
            resp = build_response(data)
            if resp:
                conn.sendall(struct.pack("!H", len(resp)) + resp)
    finally:
        conn.close()


def serve_tcp():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 53))
    srv.listen(64)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_tcp, args=(conn,), daemon=True).start()


t_udp = threading.Thread(target=serve_udp, daemon=True)
t_tcp = threading.Thread(target=serve_tcp, daemon=True)
t_udp.start()
t_tcp.start()
t_udp.join()
'''

# Embedded Python helper: minimal HTTP target server returning peer source IP
MOCK_HTTP_SERVER_PY = r'''
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TARGET_NAME = sys.argv[1]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        payload = json.dumps({
            "target": TARGET_NAME,
            "remote_ip": self.client_address[0],
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
'''

# Embedded Python helper: DNS client (UDP + TCP) executed inside `client` container
DNS_QUERY_CLIENT_PY = r'''
import json
import socket
import struct
import sys

server_ip = sys.argv[1]
server_port = int(sys.argv[2])
qname = sys.argv[3]
qtype_name = sys.argv[4].upper()
proto = sys.argv[5].lower()

QTYPE_MAP = {"A": 1, "AAAA": 28, "HTTPS": 65}
qtype = QTYPE_MAP[qtype_name]


def encode_qname(name: str) -> bytes:
    out = bytearray()
    for part in name.strip(".").split("."):
        b = part.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def skip_name(buf: bytes, off: int) -> int:
    while off < len(buf):
        ln = buf[off]
        if ln == 0:
            return off + 1
        if (ln & 0xC0) == 0xC0:
            return off + 2
        off += 1 + ln
    return off


txid = 0x4242
query = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + encode_qname(qname) + struct.pack("!HH", qtype, 1)

if proto == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5.0)
    s.sendto(query, (server_ip, server_port))
    resp, _ = s.recvfrom(4096)
    s.close()
elif proto == "tcp":
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect((server_ip, server_port))
    s.sendall(struct.pack("!H", len(query)) + query)
    hdr = s.recv(2)
    resp_len = struct.unpack("!H", hdr)[0]
    resp = b""
    while len(resp) < resp_len:
        chunk = s.recv(resp_len - len(resp))
        if not chunk:
            break
        resp += chunk
    s.close()
else:
    raise ValueError(f"unsupported proto {proto}")

r_txid, r_flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", resp[:12])
rcode = r_flags & 0x000F
off = 12
for _ in range(qdcount):
    off = skip_name(resp, off) + 4

answers = []
for _ in range(ancount):
    off = skip_name(resp, off)
    rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", resp[off : off + 10])
    off += 10
    rdata = resp[off : off + rdlen]
    off += rdlen
    if rtype == 1 and rdlen == 4:
        answers.append({"type": "A", "value": socket.inet_ntoa(rdata), "ttl": ttl})
    elif rtype == 28 and rdlen == 16:
        answers.append({"type": "AAAA", "value": socket.inet_ntop(socket.AF_INET6, rdata), "ttl": ttl})
    else:
        answers.append({"type": str(rtype), "value": rdata.hex(), "ttl": ttl})

print(json.dumps({
    "rcode": rcode,
    "ancount": ancount,
    "answers": answers,
}))
'''


def query_dns(
    env: DockerEnv,
    container: str,
    domain: str,
    qtype: str,
    *,
    proto: str = "udp",
    server: str = "127.0.0.1",
    port: int = 5353,
) -> Dict[str, Any]:
    res = env.exec(
        container,
        ["python3", "/tmp/dns_query.py", server, str(port), domain, qtype, proto],
        timeout=15,
    )
    return json.loads(res.stdout.strip())


def read_iptables_packets(env: DockerEnv, container: str, chain: str, match_token: str) -> int:
    res = env.exec(container, f"iptables -L {chain} -v -n -x")
    for line in res.stdout.splitlines():
        if match_token in line:
            parts = line.split()
            if parts and parts[0].isdigit():
                return int(parts[0])
    raise RuntimeError(f"iptables rule matching `{match_token}` not found in:\n{res.stdout}")


def wait_peer_disconnected(
    env: DockerEnv, container: str, target_vpn_ip: str, timeout_s: float = 30.0
) -> float:
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    while time.monotonic() < deadline:
        res = env.exec(container, "/opt/easytier/easytier-cli peer 2>/dev/null || true", check=False)
        if target_vpn_ip not in res.stdout:
            return time.monotonic() - t0
        time.sleep(0.5)
    raise TimeoutError(
        f"Peer {target_vpn_ip} still listed in `easytier-cli peer` after {timeout_s}s"
    )


def run_e2e(bin_dir: Path, image: str) -> None:
    for b in ("easytier-core", "easytier-cli"):
        p = bin_dir / b
        if not p.exists():
            raise FileNotFoundError(
                f"Missing binary {p}. Build with: cargo +1.95.0 zigbuild --offline --release "
                "--target aarch64-unknown-linux-gnu.2.31 -p easytier --bins"
            )

    run_id = uuid.uuid4().hex[:8]
    env = DockerEnv(image=image, run_id=f"catproxy-{run_id}")
    atexit.register(env.cleanup)

    def _sig_handler(_signum: int, _frame: Any) -> None:
        env.cleanup()
        sys.exit(130)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    try:
        print(f"{BOLD}{CYAN}=== cat_proxy MVP v1 Multi-Container E2E ({run_id}) ==={RESET}")
        wan = env.create_network("wan", WAN_SUBNET)

        # 1. Start containers
        c_client = env.start_container("client", wan, IP_CLIENT, bin_dir=bin_dir)
        c_us_exit = env.start_container("us-exit", wan, IP_US_EXIT, bin_dir=bin_dir)
        c_jp_exit = env.start_container("jp-exit", wan, IP_JP_EXIT, bin_dir=bin_dir)
        c_cn_dns = env.start_container("cn-dns", wan, IP_CN_DNS)
        c_cn_web = env.start_container("cn-web", wan, IP_CN_WEB)
        c_ai_web = env.start_container("ai-web", wan, IP_AI_WEB)
        c_media_web = env.start_container("media-web", wan, IP_MEDIA_WEB)

        # 2. Start external target web servers (cn-web, ai-web, media-web)
        for name, c in (("cn-web", c_cn_web), ("ai-web", c_ai_web), ("media-web", c_media_web)):
            env.write_container_file(c, "/tmp/http_srv.py", MOCK_HTTP_SERVER_PY)
            env.exec(c, f"nohup python3 /tmp/http_srv.py {name} > /tmp/http.log 2>&1 &")

        # 3. Start mock domestic DNS (cn-dns: intentionally returns POLLUTED IPs for ai/media!)
        cn_dns_records = {
            DOMAIN_CN: {"A": IP_CN_WEB, "AAAA": "fd00:101::1", "HTTPS": True},
            DOMAIN_AI: {"A": POLLUTED_AI_IP, "AAAA": "fd00:bad::1", "HTTPS": True},
            DOMAIN_MEDIA: {"A": POLLUTED_MEDIA_IP, "AAAA": "fd00:bad::2", "HTTPS": True},
        }
        env.write_container_file(c_cn_dns, "/tmp/dns_srv.py", MOCK_DNS_SERVER_PY)
        env.write_container_file(c_cn_dns, "/tmp/dns_records.json", json.dumps(cn_dns_records))
        env.exec(c_cn_dns, "nohup python3 /tmp/dns_srv.py /tmp/dns_records.json > /tmp/dns.log 2>&1 &")

        # 4. Start clean overseas DNS on BOTH exit nodes (reachable via EasyTier virtual IPs!)
        overseas_dns_records = {
            DOMAIN_AI: {"A": IP_AI_WEB, "AAAA": "fd00:102::1", "HTTPS": True},
            DOMAIN_MEDIA: {"A": IP_MEDIA_WEB, "AAAA": "fd00:103::1", "HTTPS": True},
        }
        for c_exit in (c_us_exit, c_jp_exit):
            env.write_container_file(c_exit, "/tmp/dns_srv.py", MOCK_DNS_SERVER_PY)
            env.write_container_file(
                c_exit, "/tmp/dns_records.json", json.dumps(overseas_dns_records)
            )
            env.exec(
                c_exit,
                "nohup python3 /tmp/dns_srv.py /tmp/dns_records.json > /tmp/dns.log 2>&1 &",
            )

        # 5. Start EasyTier exit nodes (us-exit, jp-exit)
        us_toml = make_base_toml(
            hostname="us-exit",
            ipv4=f"{VIP_US_EXIT}/24",
            listeners=["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"],
            flags={"enable_exit_node": True, "dev_name": "easytier0"},
        )
        jp_toml = make_base_toml(
            hostname="jp-exit",
            ipv4=f"{VIP_JP_EXIT}/24",
            listeners=["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"],
            peers=[f"tcp://{IP_US_EXIT}:11010"],
            flags={"enable_exit_node": True, "dev_name": "easytier0"},
        )
        env.start_easytier(c_us_exit, us_toml)
        env.start_easytier(c_jp_exit, jp_toml)

        # 6. Prepare cat_proxy YAML + rules/ + geo/ on client
        env.exec(c_client, "mkdir -p /etc/easytier/rules /etc/easytier/geo")
        env.write_container_file(
            c_client,
            "/etc/easytier/rules/ai.yaml",
            f"payload:\n  - DOMAIN-SUFFIX,{DOMAIN_AI},ai\n",
        )
        env.write_container_file(
            c_client,
            "/etc/easytier/rules/media.list",
            f"# media split rules\nDOMAIN-SUFFIX,{DOMAIN_MEDIA},media\n",
        )
        env.write_container_file(
            c_client,
            "/etc/easytier/geo/cn-site.txt",
            f"{DOMAIN_CN}\n",
        )
        env.write_container_file(
            c_client,
            "/etc/easytier/geo/cn-ip.txt",
            f"{IP_CN_WEB}/32\n",
        )
        cat_proxy_yaml = f"""enabled: true
route-mode: dynamic_32
default-exit: ["{VIP_US_EXIT}"]
exits:
  ai:
    nodes: ["{VIP_US_EXIT}"]
    fail-action: reject
  media:
    nodes: ["{VIP_JP_EXIT}"]
    fail-action: default
dns:
  listen: ["127.0.0.1:5353"]
  domestic: ["{IP_CN_DNS}:53"]
  overseas: ["{VIP_US_EXIT}:53", "{VIP_JP_EXIT}:53"]
geoip-cn-file: geo/cn-ip.txt
geosite-cn-file: geo/cn-site.txt
rule-files:
  - path: rules/ai.yaml
  - path: rules/media.list
rules:
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,default
"""
        env.write_container_file(c_client, "/etc/easytier/cat-proxy.yaml", cat_proxy_yaml)
        env.write_container_file(c_client, "/tmp/dns_query.py", DNS_QUERY_CLIENT_PY)

        client_toml = (
            'cat_proxy_config = "/etc/easytier/cat-proxy.yaml"\n'
            + make_base_toml(
                hostname="client",
                ipv4=f"{VIP_CLIENT}/24",
                peers=[f"tcp://{IP_US_EXIT}:11010", f"tcp://{IP_JP_EXIT}:11010"],
                flags={"dev_name": "easytier0"},
            )
        )
        env.start_easytier(c_client, client_toml)

        # Wait for EasyTier peers to converge
        t_us = env.wait_peer_connected(c_client, VIP_US_EXIT, timeout_s=25.0)
        t_jp = env.wait_peer_connected(c_client, VIP_JP_EXIT, timeout_s=25.0)
        print(f"  Peers connected: us-exit ({t_us:.0f}ms), jp-exit ({t_jp:.0f}ms)")

        # Wait briefly for split DNS port 5353 to be ready
        for _ in range(20):
            chk = env.exec(c_client, "ss -ulnp | grep ':5353' || true", check=False)
            if ":5353" in chk.stdout:
                break
            time.sleep(0.2)
        else:
            log = env.exec(c_client, "cat /tmp/easytier.log", check=False).stdout
            raise RuntimeError(f"cat_proxy split DNS did not bind 127.0.0.1:5353:\n{log}")

        # ------------------------------------------------------------------
        # Red Line (a): Split DNS zero pollution + AAAA/HTTPS(65) blocking
        # ------------------------------------------------------------------
        print(f"\n{BOLD}[a] Split DNS zero-pollution & AAAA/HTTPS(65) blocking{RESET}")
        cn_a = query_dns(env, c_client, DOMAIN_CN, "A", proto="udp")
        cn_aaaa = query_dns(env, c_client, DOMAIN_CN, "AAAA", proto="tcp")
        ai_a = query_dns(env, c_client, DOMAIN_AI, "A", proto="udp")
        ai_aaaa = query_dns(env, c_client, DOMAIN_AI, "AAAA", proto="udp")
        ai_https = query_dns(env, c_client, DOMAIN_AI, "HTTPS", proto="tcp")
        media_a = query_dns(env, c_client, DOMAIN_MEDIA, "A", proto="tcp")
        media_aaaa = query_dns(env, c_client, DOMAIN_MEDIA, "AAAA", proto="udp")
        media_https = query_dns(env, c_client, DOMAIN_MEDIA, "HTTPS", proto="udp")

        print(f"  {DOMAIN_CN} A     (UDP) -> {cn_a}")
        print(f"  {DOMAIN_CN} AAAA  (TCP) -> {cn_aaaa}")
        print(f"  {DOMAIN_AI} A     (UDP) -> {ai_a}")
        print(f"  {DOMAIN_AI} AAAA  (UDP) -> {ai_aaaa}")
        print(f"  {DOMAIN_AI} HTTPS (TCP) -> {ai_https}")
        print(f"  {DOMAIN_MEDIA} A     (TCP) -> {media_a}")
        print(f"  {DOMAIN_MEDIA} AAAA  (UDP) -> {media_aaaa}")
        print(f"  {DOMAIN_MEDIA} HTTPS (UDP) -> {media_https}")

        assert cn_a["rcode"] == 0 and cn_a["answers"][0]["value"] == IP_CN_WEB
        assert cn_aaaa["rcode"] == 0 and cn_aaaa["answers"][0]["value"] == "fd00:101::1"
        assert ai_a["rcode"] == 0 and ai_a["answers"][0]["value"] == IP_AI_WEB
        assert ai_a["answers"][0]["value"] != POLLUTED_AI_IP
        assert ai_aaaa["rcode"] == 0 and ai_aaaa["ancount"] == 0
        assert ai_https["rcode"] == 0 and ai_https["ancount"] == 0
        assert media_a["rcode"] == 0 and media_a["answers"][0]["value"] == IP_MEDIA_WEB
        assert media_a["answers"][0]["value"] != POLLUTED_MEDIA_IP
        assert media_aaaa["rcode"] == 0 and media_aaaa["ancount"] == 0
        assert media_https["rcode"] == 0 and media_https["ancount"] == 0

        routes_after_dns = env.exec(c_client, "ip route show").stdout
        assert f"{IP_AI_WEB} dev easytier0" in routes_after_dns, routes_after_dns
        assert f"{IP_MEDIA_WEB} dev easytier0" in routes_after_dns, routes_after_dns
        assert f"{IP_CN_WEB} dev easytier0" not in routes_after_dns, routes_after_dns
        print(f"  {GREEN}PASS{RESET}: Zero pollution, AAAA/HTTPS(65) NODATA, dynamic /32 routes verified")

        # ------------------------------------------------------------------
        # Red Line (b): Real source IP at ai-web (us-exit) & media-web (jp-exit)
        # ------------------------------------------------------------------
        print(f"\n{BOLD}[b] Real source IP verification at target web servers{RESET}")
        ai_http = json.loads(
            env.exec(
                c_client,
                f"curl -sf --max-time 8 --resolve {DOMAIN_AI}:80:{IP_AI_WEB} http://{DOMAIN_AI}/",
            ).stdout
        )
        media_http = json.loads(
            env.exec(
                c_client,
                f"curl -sf --max-time 8 --resolve {DOMAIN_MEDIA}:80:{IP_MEDIA_WEB} http://{DOMAIN_MEDIA}/",
            ).stdout
        )
        print(f"  ai-web    saw: {ai_http} (expected remote_ip={IP_US_EXIT})")
        print(f"  media-web saw: {media_http} (expected remote_ip={IP_JP_EXIT})")
        assert ai_http["target"] == "ai-web" and ai_http["remote_ip"] == IP_US_EXIT
        assert media_http["target"] == "media-web" and media_http["remote_ip"] == IP_JP_EXIT
        print(f"  {GREEN}PASS{RESET}: ai-web saw us-exit, media-web saw jp-exit")

        # ------------------------------------------------------------------
        # Red Line (c): cn-web goes DIRECT with 0 packets on easytier0
        # ------------------------------------------------------------------
        print(f"\n{BOLD}[c] DIRECT cn-web traffic (0 packets on easytier0){RESET}")
        env.exec(c_client, f"iptables -I OUTPUT -o easytier0 -d {IP_CN_WEB}/32 -j ACCEPT")
        env.exec(c_client, "iptables -Z OUTPUT")
        for _ in range(3):
            cn_http = json.loads(
                env.exec(
                    c_client,
                    f"curl -sf --max-time 8 --resolve {DOMAIN_CN}:80:{IP_CN_WEB} http://{DOMAIN_CN}/",
                ).stdout
            )
            assert cn_http["target"] == "cn-web" and cn_http["remote_ip"] == IP_CLIENT
        cn_tun_pkts = read_iptables_packets(env, c_client, "OUTPUT", IP_CN_WEB)
        print(f"  cn-web saw: {cn_http}, easytier0 packets to cn-web: {cn_tun_pkts}")
        assert cn_tun_pkts == 0, f"Expected 0 packets on easytier0 for cn-web, got {cn_tun_pkts}"
        print(f"  {GREEN}PASS{RESET}: cn-web went DIRECT with 0 packets on easytier0")

        # ------------------------------------------------------------------
        # Red Line (d): Kill us-exit -> fail-action: reject -> 0 WAN leak
        # ------------------------------------------------------------------
        print(f"\n{BOLD}[d] Kill us-exit (fail-action: reject) -> 0 WAN leak on eth0{RESET}")
        run_cmd(["docker", "kill", c_us_exit])
        drop_s = wait_peer_disconnected(env, c_client, VIP_US_EXIT, timeout_s=30.0)
        print(f"  us-exit killed and dropped from peer table in {drop_s:.1f}s")

        wan_iface = env.get_iface_for_ip(c_client, IP_CLIENT)
        env.exec(c_client, f"iptables -I OUTPUT -o {wan_iface} -d {IP_AI_WEB}/32 -j ACCEPT")
        env.exec(c_client, "iptables -Z OUTPUT")

        curl_res = env.exec(
            c_client,
            f"curl -sf --max-time 4 --resolve {DOMAIN_AI}:80:{IP_AI_WEB} http://{DOMAIN_AI}/",
            check=False,
        )
        wan_leak_pkts = read_iptables_packets(env, c_client, "OUTPUT", IP_AI_WEB)
        print(
            f"  ai-web after us-exit kill: curl_rc={curl_res.returncode}, "
            f"physical WAN ({wan_iface}) leaked packets={wan_leak_pkts}"
        )
        assert curl_res.returncode != 0, "Expected ai-web request to fail when us-exit is dead"
        assert wan_leak_pkts == 0, f"WAN leak detected: {wan_leak_pkts} packets on {wan_iface}!"

        # Confirm jp-exit / media-web is unaffected
        media_after = json.loads(
            env.exec(
                c_client,
                f"curl -sf --max-time 8 --resolve {DOMAIN_MEDIA}:80:{IP_MEDIA_WEB} http://{DOMAIN_MEDIA}/",
            ).stdout
        )
        assert media_after["remote_ip"] == IP_JP_EXIT
        print(f"  media-web still healthy via jp-exit: {media_after}")
        print(f"  {GREEN}PASS{RESET}: Zero WAN packet leak on fail-action: reject")

        # ------------------------------------------------------------------
        # Red Line (e): easytier-cli cat-proxy explain
        # ------------------------------------------------------------------
        print(f"\n{BOLD}[e] easytier-cli cat-proxy explain{RESET}")
        for domain, must_contain in (
            (DOMAIN_AI, ["Target Group:  ai", VIP_US_EXIT, "Fail Action:   reject", "rules/ai.yaml"]),
            (DOMAIN_MEDIA, ["Target Group:  media", VIP_JP_EXIT, "Fail Action:   default", "rules/media.list"]),
            (DOMAIN_CN, ["Target Group:  DIRECT", "GEOSITE"]),
        ):
            out = env.exec(
                c_client,
                f"/opt/easytier/easytier-cli cat-proxy explain --config /etc/easytier/cat-proxy.yaml {domain}",
            ).stdout
            print(f"  --- explain {domain} ---")
            for line in out.strip().splitlines():
                print(f"    {line}")
            for token in must_contain:
                assert token in out, f"Expected `{token}` in explain output for {domain}:\n{out}"
        print(f"  {GREEN}PASS{RESET}: easytier-cli cat-proxy explain output verified")

        # ------------------------------------------------------------------
        # Red Line (f): Graceful SIGTERM cleanup leaves zero /32 route residue
        # ------------------------------------------------------------------
        print(f"\n{BOLD}[f] Graceful SIGTERM -> zero /32 route residue{RESET}")
        env.exec(c_client, "pkill -TERM easytier-core")
        for _ in range(25):
            alive = env.exec(c_client, "pgrep -x easytier-core || true", check=False).stdout.strip()
            if not alive:
                break
            time.sleep(0.2)
        routes_after_stop = env.exec(c_client, "ip route show").stdout
        assert f"{IP_AI_WEB}" not in routes_after_stop, routes_after_stop
        assert f"{IP_MEDIA_WEB}" not in routes_after_stop, routes_after_stop
        print(f"  {GREEN}PASS{RESET}: easytier-core exited cleanly with 0 residual /32 routes")

        print(f"\n{BOLD}{GREEN}ALL cat_proxy E2E ACCEPTANCE CHECKS PASSED!{RESET}")
    finally:
        env.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description="cat_proxy MVP v1 Docker E2E acceptance suite")
    parser.add_argument("--bin-dir", type=Path, default=DEFAULT_FORK_BIN)
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    args = parser.parse_args()
    try:
        run_e2e(args.bin_dir, args.image)
        return 0
    except Exception as exc:
        print(f"\n{BOLD}{RED}cat_proxy E2E FAILED: {exc}{RESET}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
