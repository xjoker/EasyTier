#!/usr/bin/env python3
"""Standalone VLESS v0 & Shadowsocks-2022 (2022-blake3-aes-256-gcm) TCP proxy server.

Used inside Docker containers by `bench.py` (Track B4) so benchmark runs test
EasyTier's outbound `[[proxy_profile]]` / `[[zone_proxy]]` dialers against real
standalone proxy servers without depending on external third-party binaries.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import os
import socket
import struct
import time
import uuid as uuid_mod
from typing import Tuple

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    AESGCM = None  # Only needed for ss2022 mode


# ---------------------------------------------------------------------------
# Pure-Python BLAKE3 derive_key (conforms to official BLAKE3 specification)
# ---------------------------------------------------------------------------

_B3_IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
_B3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_ROOT = 1 << 3
_B3_DERIVE_KEY_CONTEXT = 1 << 5
_B3_DERIVE_KEY_MATERIAL = 1 << 6
_M32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _M32


def _b3_g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _M32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _M32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _M32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _M32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _b3_round(state: list[int], m: list[int]) -> None:
    _b3_g(state, 0, 4, 8, 12, m[0], m[1])
    _b3_g(state, 1, 5, 9, 13, m[2], m[3])
    _b3_g(state, 2, 6, 10, 14, m[4], m[5])
    _b3_g(state, 3, 7, 11, 15, m[6], m[7])
    _b3_g(state, 0, 5, 10, 15, m[8], m[9])
    _b3_g(state, 1, 6, 11, 12, m[10], m[11])
    _b3_g(state, 2, 7, 8, 13, m[12], m[13])
    _b3_g(state, 3, 4, 9, 14, m[14], m[15])


def _b3_compress(cv: list[int], block: bytes, counter: int, block_len: int, flags: int) -> list[int]:
    m = list(struct.unpack("<16I", block.ljust(64, b"\x00")))
    state = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & _M32, (counter >> 32) & _M32, block_len, flags,
    ]
    for r in range(7):
        _b3_round(state, m)
        if r < 6:
            m = [m[i] for i in _B3_MSG_PERM]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _b3_hash_single_chunk(key_words: list[int], data: bytes, flags: int) -> list[int]:
    cv = list(key_words)
    n = len(data)
    if n == 0:
        out = _b3_compress(cv, b"", 0, 0, flags | _B3_CHUNK_START | _B3_CHUNK_END | _B3_ROOT)
        return out[:8]
    offset = 0
    while offset < n:
        end = min(offset + 64, n)
        block = data[offset:end]
        bflags = flags
        if offset == 0:
            bflags |= _B3_CHUNK_START
        if end == n:
            bflags |= _B3_CHUNK_END | _B3_ROOT
        out = _b3_compress(cv, block, 0, len(block), bflags)
        cv = out[:8]
        offset = end
    return cv


def blake3_derive_key(context: str, material: bytes) -> bytes:
    ctx_cv = _b3_hash_single_chunk(_B3_IV, context.encode("utf-8"), _B3_DERIVE_KEY_CONTEXT)
    mat_cv = _b3_hash_single_chunk(ctx_cv, material, _B3_DERIVE_KEY_MATERIAL)
    return struct.pack("<8I", *mat_cv)


# ---------------------------------------------------------------------------
# Bidirectional pipe helper
# ---------------------------------------------------------------------------

async def _pipe_raw(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# VLESS v0 Server
# ---------------------------------------------------------------------------

async def handle_vless(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    expected_uuid: bytes,
) -> None:
    upstream_writer = None
    try:
        hdr = await reader.readexactly(18)
        ver = hdr[0]
        if ver != 0x00 or hdr[1:17] != expected_uuid:
            writer.close()
            return
        addons_len = hdr[17]
        if addons_len:
            await reader.readexactly(addons_len)
        cmd_port_atyp = await reader.readexactly(4)
        cmd = cmd_port_atyp[0]
        port = struct.unpack("!H", cmd_port_atyp[1:3])[0]
        atyp = cmd_port_atyp[3]
        if cmd != 0x01:
            writer.close()
            return
        if atyp == 0x01:
            host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
        elif atyp == 0x02:
            dlen = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(dlen)).decode("utf-8")
        elif atyp == 0x03:
            host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        else:
            writer.close()
            return

        upstream_reader, upstream_writer = await asyncio.open_connection(host, port)
        writer.write(b"\x00\x00")
        await writer.drain()

        await asyncio.gather(
            _pipe_raw(reader, upstream_writer),
            _pipe_raw(upstream_reader, writer),
            return_exceptions=True,
        )
    except Exception:
        pass
    finally:
        for w in (writer, upstream_writer):
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


# ---------------------------------------------------------------------------
# Shadowsocks 2022 (2022-blake3-aes-256-gcm) TCP Server
# ---------------------------------------------------------------------------

_SS2022_CONTEXT = "shadowsocks 2022 session subkey"
_SS2022_TAG = 16
_SS2022_SALT = 32


def _nonce12(counter: int) -> bytes:
    return struct.pack("<QI", counter, 0)


async def _ss2022_read_chunk(
    reader: asyncio.StreamReader,
    aead: AESGCM,
    nonce_ref: list[int],
) -> bytes:
    enc_len = await reader.readexactly(2 + _SS2022_TAG)
    n0 = nonce_ref[0]
    nonce_ref[0] += 1
    plain_len_b = aead.decrypt(_nonce12(n0), enc_len, None)
    plen = struct.unpack("!H", plain_len_b)[0]
    enc_payload = await reader.readexactly(plen + _SS2022_TAG)
    n1 = nonce_ref[0]
    nonce_ref[0] += 1
    return aead.decrypt(_nonce12(n1), enc_payload, None)


def _ss2022_encrypt_chunk(aead: AESGCM, nonce_ref: list[int], data: bytes) -> bytes:
    n0 = nonce_ref[0]
    nonce_ref[0] += 1
    enc_len = aead.encrypt(_nonce12(n0), struct.pack("!H", len(data)), None)
    n1 = nonce_ref[0]
    nonce_ref[0] += 1
    enc_pay = aead.encrypt(_nonce12(n1), data, None)
    return enc_len + enc_pay


def _parse_socks_addr(buf: bytes) -> Tuple[str, int, int]:
    atyp = buf[0]
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, buf[1:5])
        port = struct.unpack("!H", buf[5:7])[0]
        return host, port, 7
    if atyp == 3:
        dlen = buf[1]
        host = buf[2 : 2 + dlen].decode("utf-8")
        port = struct.unpack("!H", buf[2 + dlen : 4 + dlen])[0]
        return host, port, 4 + dlen
    if atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, buf[1:17])
        port = struct.unpack("!H", buf[17:19])[0]
        return host, port, 19
    raise ValueError(f"unsupported atyp {atyp}")


async def handle_ss2022(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    psk: bytes,
) -> None:
    if AESGCM is None:
        raise RuntimeError("python3-cryptography is required for ss2022 mode")
    upstream_writer = None
    try:
        req_salt = await reader.readexactly(_SS2022_SALT)
        req_key = blake3_derive_key(_SS2022_CONTEXT, psk + req_salt)
        req_aead = AESGCM(req_key)
        req_nonce = [0]

        # Fixed header: type(1) + timestamp(8) + var_hdr_len(2) = 11 bytes + 16 tag
        enc_fixed = await reader.readexactly(11 + _SS2022_TAG)
        fixed = req_aead.decrypt(_nonce12(req_nonce[0]), enc_fixed, None)
        req_nonce[0] += 1
        hdr_type, _ts, var_len = struct.unpack("!BQH", fixed)
        if hdr_type != 0x00:
            writer.close()
            return

        enc_var = await reader.readexactly(var_len + _SS2022_TAG)
        var_hdr = req_aead.decrypt(_nonce12(req_nonce[0]), enc_var, None)
        req_nonce[0] += 1

        host, port, consumed = _parse_socks_addr(var_hdr)
        pad_len = struct.unpack("!H", var_hdr[consumed : consumed + 2])[0]
        initial_payload = var_hdr[consumed + 2 + pad_len :]

        upstream_reader, upstream_writer = await asyncio.open_connection(host, port)
        if initial_payload:
            upstream_writer.write(initial_payload)
            await upstream_writer.drain()

        # Prepare server response stream (salt + fixed header sent on first write)
        resp_salt = os.urandom(_SS2022_SALT)
        resp_key = blake3_derive_key(_SS2022_CONTEXT, psk + resp_salt)
        resp_aead = AESGCM(resp_key)
        resp_nonce = [0]
        resp_header_sent = False

        async def c2s() -> None:
            try:
                while True:
                    chunk = await _ss2022_read_chunk(reader, req_aead, req_nonce)
                    if not chunk:
                        break
                    upstream_writer.write(chunk)
                    await upstream_writer.drain()
            except Exception:
                pass
            finally:
                try:
                    upstream_writer.close()
                except Exception:
                    pass

        async def s2c() -> None:
            nonlocal resp_header_sent
            try:
                while True:
                    data = await upstream_reader.read(16384)
                    if not data:
                        break
                    if not resp_header_sent:
                        # Server fixed header: type(1)=0x01 + ts(8) + req_salt(32) + init_len(2)
                        ts = int(time.time())
                        sfixed = struct.pack("!BQ", 0x01, ts) + req_salt + struct.pack("!H", len(data))
                        enc_sfixed = resp_aead.encrypt(_nonce12(resp_nonce[0]), sfixed, None)
                        resp_nonce[0] += 1
                        enc_init = resp_aead.encrypt(_nonce12(resp_nonce[0]), data, None)
                        resp_nonce[0] += 1
                        writer.write(resp_salt + enc_sfixed + enc_init)
                        resp_header_sent = True
                    else:
                        writer.write(_ss2022_encrypt_chunk(resp_aead, resp_nonce, data))
                    await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        await asyncio.gather(c2s(), s2c(), return_exceptions=True)
    except Exception:
        pass
    finally:
        for w in (writer, upstream_writer):
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


async def _main() -> None:
    parser = argparse.ArgumentParser(description="Standalone VLESS / SS-2022 proxy server")
    parser.add_argument("--protocol", choices=["vless", "ss2022"], required=True)
    parser.add_argument("--listen", default="0.0.0.0:8443")
    parser.add_argument("--uuid", default="550e8400-e29b-41d4-a716-446655440000")
    parser.add_argument("--psk", default="")
    args = parser.parse_args()

    host, port_s = args.listen.rsplit(":", 1)
    port = int(port_s)

    if args.protocol == "vless":
        u_bytes = uuid_mod.UUID(args.uuid).bytes
        cb = lambda r, w: handle_vless(r, w, u_bytes)
    else:
        psk = base64.b64decode(args.psk)
        if len(psk) != 32:
            raise SystemExit("ss2022 requires a 32-byte base64 PSK (2022-blake3-aes-256-gcm)")
        cb = lambda r, w: handle_ss2022(r, w, psk)

    server = await asyncio.start_server(cb, host, port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(_main())
