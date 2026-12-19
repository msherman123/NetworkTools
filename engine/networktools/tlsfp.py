"""JA3S server TLS fingerprint for Investigate.

JA3S is the MD5 of "SSLVersion,Cipher,Extensions" taken from the ServerHello, where Extensions are the
extension type numbers in the order the server sent them, joined by "-". A server's answer depends on the
ClientHello it was sent, so the hash is only comparable with other JA3S values produced from the same
ClientHello. This module always sends one fixed, documented ClientHello (below); compare hashes between
hosts scanned by NetworkTools, not against hashes produced by other tools.

This is JA3S, not JARM: JARM needs ten specific crafted probes and is not implemented here.
Read-only: one ClientHello is sent, the ServerHello is parsed, and the connection is closed.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import struct
from typing import Any

# Fixed client offer (TLS 1.3 and 1.2 suites). Changing this changes every hash, so keep it stable.
CIPHERS = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
           0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
GROUPS = [0x001D, 0x0017, 0x0018]  # x25519, secp256r1, secp384r1
SIG_ALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201]


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(body)) + body


def build_client_hello(server_name: str | None = None, random: bytes | None = None,
                       key_share: bytes | None = None) -> bytes:
    random = random or os.urandom(32)
    key_share = key_share or os.urandom(32)
    exts = b""
    if server_name:
        name = server_name.encode("idna")
        sni = struct.pack(">BH", 0, len(name)) + name
        exts += _ext(0, struct.pack(">H", len(sni)) + sni)
    exts += _ext(10, struct.pack(">H", len(GROUPS) * 2) + b"".join(struct.pack(">H", g) for g in GROUPS))
    exts += _ext(11, b"\x01\x00")
    exts += _ext(13, struct.pack(">H", len(SIG_ALGS) * 2) + b"".join(struct.pack(">H", s) for s in SIG_ALGS))
    exts += _ext(43, b"\x04\x03\x04\x03\x03")  # supported_versions: TLS 1.3, TLS 1.2
    share = struct.pack(">HH", 0x001D, len(key_share)) + key_share
    exts += _ext(51, struct.pack(">H", len(share)) + share)
    suites = b"".join(struct.pack(">H", c) for c in CIPHERS)
    body = (b"\x03\x03" + random + b"\x00" + struct.pack(">H", len(suites)) + suites + b"\x01\x00"
            + struct.pack(">H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def parse_server_hello(data: bytes) -> dict[str, Any] | None:
    """Parse the first handshake record. Returns None for an alert or anything that is not a ServerHello."""
    if len(data) < 5 or data[0] != 0x16:
        return None
    rec_len = struct.unpack(">H", data[3:5])[0]
    hs = data[5:5 + rec_len]
    if len(hs) < 42 or hs[0] != 0x02:  # 2 = ServerHello
        return None
    try:
        pos = 4  # skip handshake type + 3-byte length
        version = struct.unpack(">H", hs[pos:pos + 2])[0]
        pos += 2 + 32  # version + random
        sid_len = hs[pos]
        pos += 1 + sid_len
        cipher = struct.unpack(">H", hs[pos:pos + 2])[0]
        pos += 2 + 1  # cipher + compression
        ext_types: list[int] = []
        negotiated = version
        if pos + 2 <= len(hs):
            ext_total = struct.unpack(">H", hs[pos:pos + 2])[0]
            pos += 2
            end = min(pos + ext_total, len(hs))
            while pos + 4 <= end:
                et, el = struct.unpack(">HH", hs[pos:pos + 4])
                body = hs[pos + 4:pos + 4 + el]
                ext_types.append(et)
                if et == 43 and len(body) == 2:  # supported_versions in a ServerHello = the chosen version
                    negotiated = struct.unpack(">H", body)[0]
                pos += 4 + el
    except (IndexError, struct.error):
        return None
    return {"version": version, "negotiated": negotiated, "cipher": cipher, "extensions": ext_types}


def ja3s(version: int, cipher: int, extensions: list[int]) -> tuple[str, str]:
    text = f"{version},{cipher},{'-'.join(str(e) for e in extensions)}"
    return text, hashlib.md5(text.encode()).hexdigest()


TLS_NAMES = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}


async def fingerprint(ip: str, port: int, server_name: str | None = None, timeout: float = 5.0) -> dict[str, Any] | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        writer.write(build_client_hello(server_name))
        await writer.drain()
        data = b""
        while len(data) < 5:
            chunk = await asyncio.wait_for(reader.read(4096), timeout)
            if not chunk:
                break
            data += chunk
        if len(data) >= 5:
            need = 5 + struct.unpack(">H", data[3:5])[0]
            while len(data) < need:
                chunk = await asyncio.wait_for(reader.read(4096), timeout)
                if not chunk:
                    break
                data += chunk
    except (OSError, asyncio.TimeoutError):
        return None
    finally:
        writer.close()
    sh = parse_server_hello(data)
    if sh is None:
        return None
    text, digest = ja3s(sh["version"], sh["cipher"], sh["extensions"])
    return {"ja3s": digest, "ja3s_string": text, "tls_version": TLS_NAMES.get(sh["negotiated"], hex(sh["negotiated"])),
            "cipher": f"0x{sh['cipher']:04x}"}
