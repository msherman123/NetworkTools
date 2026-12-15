"""A few more infrastructure-service probes for Investigate: SNMP with common community strings,
NTP (version, stratum and the monlist amplification check), TFTP presence, and anonymous LDAP.

All read-only: SNMP only reads system OIDs, NTP and TFTP send a single query, LDAP does an anonymous
bind and reads the root DSE. Each fails quietly so a closed or filtered port never stops the rest.
"""

from __future__ import annotations

import asyncio
import re
import socket
import struct
from typing import Any

from . import probes

COMMON_COMMUNITIES = ["public", "private", "community", "manager", "admin", "cisco", "snmp",
                      "read", "write", "default", "secret", "network"]


# ---- SNMP: which common community strings answer -----------------------------------
def _snmp_try(ip: str, community: str, timeout: float) -> dict[str, str] | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(probes.snmp_get_packet(community), (ip, 161))
            data, _ = s.recvfrom(8192)
        except OSError:
            return None
    info = probes.parse_snmp(data)
    return info if info else {}


async def snmp_communities(ip: str, communities: list[str] | None = None,
                           timeout: float = 1.5) -> list[dict[str, Any]]:
    """Try each community string in parallel so the whole sweep costs about one timeout, not N of them."""
    comms = communities or COMMON_COMMUNITIES
    loop = asyncio.get_running_loop()
    results = await asyncio.gather(*(loop.run_in_executor(None, _snmp_try, ip, c, timeout) for c in comms))
    hits: list[dict[str, Any]] = []
    for c, info in zip(comms, results):
        if info is not None:
            hits.append({"community": c, "description": info.get("description", ""),
                         "name": info.get("name", "")})
    return hits


# ---- NTP (123/udp): client query + monlist amplification check ---------------------
def parse_ntp(data: bytes) -> dict[str, Any] | None:
    if len(data) < 48:
        return None
    b0 = data[0]
    version = (b0 >> 3) & 0x7
    mode = b0 & 0x7
    stratum = data[1]
    ref_id = data[12:16]
    out: dict[str, Any] = {"version": version, "mode": mode, "stratum": stratum}
    if stratum == 1:
        out["ref_id"] = ref_id.rstrip(b"\x00").decode("ascii", "replace")
    else:
        out["ref_id"] = ".".join(str(b) for b in ref_id)
    return out


def _ntp_query(ip: str, timeout: float) -> dict[str, Any] | None:
    pkt = b"\x1b" + 47 * b"\x00"  # LI=0, VN=3, Mode=3 (client)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(pkt, (ip, 123))
            data, _ = s.recvfrom(1024)
        except OSError:
            return None
    info = parse_ntp(data)
    if info is None:
        return None
    # monlist (mode 7, NTPv2 private) — a reply means the amplification vector is open
    monlist = b"\x17\x00\x03\x2a" + b"\x00" * 4
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s2:
            s2.settimeout(timeout)
            s2.sendto(monlist, (ip, 123))
            reply, _ = s2.recvfrom(1024)
            info["monlist"] = len(reply) > 0
    except OSError:
        info["monlist"] = False
    return info


async def ntp(ip: str, timeout: float = 2.0) -> dict[str, Any] | None:
    return await asyncio.get_running_loop().run_in_executor(None, _ntp_query, ip, timeout)


# ---- TFTP (69/udp): is a TFTP server listening? ------------------------------------
def classify_tftp(data: bytes) -> bool:
    # opcode 5 = ERROR (e.g. file not found), opcode 3 = DATA — either proves a TFTP server
    return len(data) >= 2 and data[0] == 0 and data[1] in (3, 5)


def _tftp_query(ip: str, timeout: float) -> dict[str, Any] | None:
    fn = b"networktools-probe-nonexistent"
    rrq = b"\x00\x01" + fn + b"\x00octet\x00"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(rrq, (ip, 69))
            data, _ = s.recvfrom(1024)
        except OSError:
            return None
    if classify_tftp(data):
        msg = data[4:].split(b"\x00")[0].decode("utf-8", "replace") if data[1] == 5 else ""
        return {"present": True, "message": msg[:120]}
    return None


async def tftp(ip: str, timeout: float = 2.0) -> dict[str, Any] | None:
    return await asyncio.get_running_loop().run_in_executor(None, _tftp_query, ip, timeout)


# ---- LDAP (389/636): anonymous bind + root DSE naming contexts ---------------------
def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _ldap_anon_search() -> bytes:
    # BindRequest (anonymous, version 3)
    bind = b"\x02\x01\x03" + b"\x04\x00" + b"\x80\x00"
    bind_msg = b"\x60" + _ber_len(len(bind)) + bind
    env1 = b"\x02\x01\x01" + bind_msg
    pkt1 = b"\x30" + _ber_len(len(env1)) + env1
    # SearchRequest: base="", scope=base(0), derefNever, size/time 0, filter present(objectClass), attrs
    def octet(s: bytes) -> bytes:
        return b"\x04" + _ber_len(len(s)) + s
    attrs = b"".join(octet(a) for a in (b"namingContexts", b"defaultNamingContext", b"vendorName", b"vendorVersion"))
    attrs_seq = b"\x30" + _ber_len(len(attrs)) + attrs
    body = (octet(b"") + b"\x0a\x01\x00" + b"\x0a\x01\x00" + b"\x02\x01\x00" + b"\x02\x01\x00"
            + b"\x01\x01\x00" + b"\x87\x0bobjectClass" + attrs_seq)
    search = b"\x63" + _ber_len(len(body)) + body
    env2 = b"\x02\x01\x02" + search
    pkt2 = b"\x30" + _ber_len(len(env2)) + env2
    return pkt1 + pkt2


def parse_ldap_contexts(data: bytes) -> list[str]:
    found: set[str] = set()
    for m in re.finditer(rb"((?:DC|dc|OU|ou|CN|cn)=[^\x00-\x1f,]{1,64}(?:,(?:DC|dc|OU|ou|CN|cn)=[^\x00-\x1f,]{1,64})*)", data):
        try:
            found.add(m.group(1).decode("utf-8", "replace"))
        except Exception:
            pass
    return sorted(found)[:20]


def _ldap_query(ip: str, port: int, timeout: float) -> dict[str, Any] | None:
    ctx = None
    if port == 636:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        raw = socket.create_connection((ip, port), timeout)
    except OSError:
        return None
    s = ctx.wrap_socket(raw) if ctx else raw
    try:
        s.settimeout(timeout)
        s.sendall(_ldap_anon_search())
        data = b""
        while len(data) < 16384:
            try:
                chunk = s.recv(4096)
            except OSError:
                break
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    if not data or data[0] != 0x30:
        return None
    contexts = parse_ldap_contexts(data)
    # a bindResponse resultCode of 0 (success) in an anonymous bind = anonymous bind allowed
    anon = b"\x61\x07\x0a\x01\x00" in data or b"\x0a\x01\x00\x04\x00\x04\x00" in data
    return {"anonymous_bind": bool(anon or contexts), "naming_contexts": contexts}


async def ldap(ip: str, open_ports: set[int], timeout: float = 4.0) -> dict[str, Any] | None:
    port = 389 if 389 in open_ports else 636 if 636 in open_ports else None
    if port is None:
        return None
    return await asyncio.get_running_loop().run_in_executor(None, _ldap_query, ip, port, timeout)


# ---- Orchestration -----------------------------------------------------------------
async def gather(ip: str, open_ports: set[int], snmp_community: str = "") -> dict[str, Any]:
    jobs: dict[str, Any] = {}
    if 161 in open_ports:
        comms = COMMON_COMMUNITIES
        if snmp_community and snmp_community not in comms:
            comms = [snmp_community] + comms
        jobs["snmp_communities"] = snmp_communities(ip, comms)
    if 123 in open_ports:
        jobs["ntp"] = ntp(ip)
    if 69 in open_ports:
        jobs["tftp"] = tftp(ip)
    if 389 in open_ports or 636 in open_ports:
        jobs["ldap"] = ldap(ip, open_ports)
    if not jobs:
        return {}
    results = await asyncio.gather(*jobs.values(), return_exceptions=True)
    out: dict[str, Any] = {}
    for key, value in zip(jobs, results):
        if isinstance(value, Exception) or value in (None, [], {}):
            continue
        out[key] = value
    return out
