"""Spoofing checks for the local network.

* Name-poisoning bait: ask LLMNR, NBT-NS and mDNS for random names that cannot exist. Honest devices stay quiet;
  any answer comes from a poisoning tool (Responder, Inveigh and similar) that answers everything to collect
  Windows password hashes.
* Gateway MAC: the gateway's MAC is remembered on the first run and compared on later runs. A change, or another
  address sharing the gateway's MAC, is what ARP spoofing looks like.
* Duplicate addresses: two devices using one IP at the same time.
"""

from __future__ import annotations

import secrets
import socket
import struct
import time
from typing import Any

LLMNR = ("224.0.0.252", 5355)
MDNS = ("224.0.0.251", 5353)


def bait_name() -> str:
    # looks like an ordinary PC name, so tools that only answer plausible names still bite
    return "WKS-" + secrets.token_hex(4).upper()


def _dns_query(name: str, txid: int, unicast_response: bool = False) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    qclass = 0x8001 if unicast_response else 0x0001
    return struct.pack("!HHHHHH", txid, 0, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, qclass)


def nbns_encode(name: str) -> bytes:
    """NetBIOS first-level encoding of a 15-character name plus suffix 0x20 (file server / workstation)."""
    raw = name.upper()[:15].ljust(15).encode() + b"\x20"
    enc = b"".join(bytes([0x41 + (c >> 4), 0x41 + (c & 0x0F)]) for c in raw)
    return b"\x20" + enc + b"\x00"


def nbns_query(name: str, txid: int) -> bytes:
    return struct.pack("!HHHHHH", txid, 0x0110, 1, 0, 0, 0) + nbns_encode(name) + struct.pack("!HH", 0x20, 1)


def parse_dns_answer(data: bytes, txid: int) -> list[str]:
    """A addresses in a response to our query (txid must match). Returns [] when it isn't an answer to us."""
    if len(data) < 12:
        return []
    rid, flags, qd, an = struct.unpack("!HHHH", data[:8])
    if rid != txid or not flags & 0x8000 or an == 0:
        return []
    pos = 12
    try:
        for _ in range(qd):
            while data[pos] != 0:
                if data[pos] & 0xC0 == 0xC0:
                    pos += 1
                    break
                pos += data[pos] + 1
            pos += 1 + 4
        out = []
        for _ in range(an):
            if data[pos] & 0xC0 == 0xC0:
                pos += 2
            else:
                while data[pos] != 0:
                    pos += data[pos] + 1
                pos += 1
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
            pos += 10
            rdata = data[pos:pos + rdlen]
            pos += rdlen
            if rtype == 1 and rdlen == 4:
                out.append(socket.inet_ntoa(rdata))
            elif rtype == 28 and rdlen == 16:
                out.append(socket.inet_ntop(socket.AF_INET6, rdata))
        return out or ["(an answer without an address)"]
    except (IndexError, struct.error, OSError):
        return []


def parse_nbns_answer(data: bytes, txid: int) -> list[str]:
    if len(data) < 12:
        return []
    rid, flags, _qd, an = struct.unpack("!HHHH", data[:8])
    if rid != txid or not flags & 0x8000 or an == 0 or flags & 0x000F:
        return []
    if len(data) >= 62:
        # name (34) + type/class/ttl (8) + rdlength (2) + flags (2) + address (4) after the 12-byte header
        return [socket.inet_ntoa(data[-4:])]
    return ["(an answer without an address)"]


def probe(kind: str, name: str, wait: float = 2.5) -> list[dict[str, Any]]:
    """Send one bait query and collect every answer for `wait` seconds. Blocking: run in an executor."""
    txid = secrets.randbelow(0xFFFF) + 1
    if kind == "LLMNR":
        packet, dest, parse = _dns_query(name, txid), LLMNR, parse_dns_answer
    elif kind == "mDNS":
        packet, dest, parse = _dns_query(name + ".local", txid, unicast_response=True), MDNS, parse_dns_answer
    elif kind == "NBT-NS":
        packet, dest, parse = nbns_query(name, txid), ("255.255.255.255", 137), parse_nbns_answer
    else:
        raise ValueError(kind)
    out: list[dict[str, Any]] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        s.bind(("", 0))
        try:
            s.sendto(packet, dest)
        except OSError as e:
            return [{"error": str(e)}]
        end = time.time() + wait
        while True:
            left = end - time.time()
            if left <= 0:
                break
            s.settimeout(left)
            try:
                data, (ip, _port) = s.recvfrom(2048)
            except (socket.timeout, OSError):
                break
            answers = parse(data, txid)
            if answers:
                out.append({"from": ip, "answers": answers})
    return out


def gateway_findings(gateway: str, neighbors: list[dict[str, str]], baseline: dict[str, str]) -> list[dict[str, str]]:
    """Compare the gateway's MAC with what was remembered and with the rest of the ARP table."""
    macs = {n["ip"]: n["mac"] for n in neighbors}
    mac = macs.get(gateway, "")
    out: list[dict[str, str]] = []
    if not mac:
        return [{"status": "info", "result": f"{gateway}: MAC not in the ARP table", "detail": "The gateway did not answer, so its MAC is unknown."}]
    known = baseline.get(gateway)
    if known and known != mac:
        out.append({"status": "bad", "result": f"The gateway's MAC changed: {known} → {mac}",
                    "detail": "Either the router was replaced, or another device is answering for the gateway (ARP spoofing). "
                              "If you replaced the router, run again with 'Trust the current gateway MAC' on."})
    elif known:
        out.append({"status": "ok", "result": f"{gateway} is still {mac}", "detail": "Same MAC as the first check."})
    else:
        out.append({"status": "info", "result": f"{gateway} is {mac}", "detail": "Remembered. Later checks compare against it."})
    sharing = sorted(ip for ip, m in macs.items() if m == mac and ip != gateway)
    if sharing:
        out.append({"status": "warn", "result": f"{', '.join(sharing)} share{'s' if len(sharing) == 1 else ''} the gateway's MAC",
                    "detail": "One device answering for several addresses is what ARP spoofing looks like. It can also be a "
                              "router with several addresses, or a range extender."})
    return out


def duplicate_ips(devices: list[dict[str, Any]], window: float = 900, now: float | None = None) -> list[dict[str, Any]]:
    """Addresses that more than one MAC used within `window` seconds of each other, recently."""
    now = now or time.time()
    by_ip: dict[str, list[dict[str, Any]]] = {}
    for d in devices:
        if d.get("ip") and d.get("mac") and now - (d.get("last_seen") or 0) < 86400:
            by_ip.setdefault(d["ip"], []).append(d)
    out = []
    for ip, ds in by_ip.items():
        macs = {d["mac"].upper() for d in ds}
        if len(macs) < 2:
            continue
        times = sorted(d["last_seen"] for d in ds)
        if times[-1] - times[-2] <= window:
            out.append({"ip": ip, "macs": sorted(macs), "last_seen": times[-1]})
    return out
