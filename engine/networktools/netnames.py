"""Find a device's name on the local network without relying on the router's DNS.

- NetBIOS node status (UDP 137): Windows PCs, NAS boxes and Samba servers answer with their computer name,
  workgroup and MAC address.
- Multicast DNS reverse lookup (UDP 5353): Apple devices, Linux with Avahi, printers and many smart-home
  devices answer with their .local name.
"""

from __future__ import annotations

import asyncio
import os
import socket
import struct
from typing import Any


def _nbstat_packet() -> bytes:
    tid = os.urandom(2)
    name = b"*" + b"\x00" * 15
    encoded = bytes(c for b in name for c in (ord("A") + (b >> 4), ord("A") + (b & 0x0F)))
    return tid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x20" + encoded + b"\x00" + b"\x00\x21\x00\x01"


def parse_nbstat(data: bytes) -> dict[str, Any] | None:
    try:
        pos = 12
        pos += data[pos] + 2  # encoded name and its terminator
        pos += 2 + 2 + 4  # type, class, ttl
        pos += 2  # rdlength
        count = data[pos]
        pos += 1
        names = []
        for _ in range(count):
            raw = data[pos:pos + 15].decode("ascii", errors="replace").rstrip()
            suffix = data[pos + 15]
            flags = struct.unpack(">H", data[pos + 16:pos + 18])[0]
            names.append({"name": raw, "suffix": suffix, "group": bool(flags & 0x8000)})
            pos += 18
        mac_bytes = data[pos:pos + 6]
    except (IndexError, struct.error):
        return None
    computer = next((n["name"] for n in names if n["suffix"] == 0x00 and not n["group"]), None)
    workgroup = next((n["name"] for n in names if n["suffix"] == 0x00 and n["group"]), None)
    file_server = any(n["suffix"] == 0x20 for n in names)
    mac = ":".join(f"{b:02X}" for b in mac_bytes) if len(mac_bytes) == 6 and any(mac_bytes) else None
    return {"name": computer, "workgroup": workgroup, "file_server": file_server, "mac": mac,
            "names": [f"{n['name']}<{n['suffix']:02X}>{' (group)' if n['group'] else ''}" for n in names]}


async def nbstat(ip: str, timeout: float = 1.5) -> dict[str, Any] | None:
    return await asyncio.get_running_loop().run_in_executor(None, _udp_query, ip, 137, _nbstat_packet(), timeout, parse_nbstat)


def _mdns_reverse_packet(ip: str) -> tuple[bytes, str]:
    import dns.message
    import dns.rdatatype
    import dns.reversename

    name = dns.reversename.from_address(ip)
    q = dns.message.make_query(name, dns.rdatatype.PTR)
    q.id = 0
    return q.to_wire(), str(name)


def _parse_mdns(data: bytes) -> str | None:
    import dns.message
    import dns.rdatatype

    try:
        msg = dns.message.from_wire(data, ignore_trailing=True)
    except Exception:
        return None
    for rrset in msg.answer:
        if rrset.rdtype == dns.rdatatype.PTR:
            for rr in rrset:
                return str(rr.target).rstrip(".")
    return None


async def mdns_name(ip: str, timeout: float = 1.5) -> str | None:
    """Ask the device itself (unicast to port 5353) for its .local name."""
    try:
        packet, _ = _mdns_reverse_packet(ip)
    except Exception:
        return None
    return await asyncio.get_running_loop().run_in_executor(None, _udp_query, ip, 5353, packet, timeout, _parse_mdns)


def _udp_query(ip: str, port: int, packet: bytes, timeout: float, parse):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(packet, (ip, port))
            data, addr = s.recvfrom(4096)
        except OSError:
            return None
        if addr[0] != ip:
            return None
        return parse(data)


async def best_name(ip: str) -> dict[str, Any]:
    """Runs both lookups. Returns {"name", "source", "netbios"}."""
    nb, md = await asyncio.gather(nbstat(ip), mdns_name(ip))
    if md:
        return {"name": md, "source": "mDNS", "netbios": nb}
    if nb and nb.get("name"):
        return {"name": nb["name"], "source": "NetBIOS", "netbios": nb}
    return {"name": None, "source": None, "netbios": nb}
