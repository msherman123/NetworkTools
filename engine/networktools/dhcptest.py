"""Active DHCP test: broadcast a DHCPDISCOVER on one interface and collect every DHCPOFFER that comes back.

Shows each answering server with what it offers (address, mask, gateway, DNS, lease, domain, TFTP/boot options), and
flags more than one server, or a server other than the expected one, as possibly rogue.

The test never takes an address: it sends DISCOVER only (no REQUEST), so offers simply lapse on the server. By
default it uses a random, locally administered client MAC so this PC's own lease is not touched."""

from __future__ import annotations

import ipaddress
import os
import random
import select
import socket
import struct
import time
from typing import Any

MAGIC = b"\x63\x82\x53\x63"
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = 1, 2, 3, 4, 5, 6, 7, 8
MSG_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
# Options asked for in the parameter request list
WANTED = [1, 3, 6, 15, 28, 42, 44, 51, 54, 58, 59, 66, 67, 119, 121, 150, 252, 43]

OPTION_NAMES = {
    1: "Subnet mask", 2: "Time offset", 3: "Gateway", 4: "Time server", 6: "DNS servers", 12: "Host name", 15: "Domain name",
    26: "MTU", 28: "Broadcast address", 33: "Static routes", 42: "NTP servers", 43: "Vendor specific", 44: "WINS servers",
    46: "NetBIOS node type", 51: "Lease time", 53: "Message type", 54: "Server identifier", 58: "Renewal time (T1)",
    59: "Rebinding time (T2)", 60: "Vendor class", 61: "Client identifier", 66: "TFTP server name", 67: "Boot file name",
    81: "Client FQDN", 82: "Relay agent information", 108: "IPv6-only preferred", 114: "Captive portal", 119: "Domain search",
    121: "Classless static routes", 138: "CAPWAP controllers", 150: "TFTP servers (Cisco)", 249: "Classless routes (Microsoft)",
    252: "WPAD (proxy auto-config)",
}
IP_LIST = {3, 4, 6, 28, 42, 44, 54, 138, 150, 1}
SECONDS = {2, 51, 58, 59, 108}
TEXT = {12, 15, 66, 67, 114, 252, 60}


class DhcpError(Exception):
    pass


def random_mac() -> bytes:
    """A random unicast, locally administered MAC (second-lowest bit of the first byte set)."""
    b = bytearray(os.urandom(6))
    b[0] = (b[0] & 0xFC) | 0x02
    return bytes(b)


def mac_text(mac: bytes) -> str:
    return ":".join(f"{x:02x}" for x in mac)


def parse_mac(text: str) -> bytes:
    hexs = "".join(c for c in text if c in "0123456789abcdefABCDEF")
    if len(hexs) != 12:
        raise DhcpError("A MAC address has 12 hex digits, for example 00:11:22:33:44:55")
    return bytes.fromhex(hexs)


def build_discover(mac: bytes, xid: int, hostname: str = "") -> bytes:
    """A BOOTREQUEST with the broadcast flag set, so servers broadcast their offer back (we hold no address yet)."""
    pkt = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, 0, 0x8000, b"\0" * 4, b"\0" * 4, b"\0" * 4,
                      b"\0" * 4, mac + b"\0" * 10, b"\0" * 64, b"\0" * 128)
    opts = bytearray(MAGIC)
    opts += bytes([53, 1, DISCOVER])
    opts += bytes([61, 7, 1]) + mac  # client identifier: hardware type 1 + MAC
    if hostname:
        h = hostname.encode("ascii", "ignore")[:63]
        opts += bytes([12, len(h)]) + h
    opts += bytes([60, 11]) + b"NetworkTool"  # vendor class, so the test is easy to recognise in server logs
    opts += bytes([55, len(WANTED)]) + bytes(WANTED)
    opts += bytes([57, 2, 0x05, 0xDC])  # max message size 1500
    opts.append(255)
    out = pkt + bytes(opts)
    return out + b"\0" * max(0, 300 - len(out))  # some old relays drop packets under the BOOTP minimum


def _ips(b: bytes) -> list[str]:
    return [str(ipaddress.IPv4Address(b[i:i + 4])) for i in range(0, len(b) - len(b) % 4, 4)]


def _duration(s: int) -> str:
    if s == 0xFFFFFFFF:
        return "infinite"
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m, sec = divmod(rem, 60)
    parts = [f"{d} d" if d else "", f"{h} h" if h else "", f"{m} min" if m else "", f"{sec} s" if sec and not d else ""]
    return " ".join(p for p in parts if p) or "0 s"


def _domain_list(b: bytes) -> list[str]:
    """RFC 1035 names with compression pointers, as used by option 119."""
    out: list[str] = []
    i = 0
    while i < len(b):
        labels: list[str] = []
        j, jumped, guard = i, False, 0
        while j < len(b) and guard < 64:
            guard += 1
            n = b[j]
            if n == 0:
                j += 1
                break
            if n & 0xC0 == 0xC0 and j + 1 < len(b):
                if not jumped:
                    i = j + 2
                jumped = True
                j = ((n & 0x3F) << 8) | b[j + 1]
                continue
            labels.append(b[j + 1:j + 1 + n].decode("ascii", "replace"))
            j += 1 + n
        if not jumped:
            i = j
        if labels:
            out.append(".".join(labels))
        if guard >= 64:
            break
    return out


def _classless(b: bytes) -> list[str]:
    routes, i = [], 0
    while i < len(b):
        width = b[i]
        n = (width + 7) // 8
        if width > 32 or i + 1 + n + 4 > len(b):
            break
        net = b[i + 1:i + 1 + n] + b"\0" * (4 - n)
        gw = b[i + 1 + n:i + 5 + n]
        routes.append(f"{ipaddress.IPv4Address(net)}/{width} via {ipaddress.IPv4Address(gw)}")
        i += 5 + n
    return routes


def option_value(code: int, b: bytes) -> Any:
    if code == 53 and b:
        return MSG_TYPES.get(b[0], str(b[0]))
    if code in IP_LIST and len(b) >= 4:
        v = _ips(b)
        return v[0] if code in (1, 28, 54) else v
    if code in SECONDS and len(b) == 4:
        return struct.unpack("!I", b)[0]
    if code == 26 and len(b) == 2:
        return struct.unpack("!H", b)[0]
    if code in TEXT:
        return b.rstrip(b"\0").decode("utf-8", "replace")
    if code == 119:
        return _domain_list(b)
    if code in (121, 249):
        return _classless(b)
    if code == 46 and b:
        return {1: "B-node", 2: "P-node", 4: "M-node", 8: "H-node"}.get(b[0], str(b[0]))
    return b.hex(" ")


def parse_reply(data: bytes) -> dict[str, Any] | None:
    """A DHCP server message as a dict, or None when it is not a BOOTREPLY with DHCP options."""
    if len(data) < 240 or data[0] != 2 or data[236:240] != MAGIC:
        return None
    xid = struct.unpack("!I", data[4:8])[0]
    yiaddr, siaddr, giaddr = (str(ipaddress.IPv4Address(data[o:o + 4])) for o in (16, 20, 24))
    hlen = min(data[2], 16)
    chaddr = data[28:28 + hlen]
    sname = data[44:108].split(b"\0", 1)[0].decode("ascii", "replace")
    bootfile = data[108:236].split(b"\0", 1)[0].decode("ascii", "replace")
    opts: dict[int, bytes] = {}
    i = 240
    while i < len(data):
        code = data[i]
        if code == 0:
            i += 1
            continue
        if code == 255 or i + 1 >= len(data):
            break
        n = data[i + 1]
        opts[code] = opts.get(code, b"") + data[i + 2:i + 2 + n]  # long options may be split (RFC 3396)
        i += 2 + n
    return {"xid": xid, "yiaddr": yiaddr, "siaddr": siaddr, "giaddr": giaddr, "chaddr": chaddr, "sname": sname,
            "bootfile": bootfile, "options": opts, "type": MSG_TYPES.get(opts.get(53, b"\0")[0], "?") if 53 in opts else "BOOTP"}


def summarize(reply: dict[str, Any], source: str) -> dict[str, Any]:
    """One offer as shown in the app."""
    o = reply["options"]
    val = lambda c: option_value(c, o[c]) if c in o else None  # noqa: E731
    mask = val(1)
    prefix = None
    if mask:
        try:
            prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
        except ValueError:
            prefix = None
    lease = val(51)
    server = val(54) or source
    options = []
    for code in sorted(o):
        if code in (53,):
            continue
        v = option_value(code, o[code])
        if code in SECONDS and isinstance(v, int):
            v = f"{v} s ({_duration(v)})"
        elif isinstance(v, list):
            v = ", ".join(v)
        options.append({"code": code, "name": OPTION_NAMES.get(code, f"Option {code}"), "value": str(v)})
    return {
        "server": server, "source": source, "relay": reply["giaddr"] if reply["giaddr"] != "0.0.0.0" else "",
        "type": reply["type"], "offered_ip": reply["yiaddr"], "mask": mask or "", "prefix": prefix,
        "gateway": ", ".join(val(3) or []), "dns": ", ".join(val(6) or []), "domain": val(15) or "",
        "lease_seconds": lease, "lease": _duration(lease) if isinstance(lease, int) else "",
        "renew": _duration(val(58)) if isinstance(val(58), int) else "", "ntp": ", ".join(val(42) or []),
        "tftp": val(66) or ", ".join(val(150) or []) or (reply["sname"] or ""),
        "bootfile": val(67) or reply["bootfile"] or "", "next_server": reply["siaddr"] if reply["siaddr"] != "0.0.0.0" else "",
        "options": options,
    }


def judge(offers: list[dict[str, Any]], expected: list[str]) -> list[dict[str, str]]:
    """Findings for the summary: no answer, several servers, unexpected servers, offers that disagree."""
    out: list[dict[str, str]] = []
    servers = sorted({o["server"] for o in offers})
    if not offers:
        out.append({"level": "warn", "text": "No DHCP server answered. The pool may be full, the relay (ip helper) may be "
                                             "missing on this VLAN, or a firewall blocked UDP 67/68."})
        return out
    if len(servers) > 1:
        out.append({"level": "bad", "text": f"{len(servers)} DHCP servers answered ({', '.join(servers)}). Unless you run "
                                            "redundant servers on purpose, one of them may be rogue."})
    if expected:
        odd = [s for s in servers if s not in expected]
        for s in odd:
            out.append({"level": "bad", "text": f"{s} is not an expected DHCP server: possibly rogue."})
        missing = [e for e in expected if e not in servers]
        for e in missing:
            out.append({"level": "warn", "text": f"The expected server {e} did not answer."})
    gws = {o["gateway"] for o in offers if o["gateway"]}
    if len(gws) > 1:
        out.append({"level": "bad", "text": "Servers hand out different gateways: " + " / ".join(sorted(gws))})
    dns = {o["dns"] for o in offers if o["dns"]}
    if len(dns) > 1:
        out.append({"level": "warn", "text": "Servers hand out different DNS servers: " + " / ".join(sorted(dns))})
    for o in offers:
        if not o["gateway"]:
            out.append({"level": "warn", "text": f"{o['server']} offers no gateway: clients will have no internet access."})
        if isinstance(o.get("lease_seconds"), int) and o["lease_seconds"] < 600:
            out.append({"level": "warn", "text": f"{o['server']} offers a very short lease ({o['lease']})."})
    if not [f for f in out if f["level"] == "bad"]:
        out.insert(0, {"level": "ok", "text": f"One DHCP server answered: {servers[0]}." if len(servers) == 1 else "Offers look consistent."})
    return out


def open_socket(bind_ip: str) -> socket.socket:
    """UDP 68 with broadcast. On Windows, binding the interface's own address picks the interface and still receives
    broadcast replies; elsewhere bind all addresses (and the interface by name where the OS allows)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        s.bind((bind_ip if os.name == "nt" else "", 68))
    except OSError as e:
        s.close()
        if getattr(e, "errno", None) in (13, 10013):
            raise DhcpError("Could not use UDP port 68 (the DHCP client port). On Windows run NetworkTools as administrator; "
                            "elsewhere it needs root.") from None
        if getattr(e, "errno", None) in (98, 10048):
            raise DhcpError("UDP port 68 is held exclusively by another program, so offers cannot be received.") from None
        raise DhcpError(f"Could not open UDP port 68: {e}") from None
    return s


def discover(bind_ip: str, *, mac: bytes | None = None, listen: float = 5.0, hostname: str = "",
             sock: socket.socket | None = None, send_to: tuple[str, int] = ("255.255.255.255", 67),
             on_offer=None) -> dict[str, Any]:
    """Blocking. Send one DISCOVER (again after 2 s if nothing came back) and collect offers for `listen` seconds."""
    mac = mac or random_mac()
    xid = random.getrandbits(32)
    own = sock is None
    s = sock or open_socket(bind_ip)
    pkt = build_discover(mac, xid, hostname)
    offers: dict[str, dict[str, Any]] = {}
    other = 0
    try:
        s.sendto(pkt, send_to)
        sent, resent = time.monotonic(), False
        end = sent + listen
        while True:
            now = time.monotonic()
            if now >= end:
                break
            if not offers and not resent and now - sent > 2:
                s.sendto(pkt, send_to)
                resent = True
            r, _, _ = select.select([s], [], [], min(0.25, end - now))
            if not r:
                continue
            data, addr = s.recvfrom(4096)
            rep = parse_reply(data)
            if rep is None or rep["xid"] != xid or rep["chaddr"][:6] != mac:
                other += 1 if rep is not None else 0
                continue
            if rep["type"] not in ("OFFER", "BOOTP"):
                continue
            o = summarize(rep, addr[0])
            o["received_ms"] = int((time.monotonic() - sent) * 1000)
            key = o["server"]
            if key not in offers:
                offers[key] = o
                if on_offer:
                    on_offer(o)
    finally:
        if own:
            s.close()
    return {"mac": mac_text(mac), "xid": f"0x{xid:08x}", "offers": list(offers.values()), "other_replies": other}
