"""Packet capture support: finding the capture program, reading pcap/pcapng, and analysing packets.

Everything here is pure Python (no extra packages). The reader understands classic pcap and pcapng,
including a pcapng stream that is still being written (dumpcap writing to a pipe), so the UI can show
live counts while a capture runs.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from . import config, progpaths

# ---------------------------------------------------------------------------------------------------
# programs


def _program_files(*parts: str) -> list[Path]:
    roots = [os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
    return [Path(r, *parts) for r in roots if r]


def find_dumpcap() -> str | None:
    found = progpaths.exe("wireshark", "dumpcap.exe") or shutil.which("dumpcap")
    if found:
        return found
    if config.IS_WINDOWS:
        for p in _program_files("Wireshark", "dumpcap.exe"):
            if p.exists():
                return str(p)
    return None


def find_wireshark() -> str | None:
    found = progpaths.exe("wireshark", "Wireshark.exe") or shutil.which("wireshark")
    if found:
        return found
    if config.IS_WINDOWS:
        for p in _program_files("Wireshark", "Wireshark.exe"):
            if p.exists():
                return str(p)
    return None


def find_pktmon() -> str | None:
    if not config.IS_WINDOWS:
        return None
    p = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PktMon.exe"
    return str(p) if p.exists() else shutil.which("pktmon")


def captures_dir() -> Path:
    d = config.data_dir() / "captures"
    d.mkdir(parents=True, exist_ok=True)
    return d


def capture_path(job_id: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{6,32}", job_id):
        return captures_dir() / "missing.pcapng"
    return captures_dir() / f"capture-{job_id}.pcapng"


IFACE_RE = re.compile(r"^\s*(\d+)\.\s+(\S+)(?:\s+\((.+)\))?\s*$")


def parse_dumpcap_interfaces(output: str) -> list[dict[str, str]]:
    """`dumpcap -D` lines like `5. \\Device\\NPF_{GUID} (Wi-Fi)`."""
    out = []
    for line in output.splitlines():
        m = IFACE_RE.match(line)
        if m:
            out.append({"index": m.group(1), "device": m.group(2), "name": m.group(3) or m.group(2)})
    return out


# ---------------------------------------------------------------------------------------------------
# filters

SAFE_BPF = re.compile(r"^[A-Za-z0-9 .:/\-\[\]()!&|=<>\"']*$")
PROTOCOLS = {"": "", "tcp": "tcp", "udp": "udp", "icmp": "icmp or icmp6", "arp": "arp", "dns": "port 53",
             "dhcp": "port 67 or port 68", "http": "tcp port 80", "tls": "tcp port 443"}


def build_bpf(host: str = "", port: int | None = None, protocol: str = "", extra: str = "") -> str:
    """A capture filter from the simple fields, ANDed with any advanced filter the person typed."""
    parts = []
    if host:
        try:
            net = ipaddress.ip_network(host, strict=False)
            parts.append(f"host {net.network_address}" if net.num_addresses == 1 else f"net {net}")
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host):
                raise ValueError(f"'{host}' is not a valid host, IP address or subnet")
            parts.append(f"host {host}")
    if port:
        parts.append(f"port {int(port)}")
    if protocol:
        if protocol not in PROTOCOLS:
            raise ValueError(f"Unknown protocol '{protocol}'")
        parts.append(f"({PROTOCOLS[protocol]})")
    if extra:
        if len(extra) > 500 or not SAFE_BPF.match(extra):
            raise ValueError("The advanced filter has characters a capture filter does not use")
        parts.append(f"({extra})")
    return " and ".join(parts)


# ---------------------------------------------------------------------------------------------------
# reading pcap and pcapng


@dataclass
class RawPacket:
    ts: float
    linktype: int
    data: bytes
    length: int


class CaptureReader:
    """Feed bytes as they arrive; take out whole packets. Works for pcap and pcapng."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.kind: str | None = None
        self.endian = "<"
        self.ifaces: list[tuple[int, float]] = []  # (linktype, seconds per tick)
        self.pcap_linktype = 1
        self.pcap_tick = 1e-6

    def feed(self, chunk: bytes) -> list[RawPacket]:
        self.buf += chunk
        out: list[RawPacket] = []
        if self.kind is None:
            if len(self.buf) < 4:
                return out
            magic = bytes(self.buf[:4])
            if magic == b"\x0a\x0d\x0d\x0a":
                self.kind = "pcapng"
            elif magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
                self.kind = "pcap"
            else:
                raise ValueError("This is not a pcap or pcapng file")
        if self.kind == "pcap":
            self._pcap(out)
        else:
            self._pcapng(out)
        return out

    def _pcap(self, out: list[RawPacket]) -> None:
        if not self.ifaces:
            if len(self.buf) < 24:
                return
            magic = bytes(self.buf[:4])
            self.endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
            self.pcap_tick = 1e-9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e-6
            self.pcap_linktype = struct.unpack(self.endian + "I", self.buf[20:24])[0] & 0xFFFF
            self.ifaces = [(self.pcap_linktype, self.pcap_tick)]
            del self.buf[:24]
        pos = 0
        while len(self.buf) - pos >= 16:
            sec, frac, incl, orig = struct.unpack(self.endian + "IIII", self.buf[pos:pos + 16])
            if incl > 0x4000000:
                raise ValueError("Damaged pcap file")
            if len(self.buf) - pos - 16 < incl:
                break
            data = bytes(self.buf[pos + 16:pos + 16 + incl])
            out.append(RawPacket(sec + frac * self.pcap_tick, self.pcap_linktype, data, orig))
            pos += 16 + incl
        del self.buf[:pos]

    def _pcapng(self, out: list[RawPacket]) -> None:
        pos = 0
        while len(self.buf) - pos >= 12:
            btype_raw = bytes(self.buf[pos:pos + 4])
            if btype_raw == b"\x0a\x0d\x0d\x0a":
                bom = bytes(self.buf[pos + 8:pos + 12])
                self.endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                self.ifaces = []  # a new section starts its own interface list
            e = self.endian
            btype = struct.unpack(e + "I", btype_raw)[0]
            blen = struct.unpack(e + "I", self.buf[pos + 4:pos + 8])[0]
            if blen < 12 or blen > 0x4000000:
                raise ValueError("Damaged pcapng file")
            if len(self.buf) - pos < blen:
                break
            body = bytes(self.buf[pos + 8:pos + blen - 4])
            if btype == 1 and len(body) >= 8:  # interface description
                linktype = struct.unpack(e + "H", body[0:2])[0]
                tick = 1e-6
                opt = 8
                while opt + 4 <= len(body):
                    code, olen = struct.unpack(e + "HH", body[opt:opt + 4])
                    if code == 0:
                        break
                    if code == 9 and olen >= 1:
                        v = body[opt + 4]
                        tick = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                    opt += 4 + ((olen + 3) & ~3)
                self.ifaces.append((linktype, tick))
            elif btype == 6 and len(body) >= 20:  # enhanced packet
                iface, hi, lo, incl, orig = struct.unpack(e + "IIIII", body[:20])
                linktype, tick = self.ifaces[iface] if iface < len(self.ifaces) else (1, 1e-6)
                out.append(RawPacket(((hi << 32) | lo) * tick, linktype, body[20:20 + incl], orig))
            elif btype == 3 and len(body) >= 4:  # simple packet
                orig = struct.unpack(e + "I", body[:4])[0]
                linktype = self.ifaces[0][0] if self.ifaces else 1
                out.append(RawPacket(0.0, linktype, body[4:4 + orig], orig))
            pos += blen
        del self.buf[:pos]


def read_file(path: Path | str) -> Iterator[RawPacket]:
    r = CaptureReader()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            yield from r.feed(chunk)


def write_pcap(path: Path | str, packets: list[RawPacket]) -> None:
    """Classic pcap (microsecond). All packets must share one link type."""
    linktype = packets[0].linktype if packets else 1
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
        for p in packets:
            sec = int(p.ts)
            usec = int(round((p.ts - sec) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(p.data), p.length))
            f.write(p.data)


# ---------------------------------------------------------------------------------------------------
# decoding

PORT_APPS = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP",
    80: "HTTP", 88: "Kerberos", 110: "POP3", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS", 138: "NetBIOS",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 162: "SNMP trap", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 546: "DHCPv6", 547: "DHCPv6", 587: "SMTP", 636: "LDAPS", 853: "DNS over TLS",
    993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "SQL Server", 1883: "MQTT", 1900: "SSDP", 3306: "MySQL",
    3389: "RDP", 3478: "STUN", 3702: "WS-Discovery", 5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 5986: "WinRM", 8080: "HTTP", 8443: "HTTPS", 8883: "MQTT TLS", 51820: "WireGuard",
}


@dataclass
class Packet:
    ts: float
    length: int
    l3: str = ""  # IPv4, IPv6, ARP, other
    proto: str = ""  # TCP, UDP, ICMP, ICMPv6, ARP, or a number
    src: str = ""
    dst: str = ""
    sport: int | None = None
    dport: int | None = None
    app: str = ""
    flags: str = ""
    src_mac: str = ""
    dst_mac: str = ""
    info: str = ""
    dns: dict[str, Any] | None = None
    sni: str = ""
    http_host: str = ""
    arp: dict[str, str] | None = None
    dhcp: dict[str, Any] | None = None
    neighbor: dict[str, Any] | None = None  # LLDP or CDP announcement from a switch
    cred: dict[str, Any] | None = None  # a login or secret sent without encryption (see cleartext_login)


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02X}" for x in b)


def decode(raw: RawPacket) -> Packet:
    p = Packet(raw.ts, raw.length)
    d = raw.data
    try:
        ethertype, off = _link(raw.linktype, d, p)
        if ethertype is None:
            p.l3 = "other"
            return p
        if ethertype == 0x0806:
            _arp(d[off:], p)
        elif ethertype == 0x0800:
            _ipv4(d[off:], p)
        elif ethertype == 0x86DD:
            _ipv6(d[off:], p)
        else:
            p.l3 = f"EtherType 0x{ethertype:04X}"
            if ethertype == 0x88CC:
                p.l3, p.proto, p.app = "LLDP", "LLDP", "LLDP"
                p.neighbor = parse_lldp(d[off:])
    except (struct.error, IndexError, ValueError):
        pass
    if not p.app and p.proto in ("TCP", "UDP"):
        p.app = PORT_APPS.get(min(p.sport or 65536, p.dport or 65536)) or PORT_APPS.get(p.dport or 0) \
            or PORT_APPS.get(p.sport or 0) or ""
        if p.proto == "UDP" and 443 in (p.sport, p.dport):
            p.app = "QUIC"
    return p


def _link(linktype: int, d: bytes, p: Packet) -> tuple[int | None, int]:
    if linktype == 1:  # Ethernet
        p.dst_mac, p.src_mac = _mac(d[0:6]), _mac(d[6:12])
        et, off = struct.unpack("!H", d[12:14])[0], 14
        while et in (0x8100, 0x88A8):  # VLAN tags
            et, off = struct.unpack("!H", d[off + 2:off + 4])[0], off + 4
        if et < 0x0600:  # 802.3 length field: LLC (CDP, STP)
            if d[off:off + 3] == b"\xaa\xaa\x03" and d[off + 6:off + 8] == b"\x20\x00":
                p.l3, p.proto, p.app = "CDP", "CDP", "CDP"
                p.neighbor = parse_cdp(d[off + 8:])
            elif d[off:off + 3] == b"\x42\x42\x03":
                p.l3, p.proto, p.app = "STP", "STP", "STP"
            return None, off
        return et, off
    if linktype in (0, 108):  # loopback (Npcap's loopback adapter)
        fam = struct.unpack("<I", d[0:4])[0] if linktype == 0 else struct.unpack("!I", d[0:4])[0]
        return (0x0800 if fam == 2 else 0x86DD), 4
    if linktype in (101, 12, 14, 228, 229):  # raw IP
        return (0x0800 if d[0] >> 4 == 4 else 0x86DD), 0
    if linktype == 113:  # Linux cooked
        return struct.unpack("!H", d[14:16])[0], 16
    return None, 0


def _arp(d: bytes, p: Packet) -> None:
    p.l3 = p.proto = p.app = "ARP"
    op = struct.unpack("!H", d[6:8])[0]
    smac, sip, tip = _mac(d[8:14]), socket.inet_ntoa(d[14:18]), socket.inet_ntoa(d[24:28])
    p.src, p.dst = sip, tip
    p.arp = {"op": "reply" if op == 2 else "request", "sender_mac": smac, "sender_ip": sip, "target_ip": tip}
    p.info = f"Who has {tip}? Tell {sip}" if op == 1 else f"{sip} is at {smac}"


def _ipv4(d: bytes, p: Packet) -> None:
    p.l3 = "IPv4"
    ihl = (d[0] & 0x0F) * 4
    proto = d[9]
    frag = struct.unpack("!H", d[6:8])[0] & 0x1FFF
    p.src, p.dst = socket.inet_ntoa(d[12:16]), socket.inet_ntoa(d[16:20])
    total = struct.unpack("!H", d[2:4])[0]
    _l4(proto, d[ihl:total if total >= ihl else None], p, frag == 0)


def _ipv6(d: bytes, p: Packet) -> None:
    p.l3 = "IPv6"
    nh = d[6]
    p.src, p.dst = socket.inet_ntop(socket.AF_INET6, d[8:24]), socket.inet_ntop(socket.AF_INET6, d[24:40])
    off, first = 40, True
    while nh in (0, 43, 60, 44):
        if nh == 44:
            first = (struct.unpack("!H", d[off + 2:off + 4])[0] >> 3) == 0
            nh, off = d[off], off + 8
        else:
            nh, off = d[off], off + (d[off + 1] + 1) * 8
    _l4(nh, d[off:], p, first)


TCP_FLAGS = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")]


def _l4(proto: int, d: bytes, p: Packet, first_fragment: bool) -> None:
    if proto == 6:
        p.proto = "TCP"
        if not first_fragment:
            return
        p.sport, p.dport = struct.unpack("!HH", d[0:4])
        doff = (d[12] >> 4) * 4
        fl = d[13]
        p.flags = ",".join(n for bit, n in TCP_FLAGS if fl & bit)
        payload = d[doff:]
        if payload:
            sni = tls_sni(payload)
            if sni:
                p.sni, p.app = sni, ("HTTPS" if 443 in (p.sport, p.dport) else "TLS")
            elif payload[:4] in (b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC"):
                m = re.search(rb"\r\nHost:\s*([^\r\n]+)", payload[:2000], re.I)
                p.app = "HTTP"
                if m:
                    p.http_host = m.group(1).decode("latin-1").strip()
                p.info = payload.split(b"\r\n", 1)[0][:200].decode("latin-1")
            if 53 in (p.sport, p.dport) and len(payload) > 2:
                p.dns = parse_dns(payload[2:])
            p.cred = cleartext_login(payload, p.sport or 0, p.dport or 0)
    elif proto == 17:
        p.proto = "UDP"
        if not first_fragment:
            return
        p.sport, p.dport = struct.unpack("!HH", d[0:4])
        payload = d[8:]
        ports = (p.sport, p.dport)
        if 53 in ports or 5353 in ports or 5355 in ports:
            p.dns = parse_dns(payload)
            p.app = "mDNS" if 5353 in ports else "LLMNR" if 5355 in ports else "DNS"
        elif 67 in ports or 68 in ports:
            p.dhcp = parse_dhcp(payload)
            p.app = "DHCP"
        elif p.dport in (161, 162):
            p.cred = snmp_community(payload)
    elif proto == 1:
        p.proto = p.app = "ICMP"
        names = {0: "Echo reply", 3: "Destination unreachable", 8: "Echo request", 11: "Time exceeded", 5: "Redirect"}
        p.info = names.get(d[0], f"Type {d[0]}")
    elif proto == 58:
        p.proto = p.app = "ICMPv6"
        names = {128: "Echo request", 129: "Echo reply", 133: "Router solicitation", 134: "Router advertisement",
                 135: "Neighbor solicitation", 136: "Neighbor advertisement", 1: "Destination unreachable", 3: "Time exceeded"}
        p.info = names.get(d[0], f"Type {d[0]}")
    elif proto == 2:
        p.proto = p.app = "IGMP"
    else:
        p.proto = f"IP proto {proto}"


# ---- logins sent in clear text ------------------------------------------------------------------------------

DEFAULT_SECRETS = {"public", "private", "admin", "password", "community", "cisco", "1234", "12345", "123456"}


def mask(secret: str) -> str:
    """Shown in place of a captured secret: its first character and its length, never the whole value."""
    if not secret:
        return ""
    return secret[0] + "•" * min(len(secret) - 1, 11) + (f" ({len(secret)} chars)" if len(secret) > 1 else "")


def _b64(text: bytes) -> str:
    import base64
    import binascii

    try:
        return base64.b64decode(text.strip() + b"=" * (-len(text.strip()) % 4)).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""


_FORM_PASS = re.compile(rb"(?:^|&)(?:pass|passwd|password|pwd|pw|passphrase)=([^&\s]*)", re.I)
_FORM_USER = re.compile(rb"(?:^|&)(?:user|username|login|email|uname|userid|user_name)=([^&\s]*)", re.I)


def cleartext_login(payload: bytes, sport: int, dport: int) -> dict[str, Any] | None:
    """A user name or password this TCP payload carries without encryption, or None.
    Returns {"protocol", "kind" ("user", "password", "login" or "session"), "user", "secret"}."""
    head = payload[:4000]
    if not head:
        return None
    from urllib.parse import unquote_plus

    auth = re.search(rb"\r\nAuthorization:\s*Basic\s+([A-Za-z0-9+/=]+)", head, re.I)
    if auth:
        user, _, secret = _b64(auth.group(1)).partition(":")
        return {"protocol": "HTTP Basic", "kind": "login", "user": user, "secret": secret}
    if head[:5] == b"POST " and b"\r\n\r\n" in head:
        body = head.split(b"\r\n\r\n", 1)[1]
        pw = _FORM_PASS.search(body)
        if pw:
            u = _FORM_USER.search(body)
            return {"protocol": "HTTP form", "kind": "login", "user": unquote_plus(u.group(1).decode("latin-1")) if u else "",
                    "secret": unquote_plus(pw.group(1).decode("latin-1"))}
    line = head.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
    if len(line) > 300:
        return None
    text = line.decode("latin-1")
    proto = {21: "FTP", 110: "POP3", 143: "IMAP", 25: "SMTP", 587: "SMTP", 23: "Telnet"}.get(dport)
    if dport in (21, 110):
        m = re.match(r"(USER|PASS)\s+(.*)$", text, re.I)
        if m:
            kind = "user" if m.group(1).upper() == "USER" else "password"
            return {"protocol": proto, "kind": kind, "user": m.group(2) if kind == "user" else "",
                    "secret": m.group(2) if kind == "password" else ""}
    if dport == 143:
        m = re.match(r"\S+\s+LOGIN\s+(\"[^\"]*\"|\S+)\s+(\"[^\"]*\"|\S+)", text, re.I)
        if m:
            return {"protocol": "IMAP", "kind": "login", "user": m.group(1).strip('"'), "secret": m.group(2).strip('"')}
    if dport in (25, 587, 110, 143):
        m = re.match(r"(?:\S+\s+)?AUTH(?:ENTICATE)?\s+PLAIN\s+([A-Za-z0-9+/=]+)", text, re.I)
        if m:
            parts = _b64(m.group(1).encode()).split("\x00")
            if len(parts) >= 3:
                return {"protocol": proto, "kind": "login", "user": parts[1], "secret": parts[2]}
        if re.match(r"(?:\S+\s+)?AUTH(?:ENTICATE)?\s+LOGIN", text, re.I):
            return {"protocol": proto, "kind": "session", "user": "", "secret": ""}
    if dport == 23:
        return {"protocol": "Telnet", "kind": "session", "user": "", "secret": ""}
    return None


def snmp_community(payload: bytes) -> dict[str, Any] | None:
    """The community string of an SNMP v1 or v2c request (always sent in clear text), or None."""
    try:
        if not payload or payload[0] != 0x30:
            return None
        pos = 1
        n = payload[pos]
        pos += 1 + (n & 0x7F if n & 0x80 else 0)
        if payload[pos:pos + 2] != b"\x02\x01" or payload[pos + 2] not in (0, 1):
            return None
        version = "v1" if payload[pos + 2] == 0 else "v2c"
        pos += 3
        if payload[pos] != 0x04:
            return None
        clen = payload[pos + 1]
        if clen & 0x80:
            return None
        community = payload[pos + 2:pos + 2 + clen].decode("latin-1")
        return {"protocol": f"SNMP {version}", "kind": "password", "user": "", "secret": community}
    except IndexError:
        return None


def tls_sni(b: bytes) -> str:
    """The server name in a TLS ClientHello, or ''."""
    try:
        if len(b) < 43 or b[0] != 22 or b[5] != 1:
            return ""
        pos = 9 + 2 + 32
        pos += 1 + b[pos]  # session id
        pos += 2 + struct.unpack("!H", b[pos:pos + 2])[0]  # cipher suites
        pos += 1 + b[pos]  # compression methods
        end = pos + 2 + struct.unpack("!H", b[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= min(end, len(b)):
            etype, elen = struct.unpack("!HH", b[pos:pos + 4])
            if etype == 0:
                n = struct.unpack("!H", b[pos + 7:pos + 9])[0]
                return b[pos + 9:pos + 9 + n].decode("ascii", "replace")
            pos += 4 + elen
    except (IndexError, struct.error):
        pass
    return ""


LLDP_CAPS = ["Other", "Repeater", "Bridge", "Wi-Fi AP", "Router", "Phone", "DOCSIS", "Station", "C-VLAN", "S-VLAN", "TPMR"]


def _caps(bits: int, names: list[str], msb_first: bool = False) -> list[str]:
    return [n for i, n in enumerate(names) if bits & ((0x8000 >> i) if msb_first else (1 << i))]


def _addr(subtype: int, raw: bytes) -> str:
    if subtype == 1 and len(raw) == 4:
        return socket.inet_ntoa(raw)
    if subtype == 2 and len(raw) == 16:
        return socket.inet_ntop(socket.AF_INET6, raw)
    return raw.hex(":")


def parse_lldp(b: bytes) -> dict[str, Any] | None:
    """LLDP TLVs: switch name, port, VLAN, voice VLAN, management address, capabilities."""
    out: dict[str, Any] = {"protocol": "LLDP", "vlans": []}
    pos = 0
    try:
        while pos + 2 <= len(b):
            hdr = struct.unpack("!H", b[pos:pos + 2])[0]
            t, n = hdr >> 9, hdr & 0x1FF
            v = b[pos + 2:pos + 2 + n]
            pos += 2 + n
            if t == 0:
                break
            if t == 1 and v:
                out["chassis_id"] = _mac(v[1:7]) if v[0] == 4 and len(v) == 7 else v[1:].decode("utf-8", "replace")
            elif t == 2 and v:
                out["port_id"] = _mac(v[1:7]) if v[0] == 3 and len(v) == 7 else v[1:].decode("utf-8", "replace")
            elif t == 3 and len(v) >= 2:
                out["ttl"] = struct.unpack("!H", v[:2])[0]
            elif t == 4:
                out["port_desc"] = v.decode("utf-8", "replace")
            elif t == 5:
                out["name"] = v.decode("utf-8", "replace")
            elif t == 6:
                out["description"] = v.decode("utf-8", "replace")[:300]
            elif t == 7 and len(v) >= 4:
                out["capabilities"] = _caps(struct.unpack("!H", v[2:4])[0], LLDP_CAPS) or \
                    _caps(struct.unpack("!H", v[:2])[0], LLDP_CAPS)
            elif t == 8 and len(v) >= 2:
                alen = v[0]
                out.setdefault("addresses", []).append(_addr(v[1], v[2:1 + alen]))
            elif t == 127 and len(v) >= 4:
                oui_, sub, body = v[:3], v[3], v[4:]
                if oui_ == b"\x00\x80\xc2" and sub == 1 and len(body) >= 2:
                    out["vlan"] = struct.unpack("!H", body[:2])[0]
                elif oui_ == b"\x00\x80\xc2" and sub == 3 and len(body) >= 3:
                    out["vlans"].append({"id": struct.unpack("!H", body[:2])[0], "name": body[3:3 + body[2]].decode("utf-8", "replace")})
                elif oui_ == b"\x00\x12\xbb" and sub == 2 and len(body) >= 4 and body[0] == 1:
                    out["voice_vlan"] = (struct.unpack("!I", b"\0" + body[1:4])[0] >> 9) & 0xFFF
                elif oui_ == b"\x00\x12\x0f" and sub == 3 and len(body) >= 5 and body[0] & 0x02:
                    out["lag"] = True
    except (IndexError, struct.error):
        pass
    return out


CDP_CAPS = ["Router", "Transparent bridge", "Source-route bridge", "Switch", "Host", "IGMP", "Repeater", "Phone", "Remote",
            "CVTA", "Two-port MAC relay"]


def _cdp_addresses(v: bytes) -> list[str]:
    out = []
    n = struct.unpack("!I", v[:4])[0]
    pos = 4
    for _ in range(min(n, 10)):
        ptype, plen = v[pos], v[pos + 1]
        proto = v[pos + 2:pos + 2 + plen]
        alen = struct.unpack("!H", v[pos + 2 + plen:pos + 4 + plen])[0]
        addr = v[pos + 4 + plen:pos + 4 + plen + alen]
        if ptype == 1 and proto == b"\xcc" and alen == 4:
            out.append(socket.inet_ntoa(addr))
        elif alen == 16:
            out.append(socket.inet_ntop(socket.AF_INET6, addr))
        pos += 4 + plen + alen
    return out


def parse_cdp(b: bytes) -> dict[str, Any] | None:
    """CDP (Cisco Discovery Protocol) TLVs after the 4-byte header."""
    out: dict[str, Any] = {"protocol": "CDP"}
    pos = 4
    try:
        out["ttl"] = b[1]
        while pos + 4 <= len(b):
            t, n = struct.unpack("!HH", b[pos:pos + 4])
            if n < 4:
                break
            v = b[pos + 4:pos + n]
            pos += n
            if t == 0x0001:
                out["name"] = v.decode("utf-8", "replace")
            elif t == 0x0002:
                out["addresses"] = _cdp_addresses(v)
            elif t == 0x0003:
                out["port_id"] = v.decode("utf-8", "replace")
            elif t == 0x0004 and len(v) >= 4:
                out["capabilities"] = _caps(struct.unpack("!I", v[:4])[0], CDP_CAPS)
            elif t == 0x0005:
                out["description"] = v.decode("utf-8", "replace")[:300]
            elif t == 0x0006:
                out["platform"] = v.decode("utf-8", "replace")
            elif t == 0x0009:
                out["vtp_domain"] = v.decode("utf-8", "replace")
            elif t == 0x000A and len(v) >= 2:
                out["vlan"] = struct.unpack("!H", v[:2])[0]
            elif t == 0x000B and v:
                out["duplex"] = "full" if v[0] else "half"
            elif t == 0x000E and len(v) >= 3:
                out["voice_vlan"] = struct.unpack("!H", v[1:3])[0]
            elif t == 0x0016:
                out["mgmt_addresses"] = _cdp_addresses(v)
    except (IndexError, struct.error):
        pass
    return out


DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}


def _dns_name(b: bytes, pos: int, depth: int = 0) -> tuple[str, int]:
    labels, jumped, end = [], False, pos
    while depth < 20:
        n = b[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", b[pos:pos + 2])[0] & 0x3FFF
            if not jumped:
                end = pos + 2
            jumped, pos, depth = True, ptr, depth + 1
            continue
        labels.append(b[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    return ".".join(labels), (end if jumped else pos)


def parse_dns(b: bytes) -> dict[str, Any] | None:
    try:
        qid, flags, qd, an = struct.unpack("!HHHH", b[:8])
        pos = 12
        questions = []
        for _ in range(min(qd, 10)):
            name, pos = _dns_name(b, pos)
            qtype = struct.unpack("!H", b[pos:pos + 2])[0]
            pos += 4
            questions.append({"name": name, "type": DNS_TYPES.get(qtype, str(qtype))})
        answers = []
        for _ in range(min(an, 30)):
            name, pos = _dns_name(b, pos)
            atype, _, ttl, rdlen = struct.unpack("!HHIH", b[pos:pos + 10])
            pos += 10
            rdata = b[pos:pos + rdlen]
            if atype == 1 and rdlen == 4:
                val = socket.inet_ntoa(rdata)
            elif atype == 28 and rdlen == 16:
                val = socket.inet_ntop(socket.AF_INET6, rdata)
            elif atype in (5, 12, 2):
                val, _ = _dns_name(b, pos)
            else:
                val = f"({rdlen} bytes)"
            answers.append({"name": name, "type": DNS_TYPES.get(atype, str(atype)), "value": val, "ttl": ttl})
            pos += rdlen
        return {"id": qid, "response": bool(flags & 0x8000), "rcode": flags & 0x0F, "questions": questions, "answers": answers}
    except (IndexError, struct.error):
        return None


DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}


def parse_dhcp(b: bytes) -> dict[str, Any] | None:
    """DHCPv4: message type, client MAC, offered address, server identifier, host name."""
    try:
        if len(b) < 240 or b[236:240] != b"\x63\x82\x53\x63":
            return None
        out: dict[str, Any] = {"client_mac": _mac(b[28:34]), "yiaddr": socket.inet_ntoa(b[16:20]),
                               "type": "", "server_id": "", "hostname": "", "router": "", "dns": []}
        pos = 240
        while pos < len(b):
            code = b[pos]
            if code == 255:
                break
            if code == 0:
                pos += 1
                continue
            n = b[pos + 1]
            v = b[pos + 2:pos + 2 + n]
            if code == 53 and n:
                out["type"] = DHCP_TYPES.get(v[0], str(v[0]))
            elif code == 54 and n == 4:
                out["server_id"] = socket.inet_ntoa(v)
            elif code == 12:
                out["hostname"] = v.decode("utf-8", "replace")
            elif code == 3 and n >= 4:
                out["router"] = socket.inet_ntoa(v[:4])
            elif code == 6:
                out["dns"] = [socket.inet_ntoa(v[i:i + 4]) for i in range(0, n - n % 4, 4)]
            pos += 2 + n
        return out
    except (IndexError, struct.error):
        return None


# ---------------------------------------------------------------------------------------------------
# which process owns which port (sampled while the capture runs)


def local_ips() -> set[str]:
    import psutil

    out = {"127.0.0.1", "::1"}
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family in (socket.AF_INET, socket.AF_INET6):
                out.add(a.address.split("%")[0])
    return out


def sample_ports(into: dict[tuple[str, int], tuple[int, str]]) -> None:
    """Add (protocol, local port) -> (pid, process name) for every socket open right now."""
    import psutil

    names: dict[int, str] = {}
    for c in psutil.net_connections(kind="inet"):
        if not c.laddr or not c.pid:
            continue
        if c.pid not in names:
            try:
                names[c.pid] = psutil.Process(c.pid).name()
            except Exception:
                names[c.pid] = f"PID {c.pid}"
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        into[(proto, c.laddr.port)] = (c.pid, names[c.pid])


# ---------------------------------------------------------------------------------------------------
# analysis


def conv_key(p: Packet) -> tuple[tuple, bool]:
    """The same key for both directions of a conversation, and whether this packet goes a -> b."""
    a, b = (p.src, p.sport or 0), (p.dst, p.dport or 0)
    fwd = a <= b
    lo, hi = (a, b) if fwd else (b, a)
    return (p.proto, lo[0], lo[1], hi[0], hi[1]), fwd


@dataclass
class Analyzer:
    local: set[str] = field(default_factory=set)
    ports: dict[tuple[str, int], tuple[int, str]] = field(default_factory=dict)
    packets: int = 0
    bytes: int = 0
    first: float | None = None
    last: float | None = None
    protocols: dict[str, list[int]] = field(default_factory=dict)  # name -> [packets, bytes]
    convs: dict[tuple, dict[str, Any]] = field(default_factory=dict)
    endpoints: dict[str, list[int]] = field(default_factory=dict)
    dns: list[dict[str, Any]] = field(default_factory=list)
    dhcp: list[dict[str, Any]] = field(default_factory=list)
    arp: list[dict[str, Any]] = field(default_factory=list)
    timeline: dict[int, list[int]] = field(default_factory=dict)  # second -> [packets, bytes]
    cleartext: list[dict[str, Any]] = field(default_factory=list)
    _dns_seen: set[tuple] = field(default_factory=set)
    _cred_seen: set[tuple] = field(default_factory=set)
    _pending_user: dict[tuple, str] = field(default_factory=dict)

    def _add_cred(self, p: Packet) -> None:
        c = p.cred or {}
        key, _ = conv_key(p)
        if c["kind"] == "user":
            self._pending_user[key] = c["user"]
            return
        user = c["user"] or self._pending_user.get(key, "")
        secret = c["secret"]
        seen = (c["protocol"], p.src, p.dst, p.dport, user, secret, c["kind"])
        if seen in self._cred_seen or len(self.cleartext) >= 500:
            return
        self._cred_seen.add(seen)
        what = {"session": "Unencrypted login session", "password": "Password or secret", "login": "User name and password"}[c["kind"]]
        if c["protocol"].startswith("SNMP"):
            what = "Community string"
        self.cleartext.append({"ts": p.ts, "protocol": c["protocol"], "what": what, "client": p.src, "server": p.dst,
                               "port": p.dport, "user": user, "secret": mask(secret),
                               "default": secret.lower() in DEFAULT_SECRETS if secret else False})

    def _bump(self, key: str, n: int) -> None:
        v = self.protocols.setdefault(key, [0, 0])
        v[0] += 1
        v[1] += n

    def add(self, p: Packet) -> None:
        self.packets += 1
        self.bytes += p.length
        if p.ts:
            self.first = p.ts if self.first is None else min(self.first, p.ts)
            self.last = p.ts if self.last is None else max(self.last, p.ts)
            sec = int(p.ts)
            t = self.timeline.setdefault(sec, [0, 0])
            t[0] += 1
            t[1] += p.length
        self._bump(p.l3 or "other", p.length)
        if p.proto and p.proto != p.l3:
            self._bump(f"{p.l3} / {p.proto}", p.length)
        if p.app and p.app not in (p.proto, p.l3):
            self._bump(f"{p.l3} / {p.proto} / {p.app}", p.length)
        for ip, sent in ((p.src, True), (p.dst, False)):
            if ip:
                e = self.endpoints.setdefault(ip, [0, 0, 0, 0])  # packets, bytes, sent bytes, received bytes
                e[0] += 1
                e[1] += p.length
                e[2 if sent else 3] += p.length
        if p.src and p.dst and p.proto:
            key, fwd = conv_key(p)
            lo, hi = ((p.src, p.sport), (p.dst, p.dport)) if fwd else ((p.dst, p.dport), (p.src, p.sport))
            c = self.convs.get(key)
            if c is None:
                c = self.convs[key] = {"proto": p.proto, "a": lo[0], "a_port": lo[1], "b": hi[0], "b_port": hi[1],
                                       "packets": 0, "bytes": 0, "a_to_b": 0, "b_to_a": 0, "start": p.ts, "end": p.ts,
                                       "app": p.app, "names": set(), "flags": set()}
            c["packets"] += 1
            c["bytes"] += p.length
            c["a_to_b" if fwd else "b_to_a"] += p.length
            c["end"] = p.ts or c["end"]
            if p.app and (not c["app"] or c["app"] in ("TLS",)):
                c["app"] = p.app
            for n in (p.sni, p.http_host):
                if n:
                    c["names"].add(n)
            if p.flags and "RST" in p.flags:
                c["flags"].add("reset")
        if p.dns and p.dns.get("response") and len(self.dns) < 5000:
            for q in p.dns["questions"]:
                key = (q["name"], q["type"], tuple(a["value"] for a in p.dns["answers"]))
                if key in self._dns_seen:
                    continue
                self._dns_seen.add(key)
                self.dns.append({"ts": p.ts, "name": q["name"], "type": q["type"], "server": p.src, "client": p.dst,
                                 "answers": [a["value"] for a in p.dns["answers"] if a["type"] in ("A", "AAAA", "CNAME", "PTR")],
                                 "rcode": p.dns["rcode"], "app": p.app})
        if p.cred:
            self._add_cred(p)
        if p.dhcp and len(self.dhcp) < 2000:
            self.dhcp.append({"ts": p.ts, "src": p.src, **p.dhcp})
        if p.arp and len(self.arp) < 5000:
            self.arp.append({"ts": p.ts, **p.arp})

    def process_for(self, c: dict[str, Any]) -> tuple[int, str] | None:
        for ip, port in ((c["a"], c["a_port"]), (c["b"], c["b_port"])):
            if port and ip in self.local:
                hit = self.ports.get((c["proto"], port))
                if hit:
                    return hit
        return None

    def live(self) -> dict[str, Any]:
        top = sorted(self.convs.values(), key=lambda c: -c["bytes"])[:8]
        return {"packets": self.packets, "bytes": self.bytes,
                "protocols": sorted(([k, *v] for k, v in self.protocols.items() if k.count("/") == 1), key=lambda x: -x[2])[:8],
                "top": [self._conv_out(c) for c in top]}

    def _conv_out(self, c: dict[str, Any]) -> dict[str, Any]:
        proc = self.process_for(c)
        return {"proto": c["proto"], "a": c["a"], "a_port": c["a_port"], "b": c["b"], "b_port": c["b_port"],
                "packets": c["packets"], "bytes": c["bytes"], "a_to_b": c["a_to_b"], "b_to_a": c["b_to_a"],
                "start": c["start"], "duration": round((c["end"] or 0) - (c["start"] or 0), 3), "app": c["app"],
                "names": sorted(c["names"])[:5], "reset": "reset" in c["flags"],
                "pid": proc[0] if proc else None, "process": proc[1] if proc else ""}

    def result(self, limit: int = 1000) -> dict[str, Any]:
        convs = [self._conv_out(c) for c in sorted(self.convs.values(), key=lambda c: -c["bytes"])]
        procs: dict[str, dict[str, Any]] = {}
        for c in convs:
            key = f"{c['process']}|{c['pid']}" if c["pid"] else "|"
            pr = procs.setdefault(key, {"process": c["process"] or "Not this PC / unknown", "pid": c["pid"], "conversations": 0,
                                        "packets": 0, "bytes": 0, "remotes": set(), "names": set()})
            pr["conversations"] += 1
            pr["packets"] += c["packets"]
            pr["bytes"] += c["bytes"]
            remote = c["b"] if c["a"] in self.local else c["a"]
            pr["remotes"].add(remote)
            pr["names"].update(c["names"])
        processes = sorted(({**v, "remotes": sorted(v["remotes"])[:20], "remote_count": len(v["remotes"]),
                             "names": sorted(v["names"])[:20]} for v in procs.values()), key=lambda x: -x["bytes"])
        start = self.first or 0
        return {
            "packets": self.packets, "bytes": self.bytes, "start": self.first, "end": self.last,
            "duration": round((self.last or 0) - (self.first or 0), 3),
            "protocols": sorted(({"name": k, "packets": v[0], "bytes": v[1]} for k, v in self.protocols.items()),
                                key=lambda x: (x["name"].split(" / ")[0], -x["bytes"])),
            "conversations": convs[:limit], "conversation_count": len(convs),
            "endpoints": sorted(({"ip": ip, "packets": v[0], "bytes": v[1], "sent": v[2], "received": v[3],
                                  "local": ip in self.local} for ip, v in self.endpoints.items()), key=lambda x: -x["bytes"])[:limit],
            "processes": processes,
            "dns": self.dns[:limit],
            "dhcp": self.dhcp[:200],
            "cleartext": self.cleartext,
            "timeline": [[sec - int(start), v[0], v[1]] for sec, v in sorted(self.timeline.items())][-3600:],
        }


def conversation_matches(c: dict[str, Any], process: str) -> bool:
    """process is a PID or a program name like chrome or chrome.exe."""
    if not process:
        return True
    if process.isdigit():
        return c.get("pid") == int(process)
    want = process.lower().removesuffix(".exe")
    return (c.get("process") or "").lower().removesuffix(".exe") == want


def analyze_file(path: Path | str, ports: dict | None = None, local: set[str] | None = None) -> dict[str, Any]:
    a = Analyzer(local=local or set(), ports=ports or {})
    for raw in read_file(path):
        a.add(decode(raw))
    return a.result()


def now() -> float:
    return time.time()
