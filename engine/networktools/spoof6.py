"""IPv6 spoofing checks for the local network, alongside the ARP checks in spoof.py.

* Router advertisements: every IPv6 router this PC learned (its IPv6 default routes) and, when Wireshark is installed,
  every router advertisement heard on the wire. More than one router, a router whose MAC changed, or a router that is
  not the same device as the IPv4 gateway is what a rogue router advertisement (mitm6, fake_router6) looks like.
* Neighbor discovery: the IPv6 neighbor cache (the IPv6 version of the ARP table). One MAC claiming several link-local
  addresses, the router's MAC showing up for another IPv4 host, or a neighbor advertisement for the router's address
  from another MAC is what neighbor-discovery spoofing looks like.
* IPv6 DNS servers: a DNS server on this link that is not the router is how mitm6 takes over name lookups.
* DHCPv6: a Solicit and an Information-request from a random client ID (no address is taken, Rapid Commit is not
  asked for) and every server that answers. Any server that is not the router is suspect; one that hands out itself as
  the DNS server is the mitm6 pattern.

Everything here works without administrator rights. Sending the DHCPv6 probe from UDP 546 may fail while Windows'
own DHCP client holds that port; then replies are read from the Wireshark listen when available.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import socket
import struct
import time
from typing import Any

ALL_DHCP6 = "ff02::1:2"
ALL_ROUTERS = "ff02::2"
# Windows lists these site-local placeholders as DNS servers on every adapter that has no real IPv6 DNS server
WINDOWS_PLACEHOLDER_DNS = {"fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"}
BAD_STATES = {"unreachable", "incomplete", "failed", "noarp"}

WINDOWS_SCRIPT = r"""
$ifs = @(Get-NetIPInterface -AddressFamily IPv6 -ConnectionState Connected -ErrorAction SilentlyContinue |
  Where-Object { $_.InterfaceAlias -notmatch 'Loopback' } | Select-Object InterfaceIndex, InterfaceAlias)
$routes = @(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue |
  Select-Object NextHop, InterfaceAlias, InterfaceIndex)
$neigh = @(Get-NetNeighbor -AddressFamily IPv6 -ErrorAction SilentlyContinue |
  Select-Object IPAddress, LinkLayerAddress, InterfaceAlias, InterfaceIndex, @{n='State';e={"$($_.State)"}})
$addr = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
  Select-Object IPAddress, PrefixLength, InterfaceAlias, InterfaceIndex, @{n='PrefixOrigin';e={"$($_.PrefixOrigin)"}},
    @{n='AddressState';e={"$($_.AddressState)"}})
$dns = @(Get-DnsClientServerAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
  Select-Object InterfaceAlias, InterfaceIndex, ServerAddresses)
[pscustomobject]@{interfaces=$ifs; routes=$routes; neighbors=$neigh; addresses=$addr; dns=$dns} | ConvertTo-Json -Depth 5 -Compress
"""


# ---- helpers --------------------------------------------------------------------------------------------------------

def norm_mac(text: Any) -> str:
    hexs = "".join(c for c in str(text or "") if c in "0123456789abcdefABCDEF")
    if len(hexs) != 12:
        return ""
    return ":".join(hexs[i:i + 2] for i in range(0, 12, 2)).upper()


def usable_mac(mac: str) -> bool:
    return bool(mac) and mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 0x01


def plain(addr: Any) -> str:
    """An IPv6 address without its %zone, in canonical form ('' when it isn't one)."""
    text = str(addr or "").split("%", 1)[0].strip()
    try:
        return str(ipaddress.IPv6Address(text))
    except ValueError:
        return ""


def _list(v: Any) -> list[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


# ---- collecting the PC's IPv6 state ---------------------------------------------------------------------------------

def normalize_windows(obj: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """The object printed by WINDOWS_SCRIPT, in the shape judge() reads."""
    ifs = [{"index": int(i.get("InterfaceIndex") or 0), "adapter": i.get("InterfaceAlias") or ""}
           for i in _list(obj.get("interfaces")) if isinstance(i, dict)]
    routes = [{"router": plain(r.get("NextHop")), "adapter": r.get("InterfaceAlias") or "", "index": int(r.get("InterfaceIndex") or 0)}
              for r in _list(obj.get("routes")) if isinstance(r, dict)]
    neighbors = [{"ip": plain(n.get("IPAddress")), "mac": norm_mac(n.get("LinkLayerAddress")), "adapter": n.get("InterfaceAlias") or "",
                  "state": str(n.get("State") or "")} for n in _list(obj.get("neighbors")) if isinstance(n, dict)]
    addresses = [{"ip": plain(a.get("IPAddress")), "prefix_len": int(a.get("PrefixLength") or 0), "adapter": a.get("InterfaceAlias") or "",
                  "index": int(a.get("InterfaceIndex") or 0), "origin": str(a.get("PrefixOrigin") or ""),
                  "state": str(a.get("AddressState") or "")} for a in _list(obj.get("addresses")) if isinstance(a, dict)]
    dns = [{"adapter": d.get("InterfaceAlias") or "", "servers": [plain(s) for s in _list(d.get("ServerAddresses")) if plain(s)]}
           for d in _list(obj.get("dns")) if isinstance(d, dict)]
    return _clean({"interfaces": ifs, "routes": routes, "neighbors": neighbors, "addresses": addresses, "dns": dns})


def normalize_linux(route_json: list, neigh_json: list, addr_json: list, resolv: str) -> dict[str, list[dict[str, Any]]]:
    """`ip -6 -j route show default`, `ip -6 -j neigh`, `ip -6 -j addr` and /etc/resolv.conf."""
    idx = {a.get("ifname"): a.get("ifindex") for a in addr_json if isinstance(a, dict)}
    routes = []
    for r in route_json:
        hops = [r] + [h for h in r.get("nexthops", []) if isinstance(h, dict)]
        for h in hops:
            if h.get("gateway"):
                dev = h.get("dev") or r.get("dev") or ""
                routes.append({"router": plain(h["gateway"]), "adapter": dev, "index": int(idx.get(dev) or 0)})
    neighbors = [{"ip": plain(n.get("dst")), "mac": norm_mac(n.get("lladdr")), "adapter": n.get("dev") or "",
                  "state": ",".join(n.get("state") or []), "router": "router" in n} for n in neigh_json if isinstance(n, dict)]
    addresses, ifs = [], []
    for a in addr_json:
        if not isinstance(a, dict) or a.get("ifname") == "lo":
            continue
        ifs.append({"index": int(a.get("ifindex") or 0), "adapter": a.get("ifname") or ""})
        for i in a.get("addr_info", []):
            if i.get("family") != "inet6":
                continue
            origin = "WellKnown" if i.get("scope") == "link" else ("RouterAdvertisement" if i.get("dynamic") else "Manual")
            addresses.append({"ip": plain(i.get("local")), "prefix_len": int(i.get("prefixlen") or 0), "adapter": a.get("ifname") or "",
                              "index": int(a.get("ifindex") or 0), "origin": origin, "state": "Preferred"})
    servers = [plain(line.split()[1]) for line in resolv.splitlines() if line.startswith("nameserver") and len(line.split()) > 1]
    dns = [{"adapter": "", "servers": [s for s in servers if s]}]
    return _clean({"interfaces": ifs, "routes": routes, "neighbors": neighbors, "addresses": addresses, "dns": dns})


def _clean(state: dict[str, list[dict[str, Any]]]) -> dict[str, list[dict[str, Any]]]:
    state["routes"] = [r for r in state["routes"] if r["router"] and r["router"] != "::"]
    state["neighbors"] = [n for n in state["neighbors"] if n["ip"]]
    state["addresses"] = [a for a in state["addresses"] if a["ip"]]
    return state


# ---- DHCPv6 ---------------------------------------------------------------------------------------------------------

SOLICIT, ADVERTISE, REQUEST, REPLY, INFO_REQUEST = 1, 2, 3, 7, 11
DHCP6_TYPES = {1: "Solicit", 2: "Advertise", 3: "Request", 5: "Renew", 7: "Reply", 11: "Information-request"}


def random_mac() -> bytes:
    b = bytearray(os.urandom(6))
    b[0] = (b[0] & 0xFC) | 0x02  # unicast, locally administered
    return bytes(b)


def _opt(code: int, value: bytes) -> bytes:
    return struct.pack("!HH", code, len(value)) + value


def build_dhcp6(msg_type: int, txid: int, mac: bytes) -> bytes:
    """A Solicit (asks for an address, without Rapid Commit, so servers only Advertise) or an Information-request.
    The client ID is a DUID-LL from a random MAC, so this PC's own lease is never touched."""
    out = bytes([msg_type]) + txid.to_bytes(3, "big")
    out += _opt(1, b"\x00\x03\x00\x01" + mac)  # client ID
    out += _opt(8, b"\x00\x00")  # elapsed time
    out += _opt(6, struct.pack("!HHH", 23, 24, 82))  # ask for DNS servers, domain search list, SOL_MAX_RT
    if msg_type == SOLICIT:
        out += _opt(3, struct.pack("!III", int.from_bytes(mac[2:], "big"), 0, 0))  # IA_NA
    return out


def _labels(b: bytes) -> list[str]:
    names, cur, i = [], [], 0
    while i < len(b):
        n = b[i]
        i += 1
        if n == 0:
            if cur:
                names.append(".".join(cur))
            cur = []
            continue
        cur.append(b[i:i + n].decode("ascii", "replace"))
        i += n
    if cur:
        names.append(".".join(cur))
    return names


def duid_mac(duid: bytes) -> str:
    """The MAC inside a DUID-LLT or DUID-LL with an Ethernet hardware type."""
    if len(duid) >= 14 and duid[:4] == b"\x00\x01\x00\x01":
        return norm_mac(duid[8:14].hex())
    if len(duid) >= 10 and duid[:4] == b"\x00\x03\x00\x01":
        return norm_mac(duid[4:10].hex())
    return ""


def parse_dhcp6(data: bytes) -> dict[str, Any] | None:
    """An Advertise or Reply from a server. None for anything else or a broken packet."""
    if len(data) < 4 or data[0] not in (ADVERTISE, REPLY):
        return None
    out: dict[str, Any] = {"type": DHCP6_TYPES[data[0]], "txid": int.from_bytes(data[1:4], "big"), "server_id": "",
                           "server_mac": "", "dns": [], "domains": [], "address": "", "preference": None, "status": ""}
    pos = 4
    try:
        while pos + 4 <= len(data):
            code, ln = struct.unpack("!HH", data[pos:pos + 4])
            v = data[pos + 4:pos + 4 + ln]
            pos += 4 + ln
            if code == 2:
                out["server_id"], out["server_mac"] = v.hex(), duid_mac(v)
            elif code == 23:
                out["dns"] = [socket.inet_ntop(socket.AF_INET6, v[i:i + 16]) for i in range(0, len(v) - 15, 16)]
            elif code == 24:
                out["domains"] = _labels(v)
            elif code == 7 and v:
                out["preference"] = v[0]
            elif code == 13 and len(v) >= 2:
                out["status"] = v[2:].decode("utf-8", "replace") or f"code {struct.unpack('!H', v[:2])[0]}"
            elif code == 3 and len(v) >= 12:
                p = 12
                while p + 4 <= len(v):
                    c2, l2 = struct.unpack("!HH", v[p:p + 4])
                    if c2 == 5 and l2 >= 24:
                        out["address"] = socket.inet_ntop(socket.AF_INET6, v[p + 4:p + 20])
                    p += 4 + l2
    except (struct.error, ValueError, OSError):
        return None
    return out if out["server_id"] else None


def dhcp6_probe(interfaces: list[dict[str, Any]], wait: float = 4.0) -> dict[str, Any]:
    """Send a Solicit and an Information-request on every interface and collect the answers. Blocking.
    Returns {"replies": [...], "own_port": bool, "error": str, "sent": n}."""
    res: dict[str, Any] = {"replies": [], "own_port": True, "error": "", "sent": 0}
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        try:
            s.bind(("::", 546))
        except OSError:
            # Windows' DHCP client usually holds 546. Servers normally answer port 546, so these replies are only seen
            # by the Wireshark listen; some servers answer the source port, which this socket still hears.
            res["own_port"] = False
            s.bind(("::", 0))
        mac = random_mac()
        txids = set()
        for i in interfaces:
            idx = int(i.get("index") or 0)
            if not idx:
                continue
            try:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
                for kind in (SOLICIT, INFO_REQUEST):
                    txid = secrets.randbelow(0xFFFFFF) + 1
                    txids.add(txid)
                    s.sendto(build_dhcp6(kind, txid, mac), (ALL_DHCP6, 547, 0, idx))
                    res["sent"] += 1
            except OSError as e:
                res["error"] = f"{i.get('adapter') or idx}: {e}"
        if not res["sent"]:
            res["error"] = res["error"] or "No IPv6 interface to send on"
            return res
        end = time.time() + wait
        while (left := end - time.time()) > 0:
            s.settimeout(left)
            try:
                data, src = s.recvfrom(4096)
            except (socket.timeout, OSError):
                break
            r = parse_dhcp6(data)
            if r and r["txid"] in txids:
                r["from"] = plain(src[0])
                res["replies"].append(r)
    except OSError as e:
        res["error"] = str(e)
    finally:
        s.close()
    return res


def router_solicit(interfaces: list[dict[str, Any]]) -> bool:
    """Ask routers to advertise now (so a short listen hears them). Needs a raw socket, which Windows only allows
    administrators; returns False when it could not be sent. Routers also advertise on their own every few minutes."""
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    except (OSError, AttributeError):
        return False
    sent = False
    try:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        for i in interfaces:
            idx = int(i.get("index") or 0)
            if idx:
                try:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
                    s.sendto(struct.pack("!BBHI", 133, 0, 0, 0), (ALL_ROUTERS, 0, 0, idx))
                    sent = True
                except OSError:
                    pass
    except OSError:
        pass
    finally:
        s.close()
    return sent


# ---- packets heard by the Wireshark listen --------------------------------------------------------------------------

CAPTURE_FILTER = "icmp6 or udp port 546 or udp port 547"


def decode_frame(linktype: int, d: bytes) -> dict[str, Any] | None:
    """A router advertisement, neighbor advertisement or DHCPv6 reply in one captured frame, else None."""
    try:
        src_mac, off = "", 0
        if linktype == 1:
            src_mac = norm_mac(d[6:12].hex())
            et, off = struct.unpack("!H", d[12:14])[0], 14
            while et in (0x8100, 0x88A8):
                et, off = struct.unpack("!H", d[off + 2:off + 4])[0], off + 4
            if et != 0x86DD:
                return None
        elif linktype not in (101, 12, 14, 228, 229):
            return None
        ip = d[off:]
        if ip[0] >> 4 != 6:
            return None
        nh, hop = ip[6], ip[7]
        src = socket.inet_ntop(socket.AF_INET6, ip[8:24])
        p = 40
        while nh in (0, 43, 60):
            nh, p = ip[p], p + (ip[p + 1] + 1) * 8
        body = ip[p:]
        base = {"from": plain(src), "src_mac": src_mac, "hop_limit": hop}
        if nh == 58 and body and body[0] == 134 and len(body) >= 16:
            flags, lifetime = body[5], struct.unpack("!H", body[6:8])[0]
            out = {**base, "kind": "ra", "managed": bool(flags & 0x80), "other": bool(flags & 0x40), "lifetime": lifetime,
                   "prefixes": [], "dns": [], "ll_mac": ""}
            for t, v in _nd_options(body[16:]):
                if t == 1 and len(v) >= 6:
                    out["ll_mac"] = norm_mac(v[:6].hex())
                elif t == 3 and len(v) >= 30:
                    out["prefixes"].append(f"{socket.inet_ntop(socket.AF_INET6, v[14:30])}/{v[0]}")
                elif t == 25 and len(v) >= 22:
                    out["dns"] += [socket.inet_ntop(socket.AF_INET6, v[i:i + 16]) for i in range(6, len(v) - 15, 16)]
            return out
        if nh == 58 and body and body[0] == 136 and len(body) >= 24:
            out = {**base, "kind": "na", "router_flag": bool(body[4] & 0x80), "override": bool(body[4] & 0x20),
                   "target": plain(socket.inet_ntop(socket.AF_INET6, body[8:24])), "ll_mac": ""}
            for t, v in _nd_options(body[24:]):
                if t == 2 and len(v) >= 6:
                    out["ll_mac"] = norm_mac(v[:6].hex())
            return out
        if nh == 17 and len(body) >= 8 and struct.unpack("!H", body[0:2])[0] == 547:
            r = parse_dhcp6(body[8:])
            if r:
                return {**base, "kind": "dhcp6", **r, "from": plain(src)}
    except (struct.error, IndexError, ValueError, OSError):
        return None
    return None


def _nd_options(b: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i + 2 <= len(b):
        t, ln = b[i], b[i + 1] * 8
        if ln == 0:
            break
        out.append((t, b[i + 2:i + ln]))
        i += ln
    return out


# ---- judging --------------------------------------------------------------------------------------------------------

def _row(check: str, status: str, result: str, detail: str = "") -> dict[str, str]:
    return {"check": check, "status": status, "result": result, "detail": detail}


def judge(state: dict[str, list[dict[str, Any]]], *, gw4_macs: set[str], arp4: list[dict[str, str]], gateways4: list[str],
          heard: list[dict[str, Any]], dhcp: dict[str, Any] | None, baseline: dict[str, Any], trust: bool,
          listened: bool) -> tuple[list[dict[str, str]], list[dict[str, str]], dict[str, Any]]:
    """Findings rows, detail rows (every router / server seen) and the updated baseline."""
    rows: list[dict[str, str]] = []
    detail: list[dict[str, str]] = []
    base = {"routers": dict(baseline.get("routers") or {}), "dhcp6": dict(baseline.get("dhcp6") or {}),
            "dns": list(baseline.get("dns") or []), "prefixes": dict(baseline.get("prefixes") or {})}
    neigh_mac: dict[str, str] = {}
    for n in state["neighbors"]:
        if usable_mac(n["mac"]) and n["state"].lower() not in BAD_STATES:
            neigh_mac.setdefault(n["ip"], n["mac"])
    ras = [h for h in heard if h["kind"] == "ra"]
    nas = [h for h in heard if h["kind"] == "na"]

    # -- routers ------------------------------------------------------------------------------------------------------
    routers: dict[str, dict[str, Any]] = {}
    for r in state["routes"]:
        e = routers.setdefault(r["router"], {"addr": r["router"], "adapters": set(), "how": set(), "mac": "", "prefixes": [],
                                             "lifetime": None, "flags": ""})
        e["adapters"].add(r["adapter"])
        e["how"].add("default route")
    for h in ras:
        e = routers.setdefault(h["from"], {"addr": h["from"], "adapters": set(), "how": set(), "mac": "", "prefixes": [],
                                           "lifetime": None, "flags": ""})
        e["how"].add("advertisement heard")
        e["mac"] = e["mac"] or h["ll_mac"] or h["src_mac"]
        e["prefixes"] = sorted(set(e["prefixes"]) | set(h["prefixes"]))
        e["lifetime"] = h["lifetime"]
        e["flags"] = ", ".join(n for n, on in (("managed (DHCPv6 addresses)", h["managed"]), ("other config (DHCPv6 DNS)", h["other"])) if on)
    for e in routers.values():
        e["mac"] = neigh_mac.get(e["addr"]) or e["mac"]
    router_macs = {e["mac"] for e in routers.values() if e["mac"]}
    trusted_macs = gw4_macs | set(base["routers"].values())

    has_global = any(a["origin"] not in ("WellKnown",) and not ipaddress.IPv6Address(a["ip"]).is_link_local for a in state["addresses"])
    if not routers:
        rows.append(_row("IPv6 router", "ok" if not has_global else "info", "No IPv6 router on this network",
                         "Normal when the network only uses IPv4. Attackers can still answer DHCPv6 (checked below)."
                         + ("" if listened else " Install Wireshark to also listen for router advertisements Windows ignored.")))
    macs_seen = {e["mac"] for e in routers.values() if e["mac"]}
    if len(macs_seen) > 1:
        rows.append(_row("IPv6 router", "warn", f"{len(macs_seen)} different devices advertise as an IPv6 router",
                         "A network normally has one IPv6 router. A second one is what a rogue router advertisement "
                         "(mitm6, fake_router6) looks like; it can also be a mesh node or a second router left in router mode."))
    for e in sorted(routers.values(), key=lambda x: x["addr"]):
        addr, mac = e["addr"], e["mac"]
        known = base["routers"].get(addr)
        where = ", ".join(sorted(a for a in e["adapters"] if a)) or "this link"
        if e["lifetime"] == 0 and "default route" not in e["how"]:
            rows.append(_row("IPv6 router", "info", f"{addr} advertises with router lifetime 0",
                             "It announces prefixes or settings but not a route. Normal for some secondary routers."))
        if not mac:
            rows.append(_row("IPv6 router", "info", f"{addr} on {where}: MAC unknown", "Not in the IPv6 neighbor cache yet."))
        elif known and known != mac:
            rows.append(_row("IPv6 router", "bad", f"The IPv6 router {addr} changed MAC: {known} → {mac}",
                             "Either the router was replaced, or another device is answering for the router (neighbor "
                             "discovery spoofing). If you replaced the router, run again with 'Trust the current gateway' on."))
            if trust:
                base["routers"][addr] = mac
        elif known:
            rows.append(_row("IPv6 router", "ok", f"{addr} is still {mac}", "Same MAC as the first check."))
        elif mac in gw4_macs:
            rows.append(_row("IPv6 router", "ok", f"{addr} is your IPv4 gateway ({mac})", "Remembered. Later checks compare against it."))
            base["routers"][addr] = mac
        elif trust:
            rows.append(_row("IPv6 router", "info", f"{addr} ({mac}) trusted", "Remembered as a known IPv6 router."))
            base["routers"][addr] = mac
        elif mac in trusted_macs:
            rows.append(_row("IPv6 router", "ok", f"{addr} ({mac}) is a known router", "Its MAC was trusted before."))
            base["routers"][addr] = mac
        else:
            rows.append(_row("IPv6 router", "warn", f"{addr} ({mac}) advertises as IPv6 router but is not your IPv4 gateway",
                             "Rogue router advertisements (mitm6, fake_router6) look like this: a PC on the network sends "
                             "them to become the IPv6 gateway or DNS server. If it is a real router, run again with "
                             "'Trust the current gateway' on. Look it up with Host dossier."))
        detail.append({"role": "IPv6 router", "address": addr, "mac": mac or "?", "adapter": where, "how": ", ".join(sorted(e["how"])),
                       "notes": "; ".join(x for x in (", ".join(e["prefixes"]), e["flags"],
                                                     "" if e["lifetime"] is None else f"lifetime {e['lifetime']} s") if x)})

    # -- prefixes learned from router advertisements -------------------------------------------------------------------
    for a in state["addresses"]:
        if a["origin"] != "RouterAdvertisement" or not a["prefix_len"]:
            continue
        net = str(ipaddress.IPv6Network(f"{a['ip']}/{a['prefix_len']}", strict=False))
        seen = base["prefixes"].setdefault(a["adapter"], [])
        if net not in seen:
            if seen:
                rows.append(_row("IPv6 prefix", "info", f"New IPv6 prefix {net} on {a['adapter']}",
                                 "Internet providers change prefixes now and then. A prefix nobody configured, together with "
                                 "an unknown router above, points to a rogue router advertisement."))
            seen.append(net)
            del seen[:-8]

    # -- neighbor discovery ---------------------------------------------------------------------------------------------
    nd_rows = 0
    by_mac: dict[str, set[str]] = {}
    for n in state["neighbors"]:
        if usable_mac(n["mac"]) and n["state"].lower() not in BAD_STATES and ipaddress.IPv6Address(n["ip"]).is_link_local:
            by_mac.setdefault(n["mac"], set()).add(n["ip"])
    for mac, lls in sorted(by_mac.items()):
        if len(lls) > 1:
            nd_rows += 1
            is_router = mac in router_macs
            rows.append(_row("Neighbor discovery", "bad" if is_router else "warn",
                             f"{mac} claims {len(lls)} link-local addresses" + (" including the router's" if is_router else ""),
                             ", ".join(sorted(lls)) + ". A device normally has one link-local address per network. One MAC "
                             "answering for several is what neighbor-discovery spoofing (parasite6) looks like."))
    gws4 = set(gateways4)
    for mac in sorted(router_macs):
        others = sorted(n["ip"] for n in arp4 if n["mac"] == mac and n["ip"] not in gws4)
        if others and mac not in gw4_macs:
            nd_rows += 1
            rows.append(_row("Neighbor discovery", "warn", f"The IPv6 router's MAC {mac} is also {', '.join(others)} in the ARP table",
                             "The device acting as IPv6 router is an ordinary host on IPv4. That fits a PC running mitm6 "
                             "or a rogue router. Look it up with Host dossier."))
    for h in nas:
        want = neigh_mac.get(h["target"]) if h["target"] in routers else None
        got = h["ll_mac"] or h["src_mac"]
        if want and got and got != want:
            nd_rows += 1
            rows.append(_row("Neighbor discovery", "bad", f"{got} claimed the router's address {h['target']}",
                             f"The neighbor cache says {want}. A neighbor advertisement for the router from another MAC is "
                             "neighbor-discovery spoofing."))
    if not nd_rows:
        count = len([n for n in state["neighbors"] if usable_mac(n["mac"])])
        rows.append(_row("Neighbor discovery", "ok", "Neighbor cache looks consistent",
                         f"{count} IPv6 neighbor{'s' if count != 1 else ''} checked: no MAC claims several link-local addresses."))

    # -- IPv6 DNS servers -----------------------------------------------------------------------------------------------
    local_nets = [ipaddress.IPv6Network(f"{a['ip']}/{a['prefix_len']}", strict=False) for a in state["addresses"]
                  if a["prefix_len"] and not ipaddress.IPv6Address(a["ip"]).is_link_local]
    servers = sorted({s for d in state["dns"] for s in d["servers"] if s not in WINDOWS_PLACEHOLDER_DNS}
                     | {s for h in ras for s in h["dns"]})
    dns_bad = 0
    for s in servers:
        ip = ipaddress.IPv6Address(s)
        on_link = ip.is_link_local or any(ip in n for n in local_nets)
        mac = neigh_mac.get(s, "")
        if not on_link or s in base["dns"]:
            continue
        trusted_routers = set(base["routers"]) | set(base["routers"].values()) | gw4_macs
        if s in trusted_routers or (mac and mac in trusted_routers):
            base["dns"].append(s)
            continue
        if trust:
            base["dns"].append(s)
            continue
        dns_bad += 1
        rows.append(_row("IPv6 DNS", "warn", f"{s}{' (' + mac + ')' if mac else ''} is an IPv6 DNS server on this network but not the router",
                         "mitm6 makes Windows use the attacker as its IPv6 DNS server, which then answers for WPAD and "
                         "internal names to capture logins. If this is your own DNS server (Pi-hole, a domain controller), "
                         "run again with 'Trust the current gateway' on."))
    if servers and not dns_bad:
        rows.append(_row("IPv6 DNS", "ok", f"{len(servers)} IPv6 DNS server{'s' if len(servers) != 1 else ''}, none unexpected",
                         ", ".join(servers[:6])))

    # -- DHCPv6 ---------------------------------------------------------------------------------------------------------
    replies = list((dhcp or {}).get("replies") or []) + [h for h in heard if h["kind"] == "dhcp6"]
    by_server: dict[str, dict[str, Any]] = {}
    for r in replies:
        e = by_server.setdefault(r["server_id"], {"from": r["from"], "mac": "", "dns": set(), "domains": set(), "address": ""})
        e["mac"] = e["mac"] or r.get("src_mac") or neigh_mac.get(r["from"], "") or r.get("server_mac", "")
        e["dns"].update(r["dns"])
        e["domains"].update(r["domains"])
        e["address"] = e["address"] or r["address"]
    if dhcp is not None or listened:
        if not by_server:
            if dhcp and not dhcp.get("own_port") and not listened:
                rows.append(_row("DHCPv6", "info", "Could not listen for DHCPv6 answers",
                                 "Windows' DHCP client holds UDP 546. Install Wireshark (Settings > Add-ons) so the check "
                                 "can hear the answers, or run NetworkTools as administrator."))
            elif dhcp and dhcp.get("error") and not dhcp.get("sent"):
                rows.append(_row("DHCPv6", "info", "Could not send the DHCPv6 test", dhcp["error"][:200]))
            else:
                rows.append(_row("DHCPv6", "ok", "No DHCPv6 server answered",
                                 "Normal for home networks that hand out IPv6 addresses by router advertisement only."))
        if len(by_server) > 1:
            rows.append(_row("DHCPv6", "warn", f"{len(by_server)} DHCPv6 servers answered",
                             "A network normally has one. A second server is what mitm6 looks like (it answers every "
                             "DHCPv6 request to become the DNS server)."))
    for sid, e in sorted(by_server.items()):
        mac, frm = e["mac"], e["from"]
        self_dns = frm in e["dns"] or any(neigh_mac.get(d) == mac for d in e["dns"] if mac)
        known = sid in base["dhcp6"]
        if known or (mac and mac in (set(base["routers"].values()) | trusted_macs)) or frm in base["routers"]:
            rows.append(_row("DHCPv6", "ok", f"{frm} answered{' (' + mac + ')' if mac else ''}: the router or a known server",
                             "DNS: " + (", ".join(sorted(e["dns"])) or "none offered")))
            base["dhcp6"][sid] = mac
        elif trust:
            rows.append(_row("DHCPv6", "info", f"{frm} ({mac or 'MAC unknown'}) trusted", "Remembered as a known DHCPv6 server."))
            base["dhcp6"][sid] = mac
        else:
            rows.append(_row("DHCPv6", "bad" if self_dns else "warn",
                             f"{frm}{' (' + mac + ')' if mac else ''} answered DHCPv6 but is not the router"
                             + (" and offers itself as DNS server" if self_dns else ""),
                             ("This is the mitm6 pattern: answer DHCPv6, become the DNS server, then capture Windows logins "
                              "through WPAD. " if self_dns else "An unexpected DHCPv6 server can hand out its own DNS server. ")
                             + "Find the device with Host dossier, and if it is legitimate run again with 'Trust the current "
                             "gateway' on."))
        detail.append({"role": "DHCPv6 server", "address": frm, "mac": mac or "?", "adapter": "",
                       "how": "answered DHCPv6", "notes": "; ".join(x for x in ("DNS " + ", ".join(sorted(e["dns"])) if e["dns"] else "",
                                                                               ", ".join(sorted(e["domains"])),
                                                                               "offers " + e["address"] if e["address"] else "") if x)})
    base["dns"] = sorted(set(base["dns"]))[-32:]
    return rows, detail, base
