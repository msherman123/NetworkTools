"""Live health for the Overview page: is the gateway, the internet and DNS answering, how fast, and from which public
address; and which programs on this PC are talking to the internet right now, and to whom. Also the ports this PC
listens on, the programs moving the most data (see netusage.py), and the strongest Wi-Fi networks nearby.

Kept light so the page can ask every 15 seconds: one ping each to the gateway and the internet, one name lookup,
and the public address and owner names cached for minutes (they rarely change)."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import subprocess
import time
from typing import Any

from . import config, connections, netcheck, netinfo, netusage

INTERNET_HOST = "1.1.1.1"
DNS_NAME = "www.msftconnecttest.com"
PUBLIC_TTL = 600.0
OWNER_TTL = 3600.0

_public: dict[str, Any] = {"at": 0.0, "ip": "", "isp": ""}
_owners: dict[str, tuple[float, str]] = {}


def ping_ms(text: str) -> float | None:
    """Round-trip time from one ping's output (Windows `time=12ms` / `time<1ms`, Linux `time=0.45 ms`)."""
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", text or "", re.I)
    if not m:
        return None
    v = float(m.group(1))
    return 0.5 if "time<" in text.lower() and v <= 1 else v


async def ping(host: str) -> float | None:
    argv = ["ping", "-n", "1", "-w", "1000", host] if config.IS_WINDOWS else ["ping", "-c", "1", "-W", "1", host]
    try:
        _, out = await netcheck.run(argv, timeout=4)
    except Exception:  # noqa: BLE001 - no ping program, or it hung: no answer
        return None
    return ping_ms(out) if re.search(r"ttl[=:]", out, re.I) else None


async def dns_ms(name: str = DNS_NAME) -> float | None:
    loop = asyncio.get_running_loop()
    start = time.perf_counter()
    try:
        await asyncio.wait_for(loop.run_in_executor(None, socket.getaddrinfo, name, 80), 4)
    except Exception:  # noqa: BLE001 - did not resolve
        return None
    return round((time.perf_counter() - start) * 1000, 1)


async def public_address() -> tuple[str, str]:
    if time.time() - _public["at"] < PUBLIC_TTL and _public["ip"]:
        return _public["ip"], _public["isp"]
    try:
        res, ip = await netcheck.check_public_ip()
    except Exception:  # noqa: BLE001
        res, ip = {}, ""
    isp = ""
    if ip:
        m = re.search(r"\((.+)\)$", res.get("result", "") if isinstance(res, dict) else "")
        isp = m.group(1) if m else ""
    _public.update(at=time.time() if ip else 0.0, ip=ip, isp=isp)
    return ip, isp


async def health() -> dict[str, Any]:
    gws = await netcheck.default_gateways()
    gw = gws[0] if gws else ""
    gw_ms, net_ms, dns, (pub, isp) = await asyncio.gather(
        ping(gw) if gw else asyncio.sleep(0, None), ping(INTERNET_HOST), dns_ms(), public_address())
    return {"time": time.time(), "gateway": {"ip": gw, "ms": gw_ms}, "internet": {"host": INTERNET_HOST, "ms": net_ms},
            "dns": {"name": DNS_NAME, "ms": dns}, "public_ip": pub, "isp": isp}


def group_talkers(rows: list[dict[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    """Programs with established connections to public addresses, busiest first, with their top remote addresses."""
    by: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r.get("state") != "Established" or r.get("remote_scope") != "public":
            continue
        name = r.get("process") or "Unknown"
        t = by.setdefault(name, {"process": name, "exe": r.get("exe") or "", "pids": set(), "connections": 0, "remotes": {}})
        t["connections"] += 1
        if r.get("pid"):
            t["pids"].add(r["pid"])
        ip = r.get("remote_ip") or ""
        t["remotes"][ip] = t["remotes"].get(ip, 0) + 1
    out = sorted(by.values(), key=lambda t: (-t["connections"], t["process"].lower()))[:limit]
    return [{"process": t["process"], "exe": t["exe"], "pids": sorted(t["pids"]), "connections": t["connections"],
             "hosts": len(t["remotes"]), "top": [ip for ip, _ in sorted(t["remotes"].items(), key=lambda x: -x[1])[:3]]}
            for t in out]


async def owner(ip: str) -> str:
    hit = _owners.get(ip)
    if hit and time.time() - hit[0] < OWNER_TTL:
        return hit[1]
    try:
        info = await asyncio.wait_for(netinfo.asn_lookup(ip, timeout=2.5), 3) or {}
    except Exception:  # noqa: BLE001
        info = {}
    name = str(info.get("as_name") or "").split(",")[0].split(" - ")[0].strip()
    _owners[ip] = (time.time(), name)
    return name


async def talkers(limit: int = 5) -> dict[str, Any]:
    snap = await asyncio.get_running_loop().run_in_executor(None, connections.snapshot)
    items = group_talkers(snap["rows"], limit)
    ips = list(dict.fromkeys(ip for t in items for ip in t["top"]))
    names = dict(zip(ips, await asyncio.gather(*(owner(ip) for ip in ips))))
    for t in items:
        t["owners"] = list(dict.fromkeys(n for n in (names.get(ip, "") for ip in t["top"]) if n))
    return {"time": snap["time"], "admin": snap["admin"], "external": snap["stats"].get("external", 0), "talkers": items}


# ---- listening on this PC ------------------------------------------------------------------------------------------
PORT_NAMES = {20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP",
              88: "Kerberos", 110: "POP3", 123: "NTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
              143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 500: "IKE", 514: "Syslog", 636: "LDAPS",
              1433: "SQL Server", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 5040: "Windows", 5353: "mDNS", 5355: "LLMNR",
              5357: "WSD", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 5986: "WinRM", 8080: "HTTP alt",
              8443: "HTTPS alt"}
EPHEMERAL = 49152


def _exposed(bound: str) -> bool:
    """Bound to every address or to a non-loopback one, so other devices can try to reach it."""
    try:
        a = ipaddress.ip_address(bound.split("%")[0])
    except ValueError:
        return False
    return not a.is_loopback


def group_listeners(rows: list[dict[str, Any]], limit: int = 5) -> dict[str, Any]:
    """Ports this PC listens on, one entry per protocol and port: open to the network first, then fixed (non-dynamic)
    ports, then the ones with the most connections coming in."""
    ports: dict[tuple[str, int], dict[str, Any]] = {}
    for r in rows:
        udp_open = r.get("protocol") == "UDP" and not r.get("remote")
        if r.get("state") != "Listen" and not udp_open:
            continue
        port = r.get("local_port")
        if not port:
            continue
        bound = (r.get("local") or "").rsplit(":", 1)[0].strip("[]")
        e = ports.setdefault((r["protocol"], port), {"protocol": r["protocol"], "port": port, "process": r.get("process") or "Unknown",
                                                     "pid": r.get("pid"), "exe": r.get("exe") or "", "bound": [], "exposed": False,
                                                     "inbound": 0, "name": PORT_NAMES.get(port, "")})
        if bound not in e["bound"]:
            e["bound"].append(bound)
        e["exposed"] = e["exposed"] or _exposed(bound)
    tcp_ports = {p for (proto, p) in ports if proto == "TCP"}
    for r in rows:
        if r.get("state") == "Established" and r.get("protocol") == "TCP" and r.get("local_port") in tcp_ports \
                and r.get("remote_scope") not in ("loopback", ""):
            ports[("TCP", r["local_port"])]["inbound"] += 1
    items = sorted(ports.values(), key=lambda e: (not e["exposed"], e["port"] >= EPHEMERAL, -e["inbound"],
                                                 e["protocol"] != "TCP", e["port"]))
    return {"total": len(items), "exposed": sum(1 for e in items if e["exposed"]), "top": items[:limit]}


async def listening(limit: int = 5) -> dict[str, Any]:
    snap = await asyncio.get_running_loop().run_in_executor(None, connections.snapshot)
    return {"time": snap["time"], "admin": snap["admin"], **group_listeners(snap["rows"], limit)}


def _own_addresses() -> set[str]:
    import psutil
    return {a.address.split("%")[0] for addrs in psutil.net_if_addrs().values() for a in addrs
            if a.family in (socket.AF_INET, socket.AF_INET6)}


# ---- Wi-Fi neighbors -----------------------------------------------------------------------------------------------
WIFI_TTL = 45.0
_wifi: dict[str, Any] = {"at": 0.0, "data": None}


def summarize_wifi(aps: list[dict[str, Any]], connected: list[dict[str, Any]], limit: int = 5) -> dict[str, Any]:
    """The strongest nearby networks (one row per name, its strongest access point) and how crowded each one's channel is."""
    from .plugins.wifi_analyzer import analyze, short_label
    res = analyze([{"t": 0.0, "aps": aps}], connected)
    crowd: dict[tuple[str, int], tuple[int, int]] = {}
    for band, rows in res["channels"].items():
        for r in rows:
            crowd[(band, r["channel"])] = (r["aps"], r["overlapping"])
    best: dict[str, dict[str, Any]] = {}
    count: dict[str, int] = {}
    for ap in res["aps"]:  # strongest first
        key = ap["ssid"] or f"hidden:{ap['bssid']}"
        count[key] = count.get(key, 0) + 1
        best.setdefault(key, ap)
    nets = []
    for key, ap in best.items():
        same, near = crowd.get((ap["band"], ap["channel"]), (1, 0))
        flags = [f for f in ap["flags"] if f["level"] in ("bad", "warn")]
        nets.append({"ssid": ap["ssid"], "bssid": ap["bssid"], "signal": ap["signal"], "channel": ap["channel"], "band": ap["band"],
                     "auth": ap["auth"], "aps": count[key], "mine": any(a["mine"] for a in res["aps"] if (a["ssid"] or f"hidden:{a['bssid']}") == key),
                     "same_channel": max(0, same - 1), "overlapping": near,
                     "flag": short_label(flags[0]["text"]) if flags else "", "flag_level": flags[0]["level"] if flags else ""})
    nets.sort(key=lambda n: (not n["mine"], -(n["signal"] or 0)))
    link = next((c for c in connected if (c.get("state") or "").lower() == "connected"), None)
    mine = None
    if link:
        from .plugins.wifi_analyzer import band_of
        band = band_of(link)
        same, near = crowd.get((band, link.get("channel")), (1, 0))
        mine = {"ssid": link.get("ssid") or "", "channel": link.get("channel"), "band": band, "signal": link.get("signal_pct"),
                "same_channel": max(0, same - 1), "overlapping": near, "quietest": res["recommend"].get(band)}
    return {"available": True, "networks_total": len(nets), "aps_total": len(res["aps"]), "connected": mine, "top": nets[:limit]}


def _netsh(*args: str) -> str:
    try:
        p = subprocess.run(["netsh", "wlan", *args], capture_output=True, text=True, timeout=20,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _read_wifi() -> dict[str, Any]:
    from .parsers import parse_netsh_interfaces, parse_netsh_wlan
    from .plugins.wifi_analyzer import trigger_scan
    if not config.IS_WINDOWS:
        return {"available": False, "reason": "Wi-Fi neighbors are read through Windows."}
    trigger_scan()
    time.sleep(2.5)  # let the scan finish; netsh only shows the last one
    out = _netsh("show", "networks", "mode=bssid")
    low = out.lower()
    if "location" in low and "permission" in low:
        return {"available": False, "reason": "Windows is blocking Wi-Fi scan results. Turn on Location for desktop apps in Settings."}
    if not out.strip() or "no wireless interface" in low or ("wlan" in low and "not running" in low):
        return {"available": False, "reason": "No Wi-Fi adapter on this PC."}
    aps = parse_netsh_wlan(out)
    if not aps:
        return {"available": False, "reason": "No Wi-Fi networks in view."}
    return summarize_wifi(aps, parse_netsh_interfaces(_netsh("show", "interfaces")))


async def wifi_neighbors() -> dict[str, Any]:
    if _wifi["data"] is None or time.time() - _wifi["at"] > WIFI_TTL:
        data = await asyncio.get_running_loop().run_in_executor(None, _read_wifi)
        _wifi.update(at=time.time(), data=data)
    return {"time": _wifi["at"], **_wifi["data"]}


# ---- busiest apps on this PC ---------------------------------------------------------------------------------------
def group_by_connections(rows: list[dict[str, Any]], own: set[str], limit: int = 5) -> list[dict[str, Any]]:
    """Without admin rights Windows gives no byte counts: programs by established connections, LAN and internet."""
    by: dict[str, dict[str, Any]] = {}
    for r in rows:
        sc = r.get("remote_scope")
        ip = r.get("remote_ip") or ""
        if r.get("state") != "Established" or sc not in ("private", "public") or ip in own:
            continue
        name = r.get("process") or "Unknown"
        a = by.setdefault(name, {"process": name, "exe": r.get("exe") or "", "pids": set(), "connections": 0, "lan": 0, "internet": 0, "remotes": {}})
        a["connections"] += 1
        a["lan" if sc == "private" else "internet"] += 1
        if r.get("pid"):
            a["pids"].add(r["pid"])
        e = a["remotes"].setdefault(ip, [0, "lan" if sc == "private" else "internet"])
        e[0] += 1
    out = sorted(by.values(), key=lambda a: (-a["connections"], a["process"].lower()))[:limit]
    return [{"process": a["process"], "exe": a["exe"], "pids": sorted(a["pids"]), "connections": a["connections"], "lan": a["lan"],
             "internet": a["internet"], "top": [{"ip": ip, "scope": sc, "connections": n} for ip, (n, sc) in
                                                sorted(a["remotes"].items(), key=lambda x: -x[1][0])[:3]]} for a in out]


async def traffic(limit: int = 5) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    res = await loop.run_in_executor(None, netusage.snapshot, limit)
    if res["mode"] != "bytes":
        snap, own = await asyncio.gather(loop.run_in_executor(None, connections.snapshot), loop.run_in_executor(None, _own_addresses))
        res = {"mode": "connections", "reason": res.get("reason", ""), "apps": group_by_connections(snap["rows"], own, limit)}
    ips = list(dict.fromkeys(t["ip"] for a in res["apps"] for t in a["top"] if t["scope"] == "internet"))
    names = dict(zip(ips, await asyncio.gather(*(owner(ip) for ip in ips))))
    for a in res["apps"]:
        for t in a["top"]:
            t["owner"] = names.get(t["ip"], "")
    return res
