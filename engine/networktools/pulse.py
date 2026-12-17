"""Live health for the Overview page: is the gateway, the internet and DNS answering, how fast, and from which public
address; and which programs on this PC are talking to the internet right now, and to whom.

Kept light so the page can ask every 15 seconds: one ping each to the gateway and the internet, one name lookup,
and the public address and owner names cached for minutes (they rarely change)."""
from __future__ import annotations

import asyncio
import re
import socket
import time
from typing import Any

from . import config, connections, netcheck, netinfo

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
