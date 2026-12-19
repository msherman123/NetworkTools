"""Network-position checks for Investigate: where a host sits relative to this PC.

- Initial-TTL OS guess and how many hops away the host is (from the ping reply TTL)
- Path MTU, found by pinging with the Don't-Fragment bit and bisecting the payload size
- Path to the host (traceroute from this PC)
- Other devices that share this host's MAC (ARP table) or host name (device list)
- MAC randomization check (locally administered bit) with a plain explanation

Everything is read-only: pings, a traceroute, the ARP table and the local device list.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Awaitable, Callable

from . import config, netinfo, oui
from .parsers import parse_traceroute

INITIAL_TTLS = (32, 64, 128, 255)
OS_BY_INITIAL = {32: "Older Windows or an embedded device", 64: "Linux, macOS, iOS, Android or embedded",
                 128: "Windows", 255: "Network equipment (router/switch/firewall) or Solaris"}


def ttl_guess(ttl: int | None) -> dict[str, Any] | None:
    """Round the observed TTL up to the nearest common initial TTL; the difference is the hop distance."""
    if not ttl or ttl <= 0:
        return None
    initial = next((i for i in INITIAL_TTLS if ttl <= i), 255)
    return {"observed": ttl, "initial": initial, "hops_away": initial - ttl, "os": OS_BY_INITIAL[initial]}


# ---- path MTU ----------------------------------------------------------------------
IP_ICMP_OVERHEAD = 28  # 20-byte IP header + 8-byte ICMP header


def df_ping_argv(ip: str, payload: int) -> list[str]:
    if config.IS_WINDOWS:
        return ["ping", "-n", "1", "-w", "1000", "-f", "-l", str(payload), ip]
    return ["ping", "-c", "1", "-W", "1", "-M", "do", "-s", str(payload), ip]


def df_ping_ok(output: str) -> bool:
    low = output.lower()
    if "needs to be fragmented" in low or "message too long" in low or "frag needed" in low:
        return False
    return bool(re.search(r"ttl[=:]\d+", low))


async def find_mtu(probe: Callable[[int], Awaitable[bool]], lo: int = 548, hi: int = 1472) -> int | None:
    """Largest payload that passes with DF set, plus 28 = path MTU. None when even the smallest size fails
    (ICMP filtered or host down), so a blocked ping is never reported as a tiny MTU."""
    if not await probe(lo):
        return None
    if await probe(hi):
        return hi + IP_ICMP_OVERHEAD
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if await probe(mid):
            lo = mid
        else:
            hi = mid
    return lo + IP_ICMP_OVERHEAD


def describe_mtu(mtu: int | None) -> str:
    if mtu is None:
        return ""
    if mtu >= 1500:
        return "Standard Ethernet (1500)"
    if 1490 <= mtu < 1500:
        return "PPPoE or similar encapsulation"
    if mtu < 1400:
        return "Tunnel, VPN or constrained link"
    return "Reduced by encapsulation on the path"


async def path_mtu(ctx, ip: str) -> int | None:
    async def probe(size: int) -> bool:
        try:
            _, out = await ctx.run_process(df_ping_argv(ip, size), stream=False, show=False, timeout=6)
        except Exception:
            return False
        return df_ping_ok(out)
    return await find_mtu(probe)


# ---- path from this PC -------------------------------------------------------------
async def trace(ctx, ip: str, max_hops: int = 20) -> dict[str, Any] | None:
    argv = (["tracert", "-d", "-h", str(max_hops), "-w", "700", ip] if config.IS_WINDOWS
            else ["traceroute", "-n", "-m", str(max_hops), "-w", "1", ip])
    try:
        _, out = await ctx.run_process(argv, stream=False, show=False, timeout=max_hops * 4 + 15)
    except Exception:
        return None
    hops = parse_traceroute(out)
    if not hops:
        return None
    rows = []
    for h in hops:
        rows.append({"hop": h["hop"], "ip": h["address"], "avg_ms": h["avg_ms"]})
    owners = await asyncio.gather(*(netinfo.asn_lookup(r["ip"]) if r["ip"] and netinfo.is_public(r["ip"])
                                    else _none() for r in rows))
    for r, o in zip(rows, owners):
        if o:
            r["as_name"] = o.get("as_name")
            r["asn"] = o.get("asn")
    reached = bool(rows and rows[-1]["ip"] == ip)
    return {"hops": rows, "hop_count": len(rows), "reached": reached}


async def _none() -> None:
    return None


# ---- relations: same MAC, same host name -------------------------------------------
def shared_mac(ip: str, mac: str | None, neighbors: dict[str, str]) -> list[str]:
    """Other IPs the ARP table maps to this MAC: a multi-homed host, proxy ARP, or ARP spoofing."""
    norm = oui.normalize_mac(mac) if mac else None
    if not norm:
        return []
    return sorted(other for other, m in neighbors.items()
                  if other != ip and oui.normalize_mac(m) == norm)


def same_name(db, ip: str, names: list[str | None]) -> list[dict[str, Any]]:
    """Other known devices carrying one of this host's names."""
    wanted = {n.lower().rstrip(".").removesuffix(".local") for n in names if n}
    if not wanted:
        return []
    out = []
    for d in db.list_devices():
        if d.get("ip") == ip:
            continue
        have = {str(x).lower().rstrip(".").removesuffix(".local") for x in (d.get("hostname"), d.get("name")) if x}
        if have & wanted:
            out.append({"ip": d.get("ip"), "mac": d.get("mac"), "name": d.get("name") or d.get("hostname")})
    return out[:10]


def mac_privacy(mac: str | None) -> dict[str, Any] | None:
    norm = oui.normalize_mac(mac) if mac else None
    if not norm:
        return None
    first = int(norm[:2], 16)
    randomized = bool(first & 0x02)
    return {"mac": mac, "randomized": randomized, "multicast": bool(first & 0x01),
            "note": ("Locally administered address: the device is using a randomized (private) MAC, so its "
                     "vendor cannot be read and it may show up under a different MAC on other networks."
                     if randomized else "Globally unique address assigned by the manufacturer.")}
