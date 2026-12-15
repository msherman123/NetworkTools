"""Checks for a network you have just joined: what it does to your traffic and what it lets out.

Each check returns {"check", "status" (ok | warn | bad | info), "result", "detail"}. They run at the same time
and never raise: a check that can't run says so in its result.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import secrets
import socket
import struct
import subprocess
import time
from typing import Any, Awaitable, Callable

from . import config, httpclient, netinfo

PORTQUIZ = "portquiz.net"  # answers on every TCP port, made for outbound port tests
DEFAULT_PORTS = "21,22,25,53,80,110,143,443,445,465,587,993,995,1194,1723,3389,5060,8080,8443"
NTP_SERVERS = ["time.windows.com", "pool.ntp.org", "time.cloudflare.com"]


def result(check: str, status: str, res: str, detail: str = "") -> dict[str, str]:
    return {"check": check, "status": status, "result": res, "detail": detail}


def _run(argv: list[str], timeout: float = 15) -> tuple[int, str]:
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    try:
        r = subprocess.run(argv, capture_output=True, timeout=timeout, **kwargs)
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""
    return r.returncode, r.stdout.decode("oem" if config.IS_WINDOWS else "utf-8", "replace")


async def run(argv: list[str], timeout: float = 15) -> tuple[int, str]:
    return await asyncio.get_running_loop().run_in_executor(None, _run, argv, timeout)


# ---- gateways -----------------------------------------------------------------------------------------------

def parse_route_print(text: str) -> list[str]:
    """IPv4 default gateways from Windows `route print -4 0.0.0.0` (language independent)."""
    gws = re.findall(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s", text or "", re.M)
    return list(dict.fromkeys(g for g in gws if g != "0.0.0.0"))


def parse_ip_route(text: str) -> list[str]:
    """Default gateways from Linux `ip route show default` / `ip -6 route show default`."""
    return list(dict.fromkeys(re.findall(r"default via (\S+)", text or "")))


async def default_gateways() -> list[str]:
    if config.IS_WINDOWS:
        return parse_route_print((await run(["route", "print", "-4", "0.0.0.0"]))[1])
    return parse_ip_route((await run(["ip", "route", "show", "default"]))[1])


def parse_ipv6_routers_ps(text: str) -> list[dict[str, str]]:
    """'NextHop|InterfaceAlias' lines printed by the PowerShell in ipv6_routers."""
    out = []
    for line in (text or "").splitlines():
        hop, _, alias = line.strip().partition("|")
        if hop and hop != "::":
            out.append({"router": hop, "adapter": alias})
    return out


async def ipv6_routers() -> list[dict[str, str]]:
    """Routers this PC learned from IPv6 router advertisements (its IPv6 default routes)."""
    if config.IS_WINDOWS:
        from .plugins.base import ps_argv

        _, out = await run(ps_argv("Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue "
                                   "| ForEach-Object { $_.NextHop + '|' + $_.InterfaceAlias }"), 30)
        return parse_ipv6_routers_ps(out)
    _, out = await run(["ip", "-6", "route", "show", "default"])
    return [{"router": r, "adapter": ""} for r in parse_ip_route(out)]


async def place_id() -> str:
    """Where this PC is right now, as the default gateway's MAC address ('' when unknown). Used to tell places apart."""
    from .parsers import parse_neighbors

    gws = await default_gateways()
    if not gws:
        return ""
    _, arp = await run(["arp", "-a"] if config.IS_WINDOWS else ["ip", "neigh"])
    mac = next((n["mac"] for n in parse_neighbors(arp) if n["ip"] == gws[0]), "")
    return mac or ""


# ---- individual checks ----------------------------------------------------------------------------------------

async def check_gateway() -> dict[str, str]:
    gws = await default_gateways()
    if not gws:
        return result("Default gateway", "bad", "No default gateway", "This PC has no route out of the local network.")
    argv = (["ping", "-n", "2", "-w", "1000", gws[0]] if config.IS_WINDOWS else ["ping", "-c", "2", "-W", "1", gws[0]])
    code, out = await run(argv)
    times = re.findall(r"time[=<]\s*([\d.]+)\s*ms", out, re.I)
    if re.search(r"ttl[=:]", out, re.I):
        return result("Default gateway", "ok", f"{gws[0]} answers" + (f" in {times[0]} ms" if times else ""),
                      ", ".join(gws[1:]) and f"Also: {', '.join(gws[1:])}")
    return result("Default gateway", "warn", f"{gws[0]} does not answer ping",
                  "Many routers ignore ping, so this alone is not a fault.")


async def check_public_ip() -> tuple[dict[str, str], str]:
    data = await httpclient.get_json("https://api.ipify.org", params={"format": "json"}, timeout=8)
    ip = (data or {}).get("ip") if isinstance(data, dict) else None
    if not ip:
        return result("Public address and ISP", "bad", "Could not reach the internet",
                      "api.ipify.org did not answer over HTTPS."), ""
    info = await netinfo.asn_lookup(ip) or {}
    isp = info.get("as_name") or (f"AS{info['asn']}" if info.get("asn") else "")
    detail = " · ".join(x for x in (f"AS{info['asn']}" if info.get("asn") else "", info.get("country") or "",
                                     info.get("prefix") or "") if x)
    return result("Public address and ISP", "info", f"{ip}" + (f" ({isp})" if isp else ""), detail), ip


async def check_captive() -> dict[str, str]:
    r = await httpclient.request("GET", "http://www.msftconnecttest.com/connecttest.txt", timeout=8)
    if r is None:
        return result("Captive portal", "warn", "Could not run the check",
                      "Plain HTTP to msftconnecttest.com was blocked or timed out.")
    if r["status"] == 200 and "Microsoft Connect Test" in r["text"]:
        return result("Captive portal", "ok", "None, the internet is open", "")
    loc = r["headers"].get("location", "")
    return result("Captive portal", "bad", "A sign-in page intercepts web traffic",
                  f"Redirected to {loc}" if loc else f"Got HTTP {r['status']} with a different page.")


def _nx_name() -> str:
    return f"nt-{secrets.token_hex(8)}-check.com"


async def check_dns_hijack() -> dict[str, str]:
    loop = asyncio.get_running_loop()
    name = _nx_name()
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo(name, 80, type=socket.SOCK_STREAM), 8)
        addrs = sorted({i[4][0] for i in infos})
    except (OSError, asyncio.TimeoutError):
        addrs = []
    if addrs:
        return result("DNS answers for names that don't exist", "bad",
                      "Your DNS server makes up answers", f"{name} (which does not exist) resolved to {', '.join(addrs)}. "
                      "Typos land on the provider's page, and some security tools stop working.")
    return result("DNS answers for names that don't exist", "ok", "Honest: unknown names fail", "")


def _direct_query(server: str, name: str, timeout: float = 3) -> list[str] | None:
    """A query sent straight to server on UDP 53. Returns the addresses, [] for no answer, None when nothing came back."""
    try:
        import dns.exception
        import dns.message
        import dns.query
        import dns.rdatatype
    except ImportError:
        return None
    q = dns.message.make_query(name, dns.rdatatype.A)
    try:
        r = dns.query.udp(q, server, timeout=timeout)
    except (dns.exception.DNSException, OSError):
        return None
    return [rr.address for rrset in r.answer for rr in rrset if rrset.rdtype == dns.rdatatype.A]


async def check_dns_intercept() -> dict[str, str]:
    loop = asyncio.get_running_loop()
    name = _nx_name()
    got = await loop.run_in_executor(None, _direct_query, "1.1.1.1", name)
    if got is None:
        return result("DNS to outside servers", "warn", "Blocked",
                      "Queries straight to 1.1.1.1 on port 53 get no answer, so only the network's DNS server can be used.")
    if got:
        return result("DNS to outside servers", "bad", "Intercepted",
                      f"A query to 1.1.1.1 for a name that does not exist came back with {', '.join(got)}: something on the "
                      "path answers DNS in place of the server you asked.")
    return result("DNS to outside servers", "ok", "Reach the server you ask", "")


def proxy_settings() -> dict[str, str]:
    out: dict[str, str] = {}
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        v = os.environ.get(k) or os.environ.get(k.lower())
        if v:
            out[k] = v
    if config.IS_WINDOWS:
        try:
            import winreg  # type: ignore[import-not-found]

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
                def val(n: str) -> Any:
                    try:
                        return winreg.QueryValueEx(k, n)[0]
                    except OSError:
                        return None

                if val("ProxyEnable"):
                    out["Proxy"] = str(val("ProxyServer") or "")
                if val("AutoConfigURL"):
                    out["PAC script"] = str(val("AutoConfigURL"))
        except OSError:
            pass
    return out


async def check_proxy() -> list[dict[str, str]]:
    loop = asyncio.get_running_loop()
    rows = []
    px = await loop.run_in_executor(None, proxy_settings)
    rows.append(result("Proxy", "info" if px else "ok", "; ".join(f"{k}: {v}" for k, v in px.items()) if px else "None set",
                       "Web traffic from this PC goes through these." if px else ""))
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo("wpad", 80, type=socket.SOCK_STREAM), 5)
        wpad = sorted({i[4][0] for i in infos})
    except (OSError, asyncio.TimeoutError):
        wpad = []
    if wpad:
        rows.append(result("WPAD proxy discovery", "warn", f"A WPAD host answers at {', '.join(wpad)}",
                           "Browsers set to detect proxy settings automatically will fetch a proxy script from it. "
                           "Expected on some company networks; on others it is a classic way to intercept traffic."))
    else:
        rows.append(result("WPAD proxy discovery", "ok", "No WPAD host on this network", ""))
    return rows


def local_ipv6() -> str:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect(("2606:4700:4700::1111", 53))
            ip = s.getsockname()[0]
    except OSError:
        return ""
    try:
        return ip if ipaddress.IPv6Address(ip.split("%")[0]).is_global else ""
    except ValueError:
        return ""


async def check_ipv6() -> list[dict[str, str]]:
    loop = asyncio.get_running_loop()
    local, routers = await asyncio.gather(loop.run_in_executor(None, local_ipv6), ipv6_routers())
    data = await httpclient.get_json("https://api6.ipify.org", params={"format": "json"}, timeout=6) if local else None
    public = (data or {}).get("ip") if isinstance(data, dict) else None
    rows = []
    if public:
        rows.append(result("IPv6", "info", f"Works, public address {public}",
                           "Firewalls and VPNs that only cover IPv4 leave this path open."))
    elif local:
        rows.append(result("IPv6", "warn", f"This PC has {local} but cannot reach the internet over IPv6", ""))
    else:
        rows.append(result("IPv6", "info", "Not available on this network", ""))
    uniq = list(dict.fromkeys(r["router"] for r in routers))
    if len(uniq) > 1:
        rows.append(result("IPv6 routers", "bad", f"{len(uniq)} routers advertise themselves",
                           "More than one router sends IPv6 router advertisements: " + ", ".join(uniq) +
                           ". A device that should not be a router may be steering IPv6 traffic (rogue RA)."))
    elif uniq:
        rows.append(result("IPv6 routers", "ok" if public else "warn", f"One router: {uniq[0]}",
                           "" if public else "A router advertises IPv6 but the internet is not reachable over it: check that "
                           "this router is expected on this network."))
    return rows


async def ping_df(host: str, size: int) -> bool:
    argv = (["ping", "-n", "1", "-w", "1500", "-f", "-l", str(size), host] if config.IS_WINDOWS
            else ["ping", "-c", "1", "-W", "2", "-M", "do", "-s", str(size), host])
    _, out = await run(argv, 8)
    return bool(re.search(r"ttl[=:]", out, re.I))


async def check_mtu(host: str) -> dict[str, str]:
    if not await ping_df(host, 64):
        return result("Path MTU", "info", f"Could not test: {host} does not answer ping", "")
    if await ping_df(host, 1472):
        return result("Path MTU", "ok", "1500 bytes (full size)", f"Measured to {host}.")
    lo, hi = 548, 1471
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if await ping_df(host, mid):
            lo = mid
        else:
            hi = mid - 1
    mtu = lo + 28
    hint = {1492: "PPPoE", 1480: "6in4 tunnel", 1476: "GRE tunnel", 1420: "WireGuard", 1400: "VPN"}.get(mtu, "a tunnel or VPN")
    return result("Path MTU", "warn", f"{mtu} bytes", f"Smaller than 1500, which usually means {hint} on the path to {host}. "
                  "Large packets that can't be split are dropped, which can make some sites or VPNs hang.")


def sntp_offset(server: str, timeout: float = 3, port: int = 123) -> float | None:
    """Seconds this PC's clock is ahead (+) or behind (-) of an NTP server."""
    packet = b"\x1b" + 47 * b"\0"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            t1 = time.time()
            s.sendto(packet, (server, port))
            data, _ = s.recvfrom(512)
            t4 = time.time()
    except OSError:
        return None
    if len(data) < 48:
        return None
    def ts(off: int) -> float:
        sec, frac = struct.unpack("!II", data[off:off + 8])
        return sec - 2208988800 + frac / 2**32
    t2, t3 = ts(32), ts(40)
    return round(((t1 - t2) + (t4 - t3)) / 2, 3)


async def check_clock() -> dict[str, str]:
    loop = asyncio.get_running_loop()
    for server in NTP_SERVERS:
        off = await loop.run_in_executor(None, sntp_offset, server)
        if off is not None:
            a = abs(off)
            word = "ahead" if off > 0 else "behind"
            if a < 2:
                return result("Clock", "ok", f"Within {a:.2f} s of {server}", "NTP (UDP 123) is allowed out.")
            return result("Clock", "bad" if a >= 300 else "warn", f"{a:.1f} s {word} of {server}",
                          "More than 5 minutes breaks Windows domain sign-in (Kerberos); any drift confuses logs and certificates.")
    r = await httpclient.request("HEAD", "http://www.msftconnecttest.com/connecttest.txt", timeout=6)
    date = (r or {}).get("headers", {}).get("date")
    if date:
        from email.utils import parsedate_to_datetime

        off = time.time() - parsedate_to_datetime(date).timestamp()
        status = "ok" if abs(off) < 5 else "warn" if abs(off) < 300 else "bad"
        return result("Clock", status, f"About {abs(off):.0f} s {'ahead' if off > 0 else 'behind'} (from a web server's clock)",
                      "NTP (UDP 123) is blocked on this network, so Windows cannot keep the clock in sync.")
    return result("Clock", "info", "Could not check", "No NTP server answered.")


def parse_ports(text: str) -> list[int]:
    ports: list[int] = []
    for part in re.split(r"[,\s]+", text or ""):
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            if a.isdigit() and b.isdigit() and 0 < int(a) <= int(b) <= 65535 and int(b) - int(a) < 200:
                ports.extend(range(int(a), int(b) + 1))
                continue
            raise ValueError(f"'{part}' is not a valid port range")
        if not part.isdigit() or not 0 < int(part) <= 65535:
            raise ValueError(f"'{part}' is not a valid port")
        ports.append(int(part))
    return list(dict.fromkeys(ports))[:300]


async def tcp_open(host: str, port: int, timeout: float = 4) -> tuple[bool, float | None]:
    t0 = time.perf_counter()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return False, None
    took = round((time.perf_counter() - t0) * 1000, 1)
    w.close()
    try:
        await w.wait_closed()
    except OSError:
        pass
    return True, took


PORT_NAMES = {21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS (TCP)", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
              445: "SMB", 465: "SMTP over TLS", 587: "Mail submission", 993: "IMAPS", 995: "POP3S", 1194: "OpenVPN",
              1723: "PPTP", 3389: "Remote Desktop", 5060: "SIP", 8080: "HTTP alt", 8443: "HTTPS alt"}


async def outbound_ports(ports: list[int], on_row: Callable[[list[dict[str, Any]]], Awaitable[None]] | None = None
                         ) -> list[dict[str, Any]]:
    sem = asyncio.Semaphore(24)
    rows: dict[int, dict[str, Any]] = {}

    async def one(p: int) -> None:
        async with sem:
            ok, ms = await tcp_open(PORTQUIZ, p)
        rows[p] = {"port": p, "service": PORT_NAMES.get(p, ""), "open": ok,
                   "result": f"Open ({ms} ms)" if ok else "Blocked"}
        if on_row:
            await on_row([rows[k] for k in sorted(rows)])

    await asyncio.gather(*(one(p) for p in ports))
    return [rows[k] for k in sorted(rows)]
