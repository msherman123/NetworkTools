"""Public-IP context for Investigate: ASN and country (Team Cymru over DNS, no key),
WHOIS (port 43 with IANA referral), and a Shodan link. All best-effort and read-only.

Everything here only applies to public addresses; private/loopback/link-local IPs are skipped.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Any


def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified)


def shodan_url(ip: str) -> str | None:
    return f"https://www.shodan.io/host/{ip}" if is_public(ip) else None


# ---- Team Cymru IP-to-ASN over DNS -------------------------------------------------
def parse_cymru_origin(txt: str) -> dict[str, Any]:
    """'15169 | 8.8.8.0/24 | US | arin | 1992-12-01' -> {asn, prefix, country, registry, allocated}"""
    parts = [p.strip() for p in txt.strip().strip('"').split("|")]
    out: dict[str, Any] = {}
    if len(parts) >= 5:
        out = {"asn": parts[0].split()[0], "prefix": parts[1], "country": parts[2],
               "registry": parts[3], "allocated": parts[4]}
    return out


def parse_cymru_asname(txt: str) -> str | None:
    """'15169 | US | arin | 2000-03-30 | GOOGLE, US' -> 'GOOGLE, US'"""
    parts = [p.strip() for p in txt.strip().strip('"').split("|")]
    return parts[-1] if len(parts) >= 5 else None


def _cymru(ip: str, timeout: float) -> dict[str, Any]:
    try:
        import dns.resolver
    except ImportError:
        return {}
    try:
        ans = dns.resolver.resolve(cymru_name(ip), "TXT", lifetime=timeout)
        info = parse_cymru_origin(str(ans[0]))
    except Exception:
        return {}
    if info.get("asn"):
        try:
            ans = dns.resolver.resolve(f"AS{info['asn']}.asn.cymru.com", "TXT", lifetime=timeout)
            info["as_name"] = parse_cymru_asname(str(ans[0]))
        except Exception:
            pass
    return info


def cymru_name(ip: str) -> str:
    """The Team Cymru origin query name: reversed octets for IPv4, reversed nibbles for IPv6."""
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        return ".".join(reversed(str(a).split("."))) + ".origin.asn.cymru.com"
    return ".".join(reversed(a.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"


async def asn_lookup(ip: str, timeout: float = 4.0) -> dict[str, Any] | None:
    """Owner of a public IPv4 or IPv6 address: ASN, network name, country and prefix."""
    if not is_public(ip):
        return None
    out = await asyncio.get_running_loop().run_in_executor(None, _cymru, ip, timeout)
    return out or None


# ---- WHOIS (port 43), following the IANA referral ----------------------------------
WHOIS_FIELDS = {"netname": "netname", "orgname": "org", "org-name": "org", "organisation": "org",
                "organization": "org", "descr": "description", "country": "country",
                "cidr": "range", "inetnum": "range", "netrange": "range"}


def parse_whois(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for line in text.splitlines():
        if ":" not in line or line.lstrip().startswith(("%", "#")):
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        field = WHOIS_FIELDS.get(key)
        if field and value and field not in out:
            out[field] = value[:200]
    return out


def _referral(text: str) -> str | None:
    for line in text.splitlines():
        low = line.lower()
        for tag in ("refer:", "whois:", "registrar whois server:"):
            if low.strip().startswith(tag):
                return line.split(":", 1)[1].strip()
    return None


def _whois_query(server: str, query: str, timeout: float) -> str:
    try:
        with socket.create_connection((server, 43), timeout) as s:
            s.settimeout(timeout)
            s.sendall((query + "\r\n").encode())
            data = b""
            while len(data) < 65536:
                chunk = s.recv(8192)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return ""
    return data.decode("utf-8", errors="replace")


def _whois(ip: str, timeout: float) -> dict[str, Any]:
    first = _whois_query("whois.iana.org", ip, timeout)
    server = _referral(first)
    text = first
    if server:
        follow = _whois_query(server, ip, timeout)
        if follow.strip():
            text = follow
            ref2 = _referral(follow)
            if ref2 and ref2 != server:
                deeper = _whois_query(ref2, ip, timeout)
                if deeper.strip():
                    text = deeper
    out = parse_whois(text)
    if out:
        out["raw"] = "\n".join(line for line in text.splitlines()
                               if line.strip() and not line.lstrip().startswith(("%", "#")))[:1500]
    return out


async def whois_lookup(ip: str, timeout: float = 5.0) -> dict[str, Any] | None:
    if not is_public(ip):
        return None
    out = await asyncio.get_running_loop().run_in_executor(None, _whois, ip, timeout)
    return out or None
