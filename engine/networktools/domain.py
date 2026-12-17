"""What the Host dossier adds when it is given a domain name instead of an address: WHOIS registration, every
address and record the name has, and subdomains seen in certificate transparency logs."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any

from . import netinfo, reputation

# second-level labels under which registrations sit one level deeper (example.co.uk)
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "ltd", "plc", "me", "or", "ne", "go", "gob", "nic"}


def is_domain(text: str) -> bool:
    t = (text or "").strip().rstrip(".")
    if not t or "." not in t:
        return False
    try:
        ipaddress.ip_address(t)
        return False
    except ValueError:
        return bool(re.match(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$", t.lower()))


def registered_domain(name: str) -> str:
    """www.shop.example.co.uk -> example.co.uk (good enough for WHOIS and CT lookups)."""
    labels = name.lower().rstrip(".").split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


WHOIS_MAP = {"registrar": "registrar", "sponsoring registrar": "registrar", "creation date": "created",
             "created": "created", "registered on": "created", "registration time": "created",
             "registry expiry date": "expires", "registrar registration expiration date": "expires",
             "expiry date": "expires", "expiration date": "expires", "paid-till": "expires", "expires": "expires",
             "updated date": "updated", "last updated": "updated", "last-update": "updated",
             "registrant organization": "registrant", "registrant": "registrant", "org": "registrant",
             "registrant country": "country", "dnssec": "dnssec"}


def parse_domain_whois(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"name_servers": [], "status": []}
    for line in (text or "").splitlines():
        if ":" not in line or line.lstrip().startswith(("%", "#", ">>>")):
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not value:
            continue
        if key in ("name server", "nserver", "nameserver", "name servers"):
            ns = value.split()[0].lower().rstrip(".")
            if ns not in out["name_servers"]:
                out["name_servers"].append(ns)
        elif key in ("domain status", "status", "state"):
            st = value.split()[0]
            if st not in out["status"]:
                out["status"].append(st)
        elif key in WHOIS_MAP and WHOIS_MAP[key] not in out:
            out[WHOIS_MAP[key]] = value[:200]
    for k in ("created", "expires", "updated"):
        if k in out:
            out[k] = out[k][:10] if re.match(r"\d{4}-\d{2}-\d{2}", out[k]) else out[k]
    return out


def _whois(domain: str, timeout: float) -> dict[str, Any]:
    first = netinfo._whois_query("whois.iana.org", domain, timeout)
    server = netinfo._referral(first)
    text = ""
    if server:
        text = netinfo._whois_query(server, domain, timeout)
        registrar_server = None
        for line in text.splitlines():
            if line.strip().lower().startswith("registrar whois server:"):
                registrar_server = line.split(":", 1)[1].strip()
                break
        if registrar_server and registrar_server.lower() != server.lower():
            deeper = netinfo._whois_query(registrar_server, domain, timeout)
            if deeper.strip():
                merged = parse_domain_whois(deeper)
                base = parse_domain_whois(text)
                return {**base, **{k: v for k, v in merged.items() if v}, "server": registrar_server}
    info = parse_domain_whois(text)
    info["server"] = server or ""
    return info


async def whois(domain: str, timeout: float = 6.0) -> dict[str, Any]:
    return await asyncio.get_running_loop().run_in_executor(None, _whois, domain, timeout)


def _records(name: str, timeout: float) -> dict[str, list[str]]:
    try:
        import dns.resolver
    except ImportError:
        return {}
    out: dict[str, list[str]] = {}
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA"):
        try:
            ans = dns.resolver.resolve(name, rtype, lifetime=timeout)
        except Exception:
            continue
        vals = []
        for r in ans:
            t = r.to_text()
            if rtype == "TXT":
                t = t.replace('" "', "").strip('"')
            vals.append(t.rstrip("."))
        out[rtype] = sorted(set(vals))[:50]
    return out


async def records(name: str, timeout: float = 4.0) -> dict[str, list[str]]:
    return await asyncio.get_running_loop().run_in_executor(None, _records, name, timeout)


async def gather(name: str) -> dict[str, Any]:
    """Everything about a domain, gathered at once; parts that fail are left out."""
    name = name.lower().rstrip(".")
    reg = registered_domain(name)
    recs, who, subs, apex = await asyncio.gather(
        records(name), whois(reg), reputation.crtsh(reg), records(reg) if reg != name else asyncio.sleep(0, {}),
        return_exceptions=True)
    recs = recs if isinstance(recs, dict) else {}
    who = who if isinstance(who, dict) else {}
    subs = subs if isinstance(subs, list) else []
    apex = apex if isinstance(apex, dict) else {}
    addresses = [*recs.get("A", []), *recs.get("AAAA", [])]
    owners = await asyncio.gather(*(netinfo.asn_lookup(a) for a in addresses[:10]), return_exceptions=True)
    addr_rows = [{"ip": a, **({k: o.get(k) for k in ("asn", "as_name", "country")} if isinstance(o, dict) else {})}
                 for a, o in zip(addresses[:10], owners)]
    spf = next((t for t in (apex or recs).get("TXT", []) if t.lower().startswith("v=spf1")), "")
    return {"name": name, "registered": reg, "records": recs, "apex": apex if reg != name else {}, "addresses": addr_rows,
            "whois": who, "subdomains": subs[:200], "subdomain_count": len(subs), "spf": spf,
            "mail": (apex or recs).get("MX", []), "name_servers": (apex or recs).get("NS", []) or who.get("name_servers", [])}
