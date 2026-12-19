"""Reputation and exposure lookups for a public IP (and certificate transparency for its names).

Keyless sources run always: DNS blocklists, Shodan InternetDB, the GreyNoise Community endpoint, crt.sh
certificate transparency, and a reverse-IP / passive-DNS lookup. Keyed sources (AbuseIPDB, VirusTotal,
Censys, full Shodan) run only when a key is set in Settings. Every source fails quietly and in isolation,
so a blocked network or a rate limit never stops the rest.

Parsers are kept separate from the network calls so they can be unit-tested with recorded responses.
"""

from __future__ import annotations

import asyncio
from typing import Any

from . import httpclient, netinfo

# A short, well-known set of DNS blocklists. Each entry: zone, friendly name.
DNSBLS = [
    ("zen.spamhaus.org", "Spamhaus ZEN"),
    ("b.barracudacentral.org", "Barracuda"),
    ("bl.spamcop.net", "SpamCop"),
    ("dnsbl.sorbs.net", "SORBS"),
    ("dnsbl-1.uceprotect.net", "UCEPROTECT L1"),
    ("all.s5h.net", "s5h"),
]


# ---- DNS blocklists (keyless, over DNS) --------------------------------------------
def _reverse_octets(ip: str) -> str | None:
    parts = ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return None  # IPv4 blocklists only
    return ".".join(reversed(parts))


def _dnsbl_query(ip: str, timeout: float) -> list[dict[str, Any]]:
    try:
        import dns.resolver
    except ImportError:
        return []
    rev = _reverse_octets(ip)
    if rev is None:
        return []
    hits: list[dict[str, Any]] = []
    for zone, label in DNSBLS:
        name = f"{rev}.{zone}"
        try:
            ans = dns.resolver.resolve(name, "A", lifetime=timeout)
        except Exception:
            continue  # not listed, or lookup failed
        codes = sorted({r.address for r in ans})
        reason = ""
        try:
            txt = dns.resolver.resolve(name, "TXT", lifetime=timeout)
            reason = str(txt[0]).strip('"')
        except Exception:
            pass
        hits.append({"list": label, "zone": zone, "codes": codes, "reason": reason[:200]})
    return hits


async def dnsbl(ip: str, timeout: float = 4.0) -> list[dict[str, Any]]:
    return await asyncio.get_running_loop().run_in_executor(None, _dnsbl_query, ip, timeout)


# ---- Shodan InternetDB (keyless): ports, CPEs, tags, vulns, hostnames --------------
def parse_internetdb(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict) or "ip" not in data:
        return None
    out = {
        "ports": sorted(data.get("ports") or []),
        "hostnames": data.get("hostnames") or [],
        "cpes": data.get("cpes") or [],
        "tags": data.get("tags") or [],
        "vulns": sorted(data.get("vulns") or []),
    }
    if not any(out.values()):
        return None
    return out


async def internetdb(ip: str, timeout: float = 8.0) -> dict[str, Any] | None:
    data = await httpclient.get_json(f"https://internetdb.shodan.io/{ip}", timeout=timeout)
    return parse_internetdb(data)


# ---- GreyNoise Community (keyless; a key lifts the rate limit) ----------------------
def parse_greynoise(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    # The community endpoint answers {"ip","noise","riot","classification","name","link","last_seen"}
    # or {"message": "..."} for an address it has never seen.
    if "noise" not in data and "riot" not in data:
        return None
    return {
        "noise": bool(data.get("noise")),
        "riot": bool(data.get("riot")),
        "classification": data.get("classification") or "",
        "name": data.get("name") or "",
        "last_seen": data.get("last_seen") or "",
        "link": data.get("link") or "",
    }


async def greynoise(ip: str, key: str = "", timeout: float = 8.0) -> dict[str, Any] | None:
    headers = {"key": key} if key else None
    data = await httpclient.get_json(f"https://api.greynoise.io/v3/community/{ip}", headers=headers, timeout=timeout)
    return parse_greynoise(data)


# ---- AbuseIPDB (needs a key) -------------------------------------------------------
def parse_abuseipdb(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict) or "data" not in data:
        return None
    d = data["data"]
    return {
        "score": d.get("abuseConfidenceScore"),
        "reports": d.get("totalReports"),
        "last_reported": d.get("lastReportedAt") or "",
        "country": d.get("countryCode") or "",
        "isp": d.get("isp") or "",
        "usage": d.get("usageType") or "",
        "tor": bool(d.get("isTor")),
        "whitelisted": bool(d.get("isWhitelisted")),
    }


async def abuseipdb(ip: str, key: str, timeout: float = 8.0) -> dict[str, Any] | None:
    if not key:
        return None
    data = await httpclient.get_json(
        "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": ip, "maxAgeInDays": 90},
        headers={"Key": key, "Accept": "application/json"}, timeout=timeout)
    return parse_abuseipdb(data)


# ---- VirusTotal (needs a key) ------------------------------------------------------
def parse_virustotal(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict) or "data" not in data:
        return None
    attrs = (data["data"] or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": attrs.get("reputation"),
        "as_owner": attrs.get("as_owner") or "",
    }


async def virustotal(ip: str, key: str, timeout: float = 8.0) -> dict[str, Any] | None:
    if not key:
        return None
    data = await httpclient.get_json(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": key}, timeout=timeout)
    return parse_virustotal(data)


# ---- Censys host view (needs an API id + secret) -----------------------------------
def parse_censys(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    result = data.get("result") or data
    services = result.get("services") or []
    names = result.get("dns", {}).get("names") or result.get("names") or []
    svc = [{"port": s.get("port"), "service": s.get("service_name") or s.get("extended_service_name") or ""}
           for s in services if isinstance(s, dict)]
    if not svc and not names:
        return None
    return {"services": svc, "names": names[:20],
            "asn": (result.get("autonomous_system") or {}).get("asn"),
            "as_name": (result.get("autonomous_system") or {}).get("name") or ""}


async def censys(ip: str, api_id: str, secret: str, timeout: float = 10.0) -> dict[str, Any] | None:
    if not (api_id and secret):
        return None
    try:
        import base64
        token = base64.b64encode(f"{api_id}:{secret}".encode()).decode()
    except Exception:
        return None
    data = await httpclient.get_json(
        f"https://search.censys.io/api/v2/hosts/{ip}",
        headers={"Authorization": f"Basic {token}"}, timeout=timeout)
    return parse_censys(data)


# ---- Certificate transparency (crt.sh, keyless): other names on shared certs --------
def parse_crtsh(data: Any, skip: str = "", limit: int = 200) -> list[str]:
    if not isinstance(data, list):
        return []
    names: set[str] = set()
    for row in data:
        if not isinstance(row, dict):
            continue
        for field in ("common_name", "name_value"):
            value = row.get(field) or ""
            for n in str(value).splitlines():
                n = n.strip().lower().lstrip("*.")
                if n and "@" not in n and n != skip.lower():
                    names.add(n)
    return sorted(names)[:limit]


async def crtsh(domain: str, timeout: float = 12.0, limit: int = 200) -> list[str]:
    """Hostnames seen on certificates for %.domain in the public CT logs."""
    if not domain or "." not in domain:
        return []
    data = await httpclient.get_json("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=timeout)
    return parse_crtsh(data, skip=domain, limit=limit)


# ---- Reverse-IP / passive DNS (HackerTarget, keyless, rate-limited) ----------------
def parse_hackertarget_hosts(text: str) -> list[str]:
    if not text or "API count exceeded" in text or "error" in text.lower()[:40]:
        return []
    hosts: set[str] = set()
    for line in text.splitlines():
        host = line.strip().lower()
        if host and "." in host and " " not in host and "no records" not in host:
            hosts.add(host)
    return sorted(hosts)[:200]


async def passive_dns(ip: str, timeout: float = 8.0) -> list[str]:
    """Other host names that have resolved to this IP (reverse-IP lookup)."""
    text = await httpclient.get_text("https://api.hackertarget.com/reverseiplookup/",
                                     params={"q": ip}, timeout=timeout)
    return parse_hackertarget_hosts(text or "")


# ---- Orchestration -----------------------------------------------------------------
async def gather(ip: str, hostname: str | None, keys: dict[str, str]) -> dict[str, Any]:
    """Run every source that applies. keys maps key-names (abuseipdb, virustotal, shodan, greynoise,
    censys_id, censys_secret) to their stored values; empty means skip that keyed source."""
    if not netinfo.is_public(ip):
        return {}
    domain = ""
    if hostname and "." in hostname:
        domain = hostname.rstrip(".").split(".", 1)[1] if hostname.count(".") > 1 else hostname.rstrip(".")

    jobs = {
        "dnsbl": dnsbl(ip),
        "internetdb": internetdb(ip),
        "greynoise": greynoise(ip, keys.get("greynoise", "")),
        "passive_dns": passive_dns(ip),
        "abuseipdb": abuseipdb(ip, keys.get("abuseipdb", "")),
        "virustotal": virustotal(ip, keys.get("virustotal", "")),
        "censys": censys(ip, keys.get("censys_id", ""), keys.get("censys_secret", "")),
    }
    if domain:
        jobs["cert_transparency"] = crtsh(domain)

    results = await asyncio.gather(*jobs.values(), return_exceptions=True)
    out: dict[str, Any] = {}
    for key, value in zip(jobs, results):
        if isinstance(value, Exception) or value in (None, [], {}):
            continue
        out[key] = value
    if domain and "cert_transparency" in out:
        out["cert_domain"] = domain
    return out
