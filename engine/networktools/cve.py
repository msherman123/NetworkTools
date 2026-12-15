"""Best-effort CVE matching for Investigate.

Service versions are read from banners and headers (OpenSSH, Apache, nginx, IIS, ProFTPD, ...). When the person
opts in, each product+version is looked up against the NVD 2.0 API and the answer is cached in the data dir, so
later runs match offline. Only software product names and versions ever leave the machine — never anything about
the person or their network.
"""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL = 7 * 24 * 3600  # a week

# (regex over a banner/header) -> (product name, version group)
_PATTERNS = [
    (re.compile(r"OpenSSH[_/]([\w.]+)", re.I), "OpenSSH"),
    (re.compile(r"\bApache/([\d.]+)", re.I), "Apache httpd"),
    (re.compile(r"\bnginx/([\d.]+)", re.I), "nginx"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "Microsoft IIS"),
    (re.compile(r"lighttpd/([\d.]+)", re.I), "lighttpd"),
    (re.compile(r"ProFTPD\s+([\d.]+)", re.I), "ProFTPD"),
    (re.compile(r"vsftpd\s+([\d.]+)", re.I), "vsftpd"),
    (re.compile(r"Pure-FTPd", re.I), "Pure-FTPd"),
    (re.compile(r"Postfix", re.I), "Postfix"),
    (re.compile(r"Exim\s+([\d.]+)", re.I), "Exim"),
    (re.compile(r"Dovecot", re.I), "Dovecot"),
    (re.compile(r"MySQL\s+([\d.]+)", re.I), "MySQL"),
    (re.compile(r"Samba\s+([\d.]+)", re.I), "Samba"),
]


def extract_products(web: list[dict[str, Any]], banners: list[dict[str, Any]],
                     fingerprint: dict[str, Any]) -> list[dict[str, str]]:
    """Guess (product, version) pairs from what the services announced."""
    sources: list[str] = []
    for w in web or []:
        for k in ("server", "powered_by"):
            if w.get(k):
                sources.append(w[k])
    for b in banners or []:
        if b.get("banner"):
            sources.append(b["banner"])
    ssh = (fingerprint or {}).get("ssh") or {}
    if ssh.get("banner"):
        sources.append(ssh["banner"])

    found: dict[str, dict[str, str]] = {}
    for text in sources:
        for rx, product in _PATTERNS:
            m = rx.search(text)
            if m:
                version = m.group(1) if m.groups() else ""
                key = f"{product}|{version}".lower()
                found.setdefault(key, {"product": product, "version": version})
    return list(found.values())


# ---- cache -------------------------------------------------------------------------
def _db(cache_dir: Path) -> sqlite3.Connection:
    cache_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(cache_dir / "cve_cache.db")
    conn.execute("CREATE TABLE IF NOT EXISTS cve_cache (q TEXT PRIMARY KEY, fetched REAL, result TEXT)")
    return conn


def _cached(conn: sqlite3.Connection, q: str) -> list[dict[str, Any]] | None:
    row = conn.execute("SELECT fetched, result FROM cve_cache WHERE q = ?", (q,)).fetchone()
    if row and time.time() - row[0] < CACHE_TTL:
        try:
            return json.loads(row[1])
        except ValueError:
            return None
    return None


def _store(conn: sqlite3.Connection, q: str, result: list[dict[str, Any]]) -> None:
    conn.execute("INSERT OR REPLACE INTO cve_cache (q, fetched, result) VALUES (?,?,?)",
                 (q, time.time(), json.dumps(result)))
    conn.commit()


# ---- NVD 2.0 query -----------------------------------------------------------------
def parse_nvd(payload: dict[str, Any], limit: int = 8) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        score = severity = None
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                data = metrics[key][0].get("cvssData", {})
                score = data.get("baseScore")
                severity = metrics[key][0].get("baseSeverity") or data.get("baseSeverity")
                break
        out.append({"id": cve.get("id"), "cvss": score, "severity": severity,
                    "summary": re.sub(r"\s+", " ", desc).strip()[:240]})
    out.sort(key=lambda c: c["cvss"] or 0, reverse=True)
    return out[:limit]


def _query_nvd(product: str, version: str, timeout: float) -> list[dict[str, Any]]:
    terms = f"{product} {version}".strip()
    url = f"{NVD_URL}?{urllib.parse.urlencode({'keywordSearch': terms, 'keywordExactMatch': '', 'resultsPerPage': 20})}"
    req = urllib.request.Request(url, headers={"User-Agent": "NetworkTools"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https host)
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return []
    return parse_nvd(payload)


async def match(products: list[dict[str, str]], cache_dir: Path, online: bool,
                timeout: float = 15.0) -> list[dict[str, Any]]:
    """For each product+version: cache first, then NVD if online and allowed. Returns per-product CVE lists."""
    if not products:
        return []
    conn = _db(cache_dir)
    results: list[dict[str, Any]] = []
    try:
        for p in products:
            if not p["version"]:
                continue  # a bare product name matches far too much to be useful
            q = f"{p['product']} {p['version']}".lower()
            cves = _cached(conn, q)
            source = "cache"
            if cves is None and online:
                cves = await asyncio.get_running_loop().run_in_executor(None, _query_nvd, p["product"], p["version"], timeout)
                _store(conn, q, cves)
                source = "nvd"
                await asyncio.sleep(0.8)  # NVD asks unauthenticated clients to stay under ~5 requests / 30 s
            if cves:
                results.append({"product": p["product"], "version": p["version"], "cves": cves, "source": source})
            elif cves is None:
                results.append({"product": p["product"], "version": p["version"], "cves": [], "source": "not_checked"})
    finally:
        conn.close()
    return results
