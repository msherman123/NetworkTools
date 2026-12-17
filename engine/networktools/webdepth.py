"""Deeper, read-only web checks for Investigate: favicon hash, a technology-stack guess, CORS and
cookie-flag review, allowed HTTP methods, a scan for commonly exposed sensitive files, and a page
screenshot when a headless browser is available.

Everything is a GET/OPTIONS/HEAD against the target's own web port; nothing writes or changes it.
A screenshot is taken only for a single-host investigation and only if Chrome/Edge/Chromium is found.
"""

from __future__ import annotations

import asyncio
import base64
import re
import os
import shutil
from pathlib import Path
from typing import Any

from . import config, httpclient


# ---- Favicon hash (the Shodan-style mmh3 of the base64-encoded icon) ---------------
def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit, returned as a signed int (the form Shodan's http.favicon.hash uses)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded = (length // 4) * 4
    for i in range(0, rounded, 4):
        k1 = int.from_bytes(data[i:i + 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    k1 = 0
    tail = data[rounded:]
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 & 0x80000000 else h1


def favicon_hash(icon: bytes) -> int:
    """Shodan computes mmh3 over the standard-base64 body with line breaks every 76 chars."""
    b64 = base64.encodebytes(icon)  # adds a trailing newline and 76-char line breaks, like Python2 encodestring
    return murmur3_32(b64)


async def favicon(ip: str, port: int, tls: bool, timeout: float = 6.0) -> dict[str, Any] | None:
    scheme = "https" if tls else "http"
    data = await httpclient.get_bytes(f"{scheme}://{ip}:{port}/favicon.ico", timeout=timeout)
    if not data or len(data) < 32:
        return None
    return {"hash": favicon_hash(data), "bytes": len(data)}


# ---- Technology stack guess from headers and body ----------------------------------
TECH_HEADERS = {
    "server": None, "x-powered-by": None, "x-aspnet-version": "ASP.NET",
    "x-aspnetmvc-version": "ASP.NET MVC", "x-generator": None, "x-drupal-cache": "Drupal",
    "x-shopify-stage": "Shopify", "x-varnish": "Varnish", "via": None,
}
TECH_BODY = [
    (re.compile(rb"wp-content|wp-includes", re.I), "WordPress"),
    (re.compile(rb'name="generator"[^>]*content="([^"]+)"', re.I), None),  # capture group names it
    (re.compile(rb"/_next/static", re.I), "Next.js"),
    (re.compile(rb"__NUXT__", re.I), "Nuxt"),
    (re.compile(rb"ng-version=", re.I), "Angular"),
    (re.compile(rb"data-reactroot|react(?:-dom)?\.(?:production|development)", re.I), "React"),
    (re.compile(rb"Joomla!", re.I), "Joomla"),
    (re.compile(rb"Drupal.settings", re.I), "Drupal"),
    (re.compile(rb"csrf-param.*rails|data-turbo", re.I), "Ruby on Rails"),
    (re.compile(rb"laravel_session", re.I), "Laravel"),
    (re.compile(rb"jquery[.-]", re.I), "jQuery"),
    (re.compile(rb"bootstrap(?:\.min)?\.css", re.I), "Bootstrap"),
]


def detect_tech(headers: dict[str, str], body: bytes) -> list[str]:
    found: list[str] = []
    for h, label in TECH_HEADERS.items():
        if h in headers and headers[h]:
            found.append(label or f"{headers[h]}")
    for pat, label in TECH_BODY:
        m = pat.search(body)
        if m:
            if label:
                found.append(label)
            elif m.groups():
                found.append(m.group(1).decode("utf-8", "replace")[:60])
    # de-duplicate, keep order
    seen: list[str] = []
    for f in found:
        f = f.strip()
        if f and f not in seen:
            seen.append(f)
    return seen[:12]


# ---- Cookie flags ------------------------------------------------------------------
def parse_cookies(set_cookie: str) -> list[dict[str, Any]]:
    """httpx joins multiple Set-Cookie headers with ', '. Split carefully and read the security flags."""
    cookies: list[dict[str, Any]] = []
    # split on commas that precede a "name=" token (not inside Expires=...,)
    for part in re.split(r",(?=\s*[^;,= ]+=)", set_cookie):
        part = part.strip()
        if "=" not in part:
            continue
        name = part.split("=", 1)[0].strip()
        low = part.lower()
        cookies.append({"name": name, "secure": "secure" in low, "httponly": "httponly" in low,
                        "samesite": (re.search(r"samesite=(\w+)", low) or [None, ""])[1]})
    return cookies


# ---- CORS ---------------------------------------------------------------------------
def classify_cors(resp_headers: dict[str, str], probe_origin: str) -> dict[str, Any] | None:
    acao = resp_headers.get("access-control-allow-origin")
    if acao is None:
        return None
    creds = resp_headers.get("access-control-allow-credentials", "").lower() == "true"
    out = {"allow_origin": acao, "allow_credentials": creds}
    if acao == "*":
        out["risk"] = "credentials with wildcard" if creds else "open to any origin"
    elif acao == probe_origin:
        out["risk"] = "reflects arbitrary origin" + (" with credentials" if creds else "")
    return out


# ---- HTTP methods -------------------------------------------------------------------
RISKY_METHODS = {"PUT", "DELETE", "TRACE", "TRACK", "CONNECT", "PATCH"}


def classify_methods(allow_header: str) -> dict[str, Any] | None:
    methods = [m.strip().upper() for m in allow_header.split(",") if m.strip()]
    if not methods:
        return None
    return {"methods": methods, "risky": sorted(set(methods) & RISKY_METHODS)}


# ---- Sensitive files ---------------------------------------------------------------
SENSITIVE_FILES = ["/.git/HEAD", "/.git/config", "/.env", "/.env.local", "/.svn/entries",
                   "/.DS_Store", "/web.config", "/.htaccess", "/backup.zip", "/backup.tar.gz",
                   "/db.sql", "/dump.sql", "/database.sql", "/config.php.bak", "/.aws/credentials",
                   "/phpinfo.php", "/server-status", "/.vscode/settings.json", "/wp-config.php.bak"]
_SENSITIVE_HINT = re.compile(r"ref:|\[core\]|DB_PASSWORD|AWS_|<\?php|-----BEGIN|INSERT INTO|SQLite format", re.I)


# ---- Screenshot via a headless browser ---------------------------------------------
def find_browser() -> str | None:
    from . import progpaths

    chosen = progpaths.get("browser")
    if chosen and os.path.isfile(chosen):
        return chosen
    for name in ("chrome", "chromium", "chromium-browser", "google-chrome", "msedge"):
        found = shutil.which(name)
        if found:
            return found
    if config.IS_WINDOWS:
        candidates = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        ]
        for c in candidates:
            if os.path.exists(c):
                return c
    return None


async def screenshot(url: str, timeout: float = 25.0) -> dict[str, Any] | None:
    browser = find_browser()
    if not browser:
        return None
    folder = config.data_dir() / "screenshots"
    folder.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^\w.-]", "_", url)[:80]
    out = folder / f"{safe}.png"
    argv = [browser, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
            "--ignore-certificate-errors", "--window-size=1280,900",
            f"--screenshot={out}", "--virtual-time-budget=4000", url]
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await asyncio.wait_for(proc.wait(), timeout)
    except (asyncio.TimeoutError, OSError):
        try:
            proc.kill()
        except Exception:
            pass
        return None
    if not out.exists() or out.stat().st_size == 0:
        return None
    raw = out.read_bytes()
    if len(raw) > 2_000_000:  # keep the inlined data URL reasonable
        return {"path": str(out), "bytes": len(raw)}
    return {"data_url": "data:image/png;base64," + base64.b64encode(raw).decode(), "bytes": len(raw), "path": str(out)}


# ---- Orchestration: all the above for one web endpoint -----------------------------
async def probe(ip: str, port: int, tls: bool, *, want_screenshot: bool = False,
                timeout: float = 6.0) -> dict[str, Any]:
    scheme = "https" if tls else "http"
    base = f"{scheme}://{ip}:{port}"
    out: dict[str, Any] = {}

    async def _sensitive() -> list[dict[str, Any]]:
        # fetch a bogus path first to learn the "not found" fingerprint and avoid soft-404 false hits
        bogus = await httpclient.request("GET", f"{base}/nt-does-not-exist-{port}.xyz", timeout=timeout)
        bogus_len = len(bogus["text"]) if bogus else -1
        bogus_ok = bool(bogus and bogus["status"] == 200)
        hits = []
        results = await asyncio.gather(*(httpclient.request("GET", base + p, timeout=timeout) for p in SENSITIVE_FILES))
        for p, r in zip(SENSITIVE_FILES, results):
            if not r or r["status"] != 200:
                continue
            body = r["text"]
            # skip if the server 200s everything, unless the body clearly looks like the real file
            if bogus_ok and abs(len(body) - bogus_len) < 32 and not _SENSITIVE_HINT.search(body[:2000]):
                continue
            hits.append({"path": p, "bytes": len(body), "looks_real": bool(_SENSITIVE_HINT.search(body[:2000]))})
        return hits

    main, options, cors_resp, fav, sensitive = await asyncio.gather(
        httpclient.request("GET", base + "/", timeout=timeout),
        httpclient.request("OPTIONS", base + "/", timeout=timeout),
        httpclient.request("GET", base + "/", headers={"Origin": "https://nt-probe.example"}, timeout=timeout),
        favicon(ip, port, tls, timeout),
        _sensitive(),
    )
    if main:
        tech = detect_tech(main["headers"], main["text"].encode("utf-8", "replace"))
        if tech:
            out["tech"] = tech
        sc = main["headers"].get("set-cookie")
        if sc:
            cookies = parse_cookies(sc)
            insecure = [c["name"] for c in cookies if not (c["secure"] and c["httponly"])]
            out["cookies"] = {"list": cookies, "insecure": insecure}
    if options and options["headers"].get("allow"):
        m = classify_methods(options["headers"]["allow"])
        if m:
            out["http_methods"] = m
    if cors_resp:
        cors = classify_cors(cors_resp["headers"], "https://nt-probe.example")
        if cors:
            out["cors"] = cors
    if fav:
        out["favicon"] = fav
    if sensitive:
        out["sensitive_files"] = sensitive
    if want_screenshot:
        if not find_browser():
            out["screenshot_needs"] = "browser"  # the UI shows how to get Chrome or Edge
        else:
            shot = await screenshot(base + "/")
            if shot:
                out["screenshot"] = shot
    return out
