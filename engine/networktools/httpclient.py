"""A tiny async HTTP helper for the few places that call public web APIs.

Investigate reaches a handful of read-only services (Shodan InternetDB, GreyNoise, crt.sh and, when a key is
set, AbuseIPDB / VirusTotal / Censys). httpx handles TLS, redirects, gzip and chunked encoding; the raw-socket
fetch in probes.py is only meant for same-host probing. Everything here fails quietly: a blocked network, a
missing key or a bad response returns None rather than stopping an investigation.
"""

from __future__ import annotations

from typing import Any

USER_AGENT = "NetworkTools"


async def get_json(url: str, *, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None,
                   timeout: float = 8.0) -> Any | None:
    """GET a URL and parse JSON. Returns the decoded body, or None on any error (including non-2xx)."""
    try:
        import httpx
    except ImportError:
        return None
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            r = await client.get(url, params=params, headers=hdrs)
        if r.status_code >= 400:
            return None
        return r.json()
    except Exception:
        return None


async def get_text(url: str, *, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None,
                   timeout: float = 8.0) -> str | None:
    """GET a URL and return its text body, or None on any error."""
    try:
        import httpx
    except ImportError:
        return None
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            r = await client.get(url, params=params, headers=hdrs)
        if r.status_code >= 400:
            return None
        return r.text
    except Exception:
        return None


async def available() -> bool:
    """Whether httpx (and therefore any online lookup) can be used at all."""
    try:
        import httpx  # noqa: F401

        return True
    except ImportError:
        return False
