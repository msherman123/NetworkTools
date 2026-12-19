"""What a program file is: its SHA-256, its digital signature (who signed it, and whether the signature holds)
and, with a VirusTotal key, what antivirus engines say about it."""

from __future__ import annotations

import hashlib
import os
from typing import Any

from . import config, httpclient

_hash_cache: dict[tuple[str, float, int], str] = {}


def sha256(path: str) -> str:
    st = os.stat(path)
    key = (path.lower(), st.st_mtime, st.st_size)
    if key in _hash_cache:
        return _hash_cache[key]
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    _hash_cache[key] = h.hexdigest()
    return _hash_cache[key]


STATUS_TEXT = {"Valid": "Signed", "NotSigned": "Not signed", "HashMismatch": "Signature broken (file changed after signing)",
               "NotTrusted": "Signed, but not by a trusted publisher", "UnknownError": "Signature could not be checked",
               "Incompatible": "Signature could not be checked"}


def parse_subject(subject: str) -> str:
    """'CN=Google LLC, O=Google LLC, L=Mountain View…' -> 'Google LLC'."""
    for part in (subject or "").split(","):
        k, _, v = part.strip().partition("=")
        if k.upper() == "CN":
            return v.strip().strip('"')
    return subject or ""


def signature(path: str) -> dict[str, Any]:
    if not config.IS_WINDOWS:
        return {"status": "Unknown", "text": "Signatures are checked on Windows", "signer": ""}
    import subprocess

    from .plugins.base import parse_ps_json, ps_argv

    p = path.replace("'", "''")
    argv = ps_argv(f"Get-AuthenticodeSignature -LiteralPath '{p}' | Select-Object @{{n='Status';e={{[string]$_.Status}}}}, "
                   "@{n='Subject';e={$_.SignerCertificate.Subject}} | ConvertTo-Json")
    try:
        out = subprocess.run(argv, capture_output=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW,  # type: ignore[attr-defined]
                             ).stdout.decode("utf-8", "replace")
        row = (parse_ps_json(out) or [{}])[0]
    except (OSError, subprocess.TimeoutExpired, ValueError):
        row = {}
    status = row.get("Status") or "UnknownError"
    return {"status": status, "text": STATUS_TEXT.get(status, status), "signer": parse_subject(row.get("Subject") or "")}


def parse_vt_file(data: Any) -> dict[str, Any] | None:
    try:
        attrs = data["data"]["attributes"]
        stats = attrs.get("last_analysis_stats") or {}
    except (KeyError, TypeError):
        return None
    return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0), "undetected": stats.get("undetected", 0),
            "name": attrs.get("meaningful_name") or "", "known": True}


async def virustotal_file(digest: str, key: str) -> dict[str, Any] | None:
    try:
        import httpx
    except ImportError:
        return None
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.get(f"https://www.virustotal.com/api/v3/files/{digest}",
                                 headers={"x-apikey": key, "User-Agent": httpclient.USER_AGENT})
    except Exception:
        return None
    if r.status_code == 404:
        return {"known": False}
    if r.status_code >= 400:
        return None
    try:
        return parse_vt_file(r.json())
    except ValueError:
        return None


async def describe(path: str, vt_key: str = "") -> dict[str, Any]:
    import asyncio

    if not path or not os.path.isfile(path):
        return {"path": path, "exists": False}
    loop = asyncio.get_running_loop()
    try:
        digest = await loop.run_in_executor(None, sha256, path)
    except OSError as e:
        return {"path": path, "exists": True, "error": f"Could not read the file: {e.strerror or e}"}
    sig = await loop.run_in_executor(None, signature, path)
    vt = await virustotal_file(digest, vt_key) if vt_key else None
    return {"path": path, "exists": True, "size": os.path.getsize(path), "sha256": digest, "signature": sig,
            "virustotal": vt, "vt_url": f"https://www.virustotal.com/gui/file/{digest}", "vt_key": bool(vt_key)}
