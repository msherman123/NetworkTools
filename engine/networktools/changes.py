"""What changed on a host between two Investigate snapshots. Used by the Compare button and by scheduled
re-checks, so both report the same thing. Each change is {tag, tone, text}; tone is bad, warn, ok or neutral."""

from __future__ import annotations

from typing import Any


def _set(snap: dict[str, Any], key: str) -> set:
    return set(snap.get(key) or [])


def diff_snapshots(prev: dict[str, Any], now: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []

    def add(tag: str, tone: str, text: str) -> None:
        out.append({"tag": tag, "tone": tone, "text": text})

    pp, np_ = _set(prev, "ports"), _set(now, "ports")
    svc = {**(prev.get("services") or {}), **(now.get("services") or {})}
    for p in sorted(np_ - pp):
        add("opened", "warn", f"Port {p} ({svc.get(str(p)) or svc.get(p) or '?'}) is now open")
    for p in sorted(pp - np_):
        add("closed", "ok", f"Port {p} ({svc.get(str(p)) or svc.get(p) or '?'}) is no longer open")
    for s in sorted(_set(now, "shares") - _set(prev, "shares")):
        add("share+", "warn", f"New share: {s}")
    for s in sorted(_set(prev, "shares") - _set(now, "shares")):
        add("share-", "neutral", f"Share gone: {s}")
    if prev.get("smbv1") != now.get("smbv1"):
        add("smb", "bad" if now.get("smbv1") else "ok", f"SMBv1 is now {'enabled' if now.get('smbv1') else 'disabled'}")
    if prev.get("smb_signing") != now.get("smb_signing"):
        add("smb", "warn", f"SMB signing changed: {prev.get('smb_signing') or '?'} → {now.get('smb_signing') or '?'}")
    if prev.get("ssh_hostkey") and now.get("ssh_hostkey") and prev["ssh_hostkey"] != now["ssh_hostkey"]:
        add("ssh", "bad", "SSH host key changed since the last run")
    for port, sha in (now.get("cert_sha") or {}).items():
        old = (prev.get("cert_sha") or {}).get(port)
        if old and old != sha:
            add("cert", "warn", f"TLS certificate on port {port} changed")
    for port, ja in (now.get("ja3s") or {}).items():
        old = (prev.get("ja3s") or {}).get(port)
        if old and old != ja:
            add("tls", "neutral", f"TLS server fingerprint on port {port} changed (software or configuration changed)")
    if prev.get("mac") and now.get("mac") and prev["mac"].lower() != now["mac"].lower():
        add("mac", "bad", f"MAC address changed: {prev['mac']} → {now['mac']}")
    if prev.get("name") and now.get("name") and prev["name"] != now["name"]:
        add("name", "neutral", f"Name changed: {prev['name']} → {now['name']}")
    if prev.get("os") and now.get("os") and prev["os"] != now["os"]:
        add("os", "neutral", f"Likely OS changed: {prev['os']} → {now['os']}")
    titles = {**(prev.get("risk_titles") or {}), **(now.get("risk_titles") or {})}
    for rid in sorted(_set(now, "risk_ids") - _set(prev, "risk_ids")):
        label = titles.get(rid, rid)
        add("finding+", "bad" if label.endswith(("[critical]", "[high]")) else "warn", f"New finding: {label}")
    for rid in sorted(_set(prev, "risk_ids") - _set(now, "risk_ids")):
        add("finding-", "ok", f"Resolved: {titles.get(rid, rid)}")
    return out
