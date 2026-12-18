"""Quick connect on the Overview: pinned hosts, plus the hosts you connected to most recently.

Both lists live in the settings table. Recent keeps one entry per host (the newest connection wins), newest first.
"""
from __future__ import annotations

import time
from typing import Any

PINS_KEY = "quick_pins"
RECENT_KEY = "quick_recent"
MAX_PINS = 6
MAX_RECENT = 30


def _host(host: str) -> str:
    return (host or "").strip().lower()


def record(db: Any, host: str, kind: str, port: int | None = None, user: str = "") -> None:
    """Remember a connection. Called by every Connect action that reaches a host."""
    h = _host(host)
    if not h:
        return
    recent = [r for r in db.get_setting(RECENT_KEY, []) if r.get("host") != h]
    recent.insert(0, {"host": h, "kind": kind, "port": port, "user": user or "", "ts": time.time()})
    db.set_setting(RECENT_KEY, recent[:MAX_RECENT])


def state(db: Any) -> dict[str, Any]:
    return {"pins": db.get_setting(PINS_KEY, []), "recent": db.get_setting(RECENT_KEY, []), "max": MAX_PINS}


def pin(db: Any, host: str) -> list[str]:
    h = _host(host)
    pins = db.get_setting(PINS_KEY, [])
    if h and h not in pins:
        if len(pins) >= MAX_PINS:
            raise ValueError(f"Quick connect holds {MAX_PINS} pins. Unpin one first.")
        pins.append(h)
        db.set_setting(PINS_KEY, pins)
    return pins


def unpin(db: Any, host: str) -> list[str]:
    h = _host(host)
    pins = [p for p in db.get_setting(PINS_KEY, []) if p != h]
    db.set_setting(PINS_KEY, pins)
    return pins


def forget(db: Any, host: str) -> None:
    """Take a host off the recent list (pins stay)."""
    h = _host(host)
    db.set_setting(RECENT_KEY, [r for r in db.get_setting(RECENT_KEY, []) if r.get("host") != h])


def slots(pins: list[str], recent: list[dict[str, Any]], n: int = MAX_PINS) -> list[dict[str, Any]]:
    """What Quick connect shows: pins first, then the most recent hosts that aren't pinned, n in all, no duplicates."""
    by_host = {r["host"]: r for r in recent}
    out = [{"host": p, "pinned": True, "last": by_host.get(p)} for p in pins]
    seen = set(pins)
    for r in recent:
        if len(out) >= n:
            break
        if r["host"] not in seen:
            seen.add(r["host"])
            out.append({"host": r["host"], "pinned": False, "last": r})
    return out[:max(n, len(pins))]
