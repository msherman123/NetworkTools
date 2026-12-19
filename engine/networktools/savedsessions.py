"""Saved sessions for Connect: named connections kept in folders, like a session manager.

Everything lives in the settings table. A saved session holds how to reach a host (protocol, address, port, user and
the options of that protocol). It never holds a password: those stay in the credential store, and only when the user
ticks "Save password" while connecting.
"""
from __future__ import annotations

import time
import uuid
from typing import Any

SESSIONS_KEY = "saved_sessions"
FOLDERS_KEY = "session_folders"
MAX_SESSIONS = 500
PROTOS = ("ssh", "rdp", "web", "smb", "telnet")
DEFAULT_PORT = {"ssh": 22, "rdp": 3389, "web": 443, "smb": 445, "telnet": 23}

# Options a session may carry, with the type each must have. Anything else is dropped, passwords included.
_OPTIONS: dict[str, type] = {
    "auth": str, "key_id": str, "encryption": str, "scheme": str, "window": bool, "telnet_mode": str, "newline": str,
    "fullscreen": bool, "admin": bool, "notes": str,
}
_LISTS = ("ciphers", "macs", "kex")


def _folder(name: Any) -> str:
    """Folder names are trimmed text; "" means the top level. Slashes are kept as plain characters (no nesting)."""
    return str(name or "").strip()[:80]


def _clean(raw: dict[str, Any], old: dict[str, Any] | None = None) -> dict[str, Any]:
    proto = str(raw.get("proto") or "").lower()
    if proto not in PROTOS:
        raise ValueError(f"Unknown connection type {proto!r}")
    host = str(raw.get("host") or "").strip()
    if not host or len(host) > 253:
        raise ValueError("A saved session needs an IP address or host name")
    try:
        port = int(raw.get("port") or DEFAULT_PORT[proto])
    except (TypeError, ValueError):
        raise ValueError("Port must be a number") from None
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    user = str(raw.get("user") or "").strip()[:104]
    name = str(raw.get("name") or "").strip()[:120] or f"{proto.upper()} {user + '@' if user else ''}{host}"
    out: dict[str, Any] = {
        "id": (old or {}).get("id") or uuid.uuid4().hex[:12],
        "name": name, "folder": _folder(raw.get("folder")), "proto": proto, "host": host, "port": port, "user": user,
        "created": (old or {}).get("created") or time.time(),
        "last_used": (old or {}).get("last_used"),
    }
    for k, t in _OPTIONS.items():
        v = raw.get(k)
        if v is not None and isinstance(v, t):
            out[k] = v[:2000] if isinstance(v, str) else v
    for k in _LISTS:
        v = raw.get(k)
        if isinstance(v, list):
            out[k] = [str(x)[:80] for x in v if isinstance(x, str)][:60]
    return out


def state(db: Any) -> dict[str, Any]:
    sessions = db.get_setting(SESSIONS_KEY, [])
    folders = list(db.get_setting(FOLDERS_KEY, []))
    for s in sessions:  # a folder that only exists on a session still shows
        if s.get("folder") and s["folder"] not in folders:
            folders.append(s["folder"])
    return {"sessions": sessions, "folders": sorted(folders, key=str.lower)}


def save(db: Any, raw: dict[str, Any]) -> dict[str, Any]:
    """Create a session, or update the one with raw["id"]."""
    sessions = db.get_setting(SESSIONS_KEY, [])
    sid = raw.get("id")
    old = next((s for s in sessions if s["id"] == sid), None) if sid else None
    if sid and old is None:
        raise KeyError(sid)
    s = _clean(raw, old)
    if old is None and len(sessions) >= MAX_SESSIONS:
        raise ValueError(f"Connect keeps up to {MAX_SESSIONS} saved sessions. Delete some first.")
    sessions = [s if x["id"] == s["id"] else x for x in sessions] if old else [*sessions, s]
    db.set_setting(SESSIONS_KEY, sessions)
    if s["folder"]:
        add_folder(db, s["folder"])
    return s


def import_many(db: Any, items: list[dict[str, Any]]) -> int:
    """Bring in older favorites (kept by the browser before). Duplicates of an existing session are skipped."""
    have = {(s["proto"], s["host"].lower(), s["port"], s["user"]) for s in db.get_setting(SESSIONS_KEY, [])}
    n = 0
    for raw in items:
        raw = {k: v for k, v in raw.items() if k != "id"}
        if "label" in raw and "name" not in raw:
            raw["name"] = raw["label"]
        try:
            s = _clean(raw)
        except ValueError:
            continue
        k = (s["proto"], s["host"].lower(), s["port"], s["user"])
        if k in have:
            continue
        have.add(k)
        save(db, s | {"id": None})
        n += 1
    return n


def delete(db: Any, sid: str) -> None:
    db.set_setting(SESSIONS_KEY, [s for s in db.get_setting(SESSIONS_KEY, []) if s["id"] != sid])


def touch(db: Any, sid: str) -> None:
    """Mark a session as just used, so the list can sort and show "used 2 h ago"."""
    sessions = db.get_setting(SESSIONS_KEY, [])
    for s in sessions:
        if s["id"] == sid:
            s["last_used"] = time.time()
    db.set_setting(SESSIONS_KEY, sessions)


def add_folder(db: Any, name: str) -> list[str]:
    f = _folder(name)
    if not f:
        raise ValueError("A folder needs a name")
    folders = db.get_setting(FOLDERS_KEY, [])
    if f.lower() not in (x.lower() for x in folders):
        folders.append(f)
        db.set_setting(FOLDERS_KEY, folders)
    return folders


def rename_folder(db: Any, old: str, new: str) -> None:
    o, n = _folder(old), _folder(new)
    if not n:
        raise ValueError("A folder needs a name")
    folders = [n if x == o else x for x in db.get_setting(FOLDERS_KEY, [])]
    db.set_setting(FOLDERS_KEY, list(dict.fromkeys(folders)))
    sessions = db.get_setting(SESSIONS_KEY, [])
    for s in sessions:
        if s.get("folder") == o:
            s["folder"] = n
    db.set_setting(SESSIONS_KEY, sessions)


def delete_folder(db: Any, name: str) -> int:
    """Remove a folder. Its sessions are kept and move to the top level. Returns how many moved."""
    f = _folder(name)
    db.set_setting(FOLDERS_KEY, [x for x in db.get_setting(FOLDERS_KEY, []) if x != f])
    sessions = db.get_setting(SESSIONS_KEY, [])
    moved = 0
    for s in sessions:
        if s.get("folder") == f:
            s["folder"] = ""
            moved += 1
    db.set_setting(SESSIONS_KEY, sessions)
    return moved
