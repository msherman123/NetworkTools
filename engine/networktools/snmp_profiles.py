"""Saved SNMP credentials ("profiles"): a name plus version and community or v3 user and keys. Secrets are kept
with vault.protect (DPAPI on Windows). The list the UI sees never contains a secret."""

from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Any

from . import vault

if TYPE_CHECKING:
    from .db import Database

SETTING = "snmp_profiles"
SECRETS = ("community", "auth_key", "priv_key")
PLAIN = ("version", "user", "auth", "priv")


def _all(db: "Database") -> list[dict[str, Any]]:
    return list(db.get_setting(SETTING, []) or [])


def public(db: "Database") -> list[dict[str, Any]]:
    return [{"name": p["name"], "version": p["version"], "user": p.get("user") or "", "created": p.get("created"),
             "encrypted": str(p.get("community") or p.get("auth_key") or "").startswith("dpapi:")} for p in _all(db)]


def save(db: "Database", name: str, params: dict[str, Any]) -> dict[str, Any]:
    name = (name or "").strip()
    if not name or len(name) > 60 or not re.match(r"^[\w .()-]+$", name):
        raise ValueError("Give the saved credentials a short name (letters, numbers, spaces, dashes)")
    entry: dict[str, Any] = {"name": name, "created": time.time(), **{k: params.get(k) or "" for k in PLAIN}}
    for k in SECRETS:
        entry[k] = vault.protect(params.get(k) or "")
    db.set_setting(SETTING, [p for p in _all(db) if p["name"].lower() != name.lower()] + [entry])
    return {k: v for k, v in entry.items() if k not in SECRETS}


def load(db: "Database", name: str) -> dict[str, Any]:
    p = next((x for x in _all(db) if x["name"] == name), None)
    if p is None:
        raise ValueError(f"No saved SNMP credentials named {name!r}")
    out = {k: p.get(k) or "" for k in PLAIN}
    for k in SECRETS:
        out[k] = vault.unprotect(p.get(k) or "")
    return out


def delete(db: "Database", name: str) -> None:
    db.set_setting(SETTING, [p for p in _all(db) if p["name"] != name])
