"""Windows Firewall blocks made from Connections and Processes, and their undo.

Each block is one or two netsh rules named "NetworkTools block <target>". The list of blocks is kept in the
settings table so they can be listed and removed again (Settings > Data, or the Unblock button)."""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import time
from typing import TYPE_CHECKING, Any

from . import config

if TYPE_CHECKING:
    from .db import Database

SETTING = "firewall_blocks"
PREFIX = "NetworkTools block "


class FirewallError(Exception):
    pass


def rule_name(kind: str, target: str) -> str:
    return PREFIX + (os.path.basename(target) + " (" + target + ")" if kind == "program" else target)


def check_target(kind: str, target: str) -> str:
    target = (target or "").strip()
    if kind == "ip":
        try:
            a = ipaddress.ip_address(target)
        except ValueError:
            raise FirewallError(f"'{target}' is not an IP address") from None
        if a.is_loopback or a.is_unspecified:
            raise FirewallError("Blocking this PC's own addresses would break NetworkTools")
        return str(a)
    if kind == "program":
        if not target or '"' in target or not re.match(r"(?i)^[a-z]:\\", target):
            raise FirewallError("The program must be a full path like C:\\Program Files\\App\\app.exe")
        if config.IS_WINDOWS and not os.path.isfile(target):
            raise FirewallError(f"{target} does not exist")
        low = target.lower()
        if "networktools" in low:
            raise FirewallError("That is NetworkTools itself")
        if low.endswith(("\\svchost.exe", "\\lsass.exe", "\\services.exe", "\\system")):
            raise FirewallError("Blocking a core Windows program would cut off Windows itself, so NetworkTools will not do it")
        return target
    raise FirewallError("Unknown kind of block")


def plan(kind: str, target: str) -> list[list[str]]:
    """The netsh commands that create the block (shown before it runs)."""
    name = rule_name(kind, target)
    what = [f"remoteip={target}"] if kind == "ip" else [f"program={target}"]
    dirs = ("out", "in") if kind == "ip" else ("out",)
    return [["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", f"dir={d}", "action=block", "enable=yes", *what]
            for d in dirs]


def _run(argv: list[str]) -> tuple[int, str]:
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    try:
        r = subprocess.run(argv, capture_output=True, timeout=30, **kwargs)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise FirewallError(f"Could not run netsh: {e}") from None
    return r.returncode, r.stdout.decode("oem" if config.IS_WINDOWS else "utf-8", "replace")


def _need_windows_admin() -> None:
    if not config.IS_WINDOWS:
        raise FirewallError("Firewall blocks use Windows Firewall, so they only work on Windows")
    if not config.is_admin():
        raise FirewallError("Changing Windows Firewall needs administrator rights. Use Restart as administrator in "
                            "Settings > Add-ons, then try again.")


def blocks(db: "Database") -> list[dict[str, Any]]:
    return list(db.get_setting(SETTING, []) or [])


def find(db: "Database", kind: str, target: str) -> dict[str, Any] | None:
    return next((b for b in blocks(db) if b["kind"] == kind and b["target"].lower() == target.lower()), None)


def block(db: "Database", kind: str, target: str, label: str = "") -> dict[str, Any]:
    target = check_target(kind, target)
    if find(db, kind, target):
        raise FirewallError("That is already blocked")
    _need_windows_admin()
    for argv in plan(kind, target):
        code, out = _run(argv)
        if code != 0:
            raise FirewallError("Windows Firewall refused the rule: " + (out.strip().splitlines() or ["no reason given"])[-1])
    entry = {"kind": kind, "target": target, "name": rule_name(kind, target), "label": label, "created": time.time()}
    db.set_setting(SETTING, [*blocks(db), entry])
    return entry


def unblock(db: "Database", name: str) -> dict[str, Any]:
    entry = next((b for b in blocks(db) if b["name"] == name), None)
    if entry is None:
        raise FirewallError("No block with that name was made by NetworkTools")
    _need_windows_admin()
    code, out = _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
    if code != 0 and "no rules match" not in out.lower():
        raise FirewallError("Windows Firewall could not remove the rule: " + (out.strip().splitlines() or [""])[-1])
    db.set_setting(SETTING, [b for b in blocks(db) if b["name"] != name])
    return {"removed": name}
