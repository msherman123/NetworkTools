"""Add-ons that NetworkTools itself installed, and how to uninstall each one.

Install add-ons (plugins/install.py) records an item here only when it really installed it: when winget says the
package was already there, or WSL already had Ubuntu or the Samba tools, nothing is recorded. Settings > Add-ons >
Installed lists these records, each with Uninstall, so the app never offers to remove software that the person
installed some other way. The records live in the settings table under "installed_addons".

Uninstall (plugins/uninstall.py) uses the matching tool for each kind:
  winget packages   winget uninstall --id <id> --exact
  Samba tools       apt-get remove smbclient as root inside the WSL distribution it went into
  WSL with Ubuntu   wsl --unregister <distro> (deletes everything inside it), then optionally wsl --uninstall
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from typing import Any

from . import config, programs

SETTING = "installed_addons"
BACKFILL_SETTING = "installed_addons_backfilled"

# winget package for each winget item (the same IDs install uses; see winactions.WINGET_IDS)
WINGET_SOURCE = {"winfr": "msstore"}
INTERACTIVE_UNINSTALL = ("nmap", "wireshark")  # their own uninstall windows ask questions (Wireshark: also remove Npcap?)
APT_PACKAGE = "smbclient"

NAMES = {"nmap": "Nmap", "wireshark": "Wireshark", "testdisk": "TestDisk and PhotoRec", "winfr": "Windows File Recovery",
         "chrome": "Google Chrome", "wsl": "WSL with Ubuntu", "rpcclient_wsl": "Samba tools (rpcclient) in WSL"}
WHAT = {"nmap": "Port scanner profiles and TCP traceroute.",
        "wireshark": "Packet capture and DHCP listening.",
        "testdisk": "Deleted-file recovery and lost partitions.",
        "winfr": "Microsoft's deleted-file recovery.",
        "chrome": "Web page screenshots in the Host dossier.",
        "wsl": "The Linux system that runs rpcclient.",
        "rpcclient_wsl": "Users and groups in the null-session check."}
PROGRAM_OF = {"nmap": "nmap", "wireshark": "wireshark", "testdisk": "testdisk", "winfr": "winfr", "rpcclient_wsl": "rpcclient"}


# ---- the records ----------------------------------------------------------------------------------------
def load(db) -> dict[str, dict[str, Any]]:
    raw = db.get_setting(SETTING, {}) or {}
    return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, dict)}


def record(db, item: str, **info: Any) -> dict[str, Any]:
    """Remember that NetworkTools installed `item` (kind and details such as the winget ID or WSL distribution)."""
    all_ = load(db)
    entry = {"item": item, "installed_at": time.time(), "origin": "install", **info}
    all_[item] = entry
    db.set_setting(SETTING, all_)
    return entry


def forget(db, item: str) -> bool:
    all_ = load(db)
    if item not in all_:
        return False
    all_.pop(item)
    db.set_setting(SETTING, all_)
    return True


def winget_entry(item: str) -> dict[str, Any]:
    from .winactions import WINGET_IDS
    return {"kind": "winget", "package": WINGET_IDS[item], "source": WINGET_SOURCE.get(item, "winget")}


def backfill(db) -> int:
    """Once, after this feature arrives: add installs that Run history shows finished before records were kept.
    Only runs whose output never mentions an existing install count, so nothing installed elsewhere is claimed."""
    if db.get_setting(BACKFILL_SETTING):
        return 0
    from .winactions import WINGET_IDS
    added = 0
    have = load(db)
    rows = db.query("SELECT * FROM jobs WHERE tool = 'install_component' AND status = 'done' ORDER BY started", ())
    for job in rows:
        try:
            item = json.loads(job["params"]).get("item")
        except (TypeError, ValueError):
            continue
        if item == "npcap":
            item = "wireshark"
        if item in have or item not in NAMES:
            continue
        summary = (job.get("summary") or "").lower()
        if "nothing to install" in summary or "already" in summary:
            continue
        logs = " ".join(e["data"] for e in db.query(
            "SELECT data FROM job_events WHERE job_id = ? AND kind = 'log'", (job["id"],))).lower()
        if "already installed" in logs or "existing package" in logs:
            continue
        if item in WINGET_IDS:
            info = winget_entry(item)
        elif item == "wsl":
            info = {"kind": "wsl", "distro": "Ubuntu", "wsl_added": False}  # unknown, so WSL itself is never removed
        else:
            info = {"kind": "apt", "package": APT_PACKAGE, "distro": ""}
        have[item] = {"item": item, "installed_at": job["finished"] or job["started"], "origin": "history", **info}
        added += 1
    if added:
        db.set_setting(SETTING, have)
    db.set_setting(BACKFILL_SETTING, True)
    return added


# ---- WSL helpers --------------------------------------------------------------------------------------------
def _decode(raw: bytes) -> str:
    # wsl.exe writes UTF-16 for its own messages and UTF-8 for programs it runs
    if raw.count(b"\x00") > len(raw) // 4:
        return raw.decode("utf-16-le", "replace").replace("\ufeff", "")
    return raw.decode("utf-8", "replace").replace("\x00", "")


def wsl_distros() -> list[str] | None:
    """Registered WSL distributions, or None when WSL can't answer."""
    wsl = programs.wsl_exe()
    if not wsl:
        return None
    try:
        r = subprocess.run([wsl, "--list", "--quiet"], capture_output=True, timeout=20,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return []  # "no installed distributions" exits non-zero
    return [line.strip() for line in _decode(r.stdout).splitlines() if line.strip()]


def wsl_package_present() -> bool:
    """WSL from Microsoft Store (the one wsl --install adds and wsl --uninstall removes) answers wsl --version."""
    wsl = programs.wsl_exe()
    if not wsl:
        return False
    try:
        r = subprocess.run([wsl, "--version"], capture_output=True, timeout=20,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def has_distro(distros: list[str] | None, name: str) -> bool:
    return bool(distros) and name.lower() in [d.lower() for d in distros or []]


# ---- what Settings shows ---------------------------------------------------------------------------------------
def _present(item: str, entry: dict[str, Any], distros: list[str] | None) -> bool | None:
    """Whether the add-on still looks installed. None = can't tell (for example WSL didn't answer)."""
    if not config.IS_WINDOWS:
        return None
    if item == "chrome":
        pf = [os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
              os.environ.get("LOCALAPPDATA", "")]
        return any(p and os.path.isfile(os.path.join(p, "Google", "Chrome", "Application", "chrome.exe")) for p in pf)
    if item == "wsl":
        return None if distros is None else has_distro(distros, entry.get("distro") or "Ubuntu")
    if item == "rpcclient_wsl":
        distro = entry.get("distro") or ""
        if distros is not None and distro and not has_distro(distros, distro):
            return False
        if programs.wsl_rpcclient(wait=False):
            return True
        return False if programs.wsl_checked() else None  # not checked yet: a background check is now running
    pid = PROGRAM_OF.get(item)
    return bool(programs.find(pid)) if pid else None


def plan(item: str, entry: dict[str, Any], *, remove_wsl: bool = False, autoremove: bool = True) -> list[dict[str, Any]]:
    """The steps Uninstall runs for one record, each {label, argv, admin}. Used by the tool and shown in Settings."""
    wsl = programs.wsl_exe() or "wsl.exe"
    kind = entry.get("kind")
    if kind == "winget":
        argv = ["winget", "uninstall", "--id", entry["package"], "--exact", "--source", entry.get("source") or "winget",
                "--accept-source-agreements"]
        if item in INTERACTIVE_UNINSTALL:
            argv.append("--interactive")
        return [{"label": f"Uninstall {NAMES.get(item, item)} with winget", "argv": argv, "admin": False}]
    if kind == "apt":
        script = f"DEBIAN_FRONTEND=noninteractive apt-get remove -y {APT_PACKAGE}"
        if autoremove:
            script += " && DEBIAN_FRONTEND=noninteractive apt-get autoremove -y"
        distro = ["-d", entry["distro"]] if entry.get("distro") else []
        return [{"label": f"Remove {APT_PACKAGE} inside WSL" + (f" ({entry['distro']})" if entry.get("distro") else ""),
                 "argv": [wsl, *distro, "-u", "root", "-e", "sh", "-c", script], "admin": False}]
    if kind == "wsl":
        distro = entry.get("distro") or "Ubuntu"
        steps = [{"label": f"Unregister the {distro} distribution (deletes its files)", "argv": [wsl, "--unregister", distro], "admin": False},
                 {"label": f"Remove the {distro} app from Windows, if there is one",
                  "argv": ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                           "Get-AppxPackage -Name 'CanonicalGroupLimited.Ubuntu*' | Remove-AppxPackage"], "admin": False}]
        if remove_wsl:
            steps.append({"label": "Uninstall WSL itself (wsl --uninstall)", "admin": True,
                          "argv": ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                                   "$p = Start-Process -FilePath wsl.exe -ArgumentList '--uninstall' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"]})
        return steps
    return []


def describe(db) -> dict[str, Any]:
    """Every add-on NetworkTools installed, newest first, with whether it is still there and what Uninstall does."""
    backfill(db)
    entries = load(db)
    distros = wsl_distros() if config.IS_WINDOWS and any(e.get("kind") in ("wsl", "apt") for e in entries.values()) else None
    items = []
    for item, e in sorted(entries.items(), key=lambda kv: -float(kv[1].get("installed_at") or 0)):
        kind = e.get("kind")
        distro = e.get("distro") or ""
        others = [d for d in (distros or []) if d.lower() != distro.lower()] if kind == "wsl" else []
        items.append({
            "item": item, "name": NAMES.get(item, item), "what": WHAT.get(item, ""), "kind": kind,
            "method": {"winget": "winget", "apt": "apt in WSL", "wsl": "wsl --install"}.get(kind or "", kind),
            "package": e.get("package") or "", "source": e.get("source") or "", "distro": distro,
            "installed_at": e.get("installed_at"), "origin": e.get("origin", "install"),
            "present": _present(item, e, distros),
            "wsl_added": bool(e.get("wsl_added")), "other_distros": others,
            "steps": [{"label": s["label"], "command": " ".join(s["argv"]), "admin": s["admin"]}
                      for s in plan(item, e, remove_wsl=bool(e.get("wsl_added")) and not others)],
        })
    return {"items": items, "windows": config.IS_WINDOWS}
