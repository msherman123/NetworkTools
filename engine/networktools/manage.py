"""Clean-up and control actions for things Windows starts or runs: autostart registry values, startup-folder
files, services, scheduled tasks, debugger hijacks and installed programs.

One set of rules for every tool that shows these items (Persistence check, Windows artifacts):

* Every action is described first (``plan``): the exact steps, whether administrator rights are needed, what is
  backed up, and why it may be refused. The UI shows that in a confirmation dialog before anything happens.
* Anything that removes something takes a backup first (registry values as JSON, keys as .reg exports, task
  definitions as XML, service configuration, startup files moved rather than deleted). ``restore`` puts it back.
* Core Windows items are refused: critical services, Windows' own services, Microsoft's scheduled tasks,
  Winlogon/LSA/boot settings, drivers, and NetworkTools itself.
* Before acting, the item is read again and compared with what the person saw. If it changed, nothing is done.
* Item locations are checked against fixed lists (Run keys, Startup folders, Uninstall keys...), so the API cannot
  be used to delete an arbitrary registry key or file.
"""

from __future__ import annotations

import json
import ntpath
import os
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config


class ManageError(Exception):
    """A failure with a message meant for the person using the app."""


ADMIN_HELP = ("Windows refused access. This needs administrator rights: close NetworkTools and start it again as "
              "administrator (right-click start.ps1 or the shortcut, Run as administrator), then try again.")

# ---- where items may live ----------------------------------------------------------------------------------------
HIVES = {"hkey_local_machine": "HKLM", "hklm": "HKLM", "hkey_current_user": "HKCU", "hkcu": "HKCU",
         "hkey_users": "HKU", "hku": "HKU"}
LONG_HIVE = {"HKLM": "HKEY_LOCAL_MACHINE", "HKCU": "HKEY_CURRENT_USER", "HKU": "HKEY_USERS"}

CV = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
CV32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion"
APPROVED = CV + r"\Explorer\StartupApproved"

# Run keys and the StartupApproved key Windows (Task Manager) uses to turn each one on or off.
RUN_KEYS = {
    "HKLM\\" + CV + r"\Run": "HKLM\\" + APPROVED + r"\Run",
    "HKLM\\" + CV + r"\RunOnce": "",
    "HKLM\\" + CV32 + r"\Run": "HKLM\\" + APPROVED + r"\Run32",
    "HKLM\\" + CV32 + r"\RunOnce": "",
    "HKLM\\" + CV + r"\Policies\Explorer\Run": "",
    "HKCU\\" + CV + r"\Run": "HKCU\\" + APPROVED + r"\Run",
    "HKCU\\" + CV + r"\RunOnce": "",
    "HKCU\\" + CV + r"\Policies\Explorer\Run": "",
}
IFEO_ROOTS = [r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
              r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"]
SILENT_EXIT_ROOT = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
UNINSTALL_ROOTS = ["HKLM\\" + CV + r"\Uninstall", "HKLM\\" + CV32 + r"\Uninstall", "HKCU\\" + CV + r"\Uninstall"]
SERVICES_KEY = r"HKLM\SYSTEM\CurrentControlSet\Services"

# Stopping or disabling any of these stops Windows working (no sign-in, no network, no updates or no security).
CRITICAL_SERVICES = {
    "rpcss", "dcomlaunch", "rpceptmapper", "lsm", "samss", "eventlog", "plugplay", "power", "profsvc", "schedule",
    "winmgmt", "brokerinfrastructure", "systemeventsbroker", "coremessagingregistrar", "gpsvc", "cryptsvc", "bfe",
    "mpssvc", "windefend", "wscsvc", "sense", "wdnissvc", "securityhealthservice", "nsi", "dhcp", "dnscache",
    "lanmanworkstation", "netlogon", "keyiso", "vaultsvc", "usermanager", "staterepository", "appinfo",
    "trustedinstaller", "wuauserv", "msiserver", "sgrmbroker", "wininit", "csrss", "audiosrv", "audioendpointbuilder",
    "themes", "fontcache", "netprofm", "nlasvc", "lmhosts", "w32time", "tokenbroker", "cdpsvc", "seclogon",
}

# Persistence-check categories that are never changed from here: a wrong edit can stop Windows from starting.
HANDS_OFF = {
    "Winlogon": "Winlogon values control what runs when anyone signs in. A wrong change can stop Windows signing in, "
                "so NetworkTools will not edit them. Reset them by hand (regedit) if the check flags them.",
    "LSA packages": "LSA packages load into the sign-in process. Removing the wrong one stops Windows signing in, so "
                    "NetworkTools will not touch them.",
    "Boot execute": "Boot execute runs before Windows starts. A wrong change can stop Windows booting, so NetworkTools "
                    "will not touch it.",
    "AppInit DLLs": "AppInit DLLs are a single shared setting. Change them by hand (regedit) if the check flags them.",
    "Drivers": "Drivers load with Windows. Removing one can stop Windows booting or break hardware, so NetworkTools "
               "will not change them. Use Device Manager or the vendor's uninstaller.",
    "WMI": "Removing WMI subscriptions isn't supported yet. Copy the entry and remove it with PowerShell "
           "(Get-CimInstance -Namespace root\\subscription) if you are sure.",
    "Active Setup": "Active Setup entries are set by installers. Remove the program that added it instead.",
}

def norm_key(path: str) -> str:
    """Any registry spelling (HKLM:\\x, Registry::HKEY_LOCAL_MACHINE\\x, HKEY_USERS\\x) as 'HKLM\\x'."""
    p = (path or "").strip().replace("/", "\\")
    p = re.sub(r"(?i)^(microsoft\.powershell\.core\\)?registry::", "", p)
    hive, _, rest = p.partition("\\")
    short = HIVES.get(hive.rstrip(":").lower())
    if not short:
        raise ManageError(f"'{path}' is not a registry location NetworkTools manages.")
    rest = re.sub(r"\\+", "\\\\", rest).strip("\\")
    if ".." in rest.split("\\"):
        raise ManageError("That registry path is not valid.")
    return f"{short}\\{rest}"


def ps_key(key: str) -> str:
    hive, _, rest = norm_key(key).partition("\\")
    return f"Registry::{LONG_HIVE[hive]}\\{rest}"


def _same(a: str, b: str) -> bool:
    return a.lower() == b.lower()


def run_key_for(key: str) -> tuple[str, str] | None:
    """(the Run key, its StartupApproved key) when key is an allowed Run key, including another user's (HKU\\sid\\...)."""
    k = norm_key(key)
    for run, approved in RUN_KEYS.items():
        if _same(k, run):
            return run, approved
    m = re.match(r"(?i)^HKU\\(S-1-5-[\d-]+)\\(.+)$", k)
    if m:
        for run, approved in RUN_KEYS.items():
            if run.startswith("HKCU\\") and _same("HKCU\\" + m.group(2), run):
                return k, (f"HKU\\{m.group(1)}\\" + approved[5:]) if approved else ""
    return None


def _child_of(key: str, roots: list[str]) -> bool:
    k = norm_key(key)
    for r in roots:
        if k.lower().startswith(r.lower() + "\\") and "\\" not in k[len(r) + 1:]:
            return True
    return False


def startup_folders(env: dict[str, str] | None = None) -> dict[str, str]:
    """{folder: StartupApproved key} for this user's and the all-users Startup folder."""
    e = {k.lower(): v for k, v in (env if env is not None else os.environ).items()}
    out = {}
    if e.get("appdata"):
        out[ntpath.join(e["appdata"], r"Microsoft\Windows\Start Menu\Programs\Startup")] = "HKCU\\" + APPROVED + r"\StartupFolder"
    pd = e.get("programdata") or e.get("allusersprofile")
    if pd:
        out[ntpath.join(pd, r"Microsoft\Windows\Start Menu\Programs\StartUp")] = "HKLM\\" + APPROVED + r"\StartupFolder"
    return out


def startup_folder_for(folder: str, env: dict[str, str] | None = None) -> str | None:
    f = ntpath.normpath(folder or "").rstrip("\\").lower()
    for known, approved in startup_folders(env).items():
        if ntpath.normpath(known).rstrip("\\").lower() == f:
            return approved
    return None


# ---- describing what can be done with an item -------------------------------------------------------------------
ACTION_LABELS = {
    "start": "Start", "stop": "Stop", "restart": "Restart", "run": "Run now", "end": "End",
    "disable": "Disable", "enable": "Enable", "delete": "Delete", "uninstall": "Uninstall", "remove_entry": "Remove leftover entry",
}
DESTRUCTIVE = {"delete", "remove_entry", "uninstall"}
KIND_ACTIONS = {
    "run_value": ["disable", "enable", "delete"],
    "startup_file": ["disable", "enable", "delete"],
    "service": ["start", "stop", "restart", "disable", "enable", "delete"],
    "task": ["run", "end", "disable", "enable", "delete"],
    "ifeo": ["delete"],
    "silent_exit": ["delete"],
    "software": ["uninstall", "remove_entry"],
}
KIND_NOUN = {"run_value": "autostart entry", "startup_file": "startup item", "service": "service", "task": "scheduled task",
             "ifeo": "debugger hijack", "silent_exit": "process-exit monitor", "software": "program"}

_SELF = re.compile(r"(?i)networktools|\\start\.ps1")


def in_windows_folder(path: str, env: dict[str, str] | None = None) -> bool:
    e = {k.lower(): v for k, v in (env if env is not None else os.environ).items()}
    root = (e.get("systemroot") or r"C:\Windows").rstrip("\\").lower()
    p = (path or "").lower().replace("/", "\\")
    return p.startswith(root + "\\") or p.startswith("\\systemroot\\") or p.startswith("system32\\")


def check(item: dict[str, Any], action: str, env: dict[str, str] | None = None) -> str | None:
    """Why this action is refused for this item, or None when it is allowed."""
    kind = item.get("kind")
    if kind not in KIND_ACTIONS or action not in KIND_ACTIONS[kind]:
        return f"'{ACTION_LABELS.get(action, action)}' isn't available for a {KIND_NOUN.get(kind, 'item')}."
    name = str(item.get("name") or "")
    cmd = str(item.get("command") or "")
    if _SELF.search(cmd) or (kind == "software" and re.search(r"(?i)^networktools", name)):
        return "This is NetworkTools itself."
    if kind == "service":
        if name.lower() in CRITICAL_SERVICES and action in ("stop", "restart", "disable", "delete"):
            return f"'{name}' is a core Windows service. Stopping, disabling or deleting it breaks Windows, so NetworkTools will not do it."
        windows_own = item.get("os_file") or in_windows_folder(item.get("image") or item.get("file") or cmd, env) or "svchost.exe" in cmd.lower()
        if windows_own and action in ("disable", "delete"):
            return "This is one of Windows' own services. NetworkTools will not disable or delete it; you can still stop or restart it."
    if kind == "task":
        if (item.get("folder") or "").lower().startswith("\\microsoft\\") and action in ("disable", "delete"):
            return "This is one of Microsoft's built-in tasks. NetworkTools will not disable or delete it."
    if kind in ("run_value", "startup_file") and action == "delete" and item.get("os_file") and not item.get("missing"):
        return "This starts a part of Windows. NetworkTools will not delete it; you can disable it instead."
    if kind in ("run_value", "startup_file") and action in ("disable", "enable") and not item.get("approved"):
        return "Windows has no on/off switch for this list (RunOnce or policy). Delete it instead (a backup is kept)."
    if action == "enable" and item.get("enabled") is True:
        return "It is already enabled."
    if action == "disable" and item.get("enabled") is False:
        return "It is already disabled."
    if kind == "service" and action == "start" and (item.get("state") or "").lower() == "running":
        return "It is already running."
    if kind == "service" and action == "stop" and (item.get("state") or "").lower() == "stopped":
        return "It is not running."
    if kind == "task" and action == "end" and (item.get("state") or "").lower() != "running":
        return "It is not running."
    if kind == "software" and action == "uninstall" and not item.get("uninstaller"):
        return "This program has no uninstaller registered. If it is a leftover, remove its entry instead."
    if kind == "software" and action == "remove_entry" and not item.get("broken"):
        return "Only entries whose program or uninstaller is gone can be removed this way. Use Uninstall for an installed program."
    return None


def needs_admin(item: dict[str, Any]) -> bool:
    kind = item.get("kind")
    if kind in ("service", "ifeo", "silent_exit"):
        return True
    if kind == "task":
        return (item.get("run_as") or "").upper() not in ("", os.environ.get("USERNAME", "").upper())
    if kind == "startup_file":
        return (item.get("approved") or "").startswith("HKLM")
    key = item.get("key") or ""
    try:
        return not norm_key(key).startswith("HKCU\\")
    except ManageError:
        return True


def describe(item: dict[str, Any] | None, env: dict[str, str] | None = None) -> dict[str, Any]:
    """The item plus every action, each with the reason it's refused (if it is). Sent with tool results."""
    if not item:
        return {"item": None, "actions": []}
    acts = []
    for a in KIND_ACTIONS.get(item["kind"], []):
        acts.append({"id": a, "label": ACTION_LABELS[a], "danger": a in DESTRUCTIVE or a == "disable",
                     "blocked": check(item, a, env)})
    return {"item": item, "actions": acts, "admin": needs_admin(item)}


def hands_off(category: str) -> str | None:
    return HANDS_OFF.get(category)


# ---- items from the tools' results ------------------------------------------------------------------------------
def autorun_item(e: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any] | None:
    """The manageable item behind one Persistence-check entry, or None when it can't be changed from here."""
    cat = e.get("category")
    base = {"name": e.get("name") or "", "command": e.get("command") or "", "file": e.get("file") or "",
            "image": e.get("image") or "", "missing": bool(e.get("missing")), "os_file": bool(e.get("os_file")),
            "enabled": e.get("enabled") is not False, "broken": bool(e.get("broken")), "exact": True}
    try:
        if cat == "Run keys":
            rk = run_key_for(e.get("location") or "")
            if not rk:
                return None
            return {"kind": "run_value", "key": rk[0], "approved": rk[1], **base}
        if cat == "Startup folder":
            approved = startup_folder_for(e.get("location") or "", env)
            if approved is None:
                return None
            return {"kind": "startup_file", "folder": e.get("location"), "approved": approved, **base}
        if cat == "Services" and e.get("key"):
            return {**base, "kind": "service", "name": e["key"], "display": e.get("name"), "state": e.get("state") or ""}
        if cat == "Scheduled tasks":
            return {"kind": "task", "folder": e.get("location") or "\\", **base, "state": e.get("state") or "",
                    "run_as": e.get("run_as") or ""}
        if cat == "Image hijack":
            loc = e.get("location") or ""
            if loc == "SilentProcessExit":
                return {"kind": "silent_exit", "key": SILENT_EXIT_ROOT + "\\" + base["name"], "value": "MonitorProcess", **base}
            if any(_same(norm_key(loc), r) for r in IFEO_ROOTS):
                return {"kind": "ifeo", "key": norm_key(loc) + "\\" + base["name"], "value": "Debugger", **base}
    except ManageError:
        return None
    return None


def startup_item(r: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any] | None:
    """Item behind a Windows-artifacts startup row (Win32_StartupCommand: Location is a key or 'Startup')."""
    loc = r.get("location") or ""
    base = {"name": r.get("name") or "", "command": r.get("command") or "", "file": r.get("file") or "",
            "missing": bool(r.get("missing")), "broken": bool(r.get("missing"))}
    if loc.lower() in ("startup", "common startup"):
        folders = list(startup_folders(env).items())
        folder, approved = folders[0 if loc.lower() == "startup" else -1] if folders else ("", "")
        fname = r.get("file_name") or ""
        if not folder or not fname:
            return None
        return {"kind": "startup_file", "folder": folder, "approved": approved, **base, "name": fname, "enabled": None}
    try:
        rk = run_key_for(loc)
    except ManageError:
        return None
    if not rk:
        return None
    return {"kind": "run_value", "key": rk[0], "approved": rk[1], **base, "enabled": None}


# ---- plans --------------------------------------------------------------------------------------------------------
def _sc_line(*args: str) -> str:
    return subprocess.list2cmdline(["sc.exe", *args])


def validate(item: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any]:
    """Check the item's location against the fixed lists; returns a cleaned copy."""
    kind = item.get("kind")
    name = str(item.get("name") or "")
    if not name or len(name) > 260 or any(c in name for c in "\r\n\x00"):
        raise ManageError("The item has no usable name.")
    it = dict(item)
    if kind == "run_value":
        rk = run_key_for(item.get("key") or "")
        if not rk:
            raise ManageError("That registry key is not an autostart (Run) key, so NetworkTools will not change it.")
        it["key"], it["approved"] = rk
    elif kind == "startup_file":
        approved = startup_folder_for(item.get("folder") or "", env)
        if approved is None or "\\" in name or "/" in name or name in (".", ".."):
            raise ManageError("That file is not in a Startup folder, so NetworkTools will not change it.")
        it["approved"] = approved
    elif kind == "ifeo":
        if not _child_of(item.get("key") or "", IFEO_ROOTS):
            raise ManageError("That key is not under Image File Execution Options.")
        it["key"], it["value"] = norm_key(item["key"]), "Debugger"
    elif kind == "silent_exit":
        if not _child_of(item.get("key") or "", [SILENT_EXIT_ROOT]):
            raise ManageError("That key is not under SilentProcessExit.")
        it["key"], it["value"] = norm_key(item["key"]), "MonitorProcess"
    elif kind == "software":
        if not _child_of(item.get("key") or "", UNINSTALL_ROOTS):
            raise ManageError("That key is not an installed-programs (Uninstall) entry.")
        it["key"] = norm_key(item["key"])
    elif kind == "service":
        if not re.fullmatch(r"[A-Za-z0-9_.\-+@#$ {}~]{1,256}", name):
            raise ManageError("That is not a valid service name.")
    elif kind == "task":
        folder = str(item.get("folder") or "\\")
        if not folder.startswith("\\") or not folder.endswith("\\") or ".." in folder:
            raise ManageError("That is not a valid task folder.")
    else:
        raise ManageError("NetworkTools doesn't manage that kind of item.")
    return it


def _value_path(it: dict[str, Any]) -> str:
    return f"{it['key']}  (value '{it.get('value') or it['name']}')"


def plan(item: dict[str, Any], action: str, env: dict[str, str] | None = None) -> dict[str, Any]:
    """Everything the confirmation dialog shows. Raises ManageError when the item is not one NetworkTools manages."""
    it = validate(item, env)
    blocked = check(it, action, env)
    kind, name = it["kind"], it["name"]
    steps: list[str] = []
    backup = ""
    undo = ""
    warnings: list[str] = []
    verify = "Read it again and stop if it no longer matches what this list shows"
    if kind in ("run_value", "startup_file") and action in ("disable", "enable"):
        steps = [verify, f"Set '{name}' to {'off' if action == 'disable' else 'on'} in {it['approved']} "
                         "(the same switch as Task Manager's Startup apps page)"]
        undo = "Enable" if action == "disable" else "Disable"
    elif kind in ("run_value", "ifeo", "silent_exit") and action == "delete":
        steps = [verify, f"Save the value (name, type and data) to the NetworkTools backup folder",
                 f"Delete {_value_path(it)}"]
        if kind == "run_value" and it.get("approved"):
            steps.append(f"Delete its on/off switch in {it['approved']}")
        backup = "The registry value"
        undo = "Restore from Backups and undo"
    elif kind == "startup_file" and action == "delete":
        steps = [verify, f"Move {ntpath.join(it['folder'], name)} into the NetworkTools backup folder (not deleted)"]
        backup = "The startup file itself"
        undo = "Restore from Backups and undo"
    elif kind == "service":
        steps = [verify]
        if action == "start":
            steps.append(_sc_line("start", name))
        elif action == "stop":
            steps.append(_sc_line("stop", name))
        elif action == "restart":
            steps += [_sc_line("stop", name), "Wait until Windows reports it Stopped (up to 30 seconds)", _sc_line("start", name)]
        elif action == "disable":
            steps.append(_sc_line("config", name, "start=", "disabled"))
            steps.append("Remember the current start type so Enable can put it back")
            warnings.append("It keeps running until it is stopped or Windows restarts.")
            undo = "Enable"
        elif action == "enable":
            steps.append(_sc_line("config", name, "start=", "<the start type it had before, or demand>"))
            undo = "Disable"
        elif action == "delete":
            steps += [f"Export {SERVICES_KEY}\\{name} to a .reg file and save its configuration (program, start type, account)",
                      _sc_line("stop", name), _sc_line("delete", name)]
            backup = "The service's registry key and configuration"
            undo = "Restore from Backups and undo (recreates it with sc.exe create, then imports the key)"
            warnings.append("If the service runs as a named account with a password, Windows does not reveal the "
                            "password, so a restore needs it typed again in the Services app.")
    elif kind == "task":
        full = (it.get("folder") or "\\") + name
        steps = [verify]
        if action == "run":
            steps.append(f"Start-ScheduledTask -TaskPath '{it.get('folder')}' -TaskName '{name}'")
        elif action == "end":
            steps.append(f"Stop-ScheduledTask -TaskPath '{it.get('folder')}' -TaskName '{name}'")
        elif action in ("enable", "disable"):
            steps.append(f"{'Enable' if action == 'enable' else 'Disable'}-ScheduledTask -TaskPath '{it.get('folder')}' -TaskName '{name}'")
            undo = "Disable" if action == "enable" else "Enable"
        elif action == "delete":
            steps += [f"Export-ScheduledTask {full} to an XML file in the backup folder",
                      f"Unregister-ScheduledTask -TaskPath '{it.get('folder')}' -TaskName '{name}'"]
            backup = "The task's full definition (XML)"
            undo = "Restore from Backups and undo (Register-ScheduledTask from the XML)"
            warnings.append("Tasks that run as a named user with a stored password need that password again after a restore.")
    elif kind == "software" and action == "uninstall":
        steps = ["Read the program's uninstall command from " + it["key"],
                 "Start the program's own uninstaller (MSI packages: msiexec /x {product code})",
                 "You finish the uninstall in its window; Windows may ask for administrator approval"]
        warnings.append("Uninstalling can't be undone from NetworkTools. Reinstall the program to get it back.")
    elif kind == "software" and action == "remove_entry":
        steps = [verify + " (the uninstaller and install folder must still be missing)",
                 f"Export {it['key']} to a .reg file in the backup folder", f"Delete {it['key']}"]
        backup = "The whole Uninstall entry (.reg)"
        undo = "Restore from Backups and undo"
    admin = needs_admin(it)
    if admin and not config.is_admin():
        warnings.append("This needs administrator rights and NetworkTools is not running as administrator, so Windows "
                        "will probably refuse. " + ADMIN_HELP.split(". ", 1)[1])
    return {"item": it, "action": action, "label": ACTION_LABELS[action], "noun": KIND_NOUN[kind], "steps": steps,
            "backup": backup, "undo": undo, "warnings": warnings, "needs_admin": admin, "admin": config.is_admin(),
            "blocked": blocked, "destructive": action in DESTRUCTIVE}


# ---- running ------------------------------------------------------------------------------------------------------
def backups_dir() -> Path:
    d = config.data_dir() / "backups"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", s).strip("-")[:40] or "item"


def _new_backup(it: dict[str, Any], action: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    d = backups_dir() / f"{stamp}-{it['kind']}-{_slug(it['name'])}"
    n = 1
    while d.exists():
        n += 1
        d = d.with_name(d.name.split("~")[0] + f"~{n}")
    d.mkdir(parents=True)
    return d


def _access_denied(text: str) -> bool:
    t = text.lower()
    return any(s in t for s in ("access is denied", "unauthorizedaccess", "permissiondenied", "requested registry access is not allowed",
                                "access denied", "0x80070005", "failed 5:"))


PS_RUNNER = r"""
$ErrorActionPreference = 'Stop'
$p = Get-Content -LiteralPath '__FILE__' -Raw -Encoding UTF8 | ConvertFrom-Json
function Out-Result($o) { $o | ConvertTo-Json -Depth 4 -Compress }
function Get-Approved($key, $name) { $k = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue; if ($k) { $v = $k.GetValue($name); if ($v -is [byte[]]) { return [Convert]::ToBase64String($v) } }; return $null }
try {
  switch ($p.op) {
    'reg_value_delete' {
      $k = Get-Item -LiteralPath $p.key -ErrorAction SilentlyContinue
      if (-not $k -or ($k.GetValueNames() -notcontains $p.value)) { throw "GONE: It is no longer there." }
      $cur = [string]$k.GetValue($p.value)
      if ($p.expect -and $cur -ne $p.expect) { throw "CHANGED: It now runs '$cur', not what was shown." }
      $save = [ordered]@{ key=$p.key; value=$p.value; kind=[string]$k.GetValueKind($p.value); approved=$p.approved; approved_data=$null }
      $raw = $k.GetValue($p.value, $null, 'DoNotExpandEnvironmentNames')
      if ($raw -is [byte[]]) { $save.data = [Convert]::ToBase64String($raw) } else { $save.data = $raw }
      if ($p.approved) { $save.approved_data = Get-Approved $p.approved $p.value }
      $save | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $p.backup 'value.json') -Encoding UTF8
      Remove-ItemProperty -LiteralPath $p.key -Name $p.value
      if ($save.approved_data) { Remove-ItemProperty -LiteralPath $p.approved -Name $p.value -ErrorAction SilentlyContinue }
      Out-Result @{ ok=$true; message="Deleted '$($p.value)'. A backup was kept." }
    }
    'reg_value_restore' {
      $s = Get-Content -LiteralPath (Join-Path $p.backup 'value.json') -Raw -Encoding UTF8 | ConvertFrom-Json
      if (-not (Test-Path -LiteralPath $s.key)) { New-Item -Path $s.key -Force | Out-Null }
      $k = Get-Item -LiteralPath $s.key
      if ($k.GetValueNames() -contains $s.value) { throw "EXISTS: '$($s.value)' already exists again, so it was left alone." }
      $data = if ($s.kind -eq 'Binary') { [Convert]::FromBase64String($s.data) } elseif ($s.kind -eq 'MultiString') { [string[]]$s.data } else { $s.data }
      New-ItemProperty -LiteralPath $s.key -Name $s.value -PropertyType $s.kind -Value $data | Out-Null
      if ($s.approved -and $s.approved_data) { if (-not (Test-Path -LiteralPath $s.approved)) { New-Item -Path $s.approved -Force | Out-Null }; New-ItemProperty -LiteralPath $s.approved -Name $s.value -PropertyType Binary -Value ([Convert]::FromBase64String($s.approved_data)) -Force | Out-Null }
      Out-Result @{ ok=$true; message="Restored '$($s.value)'." }
    }
    'approved_set' {
      if ($p.check_key) { $k = Get-Item -LiteralPath $p.check_key -ErrorAction SilentlyContinue; if (-not $k -or ($k.GetValueNames() -notcontains $p.value)) { throw "GONE: It is no longer there." } }
      if ($p.check_file -and -not (Test-Path -LiteralPath $p.check_file)) { throw "GONE: The startup file is no longer there." }
      if (-not (Test-Path -LiteralPath $p.approved)) { New-Item -Path $p.approved -Force | Out-Null }
      $b = New-Object byte[] 12; $b[0] = if ($p.on) { 2 } else { 3 }
      if (-not $p.on) { [BitConverter]::GetBytes([DateTime]::UtcNow.ToFileTimeUtc()).CopyTo($b, 4) }
      New-ItemProperty -LiteralPath $p.approved -Name $p.value -PropertyType Binary -Value $b -Force | Out-Null
      Out-Result @{ ok=$true; message=$(if ($p.on) { "Enabled '$($p.value)'." } else { "Disabled '$($p.value)'. It won't start at the next sign-in." }) }
    }
    'file_move' {
      if (-not (Test-Path -LiteralPath $p.src -PathType Leaf)) { throw "GONE: The startup file is no longer there." }
      if (Test-Path -LiteralPath $p.dst) { throw "EXISTS: Something is already at $($p.dst)." }
      if ($p.approved) { $a = Get-Approved $p.approved $p.value; if ($a) { @{ approved=$p.approved; data=$a } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $p.backup 'approved.json') -Encoding UTF8; Remove-ItemProperty -LiteralPath $p.approved -Name $p.value -ErrorAction SilentlyContinue } }
      Move-Item -LiteralPath $p.src -Destination $p.dst
      Out-Result @{ ok=$true; message=$p.message }
    }
    'task' {
      $t = Get-ScheduledTask -TaskPath $p.folder -TaskName $p.name -ErrorAction SilentlyContinue
      if (-not $t) { throw "GONE: The task is no longer there." }
      if ($p.expect) { $e = $p.expect.ToLower(); $hit = $false; foreach ($a in $t.Actions) { if ($a.Execute -and $e.Contains($a.Execute.Trim('"').ToLower())) { $hit = $true } }; if (-not $hit -and @($t.Actions | Where-Object { $_.Execute }).Count) { throw "CHANGED: The task now runs something else than was shown." } }
      switch ($p.action) {
        'run' { Start-ScheduledTask -InputObject $t; $m = "Started '$($p.name)'." }
        'end' { Stop-ScheduledTask -InputObject $t; $m = "Ended '$($p.name)'." }
        'enable' { Enable-ScheduledTask -InputObject $t | Out-Null; $m = "Enabled '$($p.name)'." }
        'disable' { Disable-ScheduledTask -InputObject $t | Out-Null; $m = "Disabled '$($p.name)'." }
        'delete' {
          Export-ScheduledTask -TaskPath $p.folder -TaskName $p.name | Set-Content -LiteralPath (Join-Path $p.backup 'task.xml') -Encoding Unicode
          Unregister-ScheduledTask -TaskPath $p.folder -TaskName $p.name -Confirm:$false
          $m = "Deleted '$($p.name)'. A backup was kept." }
      }
      Out-Result @{ ok=$true; message=$m }
    }
    'task_restore' {
      if (Get-ScheduledTask -TaskPath $p.folder -TaskName $p.name -ErrorAction SilentlyContinue) { throw "EXISTS: A task with that name exists again, so it was left alone." }
      $xml = Get-Content -LiteralPath (Join-Path $p.backup 'task.xml') -Raw
      Register-ScheduledTask -Xml $xml -TaskPath $p.folder -TaskName $p.name | Out-Null
      Out-Result @{ ok=$true; message="Restored the task '$($p.name)'." }
    }
    'software_read' {
      $k = Get-Item -LiteralPath $p.key -ErrorAction SilentlyContinue
      if (-not $k) { throw "GONE: The program's entry is no longer there." }
      Out-Result @{ ok=$true; name=[string]$k.GetValue('DisplayName'); uninstall=[string]$k.GetValue('UninstallString'); location=[string]$k.GetValue('InstallLocation'); msi=($k.GetValue('WindowsInstaller') -eq 1) }
    }
    'key_delete' {
      if (-not (Test-Path -LiteralPath $p.key)) { throw "GONE: It is no longer there." }
      & reg.exe export $p.regkey (Join-Path $p.backup 'key.reg') /y | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "Could not back up $($p.regkey), so nothing was deleted." }
      Remove-Item -LiteralPath $p.key -Recurse
      Out-Result @{ ok=$true; message=$p.message }
    }
    'reg_import' {
      & reg.exe import (Join-Path $p.backup 'key.reg') 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "reg import failed (code $LASTEXITCODE). Try again as administrator." }
      Out-Result @{ ok=$true; message=$p.message }
    }
    'start_process' {
      if ($p.args) { Start-Process -FilePath $p.file -ArgumentList $p.args } else { Start-Process -FilePath $p.file }
      Out-Result @{ ok=$true }
    }
    'reg_export' {
      & reg.exe export $p.regkey (Join-Path $p.backup 'key.reg') /y | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "Could not back up $($p.regkey), so nothing was changed." }
      Out-Result @{ ok=$true }
    }
  }
} catch {
  Out-Result @{ ok=$false; error=[string]$_.Exception.Message }
}
"""


def run_ps(params: dict[str, Any], timeout: float = 120) -> dict[str, Any]:
    """Run one PS_RUNNER operation. Parameters travel in a JSON file, never on the command line."""
    if not config.IS_WINDOWS:
        raise ManageError("This only works on Windows.")
    from .plugins.base import PS_PREFIX

    folder = config.data_dir() / "scripts"
    folder.mkdir(parents=True, exist_ok=True)
    fd, pfile = tempfile.mkstemp(prefix="manage-", suffix=".json", dir=str(folder))
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(params, fh)
    fd2, script = tempfile.mkstemp(prefix="manage-", suffix=".ps1", dir=str(folder))
    with os.fdopen(fd2, "w", encoding="utf-8-sig") as fh:
        fh.write(PS_PREFIX + "\n" + PS_RUNNER.replace("__FILE__", pfile.replace("'", "''")))
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                           creationflags=subprocess.CREATE_NO_WINDOW)  # type: ignore[attr-defined]
    except subprocess.TimeoutExpired:
        raise ManageError(f"PowerShell did not finish within {int(timeout)} seconds.") from None
    finally:
        for f in (pfile, script):
            try:
                os.unlink(f)
            except OSError:
                pass
    lines = [ln for ln in (r.stdout or "").splitlines() if ln.strip().startswith("{")]
    if not lines:
        raise ManageError("PowerShell gave no answer: " + ((r.stderr or r.stdout or "").strip()[-300:] or f"exit code {r.returncode}"))
    out = json.loads(lines[-1])
    if not out.get("ok"):
        raise ManageError(ps_error(out.get("error") or "Unknown error"))
    return out


def ps_error(text: str) -> str:
    if _access_denied(text):
        return ADMIN_HELP
    m = re.match(r"^(GONE|CHANGED|EXISTS): (.*)$", text, re.S)
    if m:
        tail = {"GONE": " Run the check again to refresh the list.", "CHANGED": " Nothing was changed. Run the check again first.",
                "EXISTS": ""}[m.group(1)]
        return m.group(2) + tail
    return text.strip()[-400:]


def _reg_path(key: str) -> str:
    """'HKLM\\x' form for reg.exe."""
    return norm_key(key)


def _service_config(name: str) -> dict[str, Any]:
    import psutil

    try:
        s = psutil.win_service_get(name).as_dict()  # type: ignore[attr-defined]
    except Exception:
        raise ManageError(f"The service '{name}' is no longer there. Run the check again to refresh the list.") from None
    return s


def _modes_file() -> Path:
    return config.data_dir() / "service-start-modes.json"


def _remember_mode(name: str, mode: str) -> None:
    f = _modes_file()
    try:
        d = json.loads(f.read_text("utf-8")) if f.exists() else {}
    except (OSError, ValueError):
        d = {}
    d[name.lower()] = mode
    f.write_text(json.dumps(d), "utf-8")


def _recall_mode(name: str) -> str:
    try:
        return json.loads(_modes_file().read_text("utf-8")).get(name.lower(), "demand")
    except (OSError, ValueError):
        return "demand"


SC_START = {"automatic": "auto", "auto": "auto", "manual": "demand", "demand": "demand", "disabled": "disabled"}


def _sc(*args: str, ok: tuple[int, ...] = (0,), name: str = "") -> str:
    from . import processes

    code, out = processes._run_sc(["sc.exe", *args])
    if code not in ok:
        raise ManageError(processes.sc_error(code, out, name))
    return subprocess.list2cmdline(["sc.exe", *args])


def _same_cmd(a: str, b: str) -> bool:
    n = lambda s: re.sub(r"\s+", " ", (s or "").replace('"', "")).strip().lower()  # noqa: E731
    return n(a) == n(b)


def _write_manifest(d: Path, it: dict[str, Any], action: str, label: str) -> str:
    m = {"id": d.name, "created": datetime.now(timezone.utc).isoformat(), "kind": it["kind"], "action": action,
         "label": label, "item": it}
    (d / "manifest.json").write_text(json.dumps(m, indent=2), "utf-8")
    return d.name


def run(item: dict[str, Any], action: str, env: dict[str, str] | None = None) -> dict[str, Any]:
    p = plan(item, action, env)
    if p["blocked"]:
        raise ManageError(p["blocked"])
    it = p["item"]
    kind, name = it["kind"], it["name"]
    commands: list[str] = []
    backup_id = None

    def with_backup(fn) -> dict[str, Any]:
        nonlocal backup_id
        d = _new_backup(it, action)
        try:
            r = fn(d)
        except Exception:
            shutil.rmtree(d, ignore_errors=True)
            raise
        backup_id = _write_manifest(d, it, action, f"{ACTION_LABELS[action]} {KIND_NOUN[kind]} '{it.get('display') or name}'")
        return r

    if kind in ("run_value", "startup_file") and action in ("disable", "enable"):
        params = {"op": "approved_set", "approved": ps_key(it["approved"]), "value": name, "on": action == "enable"}
        if kind == "run_value":
            params["check_key"] = ps_key(it["key"])
        else:
            params["check_file"] = ntpath.join(it["folder"], name)
        r = run_ps(params)
        commands.append(f"Set {it['approved']} '{name}' = {'enabled' if action == 'enable' else 'disabled'}")
    elif kind in ("run_value", "ifeo", "silent_exit") and action == "delete":
        r = with_backup(lambda d: run_ps({"op": "reg_value_delete", "key": ps_key(it["key"]), "value": it.get("value") or name,
                                          "expect": it.get("command") if kind == "run_value" and it.get("exact") else "",
                                          "approved": ps_key(it["approved"]) if it.get("approved") else "",
                                          "backup": str(d)}))
        commands.append(f"Remove-ItemProperty '{it['key']}' -Name '{it.get('value') or name}'")
    elif kind == "startup_file" and action == "delete":
        src = ntpath.join(it["folder"], name)
        r = with_backup(lambda d: run_ps({"op": "file_move", "src": src, "dst": str(d / name), "approved": ps_key(it["approved"]),
                                          "value": name, "backup": str(d),
                                          "message": f"Moved '{name}' out of the Startup folder. A backup was kept."}))
        commands.append(f"Move-Item '{src}' <backup folder>")
    elif kind == "service":
        cfg = _service_config(name)
        if action in ("delete", "disable") and it.get("command") and not _same_cmd(cfg.get("binpath") or "", it["command"]):
            raise ManageError("The service now runs a different program than was shown. Nothing was changed. Run the check again first.")
        if action == "start":
            commands.append(_sc("start", name, ok=(0, 1056), name=name))
            r = {"message": f"Started '{name}'."}
        elif action == "stop":
            commands.append(_sc("stop", name, ok=(0, 1062), name=name))
            r = {"message": f"Asked '{name}' to stop."}
        elif action == "restart":
            from . import processes

            commands.append(_sc("stop", name, ok=(0, 1062), name=name))
            if not processes._wait_service(name, "stopped"):
                raise ManageError(f"'{name}' did not stop within 30 seconds, so it was not started again.")
            commands.append(_sc("start", name, ok=(0, 1056), name=name))
            r = {"message": f"Restarted '{name}'."}
        elif action == "disable":
            _remember_mode(name, SC_START.get((cfg.get("start_type") or "").lower(), "demand"))
            commands.append(_sc("config", name, "start=", "disabled", name=name))
            r = {"message": f"Disabled '{name}'. It won't start again until enabled."}
        elif action == "enable":
            mode = _recall_mode(name)
            mode = "demand" if mode == "disabled" else mode
            commands.append(_sc("config", name, "start=", mode, name=name))
            r = {"message": f"Enabled '{name}' (start type {'Automatic' if mode == 'auto' else 'Manual'})."}
        else:  # delete
            def do(d: Path) -> dict[str, Any]:
                (d / "service.json").write_text(json.dumps(cfg, indent=2, default=str), "utf-8")
                run_ps({"op": "reg_export", "regkey": f"{SERVICES_KEY}\\{name}", "backup": str(d)})
                commands.append(f"reg export {SERVICES_KEY}\\{name} <backup>\\key.reg")
                commands.append(_sc("stop", name, ok=(0, 1062, 1052), name=name))
                from . import processes

                processes._wait_service(name, "stopped", 20)
                commands.append(_sc("delete", name, name=name))
                return {"message": f"Deleted the service '{name}'. A backup was kept."}
            r = with_backup(do)
    elif kind == "task":
        folder = it.get("folder") or "\\"
        r = (with_backup(lambda d: run_ps({"op": "task", "action": action, "folder": folder, "name": name,
                                           "expect": it.get("command") or "", "backup": str(d)}))
             if action == "delete" else
             run_ps({"op": "task", "action": action, "folder": folder, "name": name, "expect": it.get("command") or "", "backup": ""}))
        commands.append(p["steps"][-1])
    elif kind == "software" and action == "uninstall":
        info = run_ps({"op": "software_read", "key": ps_key(it["key"])})
        argv = uninstall_argv(info.get("uninstall") or "")
        commands.append(subprocess.list2cmdline(argv))
        # Start-Process uses ShellExecute, so an uninstaller that needs admin raises the normal UAC prompt
        run_ps({"op": "start_process", "file": argv[0], "args": " ".join(argv[1:])})
        r = {"message": f"Started the uninstaller for '{info.get('name') or name}'. Finish it in its window, then run the tool again."}
    elif kind == "software" and action == "remove_entry":
        info = run_ps({"op": "software_read", "key": ps_key(it["key"])})
        if not software_broken(info.get("uninstall") or "", info.get("location") or ""):
            raise ManageError("The program's uninstaller or install folder is present now, so its entry was left alone. Use Uninstall instead.")
        r = with_backup(lambda d: run_ps({"op": "key_delete", "key": ps_key(it["key"]), "regkey": _reg_path(it["key"]),
                                          "backup": str(d), "message": f"Removed the leftover entry for '{info.get('name') or name}'. A backup was kept."}))
        commands.append(f"reg export {it['key']} <backup>\\key.reg; Remove-Item '{it['key']}'")
    else:
        raise ManageError("That action isn't supported.")
    return {"ok": True, "message": r.get("message") or "Done.", "commands": commands, "backup": backup_id}


def uninstall_argv(cmd: str) -> list[str]:
    from . import artifacts as A

    s = (cmd or "").strip()
    if not s:
        raise ManageError("This program has no uninstall command registered.")
    m = re.match(r'(?i)^"?(?:[a-z]:\\[^"]*\\)?msiexec(?:\.exe)?"?\s+/[ix]\s*(\{[0-9a-f\-]{36}\})', s)
    if m:
        return ["msiexec.exe", "/x", m.group(1)]
    image, args = A.split_command(A.expand_env(s))
    if not image:
        raise ManageError("The uninstall command could not be read.")
    return [image, *([args] if args else [])]


def software_broken(uninstall: str, location: str, exists=os.path.exists) -> bool:
    """A program entry is a leftover when its uninstaller file is gone, or it has no uninstaller and its folder is gone."""
    from . import artifacts as A

    s = (uninstall or "").strip()
    if s and re.search(r"(?i)msiexec", s):
        return False  # MSI products are tracked by Windows Installer; let msiexec decide
    if s:
        image = A.expand_env(A.split_command(A.expand_env(s))[0])
        if image and re.search(r"[\\/]", image):
            return not exists(image)
        return False
    loc = (location or "").strip().strip('"')
    return bool(loc) and not exists(loc)


# ---- backups ------------------------------------------------------------------------------------------------------
def list_backups() -> list[dict[str, Any]]:
    out = []
    for d in sorted(backups_dir().iterdir(), reverse=True):
        f = d / "manifest.json"
        if not d.is_dir() or not f.exists():
            continue
        try:
            m = json.loads(f.read_text("utf-8"))
        except (OSError, ValueError):
            continue
        m["restored"] = (d / "restored.json").exists()
        size = sum(x.stat().st_size for x in d.iterdir() if x.is_file())
        m["size"] = size
        out.append(m)
    return out


def _backup(bid: str) -> tuple[Path, dict[str, Any]]:
    if not re.fullmatch(r"[A-Za-z0-9._~-]{1,120}", bid or "") or bid.startswith("."):
        raise ManageError("No such backup.")
    d = backups_dir() / bid
    try:
        return d, json.loads((d / "manifest.json").read_text("utf-8"))
    except (OSError, ValueError):
        raise ManageError("No such backup.") from None


def restore(bid: str) -> dict[str, Any]:
    d, m = _backup(bid)
    if (d / "restored.json").exists():
        raise ManageError("This backup was already restored.")
    it = m["item"]
    kind, name = it["kind"], it["name"]
    commands: list[str] = []
    if kind in ("run_value", "ifeo", "silent_exit"):
        r = run_ps({"op": "reg_value_restore", "backup": str(d)})
        commands.append(f"New-ItemProperty '{it['key']}' -Name '{it.get('value') or name}'")
    elif kind == "startup_file":
        dst = ntpath.join(it["folder"], name)
        r = run_ps({"op": "file_move", "src": str(d / name), "dst": dst, "approved": "", "value": name, "backup": str(d),
                    "message": f"Put '{name}' back in the Startup folder."})
        ap = d / "approved.json"
        if ap.exists():
            a = json.loads(ap.read_text("utf-8-sig"))
            enabled = True
            try:
                import base64

                enabled = base64.b64decode(a["data"])[0] & 1 == 0
            except Exception:
                pass
            run_ps({"op": "approved_set", "approved": a["approved"], "value": name, "on": enabled})
        commands.append(f"Move-Item <backup>\\{name} '{dst}'")
    elif kind == "task":
        r = run_ps({"op": "task_restore", "folder": it.get("folder") or "\\", "name": name, "backup": str(d)})
        commands.append(f"Register-ScheduledTask -Xml <backup>\\task.xml -TaskPath '{it.get('folder')}' -TaskName '{name}'")
    elif kind == "service":
        cfg = json.loads((d / "service.json").read_text("utf-8"))
        args = ["create", name, "binPath=", cfg.get("binpath") or "", "start=", SC_START.get((cfg.get("start_type") or "").lower(), "demand")]
        if cfg.get("display_name"):
            args += ["DisplayName=", cfg["display_name"]]
        user = (cfg.get("username") or "").strip()
        note = ""
        if user and user.lower() not in ("localsystem", "nt authority\\system"):
            if user.lower() in ("nt authority\\localservice", "nt authority\\networkservice"):
                args += ["obj=", user]
            else:
                note = f" It ran as {user}; set that account and its password again in the Services app."
        commands.append(_sc(*args, name=name))
        run_ps({"op": "reg_import", "backup": str(d), "message": ""})
        commands.append("reg import <backup>\\key.reg")
        r = {"message": f"Recreated the service '{name}'." + note}
    elif kind == "software":
        r = run_ps({"op": "reg_import", "backup": str(d), "message": f"Restored the program entry '{name}'."})
        commands.append("reg import <backup>\\key.reg")
    elif kind == "hardening":
        from .hardening import HardeningError, undo

        try:
            r = undo(d)
        except HardeningError as e:
            raise ManageError(str(e)) from None
        commands.append(r["command"])
    elif kind in ("firewall_rule", "certificate"):
        from . import auditfix

        try:
            r = (auditfix.fw_undo if kind == "firewall_rule" else auditfix.cert_undo)(d)
        except auditfix.FixError as e:
            raise ManageError(str(e)) from None
        commands.append(r["command"])
    else:
        raise ManageError("This backup can't be restored automatically.")
    (d / "restored.json").write_text(json.dumps({"at": time.time()}), "utf-8")
    return {"ok": True, "message": r.get("message") or "Restored.", "commands": commands}


def delete_backup(bid: str) -> None:
    d, _ = _backup(bid)
    shutil.rmtree(d)
