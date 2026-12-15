"""Helpers for the Windows artifact viewer and the autoruns check.

The PowerShell side only collects raw facts. Everything that decides something (which file a command runs,
what a logon type means, which entries look suspicious) lives here so it can be tested anywhere.
"""

from __future__ import annotations

import ntpath
import os
import re
from datetime import datetime
from typing import Any, Callable, Iterable

# ---- logons -------------------------------------------------------------------------------------------------------
LOGON_TYPES = {
    "0": "System", "2": "At the keyboard", "3": "Network (shares, remote tools)", "4": "Batch (scheduled task)",
    "5": "Service", "7": "Unlock", "8": "Network, clear-text password", "9": "New credentials (runas /netonly)",
    "10": "Remote Desktop", "11": "Cached domain sign-in", "12": "Cached Remote Desktop", "13": "Cached unlock",
}

FAILURE_REASONS = {
    "0xc000006a": "Wrong password",
    "0xc0000064": "No such user",
    "0xc000006d": "Bad user name or password",
    "0xc000006e": "Account restriction",
    "0xc000006f": "Outside allowed hours",
    "0xc0000070": "Not allowed from this computer",
    "0xc0000071": "Password expired",
    "0xc0000072": "Account disabled",
    "0xc0000133": "Clocks out of sync",
    "0xc000015b": "Sign-in type not allowed",
    "0xc0000192": "Netlogon service not started",
    "0xc0000193": "Account expired",
    "0xc0000224": "Must change password",
    "0xc0000234": "Account locked out",
    "0xc0000413": "Authentication firewall",
}

EVENT_KINDS = {"4624": "Signed in", "4625": "Failed sign-in", "4634": "Signed out", "4647": "Signed out",
               "4648": "Used other credentials", "4740": "Account locked out", "4778": "RDP reconnected",
               "4779": "RDP disconnected"}

SYSTEM_ACCOUNTS = {"system", "local service", "network service", "anonymous logon", "-", ""}


def is_system_account(user: str) -> bool:
    u = (user or "").strip().lower()
    return u in SYSTEM_ACCOUNTS or u.endswith("$") or u.startswith(("dwm-", "umfd-"))


def failure_reason(status: str | None, sub_status: str | None) -> str:
    for code in (sub_status, status):
        c = (code or "").strip().lower()
        if c and c != "0x0" and c in FAILURE_REASONS:
            return FAILURE_REASONS[c]
    c = (sub_status or status or "").strip()
    return f"Refused ({c})" if c else "Refused"


def logon_row(e: dict[str, Any]) -> dict[str, Any]:
    """One Security-log event (4624/4625/4648/4740/...) with its EventData, as a readable row."""
    d = e.get("Data") or {}
    eid = str(e.get("Id"))
    user = d.get("TargetUserName") or ""
    domain = d.get("TargetDomainName") or ""
    ip = (d.get("IpAddress") or "").strip()
    if ip in ("-", "::1", "127.0.0.1"):
        ip = "" if ip == "-" else "this PC"
    ltype = str(d.get("LogonType") or "")
    row = {
        "time": e.get("Time"), "id": eid, "event": EVENT_KINDS.get(eid, f"Event {eid}"),
        "user": f"{domain}\\{user}" if domain and domain != "-" and user else user,
        "account": user, "logon_type": LOGON_TYPES.get(ltype, ltype) if ltype else "",
        "source_ip": ip, "workstation": "" if d.get("WorkstationName") in (None, "-") else d.get("WorkstationName"),
        "process": "" if d.get("ProcessName") in (None, "-") else d.get("ProcessName"),
        "auth": d.get("AuthenticationPackageName") or "", "ok": eid != "4625" and eid != "4740", "reason": "",
    }
    if eid == "4625":
        row["reason"] = failure_reason(d.get("Status"), d.get("SubStatus"))
    if eid == "4648":
        row["user"] = d.get("TargetUserName") or ""
        row["by"] = d.get("SubjectUserName") or ""
        row["target_server"] = d.get("TargetServerName") or ""
    return row


def logon_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Failed sign-ins grouped by where they came from and which account they tried. Many failures from one
    place in a short time usually means someone is guessing passwords."""
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows:
        if r["id"] != "4625":
            continue
        key = (r.get("source_ip") or r.get("workstation") or "unknown", r.get("account") or "?")
        g = groups.setdefault(key, {"source": key[0], "account": key[1], "count": 0, "first": r["time"], "last": r["time"],
                                    "reasons": {}})
        g["count"] += 1
        g["first"] = min(g["first"] or r["time"], r["time"] or g["first"])
        g["last"] = max(g["last"] or r["time"], r["time"] or g["last"])
        g["reasons"][r["reason"]] = g["reasons"].get(r["reason"], 0) + 1
    out = sorted(groups.values(), key=lambda g: -g["count"])
    for g in out:
        g["reasons"] = ", ".join(f"{k} ×{v}" if v > 1 else k for k, v in sorted(g["reasons"].items(), key=lambda kv: -kv[1]))
        g["suspicious"] = g["count"] >= 5
    by_type: dict[str, int] = {}
    for r in rows:
        if r["id"] == "4624":
            by_type[r["logon_type"] or "Other"] = by_type.get(r["logon_type"] or "Other", 0) + 1
    return {"failed_groups": out, "success_by_type": by_type,
            "failed": sum(1 for r in rows if r["id"] == "4625"),
            "succeeded": sum(1 for r in rows if r["id"] == "4624"),
            "remote": sum(1 for r in rows if r["id"] == "4624" and r["logon_type"] in ("Remote Desktop", "Cached Remote Desktop")),
            "lockouts": sum(1 for r in rows if r["id"] == "4740")}


# ---- small formatting helpers -------------------------------------------------------------------------------------
def install_date(value: Any) -> str:
    """Uninstall-key InstallDate is usually yyyymmdd; give an ISO date, or the raw text if it isn't."""
    s = str(value or "").strip()
    if re.fullmatch(r"\d{8}", s):
        try:
            return datetime.strptime(s, "%Y%m%d").date().isoformat()
        except ValueError:
            return s
    return s


def clip(text: Any, n: int = 600) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def safe_log_names(text: str) -> list[str]:
    """Event log names from a comma list. Only plain names are allowed, since they go into a PowerShell command."""
    names = []
    for part in (text or "").split(","):
        p = part.strip()
        if not p:
            continue
        if not re.fullmatch(r"[A-Za-z0-9 ._\-/]{1,120}", p):
            raise ValueError(f"'{p}' is not a valid event log name")
        names.append(p)
    return names or ["System", "Application"]


# ---- resolving the file a command runs ----------------------------------------------------------------------------
EXEC_EXT = r"exe|com|bat|cmd|dll|scr|cpl|ocx|sys|vbs|vbe|js|jse|wsf|ps1|hta|lnk|msi|drv"
HOSTS = {"rundll32.exe", "regsvr32.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
         "mshta.exe", "msiexec.exe", "conhost.exe"}
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe"}


def expand_env(text: str, env: dict[str, str] | None = None) -> str:
    """Expand %VAR% (any case) and the NT forms \\SystemRoot\\ and \\??\\ that services and drivers use."""
    e = {k.lower(): v for k, v in (env if env is not None else os.environ).items()}
    root = e.get("systemroot", r"C:\Windows")
    s = (text or "").strip()
    s = re.sub(r"%([^%\\/]+)%", lambda m: e.get(m.group(1).lower(), m.group(0)), s)
    if s.startswith("\\??\\"):
        s = s[4:]
    if s.lower().startswith("\\systemroot\\"):
        s = root + s[11:]
    if s.lower().startswith("systemroot\\"):
        s = root + "\\" + s[11:]
    if re.match(r"(?i)^system32\\", s):
        s = root + "\\" + s
    return s


def split_command(command: str, exists: Callable[[str], bool] | None = None) -> tuple[str, str]:
    """('C:\\path\\program.exe', 'arguments') from a command line, including unquoted paths with spaces."""
    s = (command or "").strip()
    if not s:
        return "", ""
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 0:
            return s[1:end], s[end + 1:].strip()
        return s.strip('"'), ""
    if exists:
        parts = s.split(" ")
        for i in range(len(parts), 0, -1):
            cand = " ".join(parts[:i])
            for c in (cand, cand + ".exe"):
                if ntpath.splitext(c)[1] and exists(c):
                    return c, " ".join(parts[i:]).strip()
    m = re.match(rf"(?i)^(.+?\.(?:{EXEC_EXT}))(?=$|[\s,])", s)
    if m:
        return m.group(1), s[m.end():].strip()
    first, _, rest = s.partition(" ")
    return first, rest.strip()


def find_on_path(name: str, env: dict[str, str] | None, exists: Callable[[str], bool]) -> str:
    """A bare 'ctfmon.exe' or 'msv1_0' is looked up the way Windows would: System32, then the Windows folder."""
    e = {k.lower(): v for k, v in (env if env is not None else os.environ).items()}
    root = e.get("systemroot", r"C:\Windows")
    names = [name] if ntpath.splitext(name)[1] else [name + ".exe", name + ".dll"]
    for folder in (root + r"\System32", root + r"\SysWOW64", root):
        for n in names:
            p = folder + "\\" + n
            if exists(p):
                return p
    return name


def resolve(command: str, env: dict[str, str] | None = None,
            exists: Callable[[str], bool] | None = None) -> dict[str, str]:
    """Which file a startup entry really runs.

    Returns image (the program started), target (the file a host such as rundll32 or wscript loads, if any),
    file (the one worth checking: the target when there is one, otherwise the image) and args.
    """
    exists = exists or os.path.exists
    image, args = split_command(expand_env(command, env), exists)
    image = expand_env(image, env)
    if image and not re.search(r"[\\/]", image):
        image = find_on_path(image, env, exists)
    target = ""
    base = ntpath.basename(image).lower()
    if base in HOSTS and args:
        a = expand_env(args, env)
        if base == "rundll32.exe":
            first = split_command(a.split(",", 1)[0] if not a.startswith('"') else a, exists)[0]
            target = first.split(",", 1)[0]
        elif base == "regsvr32.exe":
            toks = [t for t in re.findall(r'"[^"]+"|\S+', a) if not t.startswith(("/", "-"))]
            target = toks[0].strip('"') if toks else ""
        elif base in ("wscript.exe", "cscript.exe", "mshta.exe"):
            toks = [t for t in re.findall(r'"[^"]+"|\S+', a) if not t.startswith(("/", "//"))]
            target = toks[0].strip('"') if toks else ""
            if target.lower().startswith(("http:", "https:", "javascript:", "vbscript:")):
                target = ""
        elif base in ("powershell.exe", "pwsh.exe"):
            m = re.search(r'(?i)-(?:f|file)\s+("[^"]+"|\S+)', a)
            target = m.group(1).strip('"') if m else ""
        elif base == "cmd.exe":
            m = re.search(r'(?i)/[ck]\s+(.+)$', a)
            if m:
                inner = split_command(m.group(1).strip(), exists)[0]
                target = inner if re.search(rf"(?i)\.(?:{EXEC_EXT})$", inner) else ""
        elif base == "msiexec.exe":
            m = re.search(r'(?i)/[ix]\s*("[^"]+"|\S+)', a)
            target = m.group(1).strip('"') if m else ""
        if target and not re.search(r"[\\/]", target):
            target = find_on_path(target, env, exists)
    return {"image": image, "target": target, "file": target or image, "args": args}


# ---- judging autorun entries --------------------------------------------------------------------------------------
USER_PLACES = ["\\appdata\\", "\\temp\\", "\\users\\public\\", "\\downloads\\", "\\desktop\\", "\\$recycle.bin\\",
               "\\perflogs\\"]
DEFAULT_WINLOGON = {"shell": {"explorer.exe"}, "userinit": {r"c:\windows\system32\userinit.exe,", r"c:\windows\system32\userinit.exe"}}


def is_user_place(path: str) -> bool:
    p = (path or "").lower().replace("/", "\\")
    return any(place in p for place in USER_PLACES) or (p.startswith("c:\\programdata\\") and "\\microsoft\\windows defender" not in p)


def command_flags(command: str) -> list[dict[str, str]]:
    c = command or ""
    flags = []
    if re.search(r"(?i)(?:^|\s)-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}|frombase64string", c):
        flags.append({"tone": "bad", "short": "Encoded command", "text": "Runs a hidden (base64-encoded) PowerShell command."})
    if re.search(r"(?i)https?://|downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|bitsadmin\s+/transfer|certutil.+-urlcache", c):
        flags.append({"tone": "bad", "short": "Downloads", "text": "Fetches something from the internet when it runs."})
    if re.search(r"(?i)-w(?:indowstyle)?\s+h(?:idden)?\b|-nop\b.*-w\s+1|//b\b", c):
        flags.append({"tone": "warn", "short": "Hidden window", "text": "Asks Windows to hide its window."})
    return flags


# Task Scheduler results that are not failures: ready, running, disabled, has not run yet, no more runs, ended by
# the person, queued, already running, and "not started because its conditions were not met".
TASK_NOT_FAILED = {0, 0x41300, 0x41301, 0x41302, 0x41303, 0x41304, 0x41305, 0x41306, 0x41325, 0x8004131F, 0x800710E0}


def task_failed(code: Any) -> bool:
    if code is None or code == "":
        return False
    try:
        c = int(code) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return False
    return c not in TASK_NOT_FAILED


def service_failed(entry: dict[str, Any]) -> bool:
    """An automatic service that is stopped with an error code: it failed to start or crashed."""
    try:
        code = int(entry.get("exit_code") or 0)
    except (TypeError, ValueError):
        code = 0
    return (entry.get("state") or "").lower() == "stopped" and code not in (0, 1077)


def judge(entry: dict[str, Any]) -> dict[str, Any]:
    """Add flags and a verdict (ok / warn / bad) to one autorun entry that already has its file's signature facts."""
    flags: list[dict[str, str]] = []
    sig = (entry.get("sig_status") or "").lower()
    path = entry.get("file") or ""
    if entry.get("category") == "Image hijack":
        flags.append({"tone": "bad", "short": "Debugger hijack", "text": "Starting that program runs this one instead. Malware uses this to persist or to block security tools."})
    if entry.get("category") == "Winlogon":
        val = (entry.get("command") or "").strip().lower()
        if val not in DEFAULT_WINLOGON.get((entry.get("name") or "").lower(), {val}):
            flags.append({"tone": "bad", "short": "Changed sign-in shell", "text": "This Winlogon value differs from the Windows default."})
    if entry.get("category") == "WMI":
        flags.append({"tone": "warn", "short": "WMI subscription", "text": "WMI event consumers run code on a trigger and are a common hiding place for malware."})
    if not path:
        pass
    elif entry.get("missing"):
        flags.append({"tone": "warn", "short": "File missing", "text": "The file this entry points at doesn't exist. Often left over from uninstalled software."})
    elif sig == "notsigned":
        flags.append({"tone": "warn", "short": "Unsigned", "text": "The file has no digital signature, so its publisher can't be confirmed."})
    elif sig in ("hashmismatch",):
        flags.append({"tone": "bad", "short": "Signature broken", "text": "The file was changed after it was signed."})
    elif sig in ("nottrusted", "unknownerror", "notsupportedfileformat", "incompatible") and sig:
        if sig != "notsupportedfileformat":
            flags.append({"tone": "bad" if sig == "nottrusted" else "warn", "short": "Untrusted signature",
                          "text": f"Windows does not trust the signature ({entry.get('sig_status')})."})
    if entry.get("category") == "Services" and service_failed(entry):
        flags.append({"tone": "warn", "short": "Failed to start",
                      "text": f"Set to start automatically but stopped with error {entry.get('exit_code')}. It failed to start or crashed."})
    if entry.get("category") == "Scheduled tasks" and task_failed(entry.get("last_result")):
        flags.append({"tone": "warn", "short": "Last run failed",
                      "text": f"The task's last run ended with result 0x{int(entry['last_result']) & 0xFFFFFFFF:08X}."})
    if path and is_user_place(path):
        flags.append({"tone": "warn", "short": "User folder", "text": "Runs from a folder any program can write to (AppData, Temp, ProgramData, Public...)."})
    if ntpath.basename(entry.get("image") or "").lower() in SCRIPT_HOSTS and entry.get("category") not in ("Image hijack",):
        flags.append({"tone": "warn", "short": "Script host", "text": "Starts a script engine (PowerShell, cmd, wscript or mshta) rather than a normal program."})
    flags += command_flags(entry.get("command") or "")
    if entry.get("category") == "Services" and entry.get("command") and not entry["command"].strip().startswith('"'):
        img = entry.get("image") or ""
        if " " in img and not img.lower().startswith("c:\\windows\\"):
            flags.append({"tone": "warn", "short": "Unquoted path", "text": "The service path has spaces but no quotes, which can let another program run in its place."})
    seen = set()
    flags = [f for f in flags if not (f["short"] in seen or seen.add(f["short"]))]
    verdict = "bad" if any(f["tone"] == "bad" for f in flags) else "warn" if flags else "ok"
    microsoft = sig == "valid" and "microsoft" in (entry.get("signer") or "").lower()
    broken = any(f["short"] in BROKEN_FLAGS for f in flags)
    return {**entry, "flags": flags, "verdict": verdict, "microsoft": microsoft, "broken": broken}


BROKEN_FLAGS = {"File missing", "Failed to start", "Last run failed"}


def summarize_autoruns(entries: Iterable[dict[str, Any]]) -> dict[str, Any]:
    entries = list(entries)
    cats: dict[str, int] = {}
    for e in entries:
        cats[e["category"]] = cats.get(e["category"], 0) + 1
    return {"total": len(entries), "bad": sum(e["verdict"] == "bad" for e in entries),
            "warn": sum(e["verdict"] == "warn" for e in entries),
            "unsigned": sum(any(f["short"] == "Unsigned" for f in e["flags"]) for e in entries),
            "missing": sum(bool(e.get("missing")) for e in entries),
            "broken": sum(bool(e.get("broken")) for e in entries),
            "microsoft": sum(bool(e.get("microsoft")) for e in entries), "categories": cats}


def signer_name(subject: str) -> str:
    """'CN=Google LLC, O=Google LLC, L=Mountain View...' -> 'Google LLC'"""
    m = re.search(r"CN=(\"[^\"]+\"|[^,]+)", subject or "")
    return m.group(1).strip('"').strip() if m else (subject or "")
