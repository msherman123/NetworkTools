"""Fix actions for the Firewall rules review and the Certificate store audit.

Firewall rule: Disable, Restrict to local network (remote address LocalSubnet) or Delete.
Certificate: Remove, or Move to the Untrusted store (Disallowed) of the same location.

Every action follows the same steps, so none of them can be done by accident or without a way back:
  1. Windows and administrator rights are checked (a certificate in your own account's store needs no admin).
  2. The audit is read again and the item must still be flagged (Problem or Check). Items the audit calls OK are
     refused, and each call changes one item: there is no bulk action.
  3. A backup is written to Settings > Data > Backups and undo first: the rule's settings plus a full export of
     the firewall policy, or the certificate itself (.cer, and .pfx when its private key can be exported). If the
     backup can't be written, nothing is changed.
  4. The change runs, and the line goes in logs/fixes.log (also for undo).
manage.restore() calls undo() with the backup folder to put things back."""

from __future__ import annotations

import json
import re
import secrets
import shutil
import time
from pathlib import Path
from typing import Any, Callable

from . import certaudit, config, fwaudit

Runner = Callable[[str], tuple[int, str]]

FW_ACTIONS = {
    "disable": "Disable rule",
    "restrict": "Restrict to local network",
    "delete": "Delete rule",
}
CERT_ACTIONS = {
    "move": "Move to Untrusted",
    "remove": "Remove certificate",
}
THUMB = re.compile(r"^[0-9A-Fa-f]{40}$")
ADMIN_NEEDED = ("This change needs administrator rights. Use Restart as administrator (the button above, or "
                "Settings > Add-ons), then try again.")


class FixError(Exception):
    pass


# ---- shared ---------------------------------------------------------------------------------------------------------
def q(s: Any) -> str:
    """A PowerShell single-quoted string."""
    text = str(s if s is not None else "")
    if any(ord(ch) < 32 for ch in text):
        raise FixError("The name contains control characters, so NetworkTools will not pass it to PowerShell")
    return "'" + text.replace("'", "''") + "'"


def qlist(values: list[str]) -> str:
    return "@(" + ",".join(q(v) for v in values) + ")"


def _runner(runner: Runner | None) -> Runner:
    if runner:
        return runner
    from .hardening import run_ps

    return run_ps


def _last_line(out: str) -> str:
    lines = [ln.strip() for ln in (out or "").strip().splitlines() if ln.strip()]
    return (lines[-1] if lines else "no reason given")[:300]


def _need_windows() -> None:
    if not config.IS_WINDOWS:
        raise FixError("This changes Windows settings, so it only runs on Windows")


def log_path() -> Path:
    d = config.data_dir() / "logs"
    d.mkdir(parents=True, exist_ok=True)
    return d / "fixes.log"


def log_change(entry: dict[str, Any]) -> None:
    """One JSON line per change or undo, newest last."""
    line = {"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **entry}
    with log_path().open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(line, ensure_ascii=False) + "\n")


def recent_changes(limit: int = 50) -> list[dict[str, Any]]:
    p = log_path()
    if not p.exists():
        return []
    out = []
    for ln in p.read_text("utf-8", errors="replace").splitlines()[-limit:]:
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return list(reversed(out))


def _backup(item: dict[str, Any], action: str) -> Path:
    from . import manage

    return manage._new_backup(item, action)


def _manifest(d: Path, item: dict[str, Any], action: str, label: str) -> str:
    from . import manage

    return manage._write_manifest(d, item, action, label)


# ---- firewall rules -------------------------------------------------------------------------------------------------
def _fw_source_ok(rule: dict[str, Any]) -> str | None:
    """Why a rule can't be changed here, or None. Only rules stored on this PC can be changed locally."""
    src = str(rule.get("Source") or "Local")
    if src.lower() in ("", "local", "none"):
        return None
    if src.lower() == "grouppolicy":
        return "Group Policy manages this rule, so a local change would be undone. Change it in the policy instead."
    return f"Windows manages this rule ({src}), so it can't be changed here."


def fw_actions(row: dict[str, Any], rule: dict[str, Any]) -> list[dict[str, Any]]:
    """The fixes offered for one judged rule. Only flagged, enabled allow rules stored on this PC get any."""
    if row.get("status") not in ("Problem", "Check") or row.get("enabled") != "Yes" or row.get("action") != "Allow":
        return []
    if _fw_source_ok(rule):
        return []
    rid = str(rule.get("Id") or "")
    if not rid:
        return []
    out = []
    if row.get("from") == "Any":
        out.append({"id": "restrict", "label": FW_ACTIONS["restrict"],
                    "detail": "Keeps the rule, but only devices on this PC's own subnets can reach it.",
                    "command": f"Set-NetFirewallRule -Name {q(rid)} -RemoteAddress LocalSubnet"})
    out.append({"id": "disable", "label": FW_ACTIONS["disable"],
                "detail": "Turns the rule off. Nothing is deleted; the program may ask for access again.",
                "command": f"Disable-NetFirewallRule -Name {q(rid)}"})
    if not row.get("builtin"):
        out.append({"id": "delete", "label": FW_ACTIONS["delete"], "danger": True,
                    "detail": "Removes the rule. Its settings are saved first, so Undo can create it again.",
                    "command": f"Remove-NetFirewallRule -Name {q(rid)}"})
    return out


def annotate_rules(rows: list[dict[str, Any]], rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add id, source and fix actions to judged rows (judge_rules keeps order, but match by id to be safe)."""
    by_id = {str(r.get("Id") or ""): r for r in rules}
    for row in rows:
        rule = by_id.get(row.get("id") or "", {})
        row["source"] = str(rule.get("Source") or "Local")
        row["locked"] = _fw_source_ok(rule) or ""
        row["actions"] = fw_actions(row, rule)
    return rows


RULE_DETAIL = r"""
$r = Get-NetFirewallRule -Name __ID__ -PolicyStore ActiveStore -ErrorAction Stop
$p = $r | Get-NetFirewallPortFilter; $a = $r | Get-NetFirewallAddressFilter; $ap = $r | Get-NetFirewallApplicationFilter
$sv = $r | Get-NetFirewallServiceFilter; $it = $r | Get-NetFirewallInterfaceTypeFilter
[pscustomobject]@{ Name = [string]$r.Name; DisplayName = [string]$r.DisplayName; Description = [string]$r.Description;
  Group = [string]$r.Group; Enabled = [string]$r.Enabled; Direction = [string]$r.Direction; Action = [string]$r.Action;
  Profile = [string]$r.Profile; EdgeTraversalPolicy = [string]$r.EdgeTraversalPolicy; Owner = [string]$r.Owner;
  Source = [string]$r.PolicyStoreSourceType; Protocol = [string]$p.Protocol; LocalPort = @($p.LocalPort | ForEach-Object { [string]$_ });
  RemotePort = @($p.RemotePort | ForEach-Object { [string]$_ }); IcmpType = @($p.IcmpType | ForEach-Object { [string]$_ });
  LocalAddress = @($a.LocalAddress | ForEach-Object { [string]$_ }); RemoteAddress = @($a.RemoteAddress | ForEach-Object { [string]$_ });
  Program = [string]$ap.Program; Package = [string]$ap.Package; Service = [string]$sv.Service; InterfaceType = [string]$it.InterfaceType
} | ConvertTo-Json -Depth 3
"""


def _arr(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v if str(x).strip()]
    return [s.strip() for s in str(v).split(",") if s.strip()]


def _is_any(values: list[str]) -> bool:
    return not values or all(fwaudit._any(v) for v in values)


def recreate_script(d: dict[str, Any]) -> str:
    """New-NetFirewallRule that makes a deleted rule again, from RULE_DETAIL's output."""
    parts = [f"New-NetFirewallRule -Name {q(d['Name'])} -DisplayName {q(d.get('DisplayName') or d['Name'])}"]
    if d.get("Description"):
        parts.append(f"-Description {q(d['Description'])}")
    if d.get("Group"):
        parts.append(f"-Group {q(d['Group'])}")
    parts.append(f"-Enabled {'True' if str(d.get('Enabled')).lower() in ('true', '1') else 'False'}")
    for key, allowed in (("Direction", ("Inbound", "Outbound")), ("Action", ("Allow", "Block")),
                         ("EdgeTraversalPolicy", ("Block", "Allow", "DeferToUser", "DeferToApp"))):
        if d.get(key) in allowed:
            parts.append(f"-{key} {d[key]}")
    if d.get("Profile") and not fwaudit._any(d["Profile"]):
        parts.append(f"-Profile {q(d['Profile'])}")
    proto = str(d.get("Protocol") or "")
    if proto and not fwaudit._any(proto):
        parts.append(f"-Protocol {q(proto)}")
        if proto.upper() in ("TCP", "UDP", "6", "17"):
            for key in ("LocalPort", "RemotePort"):
                if not _is_any(_arr(d.get(key))):
                    parts.append(f"-{key} {qlist(_arr(d[key]))}")
        elif not _is_any(_arr(d.get("IcmpType"))):
            parts.append(f"-IcmpType {qlist(_arr(d['IcmpType']))}")
    for key in ("LocalAddress", "RemoteAddress"):
        if not _is_any(_arr(d.get(key))):
            parts.append(f"-{key} {qlist(_arr(d[key]))}")
    for key in ("Program", "Package", "Service", "Owner"):
        v = str(d.get(key) or "")
        if v and not fwaudit._any(v):
            parts.append(f"-{key} {q(v)}")
    it = str(d.get("InterfaceType") or "")
    if it and not fwaudit._any(it):
        parts.append(f"-InterfaceType {q(it)}")
    return " ".join(parts) + " | Out-Null"


def fw_undo_script(action: str, d: dict[str, Any]) -> str:
    rid = q(d["Name"])
    if action == "disable":
        return f"Enable-NetFirewallRule -Name {rid}"
    if action == "restrict":
        old = _arr(d.get("RemoteAddress"))
        return f"Set-NetFirewallRule -Name {rid} -RemoteAddress " + ("Any" if _is_any(old) else qlist(old))
    if action == "delete":
        return recreate_script(d)
    raise FixError("Unknown action")


def _fw_find(rule_id: str, collector: Callable[[], dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    data = collector()
    rules = data.get("Rules") or []
    rule = next((r for r in rules if str(r.get("Id") or "") == rule_id), None)
    if rule is None:
        raise FixError("That rule is no longer in Windows Firewall. Run the review again.")
    row = annotate_rules(fwaudit.judge_rules([rule], include_disabled=True, include_builtin=True, include_block=True), [rule])[0]
    return rule, row


def fw_collect(runner: Runner | None = None) -> dict[str, Any]:
    from .plugins.base import parse_ps_json

    code, out = _runner(runner)(fwaudit.COLLECT)
    try:
        return (parse_ps_json(out) or [{}])[0]
    except ValueError:
        raise FixError(f"PowerShell returned something unexpected: {out[-300:]}") from None


def fw_fix(rule_id: str, action: str, runner: Runner | None = None,
           collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    """Apply one fix to one flagged firewall rule, after saving a backup that can undo it."""
    from .plugins.base import parse_ps_json

    if action not in FW_ACTIONS:
        raise FixError("Unknown action")
    if not rule_id:
        raise FixError("No rule given")
    run = _runner(runner)
    _need_windows()
    if not config.is_admin():
        raise FixError(ADMIN_NEEDED)
    collect = collector or (lambda: fw_collect(run))
    rule, row = _fw_find(rule_id, collect)
    if row["status"] == "OK":
        raise FixError("The review doesn't flag this rule, so NetworkTools won't change it.")
    if row["locked"]:
        raise FixError(row["locked"])
    offered = {a["id"]: a for a in row["actions"]}
    if action not in offered:
        raise FixError(f"{FW_ACTIONS[action]} isn't offered for this rule.")
    # 1. backup: the rule's own settings, and the whole policy as a safety net
    code, out = run(RULE_DETAIL.replace("__ID__", q(rule_id)))
    try:
        detail = (parse_ps_json(out) or [None])[0]
    except ValueError:
        detail = None
    if code != 0 or not detail or detail.get("Name") != rule_id:
        raise FixError("Could not save the rule's settings first, so nothing was changed: " + _last_line(out))
    name = row["name"]
    item = {"kind": "firewall_rule", "name": name, "rule_id": rule_id, "fix": action}
    d = _backup(item, action)
    try:
        (d / "rule.json").write_text(json.dumps(detail, indent=2), "utf-8")
        undo = fw_undo_script(action, detail)
        (d / "undo.ps1").write_text(undo, "utf-8")
        code, out = run(f"$ErrorActionPreference = 'Stop'; netsh advfirewall export {q(str(d / 'policy.wfw'))} | Out-Null")
        policy = (d / "policy.wfw").exists()
        label = f"{FW_ACTIONS[action]}: {name}" + ("" if policy else " (full policy export failed; rule settings saved)")
        bid = _manifest(d, item, action, label)
    except Exception:
        shutil.rmtree(d, ignore_errors=True)
        raise
    # 2. the change
    command = offered[action]["command"]
    code, out = run("$ErrorActionPreference = 'Stop'; " + command)
    from . import manage

    if code != 0 or manage._access_denied(out):
        shutil.rmtree(d, ignore_errors=True)
        log_change({"tool": "firewall_rules", "action": action, "target": name, "rule_id": rule_id, "ok": False,
                    "command": command, "error": _last_line(out)})
        raise FixError("Windows Firewall refused the change: " + _last_line(out))
    log_change({"tool": "firewall_rules", "action": action, "target": name, "rule_id": rule_id, "ok": True,
                "command": command, "backup": bid})
    done = {"disable": "Disabled", "restrict": "Restricted to local network", "delete": "Deleted"}[action]
    return {"ok": True, "message": f"{done}: {name}. Undo it any time in Backups and undo.", "backup": bid,
            "commands": [command], "rule_id": rule_id, "action": action, "policy_saved": policy}


def fw_undo(d: Path, runner: Runner | None = None) -> dict[str, Any]:
    script = (d / "undo.ps1").read_text("utf-8")
    code, out = _runner(runner)("$ErrorActionPreference = 'Stop'; " + script)
    m = json.loads((d / "manifest.json").read_text("utf-8"))
    it = m.get("item") or {}
    if code != 0:
        log_change({"tool": "firewall_rules", "action": "undo", "target": it.get("name"), "ok": False, "command": script,
                    "error": _last_line(out)})
        raise FixError("Windows Firewall refused to put the rule back: " + _last_line(out)
                       + (". The full policy export (policy.wfw) is in the backup folder." if (d / "policy.wfw").exists() else ""))
    log_change({"tool": "firewall_rules", "action": "undo", "target": it.get("name"), "rule_id": it.get("rule_id"),
                "ok": True, "command": script, "backup": d.name})
    return {"message": f"Put the firewall rule '{it.get('name')}' back as it was.", "command": script}


# ---- certificates ---------------------------------------------------------------------------------------------------
def _cert_store(store_path: str) -> tuple[str, str]:
    """('LocalMachine', 'Root') for a store the audit reads; anything else is refused."""
    if store_path not in certaudit.STORES:
        raise FixError("NetworkTools only changes the certificate stores the audit reads")
    loc, name = store_path.split("\\", 1)
    return loc, name


def cert_actions(row: dict[str, Any]) -> list[dict[str, Any]]:
    """Fixes offered for one judged certificate: only flagged ones, never in Windows' own root program."""
    if row.get("status") not in ("Problem", "Check") or row.get("store_path") == "LocalMachine\\AuthRoot":
        return []
    if not THUMB.match(str(row.get("thumbprint") or "")) or row.get("store_path") not in certaudit.STORES:
        return []
    loc, name = _cert_store(row["store_path"])
    src = f"Cert:\\{loc}\\{name}\\{row['thumbprint']}"
    return [
        {"id": "move", "label": CERT_ACTIONS["move"],
         "detail": "Windows stops trusting it and keeps it in Untrusted Certificates, so anything it signed is blocked.",
         "command": f"Move {src} to Cert:\\{loc}\\Disallowed"},
        {"id": "remove", "label": CERT_ACTIONS["remove"], "danger": True,
         "detail": "Deletes it from this store. It is exported first, so Undo can put it back.",
         "command": f"Remove-Item {src}"},
    ]


def annotate_certs(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for r in rows:
        r["actions"] = cert_actions(r)
        r["needs_admin"] = r.get("store_path", "").startswith("LocalMachine\\")
    return rows


CERT_EXPORT = r"""
$ErrorActionPreference = 'Stop'
$c = Get-Item -LiteralPath __SRC__
[IO.File]::WriteAllBytes(__CER__, $c.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
$pfx = $false
if ($c.HasPrivateKey) { try { [IO.File]::WriteAllBytes(__PFX__, $c.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, __PW__)); $pfx = $true } catch {} }
[pscustomobject]@{ Thumbprint = [string]$c.Thumbprint; Subject = [string]$c.Subject; HasPrivateKey = [bool]$c.HasPrivateKey; Pfx = $pfx } | ConvertTo-Json
"""

CERT_CHANGE = r"""
$ErrorActionPreference = 'Stop'
$loc = [Security.Cryptography.X509Certificates.StoreLocation]::__LOC__
$c = Get-Item -LiteralPath __SRC__
if (__MOVE__) { $d = New-Object Security.Cryptography.X509Certificates.X509Store('Disallowed', $loc); $d.Open('ReadWrite'); $d.Add($c); $d.Close() }
$s = New-Object Security.Cryptography.X509Certificates.X509Store(__NAME__, $loc); $s.Open('ReadWrite'); $s.Remove($c); $s.Close()
if (Test-Path -LiteralPath __SRC__) { throw 'The certificate is still in the store (Windows may have asked you to confirm and you chose No).' }
'ok'
"""

CERT_RESTORE = r"""
$ErrorActionPreference = 'Stop'
$loc = [Security.Cryptography.X509Certificates.StoreLocation]::__LOC__
$flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
if ('__LOC__' -eq 'LocalMachine') { $flags = $flags -bor [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet }
if (Test-Path -LiteralPath __PFX__) { $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2(__PFX__, __PW__, $flags) }
else { $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2(__CER__) }
$s = New-Object Security.Cryptography.X509Certificates.X509Store(__NAME__, $loc); $s.Open('ReadWrite'); $s.Add($c); $s.Close()
if (__MOVE__) { $d = New-Object Security.Cryptography.X509Certificates.X509Store('Disallowed', $loc); $d.Open('ReadWrite'); $d.Remove($c); $d.Close() }
'ok'
"""


def _fill(script: str, **values: str) -> str:
    for k, v in values.items():
        script = script.replace(f"__{k}__", v)
    return script


def cert_collect(runner: Runner | None = None) -> list[dict[str, Any]]:
    from .plugins.base import parse_ps_json

    code, out = _runner(runner)(certaudit.COLLECT)
    try:
        return parse_ps_json(out)
    except ValueError:
        raise FixError(f"PowerShell returned something unexpected: {out[-300:]}") from None


def cert_fix(store_path: str, thumbprint: str, action: str, runner: Runner | None = None,
             collector: Callable[[], list[dict[str, Any]]] | None = None, recent_days: int = 90) -> dict[str, Any]:
    """Remove one flagged certificate, or move it to Untrusted, after exporting it to a backup."""
    from .plugins.base import parse_ps_json

    if action not in CERT_ACTIONS:
        raise FixError("Unknown action")
    thumbprint = (thumbprint or "").strip().upper()
    if not THUMB.match(thumbprint):
        raise FixError("That is not a certificate thumbprint")
    loc, name = _cert_store(store_path)
    run = _runner(runner)
    _need_windows()
    if loc == "LocalMachine" and not config.is_admin():
        raise FixError(ADMIN_NEEDED)
    certs = (collector or (lambda: cert_collect(run)))()
    rows = annotate_certs(certaudit.judge(certs, recent_days=recent_days))
    row = next((r for r in rows if r["store_path"] == store_path and r["thumbprint"].upper() == thumbprint), None)
    if row is None:
        raise FixError("That certificate is no longer in the store. Run the audit again.")
    if row["status"] == "OK":
        raise FixError("The audit doesn't flag this certificate, so NetworkTools won't change it.")
    offered = {a["id"]: a for a in row["actions"]}
    if action not in offered:
        raise FixError(f"{CERT_ACTIONS[action]} isn't offered for this certificate.")
    src = f"Cert:\\{loc}\\{name}\\{thumbprint}"
    item = {"kind": "certificate", "name": row["name"], "store": store_path, "thumbprint": thumbprint, "fix": action}
    d = _backup(item, action)
    pw = secrets.token_urlsafe(18)
    try:
        code, out = run(_fill(CERT_EXPORT, SRC=q(src), CER=q(str(d / "cert.cer")), PFX=q(str(d / "cert.pfx")), PW=q(pw)))
        try:
            info = (parse_ps_json(out) or [None])[0]
        except ValueError:
            info = None
        if code != 0 or not info or not (d / "cert.cer").exists():
            raise FixError("Could not export the certificate first, so nothing was changed: " + _last_line(out))
        if info.get("Pfx"):
            (d / "pfx-password.txt").write_text(pw, "utf-8")
        key_note = "" if not info.get("HasPrivateKey") else (
            " Its private key was saved too." if info.get("Pfx") else " Its private key can't be exported, so Undo puts the certificate back without it.")
        (d / "cert.json").write_text(json.dumps({**info, "store": store_path, "row": row}, indent=2), "utf-8")
        bid = _manifest(d, item, action, f"{CERT_ACTIONS[action]}: {row['name']} ({row['store']})")
    except Exception:
        shutil.rmtree(d, ignore_errors=True)
        raise
    script = _fill(CERT_CHANGE, LOC=loc, SRC=q(src), NAME=q(name), MOVE="$true" if action == "move" else "$false")
    code, out = run(script)
    command = offered[action]["command"]
    from . import manage

    if code != 0 or manage._access_denied(out) or "ok" not in out.lower().split():
        shutil.rmtree(d, ignore_errors=True)
        log_change({"tool": "cert_audit", "action": action, "target": row["name"], "store": store_path, "thumbprint": thumbprint,
                    "ok": False, "command": command, "error": _last_line(out)})
        raise FixError("Windows refused the change: " + _last_line(out))
    log_change({"tool": "cert_audit", "action": action, "target": row["name"], "store": store_path, "thumbprint": thumbprint,
                "ok": True, "command": command, "backup": bid})
    done = "Moved to Untrusted" if action == "move" else "Removed"
    return {"ok": True, "message": f"{done}: {row['name']}.{key_note} Undo it any time in Backups and undo.",
            "backup": bid, "commands": [command], "store": store_path, "thumbprint": thumbprint, "action": action}


def cert_undo(d: Path, runner: Runner | None = None) -> dict[str, Any]:
    m = json.loads((d / "manifest.json").read_text("utf-8"))
    it = m.get("item") or {}
    loc, name = _cert_store(it.get("store") or "")
    if loc == "LocalMachine" and config.IS_WINDOWS and not config.is_admin():
        raise FixError(ADMIN_NEEDED)
    pwf = d / "pfx-password.txt"
    pw = pwf.read_text("utf-8").strip() if pwf.exists() else ""
    pfx = d / "cert.pfx"
    script = _fill(CERT_RESTORE, LOC=loc, NAME=q(name), CER=q(str(d / "cert.cer")),
                   PFX=q(str(pfx) if pfx.exists() and pw else str(d / "no-such.pfx")), PW=q(pw),
                   MOVE="$true" if it.get("fix") == "move" else "$false")
    code, out = _runner(runner)(script)
    if code != 0 or "ok" not in out.lower().split():
        log_change({"tool": "cert_audit", "action": "undo", "target": it.get("name"), "store": it.get("store"), "ok": False,
                    "error": _last_line(out)})
        raise FixError("Windows refused to put the certificate back: " + _last_line(out))
    log_change({"tool": "cert_audit", "action": "undo", "target": it.get("name"), "store": it.get("store"),
                "thumbprint": it.get("thumbprint"), "ok": True, "backup": d.name})
    return {"message": f"Put the certificate '{it.get('name')}' back in {certaudit.STORES.get(it.get('store'), it.get('store'))}.",
            "command": f"Import cert.cer{'/cert.pfx' if pfx.exists() else ''} into Cert:\\{loc}\\{name}"}
