"""Windows artifact viewer and the persistence (autoruns) check."""

from __future__ import annotations

import json
import os
import re
import tempfile
from typing import Any

from .. import artifacts as A
from .. import config
from .. import manage as M
from . import register
from .base import Field, Tool, ToolError

LEVELS = {"errors": "1,2", "errwarn": "1,2,3", "all": ""}


def _missing(path: str) -> bool:
    """True when a command's file is a full path that doesn't exist (only meaningful on the PC being checked)."""
    return bool(path) and bool(re.match(r"(?i)^[a-z]:\\", path)) and config.IS_WINDOWS and not os.path.exists(path)


def _ps_list(names: list[str]) -> str:
    return "@(" + ",".join("'" + n.replace("'", "''") + "'" for n in names) + ")"


class WindowsArtifacts(Tool):
    id = "windows_artifacts"
    tagline = "Review event-log errors, sign-ins, services, tasks and installed software."
    section = "thispc"
    order = 10
    basic = ['events', 'logons', 'services', 'tasks', 'startup', 'software', 'hours']
    name = "Windows artifacts"
    category = "Forensics"
    icon = "history"
    view = "artifacts"
    windows_only = True
    description = ("What has happened on this PC: event-log errors, recent and failed sign-ins, services, scheduled tasks, "
                   "startup items and installed software, each filterable and exportable.")
    admin_note = "Sign-in history comes from the Security log, which Windows only lets administrators read."
    fields = [
        Field("events", "Event log errors and warnings", "bool", True),
        Field("logons", "Sign-ins (recent and failed)", "bool", True),
        Field("services", "Services", "bool", True),
        Field("tasks", "Scheduled tasks", "bool", True),
        Field("startup", "Startup items", "bool", True),
        Field("software", "Installed software", "bool", True),
        Field("hours", "Events and sign-ins: last N hours", "int", 72),
        Field("level", "Event level", "select", "errwarn",
              [{"value": "errors", "label": "Critical and errors"}, {"value": "errwarn", "label": "Errors and warnings"},
               {"value": "all", "label": "Everything"}], show_if={"events": [True]}),
        Field("logs", "Event logs", "text", "System, Application", placeholder="System, Application, Microsoft-Windows-Windows Defender/Operational",
              help="Comma-separated log names.", show_if={"events": [True]}),
        Field("max_events", "Most events per log", "int", 500),
        Field("system_logons", "Include Windows' own service sign-ins", "bool", False, show_if={"logons": [True]}),
        Field("microsoft_tasks", "Include Microsoft's built-in tasks", "bool", False, show_if={"tasks": [True]}),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        hours = max(1, min(int(params.get("hours") or 72), 24 * 90))
        most = max(10, min(int(params.get("max_events") or 500), 20000))
        out: dict[str, Any] = {"hours": hours, "admin": config.is_admin(), "notes": []}
        parts: list[str] = []

        if params.get("events"):
            try:
                logs = A.safe_log_names(params.get("logs") or "")
            except ValueError as e:
                raise ToolError(str(e)) from None
            level = LEVELS[params.get("level") or "errwarn"]
            filt = f"LogName=$log; StartTime=$since" + (f"; Level=@({level})" if level else "")
            await ctx.progress(0, 6, "Reading event logs")
            rows = await ctx.powershell(
                f"$since=(Get-Date).AddHours(-{hours}); @(foreach ($log in {_ps_list(logs)}) {{ "
                f"Get-WinEvent -FilterHashtable @{{{filt}}} -MaxEvents {most} -ErrorAction SilentlyContinue | "
                "Select-Object @{n='Time';e={$_.TimeCreated.ToString('o')}}, LogName, Id, "
                "@{n='Level';e={[string]$_.LevelDisplayName}}, ProviderName, @{n='Message';e={[string]$_.Message}} })"
                " | ConvertTo-Json -Depth 2", timeout=240)  # @( ) : a foreach statement cannot be piped directly
            out["events"] = [{"time": r.get("Time"), "log": r.get("LogName"), "id": r.get("Id"), "level": r.get("Level") or "",
                              "source": r.get("ProviderName"), "message": A.clip(r.get("Message"), 800)} for r in rows]
            out["events"].sort(key=lambda r: r["time"] or "", reverse=True)
            parts.append(f"{len(out['events'])} events")
            await ctx.data("artifacts", out, live=True)  # each section shows as soon as it is read

        if params.get("logons"):
            await ctx.progress(1, 6, "Reading sign-ins")
            users = await ctx.powershell(
                "Get-LocalUser | Select-Object Name, Enabled, @{n='LastLogon';e={if($_.LastLogon){$_.LastLogon.ToString('o')}}}, "
                "@{n='PasswordLastSet';e={if($_.PasswordLastSet){$_.PasswordLastSet.ToString('o')}}}, Description | ConvertTo-Json -Depth 2",
                timeout=60)
            out["users"] = [{"name": u.get("Name"), "enabled": bool(u.get("Enabled")), "last_logon": u.get("LastLogon"),
                             "password_set": u.get("PasswordLastSet"), "description": u.get("Description") or ""} for u in users]
            rows = []
            if out["admin"]:
                raw = await ctx.powershell(
                    f"$since=(Get-Date).AddHours(-{hours}); "
                    f"Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4624,4625,4648,4740,4778,4779; StartTime=$since}} "
                    f"-MaxEvents {most * 4} -ErrorAction SilentlyContinue | ForEach-Object {{ $x=[xml]$_.ToXml(); $d=@{{}}; "
                    "$x.Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }; "
                    "[pscustomobject]@{ Time=$_.TimeCreated.ToString('o'); Id=$_.Id; Data=$d } } | ConvertTo-Json -Depth 3",
                    timeout=240)
                rows = [A.logon_row(e) for e in raw]
                if not params.get("system_logons"):
                    rows = [r for r in rows if r["id"] != "4624" or not A.is_system_account(r["account"])]
                rows.sort(key=lambda r: r["time"] or "", reverse=True)
            else:
                out["notes"].append("Sign-in history needs the Security log, which only administrators can read. "
                                    "Start NetworkTools as administrator to see it. Local accounts and their last sign-in are shown instead.")
            out["logons"] = rows
            out["logon_summary"] = A.logon_summary(rows)
            parts.append(f"{len(rows)} sign-in events" if out["admin"] else "sign-ins need admin")
            await ctx.data("artifacts", out, live=True)  # each section shows as soon as it is read

        if params.get("services"):
            await ctx.progress(2, 6, "Reading services")
            rows = await ctx.powershell(
                "Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, "
                "ProcessId, ExitCode, Description | ConvertTo-Json -Depth 2", timeout=90)
            svcs = []
            for r in rows:
                res = A.resolve(r.get("PathName") or "")
                e = A.judge({"category": "Services", "command": r.get("PathName") or "", "image": res["image"], "file": res["file"]})
                flags = [f for f in e["flags"] if f["short"] in ("User folder", "Unquoted path", "Script host")]
            failed = r.get("StartMode") == "Auto" and A.service_failed({"state": r.get("State"), "exit_code": r.get("ExitCode")})
            if failed:
                flags.append({"tone": "warn", "short": "Failed to start",
                              "text": f"Set to start automatically but stopped with error {r.get('ExitCode')}."})
            missing = _missing(res["file"])
            if missing:
                flags.append({"tone": "warn", "short": "File missing", "text": "The program this service runs doesn't exist."})
            item = {"kind": "service", "name": r.get("Name") or "", "display": r.get("DisplayName"), "command": r.get("PathName") or "",
                    "image": res["image"], "file": res["file"], "state": r.get("State") or "", "missing": missing,
                    "enabled": r.get("StartMode") != "Disabled", "broken": failed or missing}
            svcs.append({"name": r.get("Name"), "display": r.get("DisplayName"), "state": r.get("State"),
                         "start": r.get("StartMode"), "account": r.get("StartName") or "", "path": r.get("PathName") or "",
                         "pid": r.get("ProcessId") or None, "description": A.clip(r.get("Description"), 300),
                         "flags": flags, "broken": item["broken"], "manage": M.describe(item)})
            svcs.sort(key=lambda s: (s["state"] != "Running", (s["display"] or "").lower()))
            out["services"] = svcs
            parts.append(f"{len(svcs)} services")
            await ctx.data("artifacts", out, live=True)  # each section shows as soon as it is read

        if params.get("tasks"):
            await ctx.progress(3, 6, "Reading scheduled tasks")
            skip_ms = "" if params.get("microsoft_tasks") else "| Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } "
            rows = await ctx.powershell(
                f"Get-ScheduledTask {skip_ms}| ForEach-Object {{ $i = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue; "
                "[pscustomobject]@{ Path=$_.TaskPath; Name=$_.TaskName; State=[string]$_.State; Author=$_.Author; "
                "RunAs=$_.Principal.UserId; Description=$_.Description; "
                "Actions=(($_.Actions | ForEach-Object { if ($_.Execute) { ($_.Execute + ' ' + $_.Arguments).Trim() } else { 'COM handler ' + $_.ClassId } }) -join ' | '); "
                "Triggers=(($_.Triggers | ForEach-Object { ($_.CimClass.CimClassName -replace '^MSFT_Task','' -replace 'Trigger$','') }) -join ', '); "
                "LastRun=$(if ($i -and $i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { $i.LastRunTime.ToString('o') }); "
                "NextRun=$(if ($i -and $i.NextRunTime) { $i.NextRunTime.ToString('o') }); LastResult=$(if ($i) { $i.LastTaskResult }) } }"
                " | ConvertTo-Json -Depth 2", timeout=240)
            tasks = []
            for r in rows:
                action = r.get("Actions") or ""
                first = action.split(" | ")[0]
                res = A.resolve(first) if first and not first.startswith("COM handler") else {"image": "", "file": ""}
                e = A.judge({"category": "Tasks", "command": action, "image": res["image"], "file": res["file"]})
                code = r.get("LastResult")
                flags = [f for f in e["flags"] if f["short"] != "Unsigned"]
                failed = bool(r.get("LastRun")) and A.task_failed(code)
                if failed:
                    flags.append({"tone": "warn", "short": "Last run failed", "text": f"The last run ended with result 0x{int(code) & 0xFFFFFFFF:08X}."})
                missing = _missing(res["file"])
                if missing:
                    flags.append({"tone": "warn", "short": "File missing", "text": "The program this task runs doesn't exist."})
                item = {"kind": "task", "folder": r.get("Path") or "\\", "name": r.get("Name") or "", "command": action,
                        "state": r.get("State") or "", "run_as": r.get("RunAs") or "", "enabled": r.get("State") != "Disabled",
                        "missing": missing, "broken": failed or missing}
                tasks.append({"broken": item["broken"], "manage": M.describe(item),"path": r.get("Path"), "name": r.get("Name"), "state": r.get("State"), "author": r.get("Author") or "",
                              "run_as": r.get("RunAs") or "", "action": action, "triggers": r.get("Triggers") or "",
                              "last_run": r.get("LastRun"), "next_run": r.get("NextRun"),
                              "last_result": "" if code is None else ("OK" if code == 0 else f"0x{int(code) & 0xffffffff:08X}"),
                              "description": A.clip(r.get("Description"), 300),
                              "flags": flags})
            tasks.sort(key=lambda t: ((t["path"] or "") + (t["name"] or "")).lower())
            out["tasks"] = tasks
            parts.append(f"{len(tasks)} tasks")
            await ctx.data("artifacts", out, live=True)  # each section shows as soon as it is read

        if params.get("startup"):
            await ctx.progress(4, 6, "Reading startup items")
            rows = await ctx.powershell(
                "$sf=@{'Startup'=[Environment]::GetFolderPath('Startup'); 'Common Startup'=[Environment]::GetFolderPath('CommonStartup')}; "
                "Get-CimInstance Win32_StartupCommand | ForEach-Object { $c=$_; $fn=''; $d=$sf[[string]$c.Location]; "
                "if ($d -and (Test-Path -LiteralPath $d)) { $m = Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue | "
                "Where-Object { $_.Name -eq $c.Command -or $_.BaseName -eq $c.Name -or $_.Name -eq $c.Name } | Select-Object -First 1; "
                "if ($m) { $fn=$m.Name } }; [pscustomobject]@{Name=$c.Name; Command=$c.Command; Location=$c.Location; User=$c.User; FileName=$fn} } "
                "| ConvertTo-Json -Depth 2", timeout=60)
            items = []
            for r in rows:
                res = A.resolve(r.get("Command") or "")
                e = A.judge({"category": "Startup", "command": r.get("Command") or "", "image": res["image"], "file": res["file"]})
                flags = [f for f in e["flags"] if f["short"] != "Unsigned"]
                missing = _missing(res["file"])
                if missing:
                    flags.append({"tone": "warn", "short": "File missing", "text": "The file this entry starts doesn't exist."})
                row = {"name": r.get("Name"), "command": r.get("Command") or "", "location": r.get("Location") or "",
                       "user": r.get("User") or "", "file": res["file"], "file_name": r.get("FileName") or "",
                       "flags": flags, "missing": missing, "broken": missing}
                row["manage"] = M.describe(M.startup_item(row))
                items.append(row)
            out["startup"] = items
            parts.append(f"{len(items)} startup items")
            await ctx.data("artifacts", out, live=True)  # each section shows as soon as it is read

        if params.get("software"):
            await ctx.progress(5, 6, "Reading installed software")
            rows = await ctx.powershell(
                "$keys='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; "
                "Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 } | "
                "Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation, EstimatedSize, UninstallString, "
                "@{n='Key';e={[string]$_.PSPath}}, "
                "@{n='Scope';e={ if ($_.PSPath -like '*HKEY_CURRENT_USER*') { 'This user' } elseif ($_.PSPath -like '*WOW6432Node*') { '32-bit' } else { 'All users' } }} "
                "| ConvertTo-Json -Depth 2", timeout=90)
            seen: set[tuple[str, str]] = set()
            sw = []
            for r in rows:
                key = ((r.get("DisplayName") or "").strip(), str(r.get("DisplayVersion") or ""))
                key0 = key[0]
                if key in seen:
                    continue
                seen.add(key)
                size = r.get("EstimatedSize")
                sw.append({"name": key[0], "version": key[1], "publisher": r.get("Publisher") or "",
                           "installed": A.install_date(r.get("InstallDate")), "location": r.get("InstallLocation") or "",
                           "size_mb": round(int(size) / 1024, 1) if isinstance(size, (int, float)) and size else None,
                           "scope": r.get("Scope") or ""})
                leftover = config.IS_WINDOWS and M.software_broken(r.get("UninstallString") or "", r.get("InstallLocation") or "")
                sw[-1]["flags"] = [{"tone": "warn", "short": "Leftover", "text": "Its uninstaller or install folder is gone. "
                                    "The program was probably removed and only this entry is left."}] if leftover else []
                sw[-1]["broken"] = leftover
                try:
                    key = M.norm_key(r.get("Key") or "")
                except M.ManageError:
                    key = ""
                sw[-1]["manage"] = M.describe({"kind": "software", "key": key, "name": key0, "command": "",
                                               "uninstaller": bool((r.get("UninstallString") or "").strip()), "broken": leftover}) if key else {"item": None, "actions": []}
            sw.sort(key=lambda s: s["name"].lower())
            out["software"] = sw
            parts.append(f"{len(sw)} programs")
            await ctx.data("artifacts", out, live=True)  # each section shows as soon as it is read

        await ctx.progress(6, 6, "Done")
        await ctx.data("artifacts", out)
        return ", ".join(parts) or "Nothing selected"


# ---- autoruns ------------------------------------------------------------------------------------------------------
COLLECT = r"""
$out = New-Object System.Collections.Generic.List[object]
function Add-Entry($cat, $loc, $name, $cmd, $enabled=$true, $extra=$null) { if ($cmd) { $o = [ordered]@{Category=$cat; Location=$loc; Name=[string]$name; Command=[string]$cmd; Enabled=$enabled}; if ($extra) { foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] } }; $out.Add([pscustomobject]$o) } }
function Get-Disabled($key) { $d=@{}; $p = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue; if ($p) { foreach ($n in $p.GetValueNames()) { $v=$p.GetValue($n); if ($v -is [byte[]] -and $v.Length -gt 0 -and ($v[0] -band 1)) { $d[$n.ToLower()]=$true } } }; $d }
$approved = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
$runKeys = @(
  @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', "HKLM:\$approved\Run"),
  @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', ''),
  @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', "HKLM:\$approved\Run32"),
  @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', ''),
  @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', ''),
  @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', "HKCU:\$approved\Run"),
  @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', ''),
  @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', ''))
foreach ($k in $runKeys) {
  $item = Get-Item -LiteralPath $k[0] -ErrorAction SilentlyContinue; if (-not $item) { continue }
  $off = if ($k[1]) { Get-Disabled $k[1] } else { @{} }
  foreach ($n in $item.GetValueNames()) { if ($n) { Add-Entry 'Run keys' $k[0] $n $item.GetValue($n) (-not $off[$n.ToLower()]) } }
}
$sh = New-Object -ComObject WScript.Shell
foreach ($f in @(@([Environment]::GetFolderPath('Startup'), "HKCU:\$approved\StartupFolder"), @([Environment]::GetFolderPath('CommonStartup'), "HKLM:\$approved\StartupFolder"))) {
  if (-not $f[0] -or -not (Test-Path -LiteralPath $f[0])) { continue }
  $off = Get-Disabled $f[1]
  Get-ChildItem -LiteralPath $f[0] -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
    $cmd = $_.FullName
    if ($_.Extension -eq '.lnk') { $l = $sh.CreateShortcut($_.FullName); if ($l.TargetPath) { $cmd = ('"' + $l.TargetPath + '" ' + $l.Arguments).Trim() } }
    Add-Entry 'Startup folder' $f[0] $_.Name $cmd (-not $off[$_.Name.ToLower()]) }
}
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.StartMode -eq 'Auto' } | ForEach-Object {
  $cmd = $_.PathName
  if ($cmd -like '*svchost.exe*') { $dll = (Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $_.Name + '\Parameters') -ErrorAction SilentlyContinue).ServiceDll; if ($dll) { $cmd = $dll } }
  Add-Entry 'Services' 'HKLM:\SYSTEM\CurrentControlSet\Services' ($_.Name + ' (' + $_.DisplayName + ')') $cmd $true @{Key=$_.Name; State=[string]$_.State; ExitCode=$_.ExitCode} }
if (__DRIVERS__) { Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.StartMode -in 'Boot','System','Auto' } | ForEach-Object { Add-Entry 'Drivers' 'HKLM:\SYSTEM\CurrentControlSet\Services' ($_.Name + ' (' + $_.DisplayName + ')') $_.PathName } }
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.State -ne 'Disabled' -or __ALLTASKS__ } | ForEach-Object {
  $t = $_; $i = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
  $x = @{State=[string]$t.State; RunAs=[string]$t.Principal.UserId; LastResult=$(if ($i -and $i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { $i.LastTaskResult })}
  foreach ($a in $t.Actions) { if ($a.Execute) { Add-Entry 'Scheduled tasks' $t.TaskPath $t.TaskName (('"' + $a.Execute.Trim('"') + '" ' + $a.Arguments).Trim()) ($t.State -ne 'Disabled') $x } } }
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
if ($wl) { Add-Entry 'Winlogon' 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Shell' $wl.Shell; Add-Entry 'Winlogon' 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Userinit' $wl.Userinit; if ($wl.Taskman) { Add-Entry 'Winlogon' 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Taskman' $wl.Taskman } }
$wlu = Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
if ($wlu -and $wlu.Shell) { Add-Entry 'Winlogon' 'HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Shell' $wlu.Shell }
foreach ($ifeo in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
  Get-ChildItem -LiteralPath $ifeo -ErrorAction SilentlyContinue | ForEach-Object { $d = $_.GetValue('Debugger'); if ($d) { Add-Entry 'Image hijack' $ifeo $_.PSChildName $d } } }
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object { $m = $_.GetValue('MonitorProcess'); if ($m) { Add-Entry 'Image hijack' 'SilentProcessExit' $_.PSChildName $m } }
foreach ($w in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
  $p = Get-ItemProperty $w -ErrorAction SilentlyContinue; if ($p -and $p.AppInit_DLLs) { foreach ($dll in ($p.AppInit_DLLs -split '[,\s]+' | Where-Object { $_ })) { Add-Entry 'AppInit DLLs' $w 'AppInit_DLLs' $dll ($p.LoadAppInit_DLLs -eq 1) } } }
$lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
if ($lsa) { foreach ($v in 'Authentication Packages','Notification Packages','Security Packages') { foreach ($n in @($lsa.$v)) { if ($n -and $n -ne '""') { $dll = if ($n -like '*.dll') { $n } else { "$n.dll" }; Add-Entry 'LSA packages' "Lsa\$v" $n "$env:SystemRoot\System32\$dll" } } } }
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components' -ErrorAction SilentlyContinue | ForEach-Object { $s = $_.GetValue('StubPath'); if ($s) { $nm = $_.GetValue(''); if (-not $nm) { $nm = $_.PSChildName }; Add-Entry 'Active Setup' 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components' $nm $s } }
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue | ForEach-Object { Add-Entry 'WMI' 'root\subscription' $_.Name ($(if ($_.CommandLineTemplate) { $_.CommandLineTemplate } else { $_.ExecutablePath })) }
Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue | ForEach-Object { Add-Entry 'WMI' 'root\subscription' $_.Name ('script: ' + $_.ScriptingEngine + ' ' + $(if ($_.ScriptFileName) { $_.ScriptFileName } else { 'inline' })) }
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue | ForEach-Object { foreach ($b in @($_.BootExecute)) { if ($b -and $b -ne 'autocheck autochk *') { Add-Entry 'Boot execute' 'Session Manager\BootExecute' 'BootExecute' $b } } }
$out | ConvertTo-Json -Depth 3
"""

CHECK = r"""
$paths = Get-Content -LiteralPath '__FILE__' -Raw -Encoding UTF8 | ConvertFrom-Json
@(foreach ($p in $paths) {
  $r = [ordered]@{ Path=$p; Exists=$false; Status=''; Signer=''; OS=$false; Sha256=''; Company=''; Product=''; Version='' }
  if (Test-Path -LiteralPath $p -PathType Leaf) {
    $r.Exists = $true
    try { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop; $r.Status = [string]$s.Status; if ($s.SignerCertificate) { $r.Signer = $s.SignerCertificate.Subject }; $r.OS = [bool]$s.IsOSBinary } catch { $r.Status = 'UnknownError' }
    if (__HASH__) { try { $r.Sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash } catch {} }
    try { $v = (Get-Item -LiteralPath $p).VersionInfo; $r.Company = $v.CompanyName; $r.Product = $v.ProductName; $r.Version = $v.FileVersion } catch {}
  }
  [pscustomobject]$r
}) | ConvertTo-Json -Depth 3
""".strip()


class Autoruns(Tool):
    id = "persistence_check"
    tagline = "See everything that starts automatically and spot what doesn't belong."
    section = "thispc"
    order = 20
    basic = ['hide_microsoft']
    name = "Persistence check"
    category = "Forensics"
    icon = "shield"
    view = "autoruns"
    windows_only = True
    description = ("Everything set to start automatically on this PC (Run keys, startup folders, services, tasks, Winlogon, "
                   "debugger hijacks, AppInit, LSA, Active Setup, WMI) with each file's signature and SHA-256 hash, "
                   "and the entries that look suspicious flagged.")
    admin_note = "Some entries (WMI subscriptions, a few protected files) only show when NetworkTools runs as administrator."
    fields = [
        Field("hide_microsoft", "Hide entries signed by Microsoft with no other issue", "bool", True),
        Field("hashes", "Work out SHA-256 hashes", "bool", True),
        Field("drivers", "Include drivers", "bool", False),
        Field("disabled_tasks", "Include disabled scheduled tasks", "bool", False),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        await ctx.progress(0, 3, "Listing everything that starts automatically")
        script = (COLLECT.replace("__DRIVERS__", "$true" if params.get("drivers") else "$false")
                  .replace("__ALLTASKS__", "$true" if params.get("disabled_tasks") else "$false"))
        raw = await ctx.powershell(script, timeout=300)
        entries = []
        for r in raw:
            cmd = r.get("Command") or ""
            if r.get("Category") == "WMI" and cmd.startswith("script:"):
                res = {"image": "", "target": "", "file": "", "args": ""}
            else:
                res = A.resolve(cmd)
            entries.append({"category": r.get("Category"), "location": r.get("Location") or "", "name": r.get("Name") or "",
                            "command": cmd, "enabled": r.get("Enabled") is not False, **res,
                            "key": r.get("Key") or "", "state": r.get("State") or "", "exit_code": r.get("ExitCode"),
                            "last_result": r.get("LastResult"), "run_as": r.get("RunAs") or ""})

        files = sorted({e["file"] for e in entries if e["file"] and ("\\" in e["file"] or "/" in e["file"])})
        await ctx.progress(1, 3, f"Checking signatures of {len(files)} files")
        facts: dict[str, dict[str, Any]] = {}
        if files:
            fd, tmp = tempfile.mkstemp(prefix="nt-autoruns-", suffix=".json", dir=str(config.data_dir()))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(files, fh)
                check = CHECK.replace("__FILE__", tmp.replace("'", "''")).replace("__HASH__", "$true" if params.get("hashes") else "$false")
                for r in await ctx.powershell(check, timeout=900):
                    facts[(r.get("Path") or "").lower()] = r
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

        await ctx.progress(2, 3, "Judging entries")
        judged = []
        for e in entries:
            f = facts.get((e["file"] or "").lower(), {})
            e.update({"missing": bool(e["file"]) and bool(f) and not f.get("Exists"), "sig_status": f.get("Status") or "",
                      "signer": A.signer_name(f.get("Signer") or ""), "os_file": bool(f.get("OS")), "sha256": f.get("Sha256") or "",
                      "company": f.get("Company") or "", "product": f.get("Product") or "", "version": f.get("Version") or ""})
            j = A.judge(e)
            note = M.hands_off(j["category"])
            j["manage"] = {"item": None, "actions": [], "note": note} if note else M.describe(M.autorun_item(j))
            judged.append(j)
        baseline = ctx.db.get_setting("autoruns_baseline")
        seen = set(baseline or [])
        keys = []
        for e in judged:
            k = "|".join(str(e.get(x) or "") for x in ("category", "location", "name", "command")).lower()
            keys.append(k)
            e["new"] = baseline is not None and k not in seen
        ctx.db.set_setting("autoruns_baseline", sorted(seen | set(keys)))
        summary = A.summarize_autoruns(judged)
        summary["new"] = sum(1 for e in judged if e["new"])
        summary["first_scan"] = baseline is None
        shown = [e for e in judged if e["new"] or not (params.get("hide_microsoft") and e["microsoft"] and e["verdict"] == "ok")]
        shown.sort(key=lambda e: ({"bad": 0, "warn": 1, "ok": 2}[e["verdict"]], e["category"], e["name"].lower()))
        summary["hidden_microsoft"] = len(judged) - len(shown)
        await ctx.data("autoruns", {"entries": shown, "summary": summary, "admin": config.is_admin(),
                                    "hashes": bool(params.get("hashes"))})
        await ctx.progress(3, 3, "Done")
        return (f"{summary['total']} autostart entries, {summary['bad']} suspicious, {summary['warn']} worth a look"
                + (f", {summary['new']} new since the last scan" if summary["new"] else "")
                + (f" ({summary['hidden_microsoft']} Microsoft entries hidden)" if summary["hidden_microsoft"] else ""))


for tool in (WindowsArtifacts(), Autoruns()):
    register(tool)
