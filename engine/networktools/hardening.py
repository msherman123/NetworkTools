"""Hardening check: Windows settings that matter on networks you don't trust, each with a one-click Fix.

Every Fix first writes a backup (Settings > Data > Backups and undo) holding a PowerShell script that puts the old
value back, so a fix can be undone like any clean-up action."""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any, Callable

from . import config

COLLECT = r"""
$o = [ordered]@{}
function RegVal($path, $name) { try { (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { $null } }
$o.fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object { [ordered]@{ Name = [string]$_.Name; Enabled = [bool]($_.Enabled -eq 'True' -or $_.Enabled -eq 1 -or $_.Enabled -eq $true) } })
$o.llmnr = RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
$o.netbios = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' -ErrorAction SilentlyContinue | ForEach-Object { [ordered]@{ Description = [string]$_.Description; SettingID = [string]$_.SettingID; Option = [int]$_.TcpipNetbiosOptions } })
try { $smb = Get-SmbServerConfiguration -ErrorAction Stop; $o.smb1 = [bool]$smb.EnableSMB1Protocol; $o.smbsign = [bool]$smb.RequireSecuritySignature } catch { $o.smb1 = $null; $o.smbsign = $null }
$o.rdp_off = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$o.nla = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
try { $mp = Get-MpComputerStatus -ErrorAction Stop; $o.defender = [ordered]@{ RealTime = [bool]$mp.RealTimeProtectionEnabled; Antivirus = [bool]$mp.AntivirusEnabled; SigAge = [int]$mp.AntivirusSignatureAge } } catch { $o.defender = $null }
$g = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
$o.guest = if ($g) { [ordered]@{ Name = [string]$g.Name; SID = [string]$g.SID.Value; Enabled = [bool]$g.Enabled } } else { $null }
$o.uac = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
$o.autorun = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
$rr = Get-Service -Name RemoteRegistry -ErrorAction SilentlyContinue
$o.remreg = if ($rr) { [ordered]@{ Status = [string]$rr.Status; StartType = [string]$rr.StartType } } else { $null }
$o.wdigest = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
try { $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop; $o.bitlocker = [string]$bl.ProtectionStatus } catch { $o.bitlocker = $null }
$o | ConvertTo-Json -Depth 4
"""

KEYS = {
    "llmnr": (r"HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 0),
    "nla": (r"HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication", 1),
    "autorun": (r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 255),
    "wdigest": (r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential", 0),
}
NETBT = r"HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_"
GUID = re.compile(r"^\{[0-9A-Fa-f-]{36}\}$")
SID = re.compile(r"^S-1-5-21-[\d-]+-501$")
START_TYPES = {"Automatic", "Manual", "Disabled", "AutomaticDelayedStart"}


class HardeningError(Exception):
    pass


def _row(cid: str, title: str, status: str, current: str, detail: str, fix: str = "") -> dict[str, Any]:
    return {"id": cid, "title": title, "status": status, "current": current, "detail": detail, "fix": fix}


def judge(s: dict[str, Any]) -> list[dict[str, Any]]:
    """Turn the collected settings into findings, worst first within the fixed order below."""
    out = []
    fw = s.get("fw") or []
    off = [p["Name"] for p in fw if not p.get("Enabled")]
    if fw:
        out.append(_row("firewall", "Windows Firewall", "bad" if off else "ok",
                        f"Off for {', '.join(off)}" if off else "On for every profile",
                        "With the firewall off, every listening program is reachable from the network you are on.",
                        "Turn the firewall on for every profile" if off else ""))
    llmnr = s.get("llmnr")
    out.append(_row("llmnr", "LLMNR name lookups", "ok" if llmnr == 0 else "warn", "Off" if llmnr == 0 else "On (Windows default)",
                    "Poisoning tools answer LLMNR lookups to capture your Windows password hash (see Spoofing detector).",
                    "" if llmnr == 0 else "Turn LLMNR off (group policy setting)"))
    nb = s.get("netbios") or []
    on = [a for a in nb if a.get("Option") != 2]
    if nb:
        out.append(_row("netbios", "NetBIOS over TCP/IP", "warn" if on else "ok",
                        f"On for {len(on)} adapter{'s' if len(on) != 1 else ''}" if on else "Off on every adapter",
                        "NBT-NS has the same password-hash risk as LLMNR and is rarely needed on modern networks.",
                        "Turn NetBIOS off on every adapter" if on else ""))
    if s.get("smb1") is not None:
        out.append(_row("smb1", "SMB version 1 server", "bad" if s["smb1"] else "ok", "On" if s["smb1"] else "Off",
                        "SMBv1 is the protocol WannaCry spread through. Nothing current needs it.",
                        "Turn SMBv1 off" if s["smb1"] else ""))
    if s.get("smbsign") is not None:
        out.append(_row("smbsign", "SMB signing required", "ok" if s["smbsign"] else "warn", "Yes" if s["smbsign"] else "No",
                        "Without signing, file-sharing sessions to this PC can be relayed by an attacker on the network.",
                        "" if s["smbsign"] else "Require SMB signing"))
    rdp_on = s.get("rdp_off") == 0
    nla = s.get("nla")
    if rdp_on:
        out.append(_row("nla", "Remote Desktop sign-in", "ok" if nla == 1 else "bad",
                        "On, with Network Level Authentication" if nla == 1 else "On, without Network Level Authentication",
                        "Without NLA, anyone who can reach port 3389 gets the Windows sign-in screen and its bugs.",
                        "" if nla == 1 else "Require Network Level Authentication"))
    else:
        out.append(_row("rdp", "Remote Desktop", "ok", "Off", "Nobody can connect to this PC with Remote Desktop."))
    d = s.get("defender")
    if d is not None:
        good = d.get("RealTime") and d.get("Antivirus")
        age = d.get("SigAge")
        out.append(_row("defender", "Microsoft Defender", "ok" if good and (age or 0) <= 7 else "warn" if good else "bad",
                        ("Real-time protection on" if good else "Real-time protection off") + (f", signatures {age} days old" if age else ""),
                        "Another antivirus may be in charge, in which case Defender shows as off." if not good else ""))
    g = s.get("guest")
    if g:
        out.append(_row("guest", "Guest account", "bad" if g.get("Enabled") else "ok", "Enabled" if g.get("Enabled") else "Disabled",
                        "The Guest account lets people use this PC and its shares without a password.",
                        "Disable the Guest account" if g.get("Enabled") else ""))
    uac = s.get("uac")
    out.append(_row("uac", "User Account Control", "ok" if uac != 0 else "bad", "On" if uac != 0 else "Off",
                    "With UAC off, every program you run has full control of Windows." if uac == 0 else ""))
    ar = s.get("autorun")
    out.append(_row("autorun", "AutoRun for USB drives and discs", "ok" if ar == 255 else "warn",
                    "Off for every drive" if ar == 255 else "Not turned off by policy",
                    "AutoRun starts programs from inserted media; a classic way malware arrives on a USB stick.",
                    "" if ar == 255 else "Turn AutoRun off for every drive"))
    rr = s.get("remreg")
    if rr:
        running = rr.get("Status") == "Running"
        out.append(_row("remreg", "Remote Registry service", "warn" if running or rr.get("StartType") == "Automatic" else "ok",
                        f"{rr.get('Status')}, starts {rr.get('StartType', '').lower()}",
                        "Lets other computers read and change this PC's registry over the network.",
                        "Stop it and set it to Disabled" if running or rr.get("StartType") != "Disabled" else ""))
    wd = s.get("wdigest")
    out.append(_row("wdigest", "WDigest plain-text passwords", "bad" if wd == 1 else "ok", "On" if wd == 1 else "Off",
                    "When on, Windows keeps your password in memory in plain text, where credential-dumping tools read it.",
                    "Turn WDigest caching off" if wd == 1 else ""))
    bl = s.get("bitlocker")
    if bl is not None:
        out.append(_row("bitlocker", "BitLocker on the system drive", "ok" if bl == "On" else "warn", bl,
                        "" if bl == "On" else "A lost or stolen laptop can be read by anyone without drive encryption."))
    else:
        out.append(_row("bitlocker", "BitLocker on the system drive", "info", "Unknown",
                        "Windows only shows BitLocker status to administrators."))
    return out


def _ps_value(v: Any) -> str:
    if v is None:
        return "$null"
    if isinstance(v, bool):
        return "$true" if v else "$false"
    if isinstance(v, int):
        return str(v)
    raise HardeningError("Unexpected value in the current settings")


def _reg_set(path: str, name: str, value: int) -> str:
    return (f"New-Item -Path '{path}' -Force -ErrorAction SilentlyContinue | Out-Null; "
            f"Set-ItemProperty -LiteralPath '{path}' -Name '{name}' -Value {int(value)} -Type DWord")


def _reg_restore(path: str, name: str, old: Any) -> str:
    if old is None:
        return f"Remove-ItemProperty -LiteralPath '{path}' -Name '{name}' -ErrorAction SilentlyContinue"
    return f"Set-ItemProperty -LiteralPath '{path}' -Name '{name}' -Value {int(old)} -Type DWord"


def plan(cid: str, s: dict[str, Any]) -> tuple[str, str]:
    """(fix script, undo script) for one finding, from the settings as they are now."""
    if cid in KEYS:
        path, name, value = KEYS[cid]
        return _reg_set(path, name, value), _reg_restore(path, name, s.get(cid))
    if cid == "firewall":
        profiles = [p for p in s.get("fw") or [] if p.get("Name") in ("Domain", "Private", "Public")]
        fix = "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"
        undo = "; ".join(f"Set-NetFirewallProfile -Profile {p['Name']} -Enabled {'True' if p.get('Enabled') else 'False'}" for p in profiles)
        return fix, undo or "# nothing to undo"
    if cid == "netbios":
        fixes, undos = [], []
        for a in s.get("netbios") or []:
            gid = a.get("SettingID") or ""
            if not GUID.match(gid):
                continue
            fixes.append(_reg_set(NETBT + gid, "NetbiosOptions", 2))
            undos.append(_reg_restore(NETBT + gid, "NetbiosOptions", int(a.get("Option") or 0)))
        if not fixes:
            raise HardeningError("No network adapter to change")
        return "; ".join(fixes), "; ".join(undos)
    if cid == "smb1":
        return ("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
                f"Set-SmbServerConfiguration -EnableSMB1Protocol {_ps_value(bool(s.get('smb1')))} -Force")
    if cid == "smbsign":
        return ("Set-SmbServerConfiguration -RequireSecuritySignature $true -Force",
                f"Set-SmbServerConfiguration -RequireSecuritySignature {_ps_value(bool(s.get('smbsign')))} -Force")
    if cid == "guest":
        g = s.get("guest") or {}
        sid = g.get("SID") or ""
        if not SID.match(sid):
            raise HardeningError("Could not identify the Guest account")
        return f"Disable-LocalUser -SID '{sid}'", (f"Enable-LocalUser -SID '{sid}'" if g.get("Enabled") else "# it was already disabled")
    if cid == "remreg":
        rr = s.get("remreg") or {}
        start = rr.get("StartType") or "Manual"
        if start not in START_TYPES:
            start = "Manual"
        fix = "Stop-Service -Name RemoteRegistry -Force -ErrorAction SilentlyContinue; Set-Service -Name RemoteRegistry -StartupType Disabled"
        undo = f"Set-Service -Name RemoteRegistry -StartupType {start if start != 'AutomaticDelayedStart' else 'Automatic'}"
        if rr.get("Status") == "Running":
            undo += "; Start-Service -Name RemoteRegistry"
        return fix, undo
    raise HardeningError("This item has no automatic fix")


Runner = Callable[[str], tuple[int, str]]


def run_ps(script: str, timeout: float = 120) -> tuple[int, str]:
    """Run a PowerShell script through a temporary .ps1 file (no command-line quoting or length limits)."""
    import os
    import tempfile

    from .plugins.base import PS_PREFIX

    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    folder = config.data_dir() / "scripts"
    folder.mkdir(parents=True, exist_ok=True)
    fd, path = tempfile.mkstemp(prefix="hardening-", suffix=".ps1", dir=str(folder))
    with os.fdopen(fd, "w", encoding="utf-8-sig") as fh:
        fh.write(PS_PREFIX + "\n" + script)
    argv = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path]
    try:
        r = subprocess.run(argv, capture_output=True, timeout=timeout, **kwargs)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HardeningError(f"Could not run PowerShell: {e}") from None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")


def collect(runner: Runner | None = None) -> dict[str, Any]:
    from .plugins.base import parse_ps_json

    code, out = (runner or run_ps)(COLLECT)
    try:
        return (parse_ps_json(out) or [{}])[0]
    except ValueError:
        raise HardeningError(f"PowerShell returned something unexpected: {out[-300:]}") from None


def fix(cid: str, runner: Runner | None = None, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    """Apply one fix, after saving an undo script as a backup. Needs administrator rights."""
    from . import manage

    runner = runner or run_ps
    if not config.IS_WINDOWS:
        raise HardeningError("Hardening fixes change Windows settings, so they only run on Windows")
    if not config.is_admin():
        raise HardeningError("This change needs administrator rights. Use Restart as administrator in Settings > Add-ons.")
    before = (collector or (lambda: collect(runner)))()
    row = next((r for r in judge(before) if r["id"] == cid), None)
    if row is None or not row["fix"]:
        raise HardeningError("Nothing to fix here any more")
    script, undo = plan(cid, before)
    item = {"kind": "hardening", "name": row["title"], "check": cid}
    d = manage._new_backup(item, "fix")
    (d / "undo.ps1").write_text(undo, "utf-8")
    (d / "before.json").write_text(json.dumps(before, indent=2), "utf-8")
    bid = manage._write_manifest(d, item, "fix", f"{row['fix']} ({row['current']} before)")
    code, out = runner("$ErrorActionPreference = 'Stop'; " + script)
    if code != 0 or manage._access_denied(out):
        import shutil

        shutil.rmtree(d, ignore_errors=True)
        raise HardeningError("Windows refused the change: " + (out.strip().splitlines() or ["no reason given"])[-1][:300])
    after = next((r for r in judge((collector or (lambda: collect(runner)))()) if r["id"] == cid), row)
    return {"ok": True, "message": f"{row['fix']}: done. Undo it any time in Settings > Data > Backups and undo.",
            "backup": bid, "commands": [script], "row": after}


def undo(d: Any, runner: Runner | None = None) -> dict[str, Any]:
    """Run a hardening backup's undo script (called from manage.restore)."""
    script = (d / "undo.ps1").read_text("utf-8")
    code, out = (runner or run_ps)("$ErrorActionPreference = 'Stop'; " + script)
    if code != 0:
        raise HardeningError("Windows refused to put the old setting back: " + (out.strip().splitlines() or [""])[-1][:300])
    return {"message": "Put the old setting back.", "command": script}
