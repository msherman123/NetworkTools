"""Firewall rules review: what Windows Defender Firewall lets in, and which rules expose this PC.

COLLECT reads the three profiles and every inbound rule with its port, address and program filters in one
PowerShell call (the -All filter lists are joined by InstanceID, which is far faster than asking per rule).
judge_profiles() and judge_rules() turn that into rows; no change is made here. The fixes offered for flagged
rules (Disable, Restrict to local network, Delete) live in auditfix.py."""

from __future__ import annotations

import ntpath
import os
from typing import Any

from . import config

COLLECT = r"""
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ Name = [string]$_.Name; Enabled = [string]$_.Enabled; DefaultInboundAction = [string]$_.DefaultInboundAction;
    DefaultOutboundAction = [string]$_.DefaultOutboundAction; AllowLocalFirewallRules = [string]$_.AllowLocalFirewallRules } })
$ports = @{}; Get-NetFirewallPortFilter -All -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object { $ports[$_.InstanceID] = $_ }
$addrs = @{}; Get-NetFirewallAddressFilter -All -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object { $addrs[$_.InstanceID] = $_ }
$apps = @{}; Get-NetFirewallApplicationFilter -All -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object { $apps[$_.InstanceID] = $_ }
$svcs = @{}; Get-NetFirewallServiceFilter -All -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object { $svcs[$_.InstanceID] = $_ }
$rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -ErrorAction SilentlyContinue | ForEach-Object {
  $id = $_.InstanceID; $p = $ports[$id]; $a = $addrs[$id]; $ap = $apps[$id]; $sv = $svcs[$id]
  [pscustomobject]@{ Id = [string]$_.Name; Name = [string]$_.DisplayName; Group = [string]$_.Group; DisplayGroup = [string]$_.DisplayGroup;
    Enabled = [string]$_.Enabled; Action = [string]$_.Action; Profile = [string]$_.Profile; EdgeTraversal = [string]$_.EdgeTraversalPolicy;
    Source = [string]$_.PolicyStoreSourceType; Protocol = [string]$p.Protocol; LocalPort = (@($p.LocalPort) -join ',');
    RemoteAddress = (@($a.RemoteAddress) -join ','); Program = [string]$ap.Program; Service = [string]$sv.Service }
})
[pscustomobject]@{ Profiles = $profiles; Rules = $rules } | ConvertTo-Json -Depth 4
"""

# Ports that should not be open to everyone on a network you don't trust.
RISKY = {"21": "FTP", "23": "Telnet", "135": "RPC", "137": "NetBIOS", "138": "NetBIOS", "139": "NetBIOS",
         "445": "SMB file sharing", "1433": "SQL Server", "3306": "MySQL", "3389": "Remote Desktop",
         "5432": "PostgreSQL", "5900": "VNC", "5985": "WinRM", "5986": "WinRM", "22": "SSH"}
ANY = {"", "any", "*"}


def _any(value: Any) -> bool:
    return str(value or "").strip().lower() in ANY


def _ports(value: str) -> list[str]:
    return [p.strip() for p in str(value or "").split(",") if p.strip()]


def builtin(rule: dict[str, Any]) -> bool:
    """Rules Windows ships with keep a resource string ("@FirewallAPI.dll,-28502") in Group."""
    return str(rule.get("Group") or "").startswith("@")


def judge_profiles(profiles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for p in profiles:
        on = str(p.get("Enabled", "")).lower() in ("true", "1")
        inbound = str(p.get("DefaultInboundAction") or "NotConfigured")
        status = "Problem" if not on or inbound.lower() == "allow" else "OK"
        why = ("Firewall is off for this profile" if not on
               else "Anything not blocked by a rule is let in" if inbound.lower() == "allow"
               else "Blocks inbound traffic unless a rule allows it")
        rows.append({"status": status, "profile": p.get("Name") or "", "firewall": "On" if on else "Off",
                     "inbound": "Block" if inbound.lower() in ("block", "notconfigured") else inbound,
                     "outbound": str(p.get("DefaultOutboundAction") or "Allow").replace("NotConfigured", "Allow"), "why": why})
    return rows


def _program_missing(path: str) -> bool:
    if not path or _any(path) or path.lower() == "system" or not config.IS_WINDOWS:
        return False
    return not os.path.exists(os.path.expandvars(path))


def judge_rules(rules: list[dict[str, Any]], *, include_disabled: bool = False, include_builtin: bool = False,
                include_block: bool = False) -> list[dict[str, Any]]:
    """Inbound rules as rows, worst first. Only enabled allow rules count unless asked."""
    rows = []
    for r in rules:
        enabled = str(r.get("Enabled", "")).lower() in ("true", "1")
        allow = str(r.get("Action", "")).lower() == "allow"
        if (not enabled and not include_disabled) or (not allow and not include_block) or (builtin(r) and not include_builtin):
            continue
        profile = str(r.get("Profile") or "Any")
        public = profile.lower() in ("any", "all") or "public" in profile.lower()
        anyport, anyaddr, anyprog = _any(r.get("LocalPort")), _any(r.get("RemoteAddress")), _any(r.get("Program"))
        proto = str(r.get("Protocol") or "Any")
        risky = sorted({f"{p} ({RISKY[p]})" for p in _ports(r.get("LocalPort")) if p in RISKY})
        bad: list[str] = []
        check: list[str] = []
        if enabled and allow:
            if anyport and anyaddr and anyprog and _any(r.get("Service")) and proto.lower() in ANY:
                bad.append("Lets in any traffic, on any port, from anywhere")
            elif anyport and anyaddr and anyprog:
                check.append(f"Any {proto} port from anywhere")
            if risky and anyaddr and public:
                bad.append(f"{', '.join(risky)} open to any address on public networks")
            elif risky and anyaddr:
                check.append(f"{', '.join(risky)} open to any address")
            elif anyaddr and public and not bad:
                check.append("Applies on public networks to any address")
            if str(r.get("EdgeTraversal", "")).lower() not in ("", "block"):
                check.append("Edge traversal lets traffic in through NAT (Teredo)")
            if _program_missing(str(r.get("Program") or "")):
                check.append("Its program is no longer on this PC")
        status = "Problem" if bad else "Check" if check else "OK"
        program = str(r.get("Program") or "")
        rows.append({
            "status": status, "id": str(r.get("Id") or ""), "name": r.get("Name") or "(no name)", "group": r.get("DisplayGroup") or "",
            "action": "Allow" if allow else "Block", "enabled": "Yes" if enabled else "No",
            "profiles": profile, "protocol": proto, "ports": "Any" if anyport else str(r.get("LocalPort")),
            "from": "Any" if anyaddr else str(r.get("RemoteAddress")),
            "program": "Any" if anyprog else (ntpath.basename(program) or program), "program_path": "" if anyprog else program,
            "service": "" if _any(r.get("Service")) else str(r.get("Service")),
            "builtin": builtin(r), "why": "; ".join(bad + check) or "—",
        })
    order = {"Problem": 0, "Check": 1, "OK": 2}
    rows.sort(key=lambda x: (order[x["status"]], x["builtin"], x["name"].lower()))
    return rows
