"""Firewall rules review (This PC)."""

from __future__ import annotations

from typing import Any

from .. import auditfix, config, fwaudit
from . import register
from .base import Field, Tool


class FirewallRules(Tool):
    id = "firewall_rules"
    name = "Firewall rules review"
    tagline = "See what Windows Firewall lets in, and the rules that expose this PC."
    section = "thispc"
    order = 32
    category = "This PC"
    icon = "shield"
    windows_only = True
    view = "fwrules"
    description = ("Shows each firewall profile (domain, private, public) and every inbound allow rule with its ports, "
                   "addresses and program, and flags rules that open risky ports such as SMB, Remote Desktop or WinRM to "
                   "anyone, allow-all rules and rules for programs that are gone. A flagged rule can be disabled, restricted to "
                   "the local network or deleted (administrator rights; saved first so it can be undone).")
    basic = ["include_builtin", "include_disabled"]
    fields = [
        Field("include_builtin", "Include Windows' built-in rules", "bool", False,
              help="Built-in rules come from Windows features such as File and Printer Sharing."),
        Field("include_disabled", "Include disabled rules", "bool", False),
        Field("include_block", "Include block rules", "bool", False),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        await ctx.progress(0, 2, "Reading firewall profiles and rules")
        data = (await ctx.powershell(fwaudit.COLLECT, timeout=180) or [{}])[0]
        profiles = fwaudit.judge_profiles(data.get("Profiles") or [])
        rules_all = data.get("Rules") or []
        rows = fwaudit.judge_rules(rules_all, include_disabled=bool(params.get("include_disabled")),
                                   include_builtin=bool(params.get("include_builtin")),
                                   include_block=bool(params.get("include_block")))
        auditfix.annotate_rules(rows, rules_all)
        await ctx.progress(1, 2, "Checking each rule")
        await ctx.table("Profiles", [{"key": "status", "label": "Status", "kind": "status"}, {"key": "profile", "label": "Profile"},
                                     {"key": "firewall", "label": "Firewall"}, {"key": "inbound", "label": "Inbound default"},
                                     {"key": "outbound", "label": "Outbound default"}, {"key": "why", "label": "Meaning"}], profiles,
                        hidden=True)
        cols = [{"key": "status", "label": "Status", "kind": "status"}, {"key": "name", "label": "Rule"},
                {"key": "why", "label": "Why"}, {"key": "protocol", "label": "Protocol"}, {"key": "ports", "label": "Local ports"},
                {"key": "from", "label": "From address"}, {"key": "profiles", "label": "Profiles"},
                {"key": "program", "label": "Program"}, {"key": "service", "label": "Service"}, {"key": "group", "label": "Group"},
                {"key": "action", "label": "Action"}, {"key": "enabled", "label": "Enabled"}]
        flagged = [r for r in rows if r["status"] != "OK"]
        await ctx.table(f"Rules to look at ({len(flagged)})", cols, flagged, hidden=True)
        await ctx.table(f"Inbound rules ({len(rows)})", cols, rows, hidden=True)
        await ctx.data("fwrules", {"profiles": profiles, "rules": rows, "admin": config.is_admin(), "total": len(rules_all)})
        await ctx.progress(2, 2, "Done")
        off = [p["profile"] for p in profiles if p["status"] == "Problem"]
        bad = sum(r["status"] == "Problem" for r in rows)
        check = sum(r["status"] == "Check" for r in rows)
        parts = [f"profile problem: {', '.join(off)}" if off else "", f"{bad} risky rule{'s' if bad != 1 else ''}" if bad else "",
                 f"{check} to check" if check else ""]
        lead = ", ".join(p for p in parts if p)
        return (lead or "Nothing exposed") + f" ({len(rows)} inbound rules listed of {len(rules_all)})"


register(FirewallRules())
