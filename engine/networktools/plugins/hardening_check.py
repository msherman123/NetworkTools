"""Hardening check: how well this PC is protected on a network you don't trust, with one-click fixes that can be undone."""

from __future__ import annotations

from typing import Any

from .. import config, hardening
from . import register
from .base import Tool

WORDS = {"ok": "OK", "warn": "Check", "bad": "Problem", "info": "Info"}


class HardeningCheck(Tool):
    id = "hardening_check"
    tagline = "Check this PC's Windows security settings and fix the weak ones."
    section = "thispc"
    order = 30
    name = "Hardening check"
    category = "This PC"
    icon = "shield"
    windows_only = True
    view = "hardening"
    description = ("Checks the Windows settings that matter on networks you don't trust (firewall, LLMNR and NetBIOS, SMBv1 "
                   "and signing, Remote Desktop, Guest account, AutoRun, WDigest and more) and fixes each one with a click. "
                   "Every fix saves an undo in Settings > Data > Backups and undo.")
    admin_note = "Fixes need NetworkTools started as administrator. The check itself works without."
    fields: list = []

    async def run(self, ctx, params: dict[str, Any]) -> str:
        s = (await ctx.powershell(hardening.COLLECT, timeout=120) or [{}])[0]
        rows = hardening.judge(s)
        admin = config.is_admin()
        await ctx.data("hardening", {"rows": rows, "admin": admin})
        bad = sum(r["status"] == "bad" for r in rows)
        warn = sum(r["status"] == "warn" for r in rows)
        fixable = sum(bool(r["fix"]) for r in rows)
        if not bad and not warn:
            return f"All {len(rows)} checks look good"
        parts = [f"{bad} problem{'s' if bad != 1 else ''}" if bad else "", f"{warn} to check" if warn else ""]
        return ", ".join(p for p in parts if p) + (f"; {fixable} can be fixed here" if fixable else "")


register(HardeningCheck())
