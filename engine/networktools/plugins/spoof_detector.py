"""Spoofing detector: looks for name-poisoning tools (LLMNR / NBT-NS / mDNS), a gateway MAC that changed or is
shared (ARP spoofing) and addresses used by two devices at once."""

from __future__ import annotations

import asyncio
from typing import Any

from .. import config, netcheck, spoof
from ..parsers import parse_neighbors
from . import register
from .base import Field, Tool

STATUS = {"ok": "OK", "warn": "Check", "bad": "Problem", "info": "Info"}
SETTING = "spoof_gateways"


class SpoofDetector(Tool):
    id = "spoof_detector"
    tagline = "Look for spoofing and name-poisoning attacks on the local network."
    section = "discover"
    order = 40
    subgroup = "Threats"
    name = "Spoofing detector"
    category = "Discovery"
    icon = "alert"
    basic = ["rounds"]
    description = ("Checks the local network for name-poisoning tools that steal Windows password hashes (LLMNR, "
                   "NBT-NS, mDNS), a gateway whose MAC changed or is shared (ARP spoofing) and duplicate addresses.")
    fields = [
        Field("rounds", "Bait queries per protocol", "int", 3,
              help="Each round asks for a new random name that no real device has. Poisoning tools answer anyway."),
        Field("trust_gateway", "Trust the current gateway MAC", "bool", False,
              help="Use after replacing the router: remembers its new MAC as the right one."),
        Field("alert", "Add an alert when something is found", "bool", True),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        loop = asyncio.get_running_loop()
        rounds = max(1, min(int(params.get("rounds") or 3), 10))
        rows: list[dict[str, str]] = []
        cols = [{"key": "check", "label": "Check"}, {"key": "status", "label": "Status", "kind": "status"},
                {"key": "result", "label": "Result"}, {"key": "detail", "label": "Details"}]

        async def show(live: bool = True) -> None:
            await ctx.table("Findings", cols, [{**r, "status": STATUS[r["status"]]} for r in rows], live=live)

        # 1. name-poisoning bait
        await ctx.log(f"Asking LLMNR, NBT-NS and mDNS for {rounds} random names that do not exist…")
        responders: dict[str, dict[str, Any]] = {}
        errors: dict[str, str] = {}
        total = rounds * 3 + 2
        step = 0
        for r in range(rounds):
            name = spoof.bait_name()
            results = await asyncio.gather(*(loop.run_in_executor(None, spoof.probe, kind, name) for kind in ("LLMNR", "NBT-NS", "mDNS")))
            for kind, answers in zip(("LLMNR", "NBT-NS", "mDNS"), results):
                step += 1
                for a in answers:
                    if "error" in a:
                        errors[kind] = a["error"]
                        continue
                    hit = responders.setdefault(a["from"], {"protocols": set(), "names": set(), "answers": set()})
                    hit["protocols"].add(kind)
                    hit["names"].add(name)
                    hit["answers"].update(a["answers"])
                    await ctx.log(f"{a['from']} answered {kind} for {name} (which does not exist)")
            await ctx.progress(step, total, f"Bait round {r + 1} of {rounds}")
        if responders:
            for ip, h in sorted(responders.items()):
                rows.append({"check": "Name poisoning", "status": "bad",
                             "result": f"{ip} answers {', '.join(sorted(h['protocols']))} for names that do not exist",
                             "detail": "This is how Responder-style tools capture Windows password hashes. Find the device "
                                       "(Host dossier on " + ip + "), and turn off LLMNR and NetBIOS over TCP/IP on PCs "
                                       "(Hardening check)."})
        else:
            rows.append({"check": "Name poisoning", "status": "ok",
                         "result": f"No answers to {rounds * 3} bait queries", "detail": "No LLMNR, NBT-NS or mDNS poisoner seen."})
        for kind, err in errors.items():
            rows.append({"check": f"{kind} bait", "status": "info", "result": "Could not send", "detail": err[:200]})
        await show()

        # 2. gateway MAC
        gateways = await netcheck.default_gateways()
        for gw in gateways:
            ping = ["ping", "-n", "1", "-w", "1000", gw] if config.IS_WINDOWS else ["ping", "-c", "1", "-W", "1", gw]
            await netcheck.run(ping, 5)  # puts the gateway in the ARP table
        _, arp = await netcheck.run(["arp", "-a"] if config.IS_WINDOWS else ["ip", "neigh"])
        neighbors = parse_neighbors(arp)
        baseline: dict[str, str] = dict(ctx.db.get_setting(SETTING, {}) or {})
        changed = False
        for gw in gateways:
            for f in spoof.gateway_findings(gw, neighbors, {} if params.get("trust_gateway") else baseline):
                rows.append({"check": "Gateway MAC", **f})
            mac = next((n["mac"] for n in neighbors if n["ip"] == gw), "")
            if mac and (params.get("trust_gateway") or gw not in baseline):
                baseline[gw] = mac
                changed = True
        if not gateways:
            rows.append({"check": "Gateway MAC", "status": "info", "result": "No default gateway", "detail": ""})
        if changed:
            ctx.db.set_setting(SETTING, baseline)
        step += 1
        await ctx.progress(step, total, "Gateway checked")
        await show()

        # 3. duplicate addresses
        dups = spoof.duplicate_ips(ctx.db.query("SELECT ip, mac, last_seen FROM devices WHERE ip IS NOT NULL AND mac IS NOT NULL"))
        if config.IS_WINDOWS:
            try:
                mine = await ctx.powershell("@(Get-NetIPAddress -AddressState Duplicate -ErrorAction SilentlyContinue | "
                                            "Select-Object IPAddress, InterfaceAlias) | ConvertTo-Json", show=False)
            except Exception:
                mine = []
            for m in mine:
                if m.get("IPAddress"):
                    rows.append({"check": "Duplicate address", "status": "bad",
                                 "result": f"Windows reports this PC's {m['IPAddress']} is also used by another device",
                                 "detail": f"On {m.get('InterfaceAlias')}. Renew the DHCP lease (Network settings)."})
        for d in dups:
            rows.append({"check": "Duplicate address", "status": "warn", "result": f"{d['ip']} is used by {len(d['macs'])} devices",
                         "detail": ", ".join(d["macs"]) + ". Seen with both MACs within 15 minutes: a misconfigured device "
                                                         "or someone impersonating it."})
        if not dups and not any(r["check"] == "Duplicate address" for r in rows):
            rows.append({"check": "Duplicate address", "status": "ok", "result": "None seen",
                         "detail": "Based on devices found by discovery and Network watch."})
        step += 1
        await ctx.progress(total, total, "Done")
        await show(live=False)

        bad = [r for r in rows if r["status"] == "bad"]
        if bad and params.get("alert"):
            for r in bad:
                ctx.db.add_alert("spoof", r["result"], r["detail"], "bad", f"spoof:{r['result']}")
        warns = sum(1 for r in rows if r["status"] == "warn")
        if bad:
            return f"{len(bad)} problem{'s' if len(bad) != 1 else ''} found: " + bad[0]["result"]
        return f"Nothing suspicious" + (f" ({warns} to check)" if warns else "")


register(SpoofDetector())
