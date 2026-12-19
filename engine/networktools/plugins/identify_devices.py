from __future__ import annotations

import asyncio
from typing import Any

from .. import identify
from . import register
from .base import Field, Tool, ToolError
from .port_scan import scan_targets


class IdentifyDevices(Tool):
    id = "identify_devices"
    name = "Identify devices"
    tagline = "Work out what unknown devices are from a quick port check and their names."
    description = ("Checks 27 telling ports (printer, Remote Desktop, cast, NAS, iPhone sync and more) and looks up "
                   "names with mDNS and NetBIOS, then sorts each device into a type on the network map.")
    category = "Discovery"
    section = "discover"
    subgroup = "Discovery"
    order = 35
    icon = "discover"
    basic = ["target"]
    fields = [
        Field("target", "Devices", required=True, placeholder="192.168.1.20, 192.168.1.30-40 or 192.168.1.0/24",
              help="Addresses, ranges or a subnet, separated by commas."),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        ips: list[str] = []
        for part in (params.get("target") or "").split(","):
            if part.strip():
                try:
                    ips += [ip for ip in scan_targets(part.strip()) if ip not in ips]
                except ValueError as e:
                    raise ToolError(str(e)) from None
        if not ips:
            raise ToolError("Give at least one address")
        if len(ips) > 1024:
            raise ToolError("That is more than 1,024 addresses")
        await ctx.log(f"Checking {len(identify.QUICK_PORTS)} ports and names on {len(ips)} address{'es' if len(ips) != 1 else ''}…")
        sem = asyncio.Semaphore(128)
        cols = [{"key": "ip", "label": "IP address"}, {"key": "name", "label": "Name"}, {"key": "type", "label": "Looks like"},
                {"key": "ports", "label": "Open ports"}, {"key": "why", "label": "Why"}]
        rows: list[dict[str, Any]] = []
        done = 0

        async def one(ip: str) -> None:
            nonlocal done
            dev = await identify.identify(ctx.db, ip, sem)
            ex = dev.get("extra") or {}
            g = ex.get("guess") or {}
            rows.append({"ip": ip, "name": dev.get("name") or dev.get("hostname") or "—", "type": TYPE_LABEL.get(g.get("type"), "Not sure"),
                         "ports": ", ".join(str(p["port"]) for p in ex.get("quick_ports") or []) or "—", "why": g.get("why") or "—"})
            done += 1
            await ctx.progress(done, len(ips), ip)

        await asyncio.gather(*(one(ip) for ip in ips))
        rows.sort(key=lambda r: tuple(int(x) for x in r["ip"].split(".")))
        await ctx.table("What each device looks like", cols, rows)
        sure = sum(1 for r in rows if r["type"] != "Not sure")
        return f"Identified {sure} of {len(rows)} device{'s' if len(rows) != 1 else ''}"


TYPE_LABEL = {"infra": "Network gear", "server": "Server or storage", "computer": "Computer", "phone": "Phone or tablet",
              "printer": "Printer", "iot": "Smart home or media"}

register(IdentifyDevices())
