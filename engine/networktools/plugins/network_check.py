"""New network check: run on a network you have just joined (hotel, client site, café) to see what it does to
your traffic and what it lets out."""

from __future__ import annotations

import asyncio
from typing import Any

from .. import netcheck
from . import register
from .base import Field, Tool, ToolError

STATUS = {"ok": "OK", "warn": "Check", "bad": "Problem", "info": "Info"}
ORDER = ["Default gateway", "Public address and ISP", "Captive portal", "DNS answers for names that don't exist",
         "DNS to outside servers", "Proxy", "WPAD proxy discovery", "IPv6", "IPv6 routers", "Path MTU", "Clock"]


class NetworkCheck(Tool):
    id = "network_check"
    tagline = "Check a network you just joined for portals, tampering and blocked ports."
    section = "troubleshoot"
    order = 5
    subgroup = "Network"
    name = "New network check"
    category = "Troubleshooting"
    icon = "shield"
    basic = ["ports"]
    description = ("Run when you join a network: public address and ISP, captive portal, DNS tampering, proxies and "
                   "WPAD, IPv6 and rogue routers, path MTU, clock drift and which outbound ports are open.")
    fields = [
        Field("ports", "Outbound ports to test", default=netcheck.DEFAULT_PORTS,
              help="Tested against portquiz.net, which answers on every port. Ranges like 8000-8010 work. Leave empty to skip."),
        Field("mtu_target", "Path MTU target", default="1.1.1.1"),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        try:
            ports = netcheck.parse_ports(params.get("ports") or "")
        except ValueError as e:
            raise ToolError(str(e)) from None
        rows: list[dict[str, str]] = []
        cols = [{"key": "check", "label": "Check"}, {"key": "status", "label": "Status", "kind": "status"},
                {"key": "result", "label": "Result"}, {"key": "detail", "label": "Details"}]
        public_ip = ""

        def ordered() -> list[dict[str, str]]:
            return sorted(({**r, "status": STATUS[r["status"]]} for r in rows),
                          key=lambda r: ORDER.index(r["check"]) if r["check"] in ORDER else 99)

        total = 9
        done = 0

        async def add(coro) -> None:
            nonlocal done, public_ip
            try:
                got = await coro
            except Exception as e:  # a failed check must not stop the others
                got = netcheck.result("Check", "info", "Could not run", str(e)[:200])
            if isinstance(got, tuple):
                got, public_ip = got
            rows.extend(got if isinstance(got, list) else [got])
            done += 1
            await ctx.progress(done, total, f"{done} of {total} checks done")
            await ctx.table("Checks", cols, ordered(), live=True)

        await ctx.log("Running the checks…")
        mtu_target = (params.get("mtu_target") or "1.1.1.1").strip()
        checks = [netcheck.check_gateway(), netcheck.check_public_ip(), netcheck.check_captive(),
                  netcheck.check_dns_hijack(), netcheck.check_dns_intercept(), netcheck.check_proxy(),
                  netcheck.check_ipv6(), netcheck.check_mtu(mtu_target), netcheck.check_clock()]
        port_task = None
        if ports:
            cols_p = [{"key": "port", "label": "Port"}, {"key": "service", "label": "Used for"}, {"key": "result", "label": "Outbound", "kind": "status"}]

            async def show(rs: list[dict[str, Any]]) -> None:
                await ctx.table("Outbound ports", cols_p, rs, live=True)

            port_task = asyncio.create_task(netcheck.outbound_ports(ports, show))
        await asyncio.gather(*(add(c) for c in checks))
        await ctx.table("Checks", cols, ordered())
        blocked: list[int] = []
        if port_task:
            port_rows = await port_task
            await ctx.table("Outbound ports", cols_p, port_rows)
            blocked = [r["port"] for r in port_rows if not r["open"]]
            if len(blocked) == len(port_rows):
                await ctx.log(f"No port reached {netcheck.PORTQUIZ}: the test server may be unreachable from here, "
                              "rather than every port being blocked.")
        problems = sum(1 for r in rows if r["status"] == "bad")
        warns = sum(1 for r in rows if r["status"] == "warn")
        parts = [f"{problems} problem{'s' if problems != 1 else ''}" if problems else "",
                 f"{warns} to check" if warns else "",
                 f"{len(blocked)} of {len(ports)} ports blocked" if ports else ""]
        text = ", ".join(p for p in parts if p) or "All checks passed"
        return (f"Public {public_ip}: " if public_ip else "") + text


register(NetworkCheck())
