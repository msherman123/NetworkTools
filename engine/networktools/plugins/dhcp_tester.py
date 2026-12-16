"""DHCP tester: ask the network for an address on demand and show every DHCP server that answers."""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

from .. import dhcptest
from . import register
from .base import Field, Tool, ToolError
from .tftp_server import active_interfaces


class DhcpTester(Tool):
    id = "dhcp_tester"
    tagline = "Find every DHCP server on a network, rogue ones included, and see exactly what each one hands out."
    section = "utilities"
    order = 30
    subgroup = "Network tests"
    name = "DHCP tester"
    category = "Utilities"
    icon = "router"
    view = "dhcp"
    run_label = "Send DHCP discover"
    basic = ["interface", "expected"]
    note = ("Sends a DHCP discover on the chosen network and lists every server that offers an address, with the IP, "
            "gateway, DNS, lease and options it offers. Use it to catch a rogue DHCP server (a stray home router), to see "
            "why clients get no address or the wrong gateway, to check a new VLAN or DHCP relay, or to spot a full pool "
            "(no offer at all). It never takes an address, and uses a made-up MAC so this PC's own lease is untouched.")
    description = ("Broadcasts a DHCP discover on one interface and collects every offer: server, offered address, mask, "
                   "gateway, DNS, domain, lease, NTP, TFTP and boot options. Flags more than one server, or one you did "
                   "not expect, as possibly rogue.")
    fields = [
        Field("interface", "Network", "select", "", [], options_from="/api/net/interfaces", required=True,
              help="The interface to send the discover from. It needs an IPv4 address."),
        Field("expected", "Expected DHCP servers", "text", "", placeholder="e.g. 192.168.1.1, 10.0.0.5",
              help="Optional. Any other server that answers is flagged as possibly rogue."),
        Field("listen", "Listen for (seconds)", "int", 6, help="Slow relays across a WAN can take a few seconds."),
        Field("mac", "Client MAC", "text", "", placeholder="empty = random",
              help="Leave empty for a random one. Use a real device's MAC to see what that device would be offered "
                   "(a reservation, for example)."),
        Field("hostname", "Host name to send", "text", "", placeholder="optional"),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        iface = str(params.get("interface") or "").strip()
        try:
            ipaddress.IPv4Address(iface)
        except ValueError:
            raise ToolError("Choose the network to test") from None
        choices = {i["value"]: i["label"] for i in active_interfaces()}
        if iface not in choices:
            raise ToolError(f"{iface} is not on an active interface of this PC any more. Refresh Network and choose again.")
        expected = []
        for part in str(params.get("expected") or "").replace(";", ",").replace(" ", ",").split(","):
            if part.strip():
                try:
                    expected.append(str(ipaddress.IPv4Address(part.strip())))
                except ValueError:
                    raise ToolError(f"{part.strip()} is not an IPv4 address") from None
        listen = int(params.get("listen") or 6)
        if not 1 <= listen <= 60:
            raise ToolError("Listen for 1 to 60 seconds")
        mac = None
        if str(params.get("mac") or "").strip():
            try:
                mac = dhcptest.parse_mac(str(params["mac"]))
            except dhcptest.DhcpError as e:
                raise ToolError(str(e)) from None
        await ctx.log(f"Sending DHCP discover from {choices[iface]}, listening {listen} s for offers")
        await ctx.progress(0, 0, f"Listening for offers ({listen} s)")
        loop = asyncio.get_running_loop()
        try:
            res = await loop.run_in_executor(None, lambda: dhcptest.discover(
                iface, mac=mac, listen=listen, hostname=str(params.get("hostname") or "").strip()))
        except dhcptest.DhcpError as e:
            raise ToolError(str(e)) from None
        offers = res["offers"]
        findings = dhcptest.judge(offers, expected)
        await ctx.log(f"Client MAC {res['mac']}, transaction {res['xid']}: {len(offers)} offer(s)")
        for f in findings:
            await ctx.log(("WARNING: " if f["level"] != "ok" else "") + f["text"])
        await ctx.data("dhcp", {"interface": choices[iface], "mac": res["mac"], "xid": res["xid"], "expected": expected,
                                "offers": offers, "findings": findings, "listen": listen})
        cols = [{"key": "server", "label": "Server"}, {"key": "offered_ip", "label": "Offered IP"}, {"key": "mask", "label": "Mask"},
                {"key": "gateway", "label": "Gateway"}, {"key": "dns", "label": "DNS"}, {"key": "domain", "label": "Domain"},
                {"key": "lease", "label": "Lease"}, {"key": "relay", "label": "Via relay"}, {"key": "tftp", "label": "TFTP"},
                {"key": "bootfile", "label": "Boot file"}]
        await ctx.table("DHCP offers", cols, offers, hidden=True)
        opts = [{"server": o["server"], **x} for o in offers for x in o["options"]]
        await ctx.table("Options", [{"key": "server", "label": "Server"}, {"key": "code", "label": "Code"},
                                    {"key": "name", "label": "Option"}, {"key": "value", "label": "Value"}], opts, hidden=True)
        servers = sorted({o["server"] for o in offers})
        if not offers:
            return "No DHCP server answered"
        if len(servers) > 1 or any(f["level"] == "bad" for f in findings):
            return f"{len(servers)} DHCP server(s) answered: {', '.join(servers)} (check for a rogue server)"
        return f"1 DHCP server answered: {servers[0]} offered {offers[0]['offered_ip']}"


register(DhcpTester())
