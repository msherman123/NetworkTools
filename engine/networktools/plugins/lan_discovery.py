from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

from .. import config, identify, netnames, oui
from ..parsers import parse_neighbors
from . import register
from ._util import reverse_dns
from .base import Field, Tool, ToolError

MAX_HOSTS = 1024


class LanDiscovery(Tool):
    id = "lan_discovery"
    tagline = "Find every device on a subnet, with its MAC address, maker and name."
    section = "discover"
    order = 10
    basic = ['network']
    subgroup = "Discovery"
    name = "Host discovery"
    category = "Discovery"
    icon = "lan"
    description = "Sweeps a subnet with ping, then adds MAC addresses and makers from this PC's ARP table and names from DNS, mDNS and NetBIOS."
    fields = [
        Field("network", "Subnet", required=True, placeholder="192.168.1.0/24",
              help="Any IPv4 subnet, up to 1,024 addresses."),
        Field("resolve_names", "Look up device names (DNS, mDNS and NetBIOS)", "bool", True),
        Field("identify", "Identify device types (quick check of a few telling ports)", "bool", True,
              help="Checks 27 ports such as printer, Remote Desktop and cast on each device, so the map can sort it by type."),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        try:
            net = ipaddress.ip_network(params["network"], strict=False)
        except ValueError:
            raise ToolError(f"'{params['network']}' is not a valid subnet") from None
        if net.version != 4:
            raise ToolError("Only IPv4 subnets are supported in this version")
        if net.num_addresses > MAX_HOSTS + 2:
            raise ToolError(f"{net} has {net.num_addresses:,} addresses; the limit is {MAX_HOSTS:,} (/22)")
        hosts = [str(h) for h in net.hosts()]
        argv_one = (["ping", "-n", "1", "-w", "600", "{ip}"] if config.IS_WINDOWS else ["ping", "-c", "1", "-W", "1", "{ip}"])
        await ctx.command([a if a != "{ip}" else f"<each of {len(hosts)} addresses in {net}>" for a in argv_one])
        sem = asyncio.Semaphore(64)
        title = f"Devices on {net}"
        cols = [
            {"key": "ip", "label": "IP address"}, {"key": "hostname", "label": "Host name"}, {"key": "mac", "label": "MAC"},
            {"key": "vendor", "label": "Vendor"}, {"key": "ping", "label": "Answered ping"}, {"key": "owned", "label": "Known"},
        ]
        alive: list[str] = []
        done = 0

        async def probe(ip: str) -> None:
            nonlocal done
            async with sem:
                code, out = await ctx.run_process([a if a != "{ip}" else ip for a in argv_one], stream=False,
                                                  timeout=5, show=False)
                # Windows ping can exit 0 for "Destination host unreachable"; require a real reply
                if code == 0 and "ttl=" in out.lower():
                    alive.append(ip)
                    await ctx.table(title, cols, [
                        {"ip": a, "mac": "…", "vendor": "…", "hostname": "…", "ping": "Yes", "owned": ""}
                        for a in sorted(alive, key=lambda x: ipaddress.ip_address(x))], live=True)
                done += 1
                if done % 16 == 0 or done == len(hosts):
                    await ctx.progress(done, len(hosts), f"{len(alive)} replied")

        await asyncio.gather(*(probe(h) for h in hosts))
        await ctx.log(f"{len(alive)} hosts answered ping")

        neigh_argv = ["arp", "-a"] if config.IS_WINDOWS else ["ip", "neigh"]
        _, neigh_out = await ctx.run_process(neigh_argv, stream=False)
        macs = {n["ip"]: n["mac"] for n in parse_neighbors(neigh_out) if ipaddress.ip_address(n["ip"]) in net}
        found = sorted(set(alive) | set(macs), key=lambda ip: ipaddress.ip_address(ip))
        await ctx.log(f"{len(macs)} addresses in the ARP table; {len(found)} devices in total")

        names: dict[str, str | None] = {}
        local: dict[str, dict[str, Any]] = {}
        if params["resolve_names"]:
            await ctx.log("Looking up names with DNS, mDNS and NetBIOS…")
            results = await asyncio.gather(*(reverse_dns(ip) for ip in found))
            names = dict(zip(found, results))
            local = dict(zip(found, await asyncio.gather(*(netnames.best_name(ip) for ip in found))))

        rows = []
        for ip in found:
            mac = macs.get(ip)
            ln = local.get(ip) or {}
            nb = ln.get("netbios") or {}
            mac = mac or nb.get("mac")
            vendor = oui.lookup(mac) if mac else None
            hostname = names.get(ip) or ln.get("name")
            friendly = (ln.get("name") or names.get(ip) or "").removesuffix(".local") or None
            names[ip] = hostname
            extra = {"name_source": ln.get("source") or ("DNS" if names.get(ip) else None)}
            if nb:
                extra["netbios"] = {k: nb.get(k) for k in ("name", "workgroup", "file_server")}
            dev = ctx.db.upsert_device({"ip": ip, "mac": mac, "vendor": vendor, "hostname": hostname,
                                        "name": friendly, "extra": extra}, "LAN")
            rows.append({"ip": ip, "mac": mac or "—", "vendor": vendor or ("Randomized address" if mac and oui.is_locally_administered(mac) else "—"),
                         "hostname": names.get(ip) or "—", "ping": "Yes" if ip in alive else "No (ARP only)",
                         "owned": "Yes" if dev["owned"] else ""})
        await ctx.table(title, cols, rows)
        if params.get("identify", True) and found:
            await ctx.log(f"Identifying device types on {len(found)} devices…")
            sem = asyncio.Semaphore(128)
            checked = 0

            async def ident(ip: str) -> None:
                nonlocal checked
                await identify.identify(ctx.db, ip, sem, names=False)
                checked += 1
                await ctx.progress(checked, len(found), "Identifying device types")

            await asyncio.gather(*(ident(ip) for ip in found))
        if not oui.available():
            await ctx.log("Tip: run MAC vendor lookup once to download the vendor list, then vendors appear here.")
        return f"{len(found)} devices found on {net}"


register(LanDiscovery())
