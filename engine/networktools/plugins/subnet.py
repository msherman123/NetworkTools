from __future__ import annotations

import ipaddress
from typing import Any

from . import register
from .base import Field, Tool, ToolError


def subnet_info(cidr: str) -> dict[str, Any]:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        raise ToolError(f"'{cidr}' is not a valid network, for example 192.168.1.0/24") from None
    info: dict[str, Any] = {
        "network": str(net.network_address),
        "prefix": f"/{net.prefixlen}",
        "addresses": net.num_addresses,
        "private": net.is_private,
    }
    if net.version == 4:
        info["netmask"] = str(net.netmask)
        info["wildcard"] = str(net.hostmask)
        info["broadcast"] = str(net.broadcast_address) if net.prefixlen < 31 else "—"
        if net.prefixlen >= 31:
            hosts = list(net)
            info["usable"] = net.num_addresses
        else:
            hosts = [net.network_address + 1, net.broadcast_address - 1]
            info["usable"] = net.num_addresses - 2
        info["first_host"] = str(hosts[0])
        info["last_host"] = str(hosts[-1])
    return info


class SubnetCalculator(Tool):
    id = "subnet"
    tagline = "Work out the address range, mask and broadcast address of any subnet."
    section = "utilities"
    order = 10
    basic = ['cidr']
    subgroup = "Utilities"
    name = "Subnet calculator"
    category = "Utilities"
    icon = "subnet"
    description = "Network address, mask, broadcast and usable host range for any subnet."
    fields = [Field("cidr", "Network", required=True, placeholder="192.168.1.0/24 or 10.0.0.5/255.255.255.0")]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        info = subnet_info(params["cidr"])
        labels = {"network": "Network address", "prefix": "Prefix", "netmask": "Subnet mask", "wildcard": "Wildcard mask",
                  "broadcast": "Broadcast", "first_host": "First host", "last_host": "Last host",
                  "addresses": "Total addresses", "usable": "Usable hosts", "private": "Private range"}
        rows = [{"field": labels[k], "value": ("Yes" if v else "No") if isinstance(v, bool) else v}
                for k, v in info.items() if k in labels]
        await ctx.table("Subnet", [{"key": "field", "label": "Field"}, {"key": "value", "label": "Value"}], rows)
        return f"{info['network']}{info['prefix']}: {info.get('usable', info['addresses'])} usable hosts"


register(SubnetCalculator())
