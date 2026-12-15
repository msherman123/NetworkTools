"""Owned networks and devices are labels for organising results. They never limit what a tool may target."""

from __future__ import annotations

import ipaddress
from typing import Any

from .db import Database


def owned_subnets(db: Database) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for n in db.list_networks():
        if n["kind"] == "subnet":
            try:
                nets.append(ipaddress.ip_network(n["value"], strict=False))
            except ValueError:
                continue
    return nets


def ip_is_owned(db: Database, ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if any(addr in net for net in owned_subnets(db)):
        return True
    return any(d["owned"] and d.get("ip") == ip for d in db.list_devices())


def network_is_owned(db: Database, network: str) -> bool:
    """A whole range is owned only if it sits inside one owned subnet."""
    try:
        target = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False
    return any(target.version == net.version and target.subnet_of(net) for net in owned_subnets(db))  # type: ignore[arg-type]


def describe(db: Database) -> dict[str, Any]:
    return {"networks": db.list_networks(), "owned_devices": [d for d in db.list_devices() if d["owned"]]}
