from __future__ import annotations

import asyncio
import ipaddress
import re
import socket

from .base import ToolError

HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-.:]{0,252})$")


def check_host(value: str) -> str:
    """A hostname or IP address, never something that could be read as a command-line option."""
    value = (value or "").strip()
    if not HOST_RE.match(value):
        raise ToolError(f"'{value}' is not a valid hostname or IP address")
    # a string made only of digits and dots is meant to be an IP address — reject it unless it is one,
    # so a typo like 10.8.12.240.187 (five octets) fails instead of being treated as a host name
    if re.fullmatch(r"[0-9.]+", value) and "." in value:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise ToolError(f"'{value}' is not a valid IP address") from None
    return value


def check_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        raise ToolError(f"'{value}' is not a valid IP address") from None


async def resolve(host: str) -> str:
    """Hostname to IPv4 address (or the address itself)."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, family=socket.AF_INET)
    except socket.gaierror:
        raise ToolError(f"Could not resolve {host}") from None
    return infos[0][4][0]


async def reverse_dns(ip: str, timeout: float = 2.0) -> str | None:
    loop = asyncio.get_running_loop()
    try:
        name, _, _ = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, ip), timeout)
        return name
    except Exception:
        return None
