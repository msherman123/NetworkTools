from __future__ import annotations

import asyncio
import re
import socket
from typing import Any

from . import register
from .base import Field, Tool, ToolError

MDNS_TYPES = [
    "_http._tcp.local.", "_https._tcp.local.", "_ssh._tcp.local.", "_smb._tcp.local.", "_ipp._tcp.local.",
    "_printer._tcp.local.", "_pdl-datastream._tcp.local.", "_googlecast._tcp.local.", "_airplay._tcp.local.",
    "_raop._tcp.local.", "_hap._tcp.local.", "_matter._tcp.local.", "_workstation._tcp.local.",
    "_device-info._tcp.local.", "_spotify-connect._tcp.local.", "_sftp-ssh._tcp.local.", "_rdp._tcp.local.",
]
FRIENDLY = {"_http": "Web (HTTP)", "_https": "Web (HTTPS)", "_ssh": "SSH", "_smb": "File sharing (SMB)",
            "_ipp": "Printer (IPP)", "_printer": "Printer (LPD)", "_pdl-datastream": "Printer (raw)",
            "_googlecast": "Chromecast / Google Cast", "_airplay": "AirPlay", "_raop": "AirPlay audio",
            "_hap": "HomeKit accessory", "_matter": "Matter device", "_workstation": "Workstation",
            "_device-info": "Device info", "_spotify-connect": "Spotify Connect", "_sftp-ssh": "SFTP", "_rdp": "Remote Desktop"}

SSDP_ADDR = ("239.255.255.250", 1900)
SSDP_SEARCH = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
               "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()


def parse_ssdp(data: bytes) -> dict[str, str]:
    headers = {}
    for line in data.decode("utf-8", errors="replace").split("\r\n")[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
    return headers


async def ssdp_search(seconds: float) -> dict[str, dict[str, str]]:
    """Send one SSDP M-SEARCH and collect replies by sender IP."""
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.setblocking(False)
    sock.bind(("", 0))
    replies: dict[str, dict[str, str]] = {}
    try:
        sock.sendto(SSDP_SEARCH, SSDP_ADDR)
        end = loop.time() + seconds
        while (left := end - loop.time()) > 0:
            try:
                data, addr = await asyncio.wait_for(loop.sock_recvfrom(sock, 65507), left)
            except asyncio.TimeoutError:
                break
            h = parse_ssdp(data)
            entry = replies.setdefault(addr[0], {"server": "", "location": "", "types": ""})
            entry["server"] = entry["server"] or h.get("server", "")
            entry["location"] = entry["location"] or h.get("location", "")
            st = h.get("st", "")
            if st and st not in entry["types"]:
                entry["types"] = (entry["types"] + ", " + st).strip(", ")
    finally:
        sock.close()
    return replies


class ServiceDiscovery(Tool):
    id = "service_discovery"
    tagline = "Find printers, TVs, NAS and smart devices that announce themselves."
    section = "discover"
    order = 20
    basic = []
    subgroup = "Discovery"
    name = "Service discovery"
    category = "Discovery"
    icon = "broadcast"
    description = "Finds printers, TVs, NAS and smart-home devices that announce themselves over mDNS and SSDP."
    fields = [Field("seconds", "Listen time (seconds)", "int", 6)]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        try:
            from zeroconf import ServiceStateChange
            from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf
        except ImportError:
            raise ToolError("The mDNS library (zeroconf) is not installed") from None
        seconds = max(3, min(int(params["seconds"] or 6), 30))
        found: dict[str, dict[str, Any]] = {}
        await ctx.log(f"Listening for mDNS announcements and sending an SSDP search for {seconds} seconds…")

        azc = AsyncZeroconf()
        pending: set[tuple[str, str]] = set()

        def on_change(zeroconf, service_type, name, state_change):  # called by zeroconf
            if state_change in (ServiceStateChange.Added, ServiceStateChange.Updated):
                pending.add((service_type, name))

        browser = AsyncServiceBrowser(azc.zeroconf, MDNS_TYPES, handlers=[on_change])
        try:
            ssdp_task = asyncio.create_task(ssdp_search(min(seconds, 5)))
            await asyncio.sleep(seconds)
            for service_type, name in list(pending):
                info = AsyncServiceInfo(service_type, name)
                if not await info.async_request(azc.zeroconf, 1500):
                    continue
                addrs = [a for a in info.parsed_addresses() if ":" not in a]
                if not addrs:
                    continue
                ip = addrs[0]
                label = FRIENDLY.get(service_type.split(".")[0], service_type)
                instance = name[: -len(service_type) - 1] if name.endswith(service_type) else name
                entry = found.setdefault(ip, {"name": "", "services": set(), "hostname": "", "via": set()})
                entry["services"].add(f"{label} :{info.port}")
                entry["name"] = entry["name"] or instance
                entry["hostname"] = entry["hostname"] or (info.server or "").rstrip(".")
                entry["via"].add("mDNS")
            try:
                ssdp = await ssdp_task
            except OSError as e:
                ssdp = {}
                await ctx.log(f"SSDP search failed: {e}")
            for ip, h in ssdp.items():
                entry = found.setdefault(ip, {"name": "", "services": set(), "hostname": "", "via": set()})
                server = re.sub(r"\s+", " ", h["server"])[:80]
                entry["services"].add(f"UPnP ({server})" if server else "UPnP")
                entry["via"].add("SSDP")
                entry["location"] = h["location"]
        finally:
            await browser.async_cancel()
            await azc.async_close()

        rows = []
        for ip, e in sorted(found.items()):
            for medium in e["via"]:
                ctx.db.upsert_device({"ip": ip, "name": e["name"] or None, "hostname": e["hostname"] or None,
                                      "extra": {"announced": sorted(e["services"])}}, medium)
            rows.append({"ip": ip, "name": e["name"] or e["hostname"] or "—", "via": " + ".join(sorted(e["via"])),
                         "services": "; ".join(sorted(e["services"]))})
        await ctx.table("Devices announcing services", [
            {"key": "ip", "label": "IP address"}, {"key": "name", "label": "Name"}, {"key": "via", "label": "Seen via"},
            {"key": "services", "label": "Services"},
        ], rows)
        return f"{len(rows)} devices announcing services"


register(ServiceDiscovery())
