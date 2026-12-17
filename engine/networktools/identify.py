"""Best-effort device identification: a quick check of a few telling ports, then a type guess.

The guess is stored as extra.guess = {"type", "why", "strong"}; the UI's map uses it to place devices that
the maker and name alone don't explain. Types match the UI map's categories:
infra, server, computer, phone, printer, iot, other.
"""
from __future__ import annotations

import asyncio
from typing import Any

# port -> service name. Kept short so a whole subnet is checked in seconds.
QUICK_PORTS: dict[int, str] = {
    22: "ssh", 23: "telnet", 53: "domain", 80: "http", 139: "netbios-ssn", 443: "https", 445: "microsoft-ds",
    515: "printer", 548: "afp", 554: "rtsp", 631: "ipp", 1883: "mqtt", 1900: "upnp", 3389: "ms-wbt-server",
    5000: "http", 5001: "https", 5900: "vnc", 8006: "https", 8008: "http", 8009: "castv2", 8080: "http-proxy",
    8123: "http", 8443: "https-alt", 9100: "jetdirect", 32400: "plex", 49152: "upnp", 62078: "iphone-sync",
}


async def _open(ip: str, port: int, timeout: float) -> bool:
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return False
    w.close()
    try:
        await w.wait_closed()
    except OSError:
        pass
    return True


async def quick_ports(ip: str, timeout: float = 0.8, sem: asyncio.Semaphore | None = None) -> list[dict[str, Any]]:
    """Open ports among QUICK_PORTS, as port-scan style rows."""
    sem = sem or asyncio.Semaphore(32)

    async def one(p: int) -> int | None:
        async with sem:
            return p if await _open(ip, p, timeout) else None

    hits = [p for p in await asyncio.gather(*(one(p) for p in QUICK_PORTS)) if p]
    return [{"port": p, "protocol": "tcp", "service": QUICK_PORTS[p], "product": ""} for p in sorted(hits)]


def guess(ports: list[int], announced: list[str] | None = None, vendor: str | None = None, mac_random: bool = False) -> dict[str, Any] | None:
    """A device type from open ports and mDNS/SSDP announcements. strong=True when the evidence is specific."""
    ps = set(ports)
    ann = " ".join(announced or []).lower()
    v = (vendor or "").lower()

    def g(t: str, why: str, strong: bool = True) -> dict[str, Any]:
        return {"type": t, "why": why, "strong": strong}

    if ps & {9100, 515, 631} or "_ipp" in ann or "_printer" in ann or "_pdl-datastream" in ann:
        return g("printer", "Answers on printer ports (9100, 631 or 515)")
    if 62078 in ps or "_companion-link" in ann or "_apple-mobdev" in ann:
        return g("phone", "Answers like an iPhone or iPad (port 62078)")
    if 8009 in ps or ps & {8008} and "google" in v or "_googlecast" in ann or "_airplay" in ann or "_raop" in ann or "_hap" in ann \
            or "_sonos" in ann or "_spotify-connect" in ann or 1883 in ps or 554 in ps:
        return g("iot", "Streams or controls media, cameras or smart-home gear (cast, AirPlay, RTSP, MQTT)")
    if 8006 in ps or 32400 in ps or 5000 in ps and 5001 in ps or 548 in ps and 445 in ps and 22 in ps:
        return g("server", "Runs server services (Proxmox, Plex, a NAS web UI or file sharing with SSH)")
    if 3389 in ps or 445 in ps and 139 in ps or "_workstation" in ann:
        return g("computer", "Has Remote Desktop or Windows file sharing")
    if 53 in ps and (80 in ps or 443 in ps):
        return g("infra", "Answers DNS and has a web admin page", strong=False)
    if 22 in ps and not ps - {22}:
        return g("server", "Only SSH is open, typical of a Linux box", strong=False)
    if mac_random and not ps:
        return g("phone", "Uses a private (randomised) MAC address, as phones and tablets do", strong=False)
    if 5900 in ps:
        return g("computer", "Has screen sharing (VNC)", strong=False)
    return None


async def identify(db: Any, ip: str, sem: asyncio.Semaphore | None = None, names: bool = True) -> dict[str, Any]:
    """Checks one address and stores what it learned on the device. Returns the updated device."""
    from . import netnames, oui

    ports = await quick_ports(ip, sem=sem)
    dev = next((d for d in db.list_devices() if d.get("ip") == ip), None) or {}
    patch: dict[str, Any] = {"ip": ip, "extra": {"quick_ports": ports}}
    if names and not (dev.get("name") or dev.get("hostname")):
        try:
            bn = await asyncio.wait_for(netnames.best_name(ip), 6)
        except (asyncio.TimeoutError, OSError):
            bn = {}
        if bn.get("name"):
            patch["hostname"] = bn["name"]
            patch["name"] = bn["name"].removesuffix(".local")
    full = [p["port"] for p in (dev.get("extra") or {}).get("services") or [] if isinstance(p, dict)]
    mac = dev.get("mac") or ""
    gs = guess(sorted({p["port"] for p in ports} | set(full)), (dev.get("extra") or {}).get("announced"), dev.get("vendor"),
               bool(mac) and oui.is_locally_administered(mac))
    patch["extra"]["guess"] = gs
    return db.upsert_device(patch, "LAN")
