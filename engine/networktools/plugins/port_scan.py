from __future__ import annotations

import asyncio
import os
import shutil
from pathlib import Path
from typing import Any

from .. import config
from ..parsers import parse_nmap_xml
from . import register
from ._util import check_ip
from .base import Field, Tool, ToolError

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3", 111: "rpcbind",
    135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "microsoft-ds",
    515: "printer", 548: "afp", 554: "rtsp", 587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s",
    1883: "mqtt", 1900: "upnp", 2049: "nfs", 3000: "http-alt", 3306: "mysql", 3389: "ms-wbt-server",
    5000: "upnp/http", 5001: "https-alt", 5353: "mdns", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    7547: "cwmp", 8000: "http-alt", 8008: "http", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt",
    8883: "secure-mqtt", 8888: "http-alt", 9000: "http-alt", 9100: "jetdirect", 32400: "plex", 49152: "upnp",
    5985: "winrm", 5986: "winrm-https",
    465: "smtps", 636: "ldaps", 2375: "docker", 2376: "docker-tls", 5984: "couchdb", 6443: "kubernetes", 9200: "elasticsearch",
    10250: "kubelet", 11211: "memcached", 27017: "mongodb",
}
PROFILES = {"quick": ("Quick: top 100 ports", ["-F"]), "standard": ("Standard: top 1,000 ports", []),
            "full": ("Full: all 65,535 TCP ports", ["-p-"])}


def find_nmap() -> str | None:
    found = shutil.which("nmap")
    if found:
        return found
    if config.IS_WINDOWS:
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
            if base and (Path(base) / "Nmap" / "nmap.exe").exists():
                return str(Path(base) / "Nmap" / "nmap.exe")
    return None


class PortScan(Tool):
    id = "port_scan"
    section = "discover"
    order = 30
    basic = ['target', 'profile']
    subgroup = "Scan"
    name = "Port scanner"
    category = "Scan"
    icon = "scan"
    description = "Open ports and service versions on a device, using Nmap when it is installed."
    admin_note = "SYN scans and OS detection need admin rights; without them Nmap uses a TCP connect scan."
    fields = [
        Field("target", "Target IP address", required=True, placeholder="192.168.1.20",
              help="Any reachable IPv4 address"),
        Field("profile", "Scan profile", "select", "standard",
              [{"value": k, "label": v[0]} for k, v in PROFILES.items()],
              help="The profiles need Nmap. Without it the built-in scanner checks about 50 common ports, whatever you pick here."),
        Field("versions", "Detect service versions", "bool", True),
        Field("os", "Detect operating system (admin)", "bool", False),
    ]

    def status(self) -> tuple[bool, str]:
        return True, "Ready (Nmap found)" if find_nmap() else "Ready (built-in scanner; install Nmap for more)"

    def describe(self) -> dict[str, Any]:
        """Without Nmap every profile runs the same built-in scan, so the profile names say so."""
        d = super().describe()
        if not find_nmap():
            for f in d["fields"]:
                if f["name"] == "profile":
                    f["options"] = [{"value": o["value"], "label": f"Built-in: {len(COMMON_PORTS)} common ports" if o["value"] == "standard"
                                     else f"{o['label']} (needs Nmap)"} for o in f["options"]]
        return d

    async def run(self, ctx, params: dict[str, Any]) -> str:
        ip = check_ip(params["target"])
        nmap = find_nmap()
        scope = ""
        if nmap:
            ports = await self._nmap(ctx, nmap, ip, params)
        else:
            await ctx.log("Nmap is not installed, so the built-in TCP connect scanner checks common ports only.")
            ports = await self._connect_scan(ctx, ip)
            scope = f" ({len(COMMON_PORTS)} common ports checked; install Nmap for the full profile)"
        dev = ctx.db.upsert_device({"ip": ip, "extra": {"services": ports}}, "LAN")
        await self._show(ctx, ip, ports)
        return f"{len(ports)} open ports on {dev.get('name') or ip}{scope}"

    @staticmethod
    async def _show(ctx, ip: str, ports: list[dict[str, Any]], live: bool = False) -> None:
        """The open-ports table; sent again as each port is found, so it fills in while the scan runs."""
        await ctx.table(f"Open ports on {ip}", [
            {"key": "port", "label": "Port"}, {"key": "service", "label": "Service"}, {"key": "product", "label": "Product"},
        ], [{"port": f"{p['port']}/{p['protocol']}", "service": p["service"] or "—",
             "product": p.get("product") or ("Checking version…" if live and p.get("pending") else "—")}
            for p in sorted(ports, key=lambda p: (p["port"], p["protocol"]))], live=live)

    async def _nmap(self, ctx, nmap: str, ip: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        admin = config.is_admin()
        argv = [nmap, "-sS" if admin else "-sT", *PROFILES[params["profile"]][1]]
        if params["versions"]:
            argv.append("-sV")
        if params["os"]:
            if admin:
                argv.append("-O")
            else:
                await ctx.log("Skipping OS detection: it needs admin rights.")
        # XML goes to a file; the readable progress (-v) streams to the log and fills the table as ports open
        import os
        import re
        import tempfile

        fd, xml_path = tempfile.mkstemp(prefix="nmap-", suffix=".xml", dir=str(config.data_dir()))
        os.close(fd)
        argv += ["-v", "-oX", xml_path, ip]
        seen: list[dict[str, Any]] = []
        versions = bool(params["versions"])

        async def on_line(line: str) -> None:
            m = re.search(r"Discovered open port (\d+)/(tcp|udp)", line)
            if m:
                port = int(m[1])
                seen.append({"port": port, "protocol": m[2], "service": COMMON_PORTS.get(port, ""), "product": "",
                             "pending": versions})
                await self._show(ctx, ip, seen, live=True)

        try:
            code, out = await ctx.run_process(argv, timeout=3600, on_line=on_line)
            try:
                with open(xml_path, encoding="utf-8", errors="replace") as fh:
                    xml_text = fh.read()
            except OSError:
                xml_text = ""
        finally:
            try:
                os.unlink(xml_path)
            except OSError:
                pass
        start = xml_text.find("<?xml")
        if code != 0 or start < 0:
            raise ToolError(f"Nmap failed (exit code {code})")
        hosts = parse_nmap_xml(xml_text[start:])
        if not hosts or not hosts[0]["up"]:
            await ctx.log("The host did not respond.")
            return []
        h = hosts[0]
        if h["os"]:
            await ctx.log(f"OS guess: {h['os']} ({h['os_accuracy']}% accuracy)")
            ctx.db.upsert_device({"ip": ip, "extra": {"os": h["os"]}}, "LAN")
        return h["ports"]

    async def _connect_scan(self, ctx, ip: str) -> list[dict[str, Any]]:
        await ctx.command(["(built-in)", "tcp-connect", ip, f"{len(COMMON_PORTS)} common ports"])
        sem = asyncio.Semaphore(100)
        open_ports: list[dict[str, Any]] = []

        async def check(port: int) -> None:
            async with sem:
                try:
                    _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), 1.5)
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                    open_ports.append({"port": port, "protocol": "tcp", "service": COMMON_PORTS[port], "product": ""})
                    await ctx.log(f"{port}/tcp open ({COMMON_PORTS[port]})")
                    await self._show(ctx, ip, open_ports, live=True)
                except (OSError, asyncio.TimeoutError):
                    pass

        await asyncio.gather(*(check(p) for p in COMMON_PORTS))
        return sorted(open_ports, key=lambda p: p["port"])


register(PortScan())
