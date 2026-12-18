from __future__ import annotations

import asyncio
import os
import re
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
            "full": ("Full: all 65,535 TCP ports", ["-p-"]), "custom": ("Custom: the ports I list", [])}
UDP_PORTS = [53, 67, 69, 123, 137, 161, 500, 514, 520, 1194, 1434, 1900, 4500, 5060, 5353, 11211, 47808]
MAX_HOSTS = 256
MAX_BUILTIN_PORTS = 5000


def parse_port_list(text: str, limit: int = 65535) -> list[int]:
    """'22,80,8000-8100' -> sorted unique ports. Raises ToolError on anything else."""
    out: set[int] = set()
    for part in re.split(r"[,\s]+", (text or "").strip()):
        if not part:
            continue
        a, sep, b = part.partition("-")
        if not a.isdigit() or (sep and not b.isdigit()):
            raise ToolError(f"'{part}' is not a port or a range like 8000-8100")
        lo, hi = int(a), int(b) if sep else int(a)
        if not 0 < lo <= hi <= 65535:
            raise ToolError(f"'{part}' is outside 1-65535")
        out.update(range(lo, hi + 1))
        if len(out) > limit:
            raise ToolError(f"That is more than {limit:,} ports")
    if not out:
        raise ToolError("List at least one port, for example 22,80,443 or 8000-8100")
    return sorted(out)


def compact_ports(ports: list[int]) -> str:
    """[1,2,3,7] -> '1-3,7' (for the Nmap command line)."""
    out, start, prev = [], None, None
    for p in ports + [None]:  # type: ignore[list-item]
        if start is None:
            start = prev = p
        elif p is not None and p == prev + 1:
            prev = p
        else:
            out.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = p
    return ",".join(out)


def scan_targets(text: str) -> list[str]:
    """One address, a CIDR network or a range (192.168.1.10-50). Ranges cover at most 256 addresses."""
    from .ping import parse_targets

    sweep = parse_targets(text)
    if sweep is None:
        return [check_ip(text)]
    label, hosts = sweep
    if len(hosts) > MAX_HOSTS:
        raise ToolError(f"{label} has {len(hosts):,} addresses; the port scanner takes up to {MAX_HOSTS} at once")
    return hosts


def find_nmap() -> str | None:
    from .. import progpaths

    found = progpaths.exe("nmap", "nmap.exe") or shutil.which("nmap")
    if found:
        return found
    if config.IS_WINDOWS:
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
            if base and (Path(base) / "Nmap" / "nmap.exe").exists():
                return str(Path(base) / "Nmap" / "nmap.exe")
    return None


class PortScan(Tool):
    id = "port_scan"
    extra_programs = ["nmap"]
    tagline = "Find open ports and the services behind them on a device or range."
    section = "discover"
    order = 30
    basic = ['target', 'profile', 'ports']
    subgroup = "Scan"
    name = "Port scanner"
    category = "Scan"
    icon = "scan"
    view = "ports"
    description = ("Open ports and service versions on a device or a range, using Nmap when it is installed: custom port "
                   "lists, UDP and Nmap's vulnerability scripts.")
    admin_note = "SYN scans and OS detection need admin rights; without them Nmap uses a TCP connect scan."
    fields = [
        Field("target", "Target", required=True, placeholder="192.168.1.20, 192.168.1.0/24 or 192.168.1.10-50",
              help="One address, or a network or range of up to 256 addresses"),
        Field("profile", "Scan profile", "select", "standard",
              [{"value": k, "label": v[0]} for k, v in PROFILES.items()],
              help="The profiles need Nmap. Without it the built-in scanner checks about 50 common ports, whatever you pick here."),
        Field("ports", "Ports", placeholder="22,80,443,8000-8100", show_if={"profile": ["custom"]},
              help="Single ports and ranges, separated by commas."),
        Field("versions", "Detect service versions", "bool", True),
        Field("udp", "Also scan common UDP ports (Nmap, admin)", "bool", False,
              help="DNS, DHCP, TFTP, NTP, NetBIOS, SNMP, IKE, syslog, SSDP, SIP, mDNS and more. Slower: UDP gives few answers."),
        Field("vuln", "Run Nmap's vulnerability scripts", "bool", False,
              help="Nmap's 'vuln' script set checks open services for known flaws. Much slower and noisier: the target "
                   "may log it as an attack."),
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
                                     else o["label"] if o["value"] == "custom" else f"{o['label']} (needs Nmap)"}
                                    for o in f["options"]]
        return d

    async def run(self, ctx, params: dict[str, Any]) -> str:
        targets = scan_targets(params["target"])
        nmap = find_nmap()
        custom = parse_port_list(params.get("ports") or "", 65535 if nmap else MAX_BUILTIN_PORTS) \
            if params.get("profile") == "custom" else None
        label = params["target"].strip() if len(targets) > 1 else targets[0]
        scope = ""
        if nmap:
            by_host = await self._nmap(ctx, nmap, targets, label, params, custom)
        else:
            if params.get("udp") or params.get("vuln"):
                await ctx.log("UDP and vulnerability scripts need Nmap (Settings > Add-ons). Scanning TCP only.")
            if custom is None:
                await ctx.log("Nmap is not installed, so the built-in TCP connect scanner checks common ports only.")
                scope = f" ({len(COMMON_PORTS)} common ports checked; install Nmap for the full profile)"
            by_host = await self._connect_scan(ctx, targets, label, custom)
        names = []
        host_names: dict[str, str] = {}
        for ip, ports in by_host.items():
            if ports or len(targets) == 1:
                dev = ctx.db.upsert_device({"ip": ip, "extra": {"services": ports}}, "LAN")
                names.append(dev.get("name") or ip)
                if dev.get("name") and dev.get("name") != ip:
                    host_names[ip] = dev["name"]
        if nmap:
            what = "Your port list" if custom else PROFILES[params["profile"]][0].split(":")[1].strip().capitalize()
        else:
            what = f"{len(custom):,} listed ports" if custom else f"{len(COMMON_PORTS)} common ports (built-in scanner)"
        meta = {"targets": len(targets), "scanned": what, "nmap": bool(nmap), "names": host_names}
        await self._show(ctx, label, by_host, multi=len(targets) > 1, meta=meta)
        await self._scripts(ctx, by_host)
        total = sum(len(p) for p in by_host.values())
        if len(targets) == 1:
            missed = await self._own_listeners(ctx, targets[0], by_host.get(targets[0], []))
            extra = f"; {missed} more listening on this PC that the scan did not check" if missed else ""
            return f"{total} open ports on {names[0] if names else targets[0]}{scope}{extra}"
        up = sum(1 for p in by_host.values() if p)
        return f"{total} open ports on {up} of {len(targets)} hosts in {label}{scope}"

    @staticmethod
    async def _show(ctx, label: str, by_host: dict[str, list[dict[str, Any]]], live: bool = False, multi: bool = False,
                    meta: dict[str, Any] | None = None) -> None:
        """The open-ports view and table; sent again as each port is found, so they fill in while the scan runs.
        The table is kept for exports (the view shows the same rows, grouped by host)."""
        import ipaddress

        hosts = []
        for ip in sorted(by_host, key=lambda a: ipaddress.ip_address(a)):
            ports = []
            for p in sorted(by_host[ip], key=lambda p: (p["port"], p["protocol"])):
                scripts = p.get("scripts") or []
                ports.append({"port": p["port"], "protocol": p["protocol"], "service": p.get("service") or "",
                              "product": p.get("product") or "",
                              "pending": bool(live and p.get("pending")),
                              "findings": sum(1 for sc in scripts if re.search(r"\bVULNERABLE\b|CVE-\d{4}-\d+", sc.get("output", "")))})
            hosts.append({"ip": ip, "name": (meta or {}).get("names", {}).get(ip), "ports": ports})
        await ctx.data("ports", {"label": label, "multi": multi, "running": live, "hosts": hosts, **(meta or {})}, live=live)

        cols = ([{"key": "host", "label": "Host"}] if multi else []) + [
            {"key": "port", "label": "Port"}, {"key": "service", "label": "Service"}, {"key": "product", "label": "Product"}]
        rows = []
        for ip in sorted(by_host, key=lambda a: ipaddress.ip_address(a)):
            for p in sorted(by_host[ip], key=lambda p: (p["port"], p["protocol"])):
                rows.append({**({"host": ip} if multi else {}), "port": f"{p['port']}/{p['protocol']}", "service": p["service"] or "—",
                             "product": p.get("product") or ("Checking version…" if live and p.get("pending") else "—")})
        await ctx.table(f"Open ports on {label}", cols, rows, live=live, hidden=True)

    @staticmethod
    async def _own_listeners(ctx, ip: str, found: list[dict[str, Any]]) -> int:
        """When the target is this PC, list the TCP ports it listens on that the scan did not report (the built-in
        scanner only checks common ports, so a scan of 127.0.0.1 could say 0 while Connections shows several)."""
        from .. import connections
        try:
            if not connections.is_this_pc(ip):
                return 0
            seen = {p["port"] for p in found if p.get("protocol", "tcp") == "tcp"}
            missed = [r for r in connections.tcp_listeners(ip) if r["port"] not in seen]
        except Exception as e:  # noqa: BLE001 - a best-effort extra; the scan result stands on its own
            await ctx.log(f"Could not read this PC's listening ports: {e}")
            return 0
        if missed:
            await ctx.log(f"{ip} is this PC: {len(missed)} listening TCP ports were not in the scanned list (Connections > Listening).")
            await ctx.table("Also listening on this PC (not in the scanned list)",
                            [{"key": "port", "label": "Port"}, {"key": "process", "label": "Program"},
                             {"key": "pid", "label": "PID"}, {"key": "bound", "label": "Listening on"}],
                            [{"port": f"{r['port']}/tcp", "process": r["process"] or "—", "pid": r["pid"] if r["pid"] is not None else "—",
                              "bound": r["bound"]} for r in missed])
        return len(missed)

    @staticmethod
    async def _scripts(ctx, by_host: dict[str, list[dict[str, Any]]]) -> None:
        rows = []
        for ip, ports in by_host.items():
            for p in ports:
                for sc in p.get("scripts") or []:
                    out = sc["output"]
                    vulnerable = bool(re.search(r"\bVULNERABLE\b", out)) or bool(re.search(r"CVE-\d{4}-\d+", out))
                    rows.append({"host": ip, "port": f"{p['port']}/{p['protocol']}", "script": sc["id"],
                                 "status": "Problem" if vulnerable else "Info", "output": out[:1500]})
        if rows:
            rows.sort(key=lambda r: (r["status"] != "Problem", r["host"], r["port"]))
            await ctx.table("Script findings", [{"key": "host", "label": "Host"}, {"key": "port", "label": "Port"},
                                                {"key": "script", "label": "Script"}, {"key": "status", "label": "Status", "kind": "status"},
                                                {"key": "output", "label": "Output"}], rows)

    async def _nmap(self, ctx, nmap: str, targets: list[str], label: str, params: dict[str, Any],
                    custom: list[int] | None) -> dict[str, list[dict[str, Any]]]:
        admin = config.is_admin()
        argv = [nmap, "-sS" if admin else "-sT"]
        udp = bool(params.get("udp"))
        if udp and not admin:
            await ctx.log("Skipping UDP: Nmap needs admin rights for UDP scans. Use Restart as administrator in Settings > Add-ons.")
            udp = False
        if udp:
            argv.append("-sU")
            tcp_spec = compact_ports(custom) if custom else ("1-65535" if params["profile"] == "full" else None)
            if tcp_spec is None:
                # top-ports can't be combined with an explicit UDP list, so the TCP side uses the common ports
                top = sorted(set(COMMON_PORTS) | ({*range(1, 1025)} if params["profile"] == "standard" else set()))
                tcp_spec = compact_ports(top)
            argv += ["-p", f"T:{tcp_spec},U:{compact_ports(UDP_PORTS)}"]
        elif custom:
            argv += ["-p", compact_ports(custom)]
        else:
            argv += PROFILES[params["profile"]][1]
        if params["versions"]:
            argv.append("-sV")
        if params.get("vuln"):
            argv += ["--script", "vuln"]
        if len(targets) > 1:
            argv.append("-T4")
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
        if len(targets) == 1:
            target_args = targets
        else:
            from .ping import range_networks

            target_args = range_networks(targets)  # 192.168.1.10-50 as the CIDR blocks that cover it
        argv += ["-v", "-oX", xml_path, *target_args]
        seen: dict[str, list[dict[str, Any]]] = {t: [] for t in targets} if len(targets) == 1 else {}
        versions = bool(params["versions"])

        async def on_line(line: str) -> None:
            m = re.search(r"Discovered open port (\d+)/(tcp|udp) on (\S+)", line)
            if m:
                port = int(m[1])
                seen.setdefault(m[3], []).append({"port": port, "protocol": m[2], "service": COMMON_PORTS.get(port, ""),
                                                  "product": "", "pending": versions})
                await self._show(ctx, label, seen, live=True, multi=len(targets) > 1)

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
        hosts = [h for h in parse_nmap_xml(xml_text[start:]) if h["up"] and h["ip"]]
        if not hosts:
            await ctx.log("No host responded." if len(targets) > 1 else "The host did not respond.")
            return {targets[0]: []} if len(targets) == 1 else {}
        out: dict[str, list[dict[str, Any]]] = {}
        for h in hosts:
            out[h["ip"]] = h["ports"]
            if h["os"]:
                await ctx.log(f"{h['ip']}: OS guess {h['os']} ({h['os_accuracy']}% accuracy)")
                ctx.db.upsert_device({"ip": h["ip"], "extra": {"os": h["os"]}}, "LAN")
        return out

    async def _connect_scan(self, ctx, targets: list[str], label: str,
                            custom: list[int] | None) -> dict[str, list[dict[str, Any]]]:
        ports = custom or list(COMMON_PORTS)
        what = f"{len(ports):,} listed ports" if custom else f"{len(COMMON_PORTS)} common ports"
        await ctx.command(["(built-in)", "tcp-connect", label, what])
        sem = asyncio.Semaphore(200)
        found: dict[str, list[dict[str, Any]]] = {t: [] for t in targets}
        multi = len(targets) > 1
        total = len(ports) * len(targets)
        done = 0

        async def check(ip: str, port: int) -> None:
            nonlocal done
            async with sem:
                try:
                    _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), 1.5)
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                    found[ip].append({"port": port, "protocol": "tcp", "service": COMMON_PORTS.get(port, ""), "product": ""})
                    await ctx.log(f"{ip} {port}/tcp open" + (f" ({COMMON_PORTS[port]})" if port in COMMON_PORTS else ""))
                    await self._show(ctx, label, found, live=True, multi=multi)
                except (OSError, asyncio.TimeoutError):
                    pass
                done += 1
                if done % 200 == 0 or done == total:
                    await ctx.progress(done, total, f"{done:,} of {total:,} checked")

        await asyncio.gather(*(check(ip, p) for ip in targets for p in ports))
        return {ip: sorted(v, key=lambda p: p["port"]) for ip, v in found.items()}


register(PortScan())
