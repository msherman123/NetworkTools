"""Port listener (Troubleshoot): open a TCP or UDP port on this PC for a while and show who reaches it.

Used to prove a firewall, router ACL or port forward lets traffic through: start it here, connect from the other
side (a browser, Test-NetConnection, nc, the Port scanner on another PC), and every connection shows up live."""

from __future__ import annotations

import asyncio
import ipaddress
import subprocess
import time
from typing import Any

from .. import config
from . import register
from .base import Field, Tool, ToolError

RULE = "NetworkTools listener {proto} {port}"
MAX_ROWS = 500


def printable(data: bytes, limit: int = 80) -> str:
    """First bytes a client sent, readable: text as text, the rest as dots."""
    text = "".join(chr(b) if 32 <= b < 127 else "·" for b in data[:limit])
    return text + ("…" if len(data) > limit else "")


def parse_bind(value: str) -> str:
    value = (value or "").strip() or "0.0.0.0"
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise ToolError(f"{value} is not an IP address. Use 0.0.0.0 for every interface, or one of this PC's addresses.") from None
    return value


class PortListener(Tool):
    id = "port_listener"
    name = "Port listener"
    tagline = "Open a port on this PC for a while and see who can reach it through firewalls and forwards."
    section = "troubleshoot"
    order = 35
    category = "Troubleshooting"
    icon = "broadcast"
    stoppable = True
    run_label = "Start listening"
    description = ("Listens on a TCP or UDP port on this PC and lists every connection or packet that arrives, with the "
                   "sender and the first bytes it sent, so you can test a firewall rule, ACL or port forward from the other "
                   "side. Stops by itself after the time you set, or when you press Stop.")
    note = ("Connect from the other device, for example: Test-NetConnection <this PC> -Port 8080 in PowerShell, nc -v <this PC> "
            "8080, or a browser. Windows Firewall blocks inbound ports unless a rule allows them; tick Open the firewall "
            "(needs administrator) to add a temporary rule that is removed when the listener stops.")
    basic = ["port", "protocol", "minutes"]
    fields = [
        Field("port", "Port", "int", 8080, required=True),
        Field("protocol", "Protocol", "select", "tcp",
              [{"value": "tcp", "label": "TCP"}, {"value": "udp", "label": "UDP"}, {"value": "both", "label": "TCP and UDP"}]),
        Field("minutes", "Stop after (minutes)", "int", 10),
        Field("bind", "Listen on address", "text", "0.0.0.0", placeholder="0.0.0.0 = every interface"),
        Field("reply", "Reply with", "text", "NetworkTools port listener: connection received",
              help="Sent back to each TCP client and UDP sender, so the other side sees an answer. Leave empty to send nothing."),
        Field("firewall", "Open the firewall for this test (needs administrator)", "bool", False),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        port = int(params.get("port") or 0)
        if not 1 <= port <= 65535:
            raise ToolError("Port must be between 1 and 65535.")
        protos = ["tcp", "udp"] if params.get("protocol") == "both" else [params.get("protocol") or "tcp"]
        minutes = max(1, min(int(params.get("minutes") or 10), 24 * 60))
        bind = parse_bind(params.get("bind") or "")
        reply = (params.get("reply") or "").encode()
        if reply and not reply.endswith(b"\n"):
            reply += b"\r\n"
        rows: list[dict[str, Any]] = []
        counts = {"tcp": 0, "udp": 0}
        cols = [{"key": "time", "label": "Time"}, {"key": "protocol", "label": "Protocol"}, {"key": "from", "label": "From"},
                {"key": "bytes", "label": "Bytes"}, {"key": "data", "label": "First bytes"}]

        async def record(proto: str, peer: tuple, data: bytes) -> None:
            counts[proto] += 1
            host = peer[0] if peer else "?"
            rows.insert(0, {"time": time.strftime("%H:%M:%S"), "protocol": proto.upper(),
                            "from": f"[{host}]:{peer[1]}" if ":" in str(host) else f"{host}:{peer[1]}",
                            "bytes": len(data), "data": printable(data) or "—"})
            del rows[MAX_ROWS:]
            await ctx.log(f"{proto.upper()} from {host}:{peer[1]} ({len(data)} bytes)")
            await ctx.table("Connections", cols, rows, live=True)

        async def on_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            peer = writer.get_extra_info("peername") or ("?", 0)
            data = b""
            try:
                if reply:
                    writer.write(reply)
                    await writer.drain()
                data = await asyncio.wait_for(reader.read(4096), timeout=3)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                pass
            await record("tcp", peer, data)
            try:
                writer.close()
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

        class Udp(asyncio.DatagramProtocol):
            def connection_made(self, transport) -> None:
                self.transport = transport

            def datagram_received(self, data: bytes, addr) -> None:
                if reply:
                    try:
                        self.transport.sendto(reply, addr)
                    except OSError:
                        pass
                asyncio.ensure_future(record("udp", addr, data))

        servers: list[Any] = []
        rules: list[str] = []
        try:
            for proto in protos:
                try:
                    if proto == "tcp":
                        servers.append(await asyncio.start_server(on_tcp, bind, port))
                    else:
                        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Udp, local_addr=(bind, port))
                        servers.append(transport)
                except OSError as e:
                    raise ToolError(f"Could not listen on {proto.upper()} {bind}:{port}: {e.strerror or e}. "
                                    "Another program may already use this port (Connections > Listening shows which).") from None
            if params.get("firewall"):
                rules = await self._open_firewall(ctx, protos, port)
            await ctx.log(f"Listening on {'/'.join(p.upper() for p in protos)} {bind}:{port} for {minutes} min. Press Stop to end sooner.")
            await ctx.table("Connections", cols, rows)
            end = time.monotonic() + minutes * 60
            while time.monotonic() < end and not ctx.stopping():
                left = end - time.monotonic()
                await ctx.progress(int(minutes * 60 - left), minutes * 60, f"Listening on port {port}")
                if await ctx.sleep_or_stop(min(5.0, max(0.1, left))):
                    break
        finally:
            for s in servers:
                s.close()
            for name in rules:
                await self._close_firewall(ctx, name)
        await ctx.table("Connections", cols, rows)
        total = counts["tcp"] + counts["udp"]
        what = " and ".join(p.upper() for p in protos)
        if not total:
            return f"Nothing reached {what} port {port}"
        senders = len({r["from"].rsplit(":", 1)[0] for r in rows})
        return f"{total} connection{'s' if total != 1 else ''} on {what} port {port} from {senders} address{'es' if senders != 1 else ''}"

    @staticmethod
    async def _open_firewall(ctx, protos: list[str], port: int) -> list[str]:
        if not config.IS_WINDOWS:
            await ctx.log("Firewall rules are only added on Windows.")
            return []
        if not config.is_admin():
            await ctx.log("Not opening the firewall: NetworkTools is not running as administrator. Restart it as administrator, "
                          "or add an inbound rule yourself.")
            return []
        added = []
        for proto in protos:
            name = RULE.format(proto=proto.upper(), port=port)
            argv = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in", "action=allow",
                    f"protocol={proto.upper()}", f"localport={port}"]
            await ctx.command(argv)
            r = await asyncio.to_thread(subprocess.run, argv, capture_output=True, text=True,
                                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if r.returncode == 0:
                added.append(name)
                await ctx.log(f"Added the temporary firewall rule \"{name}\"; it is removed when the listener stops.")
            else:
                await ctx.log(f"Could not add the firewall rule: {(r.stdout or r.stderr).strip()}")
        return added

    @staticmethod
    async def _close_firewall(ctx, name: str) -> None:
        argv = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"]
        await ctx.command(argv)
        r = await asyncio.to_thread(subprocess.run, argv, capture_output=True, text=True,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        await ctx.log(f"Removed the firewall rule \"{name}\"." if r.returncode == 0
                      else f"Could not remove the firewall rule \"{name}\": {(r.stdout or r.stderr).strip()}. Remove it in wf.msc.")


register(PortListener())
