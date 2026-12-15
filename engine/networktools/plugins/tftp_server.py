"""TFTP server: serve a folder to switches, routers, phones and PXE clients, and optionally take uploads
(config backups the device pushes). Runs until Stop."""

from __future__ import annotations

import asyncio
import ipaddress
from pathlib import Path
from typing import Any

from .. import config, tftp
from . import register
from .base import Field, Tool, ToolError

COLS = [
    {"key": "time", "label": "Started"}, {"key": "client", "label": "Client"}, {"key": "direction", "label": "Direction"},
    {"key": "file", "label": "File"}, {"key": "size", "label": "Size"}, {"key": "progress", "label": "Done"},
    {"key": "speed", "label": "Speed"}, {"key": "status", "label": "Result", "kind": "status"}, {"key": "error", "label": "Note"},
]


def local_ipv4s() -> list[str]:
    try:
        import psutil

        out = []
        for name, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family.name == "AF_INET" and not a.address.startswith(("127.", "169.254.")):
                    out.append(a.address)
        return out
    except Exception:  # noqa: BLE001
        return []


class TftpServerTool(Tool):
    id = "tftp_server"
    tagline = "Serve or receive files over TFTP for firmware and config transfers."
    section = "infrastructure"
    order = 40
    name = "TFTP server"
    category = "Infrastructure"
    icon = "nas"
    stoppable = True
    basic = ["folder", "allow_upload"]
    description = ("Serves a folder over TFTP for firmware upgrades, config restores and PXE boot, and can accept "
                   "uploads such as config backups a switch or router pushes. Runs until you press Stop.")
    fields = [
        Field("folder", "Folder to serve", "folder", "", required=True, placeholder=r"C:\TFTP",
              help="Clients can read any file in this folder and its subfolders, and nothing outside it."),
        Field("allow_upload", "Allow uploads", "bool", False,
              help="Let devices write files into the folder (for example 'copy running-config tftp:')."),
        Field("overwrite", "Replace existing files on upload", "bool", False, show_if={"allow_upload": [True]}),
        Field("address", "Listen on", "text", "0.0.0.0",
              help="0.0.0.0 listens on every network. Enter one of this PC's addresses to serve one network only."),
        Field("port", "UDP port", "int", 69),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        folder = Path(str(params.get("folder") or "")).expanduser()
        if not str(params.get("folder") or "").strip():
            raise ToolError("Choose the folder to serve")
        if not folder.is_dir():
            raise ToolError(f"The folder {folder} does not exist")
        host = (params.get("address") or "0.0.0.0").strip()
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise ToolError("Listen on must be an IP address such as 0.0.0.0 or 192.168.1.10") from None
        port = int(params.get("port") or 69)
        if not 1 <= port <= 65535:
            raise ToolError("Port must be between 1 and 65535")
        upload = bool(params.get("allow_upload"))
        changed = asyncio.Event()
        server = tftp.TftpServer(folder, host=host, port=port, allow_upload=upload, overwrite=bool(params.get("overwrite")),
                                 on_change=lambda t: changed.set())
        try:
            server.open()
        except OSError as e:
            raise ToolError(str(e)) from None
        addrs = [host] if host not in ("0.0.0.0", "::") else local_ipv4s()
        await ctx.log(f"TFTP server listening on UDP {host}:{server.port}, serving {folder}"
                      + (" (uploads allowed)" if upload else " (downloads only)"))
        if addrs:
            await ctx.log("Point devices at " + ", ".join(addrs) + (f" port {server.port}" if server.port != 69 else ""))
        if config.IS_WINDOWS:
            await ctx.log("If devices time out, Windows Firewall may be blocking UDP port "
                          f"{server.port}: allow Python when Windows asks, or add an inbound rule for UDP {server.port}.")
        files = tftp.folder_listing(folder)
        await ctx.table("Files on offer", [{"key": "file", "label": "Name to request"}, {"key": "size", "label": "Size"}], files)
        serve = asyncio.create_task(server.serve())
        try:
            while not serve.done():
                if await ctx.sleep_or_stop(1):
                    break
                if changed.is_set():
                    changed.clear()
                    rows = [t.row() for t in reversed(server.transfers)]
                    await ctx.table("Transfers", COLS, rows, live=True)
                    n = len(server.transfers)
                    await ctx.progress(0, 0, f"Serving · {n} transfer{'s' if n != 1 else ''}")
            if serve.done() and serve.exception():
                raise ToolError(f"The server stopped: {serve.exception()}")
        finally:
            serve.cancel()
            try:
                await serve
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
        rows = [t.row() for t in reversed(server.transfers)]
        if rows:
            await ctx.table("Transfers", COLS, rows)
        ok = sum(t.status == "OK" for t in server.transfers)
        bad = sum(t.status == "Problem" for t in server.transfers)
        return f"Stopped. {len(rows)} transfers, {ok} completed" + (f", {bad} failed" if bad else "")


register(TftpServerTool())
