"""FTP / HTTP server: share a folder on this PC with devices and people on the network. Runs until Stop."""

from __future__ import annotations

import asyncio
import ipaddress
from pathlib import Path
from typing import Any

from .. import config, fileserver, tftp
from . import register
from .base import Field, Tool, ToolError
from .tftp_server import COLS, local_ipv4s


class FileServerTool(Tool):
    id = "file_server"
    tagline = "Share a folder from this PC over FTP or HTTP for firmware, configs, logs and captures."
    section = "utilities"
    order = 60
    subgroup = "File transfer"
    name = "FTP / HTTP server"
    category = "Utilities"
    icon = "nas"
    stoppable = True
    run_label = "Start"
    basic = ["folder", "protocol", "address", "allow_upload"]
    description = ("Serves a folder over FTP, HTTP or both, so switches, routers, phones and other PCs can fetch firmware "
                   "and configs or send back backups, logs and captures. Read-only unless you allow uploads. Runs until "
                   "you press Stop.")
    fields = [
        Field("folder", "Folder to share", "folder", "", required=True, placeholder=r"C:\Share",
              help="Clients can read any file in this folder and its subfolders, and nothing outside it."),
        Field("protocol", "Serve over", "select", "both", [
            {"value": "both", "label": "FTP and HTTP"}, {"value": "ftp", "label": "FTP only"}, {"value": "http", "label": "HTTP only"}]),
        Field("address", "Listen on", "select", "0.0.0.0", [], options_from="/api/tftp/interfaces",
              help="Serve one network only by choosing its interface, or every active one."),
        Field("allow_upload", "Allow uploads", "bool", False,
              help="Let clients add files (FTP put, HTTP PUT or the upload box on the web page). Off means read-only."),
        Field("overwrite", "Replace existing files on upload", "bool", False, show_if={"allow_upload": [True]}),
        Field("ftp_port", "FTP port", "int", 21, show_if={"protocol": ["both", "ftp"]}),
        Field("http_port", "HTTP port", "int", 8080, show_if={"protocol": ["both", "http"]}),
        Field("ftp_user", "FTP user name", "text", "", placeholder="empty = anonymous", show_if={"protocol": ["both", "ftp"]},
              help="Leave empty to let anyone sign in as anonymous. A user name and password apply to FTP only."),
        Field("ftp_password", "FTP password", "password", "", show_if={"protocol": ["both", "ftp"]},
              help="Kept in memory only while the server runs; never saved or shown in Run history."),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        raw = str(params.get("folder") or "").strip()
        if not raw:
            raise ToolError("Choose the folder to share")
        folder = Path(raw).expanduser()
        if not folder.is_dir():
            raise ToolError(f"The folder {folder} does not exist")
        host = (params.get("address") or "0.0.0.0").strip()
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise ToolError("Choose the interface to listen on") from None
        if host != "0.0.0.0" and host not in local_ipv4s():
            raise ToolError(f"{host} is not on an active interface of this PC any more. Refresh Listen on and choose again.")
        proto = params.get("protocol") or "both"
        if proto not in ("both", "ftp", "http"):
            raise ToolError("Choose FTP, HTTP or both")
        ports = {}
        for key, default in (("ftp_port", 21), ("http_port", 8080)):
            port = int(params.get(key) or default)
            if not 1 <= port <= 65535:
                raise ToolError("Ports must be between 1 and 65535")
            ports[key] = port
        if proto == "both" and ports["ftp_port"] == ports["http_port"]:
            raise ToolError("FTP and HTTP need different ports")
        user = str(params.get("ftp_user") or "").strip()
        password = str(params.get("ftp_password") or "")
        params["ftp_password"] = ""
        if user and not password:
            raise ToolError("Give the FTP user a password, or leave the user name empty for anonymous access")
        upload, overwrite = bool(params.get("allow_upload")), bool(params.get("overwrite"))

        log = fileserver.Log()
        servers: list[Any] = []
        try:
            if proto in ("both", "ftp"):
                ftp = fileserver.FtpServer(folder, host, ports["ftp_port"], log, upload, overwrite, user, password)
                password = ""
                ftp.open()
                servers.append(ftp)
            if proto in ("both", "http"):
                http = fileserver.HttpServer(folder, host, ports["http_port"], log, upload, overwrite)
                http.open()
                servers.append(http)
        except fileserver.FileServerError as e:
            for s in servers:
                s.close()
            raise ToolError(str(e)) from None

        addrs = [host] if host != "0.0.0.0" else local_ipv4s()
        mode = "uploads allowed" if upload else "read-only"
        for s in servers:
            if isinstance(s, fileserver.FtpServer):
                login = f"user {user}" if user else "anonymous login"
                await ctx.log(f"FTP server on {host}:{s.port} ({login}, {mode}). Passive ports "
                              f"{fileserver.PASSIVE_PORTS.start}-{fileserver.PASSIVE_PORTS.stop - 1}.")
                for a in addrs:
                    await ctx.log(f"  ftp://{a}" + (f":{s.port}" if s.port != 21 else "") + "/")
            else:
                await ctx.log(f"HTTP server on {host}:{s.port} ({mode}).")
                for a in addrs:
                    await ctx.log(f"  http://{a}" + (f":{s.port}" if s.port != 80 else "") + "/"
                                  + ("   (upload: curl -T file http://" + a + f":{s.port}/)" if upload else ""))
        if config.IS_WINDOWS:
            await ctx.log("If clients time out, Windows Firewall may be blocking the ports: allow Python when Windows asks, "
                          "or add inbound rules for the ports above.")
        await ctx.table("Files on offer", [{"key": "file", "label": "Name"}, {"key": "size", "label": "Size"}],
                        tftp.folder_listing(folder))
        seen = -1
        try:
            while not await ctx.sleep_or_stop(1):
                for s in servers:
                    if isinstance(s, fileserver.FtpServer):
                        s.poll()
                if log.version != seen:
                    seen = log.version
                    rows = [t.row() for t in reversed(log.transfers)]
                    await ctx.table("Transfers", COLS, rows, live=True)
                    n = len(rows)
                    await ctx.progress(0, 0, f"Serving · {n} transfer{'s' if n != 1 else ''}")
        finally:
            for s in servers:
                await asyncio.get_running_loop().run_in_executor(None, s.close)
        rows = [t.row() for t in reversed(log.transfers)]
        if rows:
            await ctx.table("Transfers", COLS, rows)
        ok = sum(t.status == "OK" for t in log.transfers)
        bad = sum(t.status == "Problem" for t in log.transfers)
        return f"Stopped. {len(rows)} transfers, {ok} completed" + (f", {bad} failed" if bad else "")


register(FileServerTool())
