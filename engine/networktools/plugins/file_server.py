"""File server: share a folder on this PC over SFTP/SCP, HTTPS, FTPS and (only when turned on) plain FTP and HTTP.
Runs until Stop."""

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
    tagline = "Share a folder from this PC over SFTP, SCP, HTTPS or FTPS, encrypted by default."
    section = "utilities"
    order = 60
    subgroup = "File transfer"
    name = "File server"
    category = "Utilities"
    icon = "nas"
    stoppable = True
    run_label = "Start"
    basic = ["folder", "sftp", "https", "ftps", "ftp", "http", "user", "password", "address", "allow_upload"]
    note = ("SFTP, SCP, HTTPS and FTPS are encrypted. Plain FTP and HTTP send files, and FTP sends passwords, as "
            "readable text, so they are off unless you turn them on for an old device that needs them. The first start "
            "makes an SSH host key and a self-signed certificate; their fingerprints are shown so you can check them "
            "on the device.")
    description = ("Serves a folder over SFTP and SCP (SSH), HTTPS, FTPS and, only if you turn them on, plain FTP and "
                   "HTTP, so switches, routers, phones and other PCs can fetch firmware and configs or send back "
                   "backups, logs and captures. Read-only unless you allow uploads. Runs until you press Stop.")
    fields = [
        Field("folder", "Folder to share", "folder", "", required=True, placeholder=r"C:\Share",
              help="Clients can read any file in this folder and its subfolders, and nothing outside it."),
        Field("sftp", "SFTP and SCP (encrypted, SSH)", "bool", True,
              help="For switches and routers (copy scp:), Linux and WinSCP. Needs the user name and password below."),
        Field("https", "HTTPS (encrypted)", "bool", True, help="For browsers, curl and devices that fetch firmware by URL."),
        Field("ftps", "FTPS: FTP over TLS (encrypted)", "bool", False, help="For clients such as FileZilla that support explicit TLS."),
        Field("ftp", "Plain FTP (not encrypted)", "bool", False,
              help="Only for old devices that can't do anything else: the password and files cross the network as plain text."),
        Field("http", "Plain HTTP (not encrypted)", "bool", False, help="Only for devices that can't do HTTPS."),
        Field("user", "User name", "text", "", placeholder="needed for SFTP and SCP",
              help="One sign-in for SFTP, SCP and FTP/FTPS. Leave empty to let FTP/FTPS clients in as anonymous."),
        Field("password", "Password", "password", "",
              help="Kept in memory only while the server runs; never saved or shown in Run history."),
        Field("web_login", "Require the sign-in on HTTPS too", "bool", False),
        Field("address", "Listen on", "select", "0.0.0.0", [], options_from="/api/tftp/interfaces",
              help="Serve one network only by choosing its interface, or every active one."),
        Field("allow_upload", "Allow uploads", "bool", False,
              help="Let clients add files (SFTP/SCP put, FTP put, HTTP PUT or the upload box on the web page). Off means read-only. Nothing is ever deleted."),
        Field("overwrite", "Replace existing files on upload", "bool", False, show_if={"allow_upload": [True]}),
        Field("sftp_port", "SFTP / SCP port", "int", 22, show_if={"sftp": [True]},
              help="22 lets devices leave the port out. Use 2222 if Windows' OpenSSH Server already holds 22."),
        Field("https_port", "HTTPS port", "int", 8443, show_if={"https": [True]}),
        Field("ftp_port", "FTP / FTPS port", "int", 21),
        Field("http_port", "HTTP port", "int", 8080, show_if={"http": [True]}),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        from .. import securefiles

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
        want = {k: bool(params.get(k)) for k in ("sftp", "https", "ftps", "ftp", "http")}
        if not any(want.values()):
            raise ToolError("Turn on at least one way to serve the folder")
        ports: dict[str, int] = {}
        for key, default, on in (("sftp_port", 22, want["sftp"]), ("https_port", 8443, want["https"]),
                                 ("ftp_port", 21, want["ftp"] or want["ftps"]), ("http_port", 8080, want["http"])):
            if not on:
                continue
            port = int(params.get(key) if params.get(key) not in (None, "") else default)
            if not 0 <= port <= 65535:
                raise ToolError("Ports must be between 1 and 65535")
            if port and port in ports.values():
                raise ToolError(f"Port {port} is chosen twice. Give each protocol its own port.")
            ports[key] = port
        user = str(params.get("user") or "").strip()
        password = str(params.get("password") or "")
        params["password"] = ""
        if user and not password:
            raise ToolError("Give the user a password")
        if want["sftp"] and not user:
            raise ToolError("SFTP and SCP need a user name and password")
        web_login = bool(params.get("web_login"))
        if web_login and not user:
            raise ToolError("Set a user name and password to require a sign-in on HTTPS")
        upload, overwrite = bool(params.get("allow_upload")), bool(params.get("overwrite"))
        addrs = [host] if host != "0.0.0.0" else local_ipv4s()

        loop = asyncio.get_running_loop()
        tls = fp = None
        if want["https"] or want["ftps"]:
            cert, key, fp = await loop.run_in_executor(None, securefiles.certificate, local_ipv4s())
            tls = (cert, key)

        log = fileserver.Log()
        servers: list[Any] = []
        try:
            if want["sftp"]:
                sftp = securefiles.SftpServer(folder, host, ports["sftp_port"], log, upload, overwrite, user, password)
                await loop.run_in_executor(None, sftp.open)
                servers.append(sftp)
            if want["ftp"] or want["ftps"]:
                ftp = fileserver.FtpServer(folder, host, ports["ftp_port"], log, upload, overwrite, user, password,
                                           tls=tls if want["ftps"] else None, tls_required=not want["ftp"])
                ftp.open()
                servers.append(ftp)
            if want["https"]:
                https = fileserver.HttpServer(folder, host, ports["https_port"], log, upload, overwrite, tls=tls,
                                              login=(user, password) if web_login else None)
                https.open()
                servers.append(https)
            if want["http"]:
                http = fileserver.HttpServer(folder, host, ports["http_port"], log, upload, overwrite)
                http.open()
                servers.append(http)
        except fileserver.FileServerError as e:
            for s in servers:
                s.close()
            raise ToolError(str(e)) from None
        finally:
            password = ""

        mode = "uploads allowed" if upload else "read-only"
        rows = []

        def url(scheme: str, a: str, port: int, default: int) -> str:
            return f"{scheme}://{a}" + (f":{port}" if port != default else "") + "/"

        for s in servers:
            if isinstance(s, securefiles.SftpServer):
                await ctx.log(f"SFTP and SCP on {host}:{s.port} (user {user}, {mode}). Host key {s.fingerprint}")
                for a in addrs:
                    rows.append({"protocol": "SFTP", "address": url("sftp", f"{user}@{a}", s.port, 22), "encrypted": "Yes",
                                 "check": s.fingerprint})
                    rows.append({"protocol": "SCP", "address": f"scp://{user}@{a}" + (f":{s.port}" if s.port != 22 else "") + "/<file>",
                                 "encrypted": "Yes", "check": s.fingerprint})
            elif isinstance(s, fileserver.FtpServer):
                login = f"user {user}" if user else "anonymous login"
                kind = "FTPS (TLS required)" if s.tls and s.tls_required else "FTP and FTPS" if s.tls else "FTP"
                await ctx.log(f"{kind} on {host}:{s.port} ({login}, {mode}). Passive ports "
                              f"{fileserver.PASSIVE_PORTS.start}-{fileserver.PASSIVE_PORTS.stop - 1}.")
                if not (s.tls and s.tls_required):
                    await ctx.log("WARNING: plain FTP is on. The password and files cross the network unencrypted.")
                for a in addrs:
                    rows.append({"protocol": kind, "address": url("ftp", a, s.port, 21),
                                 "encrypted": "Yes (explicit TLS)" if s.tls and s.tls_required else "Optional" if s.tls else "No",
                                 "check": fp if s.tls else ""})
            else:
                await ctx.log(f"{s.proto} on {host}:{s.port} ({mode}" + (", sign-in required" if s.proto == "HTTPS" and web_login else "") + ").")
                if s.proto == "HTTP":
                    await ctx.log("WARNING: plain HTTP is on. Files cross the network unencrypted.")
                for a in addrs:
                    rows.append({"protocol": s.proto, "address": url(s.proto.lower(), a, s.port, 443 if s.proto == "HTTPS" else 80),
                                 "encrypted": "Yes" if s.proto == "HTTPS" else "No", "check": fp if s.proto == "HTTPS" else ""})
        if fp:
            await ctx.log(f"Certificate (self-signed) SHA-256 {fp}. Browsers warn about it once; compare this fingerprint before accepting.")
        if config.IS_WINDOWS:
            await ctx.log("If clients time out, Windows Firewall may be blocking the ports: allow Python when Windows asks, "
                          "or add inbound rules for the ports above.")
        await ctx.table("Connect with", [{"key": "protocol", "label": "Protocol"}, {"key": "address", "label": "Address"},
                                         {"key": "encrypted", "label": "Encrypted"}, {"key": "check", "label": "Fingerprint to check"}], rows)
        await ctx.table("Files on offer", [{"key": "file", "label": "Name"}, {"key": "size", "label": "Size"}],
                        tftp.folder_listing(folder), group="Files on offer")
        seen = -1
        try:
            while not await ctx.sleep_or_stop(1):
                for s in servers:
                    if isinstance(s, fileserver.FtpServer):
                        s.poll()
                if log.version != seen:
                    seen = log.version
                    trows = [t.row() for t in reversed(log.transfers)]
                    await ctx.table("Transfers", COLS, trows, live=True)
                    n = len(trows)
                    await ctx.progress(0, 0, f"Serving · {n} transfer{'s' if n != 1 else ''}")
        finally:
            for s in servers:
                await loop.run_in_executor(None, s.close)
        trows = [t.row() for t in reversed(log.transfers)]
        if trows:
            await ctx.table("Transfers", COLS, trows)
        ok = sum(t.status == "OK" for t in log.transfers)
        bad = sum(t.status == "Problem" for t in log.transfers)
        return f"Stopped. {len(trows)} transfers, {ok} completed" + (f", {bad} failed" if bad else "")


register(FileServerTool())
