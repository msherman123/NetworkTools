"""Local FTP and HTTP file servers for Utilities > FTP / HTTP server: share a folder with devices and people on the
network for firmware, configs, logs and captures.

Read-only unless uploads are turned on. Names can never leave the folder (links that point outside it are refused),
and an upload only replaces an existing file when overwrite is on. FTP logins are anonymous, or one user name and
password that live only in memory while the server runs."""

from __future__ import annotations

import base64
import html
import os
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .tftp import Transfer

MAX_UPLOAD = 4 * 1024 ** 3  # 4 GB per file
PASSIVE_PORTS = range(60000, 60100)  # a small fixed range is easy to allow in a firewall


class FileServerError(Exception):
    pass


def inside(root: Path, path: Path) -> bool:
    """True when path (after following links) is the root folder or under it."""
    try:
        return path.resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


class Log:
    """Transfers shared by both servers; version goes up on every change so the tool knows when to redraw."""

    def __init__(self) -> None:
        self.transfers: list[Transfer] = []
        self.version = 0
        self.lock = threading.Lock()
        self._next = 1

    def start(self, client: str, direction: str, name: str, size: int | None, proto: str) -> Transfer:
        with self.lock:
            t = Transfer(self._next, client, direction, f"{proto}: {name}", size)
            self._next += 1
            self.transfers.append(t)
            if len(self.transfers) > 500:
                del self.transfers[:-500]
            self.version += 1
            return t

    def update(self, t: Transfer, done: int) -> None:
        t.done = done
        self.version += 1

    def finish(self, t: Transfer, ok: bool, error: str = "") -> None:
        t.status = "OK" if ok else "Problem"
        t.error = error
        t.finished = time.time()
        self.version += 1


# ---- HTTP -------------------------------------------------------------------------------------------
UPLOAD_FORM = """<form id=up style="margin:16px 0"><input type=file id=f multiple> <button>Upload</button> <span id=s></span></form>
<script>document.getElementById('up').onsubmit=async e=>{e.preventDefault();const s=document.getElementById('s');
for(const f of document.getElementById('f').files){s.textContent='Uploading '+f.name+'…';
const r=await fetch(location.pathname.replace(/\\/?$/,'/')+encodeURIComponent(f.name),{method:'PUT',body:f});
s.textContent=r.ok?'Uploaded '+f.name:(await r.text())}setTimeout(()=>location.reload(),600)}</script>"""


def make_http_handler(root: Path, log: Log, allow_upload: bool, overwrite: bool, proto: str = "HTTP",
                      login: tuple[str, str] | None = None):
    class Handler(SimpleHTTPRequestHandler):
        server_version = "NetworkTools"
        sys_version = ""

        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(root), **kw)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002  quiet: transfers are shown in the app
            pass

        def _client(self) -> str:
            return self.client_address[0]

        def _authorized(self) -> bool:
            """Basic sign-in when a login is set (only sent over HTTPS by the tool's rules)."""
            if not login:
                return True
            from .securefiles import check_login

            head = self.headers.get("Authorization", "")
            if head.startswith("Basic "):
                try:
                    user, _, pw = base64.b64decode(head[6:]).decode("utf-8").partition(":")
                except (ValueError, UnicodeDecodeError):
                    user, pw = "", ""
                if check_login(user, pw, *login):
                    return True
            self.send_response(HTTPStatus.UNAUTHORIZED)
            self.send_header("WWW-Authenticate", 'Basic realm="NetworkTools file server", charset="UTF-8"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False

        def do_HEAD(self) -> None:  # noqa: N802
            if self._authorized():
                super().do_HEAD()

        def _target(self) -> Path | None:
            path = Path(self.translate_path(self.path))
            return path if inside(root, path) else None

        def send_head(self):  # type: ignore[override]
            if self._target() is None:
                self.send_error(HTTPStatus.FORBIDDEN, "Outside the shared folder")
                return None
            return super().send_head()

        def copyfile(self, source, outputfile) -> None:  # count bytes as they go
            name = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path).lstrip("/")
            try:
                size = os.fstat(source.fileno()).st_size
            except (OSError, AttributeError):
                size = None
            if size is None or not hasattr(source, "name"):
                return super().copyfile(source, outputfile)  # directory listings
            t = log.start(self._client(), "Download", name, size, proto)
            done = 0
            try:
                while True:
                    block = source.read(64 * 1024)
                    if not block:
                        break
                    outputfile.write(block)
                    done += len(block)
                    log.update(t, done)
                log.finish(t, True)
            except OSError as e:
                log.finish(t, False, "Client stopped the download" if isinstance(e, (BrokenPipeError, ConnectionResetError)) else str(e))

        def end_headers(self) -> None:
            self.send_header("Cache-Control", "no-store")
            super().end_headers()

        def do_GET(self) -> None:  # noqa: N802
            if not self._authorized():
                return
            if allow_upload and os.path.isdir(self.translate_path(self.path)) and self._target() is not None \
                    and urllib.parse.urlsplit(self.path).path.endswith("/"):
                return self._listing_with_form()
            return super().do_GET()

        def _listing_with_form(self) -> None:
            path = self.translate_path(self.path)
            try:
                names = sorted(os.listdir(path), key=str.lower)
            except OSError:
                self.send_error(HTTPStatus.NOT_FOUND, "No permission to list this folder")
                return
            shown = html.escape(urllib.parse.unquote(urllib.parse.urlsplit(self.path).path))
            items = []
            for n in names:
                full = os.path.join(path, n)
                link = n + ("/" if os.path.isdir(full) else "")
                items.append(f'<li><a href="{urllib.parse.quote(link)}">{html.escape(link)}</a></li>')
            page = (f"<!DOCTYPE html><html><head><meta charset=utf-8><title>{shown}</title></head><body>"
                    f"<h1>{shown}</h1><hr>{UPLOAD_FORM}<ul>{''.join(items)}</ul><hr></body></html>").encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def do_PUT(self) -> None:  # noqa: N802  curl -T file http://pc:8080/
            if not self._authorized():
                return
            if not allow_upload:
                self.send_error(HTTPStatus.FORBIDDEN, "Uploads are turned off on this server")
                return
            rel = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path).lstrip("/")
            target = Path(self.translate_path(self.path))
            if not rel or rel.endswith("/") or not inside(root, target.parent) or target.is_dir():
                self.send_error(HTTPStatus.BAD_REQUEST, "Give a file name to upload to, for example /firmware.bin")
                return
            if target.exists() and not overwrite:
                self.send_error(HTTPStatus.CONFLICT, "A file with that name already exists")
                return
            try:
                length = int(self.headers.get("Content-Length") or -1)
            except ValueError:
                length = -1
            if length < 0:
                self.send_error(HTTPStatus.LENGTH_REQUIRED, "Content-Length is required")
                return
            if length > MAX_UPLOAD:
                self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Files over 4 GB are refused")
                return
            if not target.parent.is_dir():
                self.send_error(HTTPStatus.NOT_FOUND, "That folder does not exist")
                return
            t = log.start(self._client(), "Upload", rel, length, proto)
            part = target.with_name(target.name + ".part")
            done = 0
            try:
                with part.open("wb") as out:
                    while done < length:
                        block = self.rfile.read(min(64 * 1024, length - done))
                        if not block:
                            raise OSError("The client stopped sending")
                        out.write(block)
                        done += len(block)
                        log.update(t, done)
                os.replace(part, target)
                log.finish(t, True)
            except OSError as e:
                part.unlink(missing_ok=True)
                log.finish(t, False, str(e))
                self.send_error(HTTPStatus.INTERNAL_SERVER_ERROR, str(e))
                return
            self.send_response(HTTPStatus.CREATED)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            self.send_error(HTTPStatus.METHOD_NOT_ALLOWED, "Use PUT to upload")

        do_DELETE = do_POST

    return Handler


class HttpServer:
    """HTTP, or HTTPS when tls=(cert file, key file) is given. login=(user, password) asks for a sign-in."""

    def __init__(self, root: Path, host: str, port: int, log: Log, allow_upload: bool = False, overwrite: bool = False,
                 tls: tuple[str, str] | None = None, login: tuple[str, str] | None = None):
        self.root, self.host, self.port, self.log = root, host, port, log
        self.tls = tls
        self.proto = "HTTPS" if tls else "HTTP"
        self.handler = make_http_handler(root, log, allow_upload, overwrite, self.proto, login)
        self.httpd: ThreadingHTTPServer | None = None

    def open(self) -> None:
        try:
            self.httpd = ThreadingHTTPServer((self.host, self.port), self.handler)
        except OSError as e:
            raise FileServerError(_bind_error(self.proto, self.port, e)) from None
        if self.tls:
            import ssl

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(*self.tls)
            # the handshake happens on the first read, in the request's own thread, so a slow client can't stall others
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True, do_handshake_on_connect=False)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True).start()

    def close(self) -> None:
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()


# ---- FTP --------------------------------------------------------------------------------------------
class FtpServer:
    def __init__(self, root: Path, host: str, port: int, log: Log, allow_upload: bool = False, overwrite: bool = False,
                 user: str = "", password: str = "", tls: tuple[str, str] | None = None, tls_required: bool = True):
        """tls=(cert file, key file) turns on FTPS (explicit, AUTH TLS). tls_required refuses clients that don't use it."""
        self.root, self.host, self.port, self.log = root, host, port, log
        self.allow_upload, self.overwrite = allow_upload, overwrite
        self.tls, self.tls_required = tls, tls_required
        self.proto = "FTPS" if tls else "FTP"
        self.user, self._password = user, password
        self.server = None
        self.active: list[tuple[Transfer, Any]] = []

    def open(self) -> None:
        try:
            from pyftpdlib.authorizers import DummyAuthorizer
            from pyftpdlib.servers import ThreadedFTPServer
            if self.tls:
                from pyftpdlib.handlers import TLS_FTPHandler as FTPHandler
            else:
                from pyftpdlib.handlers import FTPHandler
        except ImportError:
            raise FileServerError("The pyftpdlib (and for FTPS, pyOpenSSL) package is missing. Run start.ps1 once to reinstall the engine.") from None
        perm = "elr" + ("w" if self.allow_upload else "")
        auth = DummyAuthorizer()
        if self.user:
            auth.add_user(self.user, self._password, str(self.root), perm=perm)
        else:
            auth.add_anonymous(str(self.root), perm=perm)
        self._password = ""  # the authorizer holds it in memory for the life of the server only
        srv = self
        root = self.root

        class Handler(FTPHandler):
            banner = "NetworkTools FTP server ready."
            passive_ports = PASSIVE_PORTS
            permit_foreign_addresses = False
            if srv.tls:
                certfile, keyfile = srv.tls
                tls_control_required = srv.tls_required
                tls_data_required = srv.tls_required

            def log(self, msg, logfun=None):  # quiet
                pass

            def logline(self, msg, logfun=None):
                pass

            def log_cmd(self, cmd, arg, respcode, respstr):
                pass

            def _rel(self, file: str) -> str:
                try:
                    return Path(file).resolve().relative_to(root.resolve()).as_posix()
                except (OSError, ValueError):
                    return os.path.basename(file)

            def ftp_RETR(self, file):  # noqa: N802
                if not inside(root, Path(file)):
                    self.respond("550 Outside the shared folder.")
                    return
                try:
                    size = os.path.getsize(file)
                except OSError:
                    size = None
                t = srv.log.start(self.remote_ip, "Download", self._rel(file), size, srv.proto)
                srv.active.append((t, self))
                self._nt = t
                return super().ftp_RETR(file)

            def ftp_STOR(self, file, mode="w"):  # noqa: N802
                if not inside(root, Path(file).parent):
                    self.respond("550 Outside the shared folder.")
                    return
                if os.path.exists(file) and not srv.overwrite:
                    self.respond("550 A file with that name already exists.")
                    return
                t = srv.log.start(self.remote_ip, "Upload", self._rel(file), None, srv.proto)
                srv.active.append((t, self))
                self._nt = t
                return super().ftp_STOR(file, mode)

            def _done(self, ok: bool, error: str = "") -> None:
                t = getattr(self, "_nt", None)
                if t is None:
                    return
                dc = self.data_channel
                if dc is not None:
                    srv.log.update(t, dc.tot_bytes_sent or dc.tot_bytes_received)
                srv.active[:] = [(x, h) for x, h in srv.active if x is not t]
                srv.log.finish(t, ok, error)
                self._nt = None

            def on_file_sent(self, file):
                self._done(True)

            def on_file_received(self, file):
                t = getattr(self, "_nt", None)
                if t is not None:
                    try:
                        t.size = os.path.getsize(file)
                        t.done = t.size
                    except OSError:
                        pass
                self._done(True)

            def on_incomplete_file_sent(self, file):
                self._done(False, "Client stopped the download")

            def on_incomplete_file_received(self, file):
                self._done(False, "Upload did not finish; the partial file was removed")
                try:
                    os.remove(file)
                except OSError:
                    pass

        Handler.authorizer = auth
        try:
            self.server = ThreadedFTPServer((self.host, self.port), Handler)
        except OSError as e:
            raise FileServerError(_bind_error(self.proto, self.port, e)) from None
        self.port = self.server.address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"timeout": 0.5, "handle_exit": False}, daemon=True).start()

    def poll(self) -> None:
        """Copy live byte counts of running transfers into the log."""
        for t, h in list(self.active):
            dc = getattr(h, "data_channel", None)
            if dc is not None:
                n = dc.tot_bytes_sent or dc.tot_bytes_received
                if n != t.done:
                    self.log.update(t, n)

    def close(self) -> None:
        if self.server:
            try:
                self.server.close_all()
            except Exception:  # noqa: BLE001
                pass


def _bind_error(proto: str, port: int, e: OSError) -> str:
    if getattr(e, "errno", None) in (98, 10048) or "in use" in str(e).lower():
        return f"Port {port} is already in use by another program. Choose another {proto} port."
    if getattr(e, "errno", None) in (13, 10013):
        return f"Windows refused port {port} for {proto}. Choose a port above 1024 or check that no other server holds it."
    return f"Could not start the {proto} server on port {port}: {e}"
