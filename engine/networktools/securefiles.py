"""The encrypted side of the File server tool: an SFTP and SCP server (SSH), and the self-signed certificate used for
HTTPS and FTPS.

The SSH host key and the certificate are made on first use and kept in data_dir/fileserver, so devices that trusted
them once keep trusting them. Their fingerprints are shown when the server starts, to check on the device.

Same rules as the plain servers: everything stays inside the shared folder, read-only unless uploads are allowed,
uploads never replace a file unless overwrite is on, nothing is ever deleted or renamed. The SFTP password lives in
memory while the server runs only."""

from __future__ import annotations

import base64
import datetime
import errno
import hashlib
import hmac
import ipaddress
import os
import posixpath
import re
import shlex
import socket
import threading
import time
from pathlib import Path
from typing import Any

from . import config
from .fileserver import FileServerError, Log, _bind_error, inside


def store() -> Path:
    d = config.data_dir() / "fileserver"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _private(path: Path, data: bytes) -> None:
    """Write a secret file readable by this account only (on Windows the data folder is already per-user)."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


# ---- keys and certificates ------------------------------------------------------------------------
def host_key():
    """The server's Ed25519 SSH host key, made on first use."""
    import paramiko
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    path = store() / "ssh_host_ed25519_key"
    if not path.exists():
        key = ed25519.Ed25519PrivateKey.generate()
        _private(path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                         serialization.NoEncryption()))
    return paramiko.Ed25519Key(filename=str(path))


def ssh_fingerprint(key) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def certificate(addresses: list[str] | None = None) -> tuple[str, str, str]:
    """(cert file, key file, SHA-256 fingerprint) of a self-signed certificate for HTTPS and FTPS, made on first use
    and again when this PC has an address the certificate does not name."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    d = store()
    cert_path, key_path = d / "tls_cert.pem", d / "tls_key.pem"
    want = sorted(set(addresses or []) | {"127.0.0.1"})
    if cert_path.exists() and key_path.exists():
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        try:
            have = {str(i) for i in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                    .get_values_for_type(x509.IPAddress)}
        except x509.ExtensionNotFound:
            have = set()
        expires = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after
        if set(want) <= have and expires > datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30):
            return str(cert_path), str(key_path), _cert_fp(cert)
    key = ec.generate_private_key(ec.SECP256R1())
    host = socket.gethostname()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NetworkTools file server")])
    sans: list[Any] = [x509.DNSName(host), x509.DNSName("localhost")]
    for a in want:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(a)))
        except ValueError:
            pass
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=825))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    _private(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(cert_path), str(key_path), _cert_fp(cert)


def _cert_fp(cert) -> str:
    from cryptography.hazmat.primitives import hashes

    return ":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256()))


def check_login(user: str, password: str, want_user: str, want_password: str) -> bool:
    ok_user = hmac.compare_digest(user.encode(), want_user.encode())
    ok_pw = hmac.compare_digest(password.encode(), want_password.encode())
    return bool(want_user) and ok_user and ok_pw


# ---- SFTP and SCP server ------------------------------------------------------------------------------
class SftpServer:
    """paramiko SSH server that offers SFTP and SCP on one folder."""

    def __init__(self, root: Path, host: str, port: int, log: Log, allow_upload: bool, overwrite: bool, user: str, password: str):
        self.root, self.host, self.port, self.log = root.resolve(), host, port, log
        self.allow_upload, self.overwrite = allow_upload, overwrite
        self.user, self._password = user, password
        self.key = None
        self.fingerprint = ""
        self.sock: socket.socket | None = None
        self.stop = threading.Event()
        self.transports: list[Any] = []

    def open(self) -> None:
        if not self.user or not self._password:
            raise FileServerError("SFTP and SCP need a user name and password")
        self.key = host_key()
        self.fingerprint = ssh_fingerprint(self.key)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name != "nt":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((self.host, self.port))
        except OSError as e:
            s.close()
            msg = _bind_error("SFTP", self.port, e)
            if self.port == 22 and "in use" in msg:
                msg += " Windows' own OpenSSH Server may be running: use 2222, or stop that service."
            raise FileServerError(msg) from None
        s.listen(16)
        s.settimeout(0.5)
        self.sock = s
        self.port = s.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self.stop.is_set():
            try:
                conn, addr = self.sock.accept()  # type: ignore[union-attr]
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn, addr[0]), daemon=True).start()

    def _serve(self, conn: socket.socket, client: str) -> None:
        import paramiko

        srv = self
        try:
            t = paramiko.Transport(conn)
            t.add_server_key(self.key)
            t.set_subsystem_handler("sftp", paramiko.SFTPServer, RootedSftp, srv, client)
            self.transports.append(t)

            class Iface(paramiko.ServerInterface):
                def get_allowed_auths(self, username):
                    return "password"

                def check_auth_password(self, username, password):
                    return paramiko.AUTH_SUCCESSFUL if check_login(username, password, srv.user, srv._password) else paramiko.AUTH_FAILED

                def check_channel_request(self, kind, chanid):
                    return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

                def check_channel_exec_request(self, channel, command):
                    cmd = command.decode("utf-8", "replace") if isinstance(command, bytes) else str(command)
                    if not cmd.startswith("scp "):
                        return False
                    threading.Thread(target=scp_session, args=(srv, channel, cmd, client), daemon=True).start()
                    return True

            t.start_server(server=Iface())
        except Exception:  # noqa: BLE001  a client that drops mid-handshake
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop.set()
        self._password = ""
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        for t in self.transports:
            try:
                t.close()
            except Exception:  # noqa: BLE001
                pass

    # ---- path rules shared by SFTP and SCP ----
    def real(self, path: str) -> Path:
        """A client path (absolute or relative to the share) as a path inside the folder, or PermissionError."""
        rel = posixpath.normpath("/" + (path or "").replace("\\", "/")).lstrip("/")
        p = (self.root / rel) if rel not in ("", ".") else self.root
        if not inside(self.root, p if p.exists() else p.parent):
            raise PermissionError(errno.EACCES, "Outside the shared folder")
        return p

    def client_path(self, p: Path) -> str:
        rel = p.resolve().relative_to(self.root).as_posix()
        return "/" if rel == "." else "/" + rel


def _sftp_classes():
    import paramiko

    class CountingHandle(paramiko.SFTPHandle):
        def __init__(self, flags, srv: SftpServer, transfer):
            super().__init__(flags)
            self.srv, self.transfer, self.count = srv, transfer, 0

        def read(self, offset, length):
            data = super().read(offset, length)
            if isinstance(data, bytes):
                self.count = max(self.count, offset + len(data))
                self.srv.log.update(self.transfer, self.count)
            return data

        def write(self, offset, data):
            r = super().write(offset, data)
            self.count = max(self.count, offset + len(data))
            self.srv.log.update(self.transfer, self.count)
            return r

        def stat(self):
            f = getattr(self, "readfile", None) or getattr(self, "writefile", None)
            try:
                return paramiko.SFTPAttributes.from_stat(os.fstat(f.fileno()))
            except OSError as e:
                return paramiko.SFTPServer.convert_errno(e.errno)

        def close(self):
            super().close()
            t = self.transfer
            if t.direction == "Upload":
                t.size = self.count
            done = t.size is None or self.count >= (t.size or 0)
            self.srv.log.finish(t, done, "" if done else "Client stopped before the end")

    class Rooted(paramiko.SFTPServerInterface):
        def __init__(self, server, srv: SftpServer, client: str, *a, **kw):
            super().__init__(server, *a, **kw)
            self.srv, self.client = srv, client

        def _err(self, e: Exception):
            return paramiko.SFTPServer.convert_errno(getattr(e, "errno", None) or errno.EACCES)

        def canonicalize(self, path):
            try:
                p = self.srv.real(path)
                return self.srv.client_path(p) if p.exists() else "/" + posixpath.normpath("/" + path).lstrip("/")
            except (PermissionError, ValueError):
                return "/"

        def list_folder(self, path):
            try:
                folder = self.srv.real(path)
                out = []
                for name in sorted(os.listdir(folder)):
                    full = folder / name
                    if not inside(self.srv.root, full):
                        continue  # links that lead outside the share are hidden
                    a = paramiko.SFTPAttributes.from_stat(os.stat(full))
                    a.filename = name
                    out.append(a)
                return out
            except OSError as e:
                return self._err(e)

        def stat(self, path):
            try:
                p = self.srv.real(path)
                if not inside(self.srv.root, p):
                    raise PermissionError(errno.EACCES, "Outside")
                return paramiko.SFTPAttributes.from_stat(os.stat(p))
            except OSError as e:
                return self._err(e)

        lstat = stat

        def open(self, path, flags, attr):
            write = bool(flags & (os.O_WRONLY | os.O_RDWR))
            try:
                p = self.srv.real(path)
                if write:
                    if not self.srv.allow_upload:
                        return paramiko.SFTP_PERMISSION_DENIED
                    if p.exists() and not self.srv.overwrite:
                        return paramiko.SFTP_PERMISSION_DENIED
                    if not inside(self.srv.root, p.parent):
                        return paramiko.SFTP_PERMISSION_DENIED
                    fh = open(p, "wb")
                    t = self.srv.log.start(self.client, "Upload", self.srv.client_path(p.parent).rstrip("/") + "/" + p.name, None, "SFTP")
                    h = CountingHandle(flags, self.srv, t)
                    h.writefile = fh
                    return h
                if not inside(self.srv.root, p) or not p.is_file():
                    return paramiko.SFTP_NO_SUCH_FILE if not p.exists() else paramiko.SFTP_PERMISSION_DENIED
                fh = open(p, "rb")
                t = self.srv.log.start(self.client, "Download", self.srv.client_path(p), p.stat().st_size, "SFTP")
                h = CountingHandle(flags, self.srv, t)
                h.readfile = fh
                return h
            except OSError as e:
                return self._err(e)

        def mkdir(self, path, attr):
            if not self.srv.allow_upload:
                return paramiko.SFTP_PERMISSION_DENIED
            try:
                os.mkdir(self.srv.real(path))
                return paramiko.SFTP_OK
            except OSError as e:
                return self._err(e)

        # nothing on the share is ever removed or renamed from the network
        def remove(self, path):
            return paramiko.SFTP_PERMISSION_DENIED

        def rename(self, oldpath, newpath):
            return paramiko.SFTP_PERMISSION_DENIED

        def posix_rename(self, oldpath, newpath):
            return paramiko.SFTP_PERMISSION_DENIED

        def rmdir(self, path):
            return paramiko.SFTP_PERMISSION_DENIED

        def chattr(self, path, attr):
            return paramiko.SFTP_OK  # accept and ignore times and modes some clients set after an upload

        def symlink(self, target_path, path):
            return paramiko.SFTP_PERMISSION_DENIED

    return Rooted


class RootedSftp:
    """Builds the paramiko interface lazily, so importing this module needs no paramiko."""

    def __new__(cls, server, srv, client, *a, **kw):
        return _sftp_classes()(server, srv, client, *a, **kw)


# ---- SCP (the remote side of `scp file user@pc:` and of Cisco's `copy scp:`) -----------------------------
def _readline(ch, limit: int = 4096) -> bytes:
    out = b""
    while not out.endswith(b"\n") and len(out) < limit:
        c = ch.recv(1)
        if not c:
            break
        out += c
    return out


def _ack(ch) -> bool:
    return ch.recv(1) == b"\x00"


def _fail(ch, msg: str) -> None:
    try:
        ch.sendall(b"\x01scp: " + msg.encode("utf-8", "replace") + b"\n")
    except OSError:
        pass


def scp_session(srv: SftpServer, ch, cmd: str, client: str) -> None:
    status = 1
    try:
        try:
            argv = shlex.split(cmd)
        except ValueError:
            argv = cmd.split()
        flags = {a for a in argv[1:] if a.startswith("-")}
        paths = [a for a in argv[1:] if not a.startswith("-")]
        if any("r" in f for f in flags):
            _fail(ch, "copying folders is not supported; copy single files")
        elif not paths:
            _fail(ch, "no file given")
        elif any("f" in f for f in flags):
            status = _scp_send(srv, ch, paths[0], client)
        elif any("t" in f for f in flags):
            status = _scp_receive(srv, ch, paths[0], client)
        else:
            _fail(ch, "unsupported scp mode")
    except Exception as e:  # noqa: BLE001
        _fail(ch, str(e)[:200])
    finally:
        # paramiko confirms the exec request only after check_channel_exec_request returns; closing straight away
        # (an early refusal) can beat that reply and the client sees "channel closed" instead of the reason
        time.sleep(0.15)
        try:
            ch.send_exit_status(status)
            ch.close()
        except Exception:  # noqa: BLE001
            pass


def _scp_send(srv: SftpServer, ch, path: str, client: str) -> int:
    """The client reads a file from the share (scp -f)."""
    if not _ack(ch):
        return 1
    try:
        p = srv.real(path)
    except PermissionError:
        _fail(ch, f"{path}: permission denied")
        return 1
    if not p.is_file() or not inside(srv.root, p):
        _fail(ch, f"{path}: no such file")
        return 1
    size = p.stat().st_size
    t = srv.log.start(client, "Download", srv.client_path(p), size, "SCP")
    ch.sendall(f"C0644 {size} {p.name}\n".encode())
    if not _ack(ch):
        srv.log.finish(t, False, "Client refused the file")
        return 1
    done = 0
    with p.open("rb") as fh:
        while True:
            block = fh.read(64 * 1024)
            if not block:
                break
            ch.sendall(block)
            done += len(block)
            srv.log.update(t, done)
    ch.sendall(b"\x00")
    ok = _ack(ch)
    srv.log.finish(t, ok, "" if ok else "Client did not confirm")
    return 0 if ok else 1


def _scp_receive(srv: SftpServer, ch, path: str, client: str) -> int:
    """The client writes files into the share (scp -t)."""
    if not srv.allow_upload:
        _fail(ch, "uploads are turned off on this server")
        return 1
    try:
        target = srv.real(path)
    except PermissionError:
        _fail(ch, f"{path}: permission denied")
        return 1
    ch.sendall(b"\x00")
    status = 0
    while True:
        line = _readline(ch)
        if not line:
            return status
        kind = line[:1]
        if kind == b"T":  # times from scp -p: accept and ignore
            ch.sendall(b"\x00")
            continue
        if kind == b"E":
            ch.sendall(b"\x00")
            continue
        if kind in (b"D",):
            _fail(ch, "copying folders is not supported")
            return 1
        m = re.match(rb"C[0-7]{4} (\d+) ([^/\\\n]+)\n$", line)
        if not m:
            _fail(ch, "unexpected scp message")
            return 1
        size, name = int(m.group(1)), m.group(2).decode("utf-8", "replace")
        dest = target / name if target.is_dir() else target
        if name in (".", "..") or not inside(srv.root, dest.parent):
            _fail(ch, f"{name}: permission denied")
            return 1
        if dest.exists() and not srv.overwrite:
            _fail(ch, f"{name}: a file with that name already exists")
            return 1
        t = srv.log.start(client, "Upload", srv.client_path(dest.parent).rstrip("/") + "/" + dest.name, size, "SCP")
        ch.sendall(b"\x00")
        part = dest.with_name(dest.name + ".part")
        done = 0
        try:
            with part.open("wb") as fh:
                while done < size:
                    block = ch.recv(min(64 * 1024, size - done))
                    if not block:
                        raise OSError("The client stopped sending")
                    fh.write(block)
                    done += len(block)
                    srv.log.update(t, done)
            if not _ack(ch):
                raise OSError("The client did not finish the file")
            os.replace(part, dest)
            srv.log.finish(t, True)
            ch.sendall(b"\x00")
        except OSError as e:
            part.unlink(missing_ok=True)
            srv.log.finish(t, False, str(e))
            _fail(ch, str(e))
            return 1
