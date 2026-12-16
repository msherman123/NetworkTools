"""SFTP and SCP file transfer for the Utilities > SFTP / SCP tool.

Signs in with the same code as Connect > SSH (encryption presets, host-key trust, password, key or agent), then
browses the device over SFTP. Devices that only offer SCP (many switches and routers) still get upload and download
of single files by path. Transfers run in background threads; the UI polls their progress.

Passwords are only used to sign in: they are not kept on the session, logged or written anywhere, unless the person
ticks Save password (then Connect's Windows Credential Manager store keeps it, see credstore.py)."""

from __future__ import annotations

import posixpath
import queue
import re
import shlex
import stat
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from . import sshterm

CHUNK = 64 * 1024


class XferError(Exception):
    pass


class Cancelled(Exception):
    pass


def default_folder() -> str:
    d = Path.home() / "Downloads"
    return str(d if d.is_dir() else Path.home())


def safe_name(name: str) -> str:
    """A remote file name made safe to create on Windows (no folders, no reserved characters)."""
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r'[<>:"|?*\x00-\x1f]', "_", name).strip(" .")
    if not name or name in (".", ".."):
        raise XferError("The remote file has no usable name")
    if re.fullmatch(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\..*)?", name):
        name = "_" + name
    return name


def unique_path(folder: Path, name: str) -> Path:
    """folder/name, or folder/name (2) and so on when it already exists: downloads never overwrite a file."""
    p = folder / name
    stem, suffix = p.stem, p.suffix
    n = 2
    while p.exists():
        p = folder / f"{stem} ({n}){suffix}"
        n += 1
    return p


def _mode_text(mode: int) -> str:
    try:
        return stat.filemode(mode)
    except Exception:  # noqa: BLE001
        return ""


def entry(attr: Any, folder: str) -> dict[str, Any]:
    mode = attr.st_mode or 0
    kind = "dir" if stat.S_ISDIR(mode) else "link" if stat.S_ISLNK(mode) else "file"
    return {"name": attr.filename, "path": posixpath.join(folder, attr.filename), "type": kind,
            "size": attr.st_size if kind == "file" else None, "modified": attr.st_mtime, "mode": _mode_text(mode)}


# ---- SCP (for devices without SFTP) ---------------------------------------------------------------
def _scp_ack(chan) -> None:
    b = chan.recv(1)
    if b == b"\x00":
        return
    if not b:
        raise XferError("The device closed the SCP connection")
    msg = b""
    while not msg.endswith(b"\n") and len(msg) < 2000:
        c = chan.recv(1)
        if not c:
            break
        msg += c
    raise XferError("The device refused: " + msg.decode(errors="replace").strip())


def _scp_path(path: str) -> str:
    # devices like Cisco IOS take "flash:/name" literally, so only quote when the shell would split it
    return shlex.quote(path)


def scp_put(client, local: Path, remote: str, progress: Callable[[int], None], cancelled: Callable[[], bool]) -> None:
    size = local.stat().st_size
    chan = client.get_transport().open_session()
    try:
        chan.settimeout(30)
        chan.exec_command("scp -t " + _scp_path(remote))
        _scp_ack(chan)
        name = re.split(r"[/:]", remote)[-1] or local.name  # "flash:ios.bin" -> "ios.bin"
        chan.sendall(f"C0644 {size} {name}\n".encode())
        _scp_ack(chan)
        done = 0
        with local.open("rb") as fh:
            while True:
                if cancelled():
                    raise Cancelled()
                block = fh.read(CHUNK)
                if not block:
                    break
                chan.sendall(block)
                done += len(block)
                progress(done)
        chan.sendall(b"\x00")
        _scp_ack(chan)
    finally:
        chan.close()


def scp_get(client, remote: str, local: Path, progress: Callable[[int], None], cancelled: Callable[[], bool],
            on_size: Callable[[int], None]) -> None:
    chan = client.get_transport().open_session()
    try:
        chan.settimeout(30)
        chan.exec_command("scp -f " + _scp_path(remote))
        chan.sendall(b"\x00")
        header = b""
        while not header.endswith(b"\n") and len(header) < 2000:
            c = chan.recv(1)
            if not c:
                break
            header += c
        if header[:1] in (b"\x01", b"\x02"):
            raise XferError("The device refused: " + header[1:].decode(errors="replace").strip())
        m = re.match(rb"C[0-7]{4} (\d+) (.+)\n$", header)
        if not m:
            raise XferError("That path is not a single file the device will send over SCP")
        size = int(m.group(1))
        on_size(size)
        chan.sendall(b"\x00")
        done = 0
        with local.open("wb") as fh:
            while done < size:
                if cancelled():
                    raise Cancelled()
                block = chan.recv(min(CHUNK, size - done))
                if not block:
                    raise XferError("The connection ended before the whole file arrived")
                fh.write(block)
                done += len(block)
                progress(done)
        _scp_ack(chan)
        chan.sendall(b"\x00")
    finally:
        chan.close()


# ---- sessions and transfers ----------------------------------------------------------------------
class Transfer:
    def __init__(self, direction: str, remote: str, local: str, size: int | None) -> None:
        self.id = uuid.uuid4().hex[:8]
        self.direction = direction  # download | upload
        self.remote = remote
        self.local = local
        self.size = size
        self.done = 0
        self.status = "Waiting"  # Waiting | Sending | OK | Problem | Cancelled
        self.error = ""
        self.started = time.time()
        self.finished: float | None = None
        self.cancel = False

    def row(self) -> dict[str, Any]:
        secs = max((self.finished or time.time()) - self.started, 0.001)
        return {"id": self.id, "direction": self.direction, "remote": self.remote, "local": self.local, "size": self.size,
                "done": self.done, "status": self.status, "error": self.error, "started": self.started,
                "finished": self.finished, "speed": int(self.done / secs) if self.done else 0}


class XferSession:
    def __init__(self, sid: str, client, sftp, host: str, port: int, user: str) -> None:
        self.id = sid
        self.client = client
        self.sftp = sftp  # None when the device offers SCP only
        self.host, self.port, self.user = host, port, user
        self.home = "/"
        self.transfers: list[Transfer] = []
        self.lock = threading.Lock()  # paramiko's SFTP client is not safe to share between threads
        self.started = time.time()
        self.detail = ""
        self.queue: "queue.Queue[tuple[Transfer, Callable[[Any], None]]]" = queue.Queue()
        self.worker: threading.Thread | None = None
        self.xsftp = None  # a second SFTP channel used only by the transfer worker, so browsing never waits on a transfer

    @property
    def mode(self) -> str:
        return "sftp" if self.sftp is not None else "scp"

    def info(self) -> dict[str, Any]:
        return {"id": self.id, "host": self.host, "port": self.port, "user": self.user, "mode": self.mode,
                "home": self.home, "detail": self.detail, "started": self.started,
                "title": f"{self.user + '@' if self.user else ''}{self.host}" + (f":{self.port}" if self.port != 22 else "")}


class XferManager:
    def __init__(self) -> None:
        self.sessions: dict[str, XferSession] = {}

    def get(self, sid: str) -> XferSession:
        s = self.sessions.get(sid)
        if s is None:
            raise XferError("That connection has closed. Connect again.")
        return s

    def open(self, p: dict[str, Any]) -> XferSession:
        """Blocking. p carries Connect's SSH settings plus protocol: auto | sftp | scp."""
        client = sshterm.connect_client(p)
        proto = p.get("protocol") or "auto"
        sftp = None
        if proto in ("auto", "sftp"):
            try:
                sftp = client.open_sftp()
            except Exception as e:  # noqa: BLE001  the device has no SFTP subsystem
                if proto == "sftp":
                    client.close()
                    raise XferError(f"The device does not offer SFTP ({e}). Choose SCP instead.") from None
        host, port, user = p["host"], int(p.get("port") or 22), p.get("username") or ""
        s = XferSession(uuid.uuid4().hex[:10], client, sftp, host, port, user)
        tr = client.get_transport()
        if tr is not None:
            s.detail = ", ".join(str(x) for x in (getattr(tr, "remote_cipher", ""), getattr(tr, "host_key_type", "")) if x)
        if sftp is not None:
            try:
                s.home = sftp.normalize(".")
            except Exception:  # noqa: BLE001
                s.home = "/"
        self.sessions[s.id] = s
        return s

    def close(self, sid: str) -> None:
        s = self.sessions.pop(sid, None)
        if s:
            for t in s.transfers:
                t.cancel = True
            try:
                s.client.close()
            except Exception:  # noqa: BLE001
                pass

    def close_all(self) -> None:
        for sid in list(self.sessions):
            self.close(sid)

    # ---- browsing (SFTP only) ----
    def _sftp(self, s: XferSession):
        if s.sftp is None:
            raise XferError("This device offers SCP only, which cannot list folders. Type the remote path instead.")
        return s.sftp

    def listdir(self, sid: str, path: str) -> dict[str, Any]:
        s = self.get(sid)
        sftp = self._sftp(s)
        with s.lock:
            try:
                where = sftp.normalize(path or s.home)
                attrs = sftp.listdir_attr(where)
            except IOError as e:
                raise XferError(f"Cannot open {path}: {e.strerror or e}") from None
            rows = [entry(a, where) for a in attrs]
            # follow links so a link to a folder can be opened
            for r in rows:
                if r["type"] == "link":
                    try:
                        st = sftp.stat(r["path"])
                        r["type"] = "dir" if stat.S_ISDIR(st.st_mode or 0) else "file"
                        r["size"] = st.st_size if r["type"] == "file" else None
                        r["link"] = True
                    except IOError:
                        r["broken"] = True
        rows.sort(key=lambda r: (r["type"] != "dir", r["name"].lower()))
        parent = posixpath.dirname(where.rstrip("/")) or "/"
        return {"path": where, "parent": None if where == "/" else parent, "entries": rows}

    def mkdir(self, sid: str, path: str) -> None:
        s = self.get(sid)
        with s.lock:
            try:
                self._sftp(s).mkdir(path)
            except IOError as e:
                raise XferError(f"Could not create {path}: {e.strerror or e}") from None

    def rename(self, sid: str, path: str, new: str) -> None:
        s = self.get(sid)
        with s.lock:
            try:
                self._sftp(s).rename(path, new)
            except IOError as e:
                raise XferError(f"Could not rename {path}: {e.strerror or e}") from None

    def delete(self, sid: str, path: str) -> None:
        """A file, or an empty folder. Folders with files in them are refused rather than emptied."""
        s = self.get(sid)
        sftp = self._sftp(s)
        with s.lock:
            try:
                st = sftp.lstat(path)
                if stat.S_ISDIR(st.st_mode or 0):
                    if sftp.listdir(path):
                        raise XferError("That folder is not empty. Delete what is inside it first.")
                    sftp.rmdir(path)
                else:
                    sftp.remove(path)
            except IOError as e:
                raise XferError(f"Could not delete {path}: {e.strerror or e}") from None

    # ---- transfers ----
    def transfers(self, sid: str) -> list[dict[str, Any]]:
        return [t.row() for t in reversed(self.get(sid).transfers)]

    def cancel(self, sid: str, tid: str) -> None:
        for t in self.get(sid).transfers:
            if t.id == tid:
                t.cancel = True

    def clear_finished(self, sid: str) -> None:
        s = self.get(sid)
        s.transfers = [t for t in s.transfers if t.status in ("Waiting", "Sending")]

    def _run(self, s: XferSession, t: Transfer, work: Callable[[Any], None]) -> None:
        """Queue a transfer. One worker per connection runs them in order on its own SFTP channel."""
        s.queue.put((t, work))
        if s.worker is None or not s.worker.is_alive():
            s.worker = threading.Thread(target=self._work, args=(s,), daemon=True)
            s.worker.start()

    def _work(self, s: XferSession) -> None:
        while True:
            try:
                t, work = s.queue.get(timeout=30)
            except queue.Empty:
                return
            if t.cancel:
                t.status, t.error, t.finished = "Cancelled", "Stopped by you", time.time()
                continue
            t.status = "Sending"
            try:
                if s.sftp is not None and s.xsftp is None:
                    s.xsftp = s.client.open_sftp()
                work(s.xsftp)
                t.status = "OK"
            except Cancelled:
                t.status, t.error = "Cancelled", "Stopped by you"
                if t.direction == "download":
                    Path(t.local).unlink(missing_ok=True)  # don't leave half a file behind
            except Exception as e:  # noqa: BLE001
                t.status, t.error = "Problem", str(getattr(e, "strerror", None) or e)[:300]
                if t.direction == "download":
                    Path(t.local).unlink(missing_ok=True)
            finally:
                t.finished = time.time()

    @staticmethod
    def _progress(t: Transfer) -> Callable[[int, int], None]:
        def cb(done: int, total: int) -> None:
            t.done = done
            if total:
                t.size = total
            if t.cancel:
                raise Cancelled()
        return cb

    def download(self, sid: str, paths: list[str], folder: str) -> list[dict[str, Any]]:
        """Copy remote files (and folders, with everything in them, over SFTP) into a local folder. Never overwrites."""
        s = self.get(sid)
        dest = Path(folder).expanduser()
        if not dest.is_dir():
            raise XferError(f"The folder {folder} does not exist")
        started: list[Transfer] = []
        for rp in paths:
            rp = (rp or "").strip()
            if not rp:
                continue
            if s.sftp is None:
                local = unique_path(dest, safe_name(rp))
                t = Transfer("download", rp, str(local), None)
                s.transfers.append(t)
                self._run(s, t, lambda _sftp, t=t, rp=rp, local=local: scp_get(
                    s.client, rp, local, lambda n: setattr(t, "done", n), lambda: t.cancel, lambda n: setattr(t, "size", n)))
                started.append(t)
                continue
            with s.lock:
                try:
                    st = s.sftp.stat(rp)
                except IOError as e:
                    raise XferError(f"Cannot read {rp}: {e.strerror or e}") from None
                if stat.S_ISDIR(st.st_mode or 0):
                    files = self._walk(s, rp)
                    root = unique_path(dest, safe_name(posixpath.basename(rp.rstrip("/")) or "root"))
                else:
                    files, root = [(rp, "", st.st_size)], None
            for remote, rel, size in files:
                if root is not None:
                    parts = [safe_name(x) for x in rel.split("/") if x]
                    local = root.joinpath(*parts)
                else:
                    local = unique_path(dest, safe_name(remote))
                t = Transfer("download", remote, str(local), size)
                s.transfers.append(t)
                started.append(t)
                self._run(s, t, lambda sftp, t=t, remote=remote, local=local: self._sftp_get(sftp, t, remote, local))
        if not started:
            raise XferError("Choose something to download")
        return [t.row() for t in started]

    def _walk(self, s: XferSession, top: str, limit: int = 5000) -> list[tuple[str, str, int]]:
        """Every file under a remote folder: (remote path, path relative to the folder, size). Called with s.lock held."""
        out: list[tuple[str, str, int]] = []
        stack = [(top, "")]
        while stack:
            folder, rel = stack.pop()
            for a in s.sftp.listdir_attr(folder):
                if a.filename in (".", ".."):
                    continue
                mode = a.st_mode or 0
                if stat.S_ISDIR(mode):
                    stack.append((posixpath.join(folder, a.filename), posixpath.join(rel, a.filename)))
                elif stat.S_ISREG(mode):
                    out.append((posixpath.join(folder, a.filename), posixpath.join(rel, a.filename), a.st_size or 0))
                if len(out) > limit:
                    raise XferError(f"That folder holds more than {limit} files. Download smaller folders.")
        return out

    def _sftp_get(self, sftp, t: Transfer, remote: str, local: Path) -> None:
        local.parent.mkdir(parents=True, exist_ok=True)
        with local.open("wb") as out:
            sftp.getfo(remote, out, callback=self._progress(t))

    def upload(self, sid: str, local: Path, remote_dir: str, name: str, cleanup: bool = True) -> dict[str, Any]:
        """Send a local file into a remote folder under the given name. cleanup deletes the local (spooled) copy after."""
        s = self.get(sid)
        name = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
        if not name or name in (".", ".."):
            raise XferError("The file has no usable name")
        if s.sftp is None:
            # SCP: remote_dir may be a device path like flash: where joining with / would be wrong
            remote = remote_dir if remote_dir.endswith(name) else (remote_dir + name if remote_dir.endswith((":", "/")) else
                                                                   posixpath.join(remote_dir or ".", name))
        else:
            remote = posixpath.join(remote_dir or s.home, name)
        t = Transfer("upload", remote, name, local.stat().st_size)
        s.transfers.append(t)

        def work(sftp) -> None:
            try:
                if sftp is None:
                    scp_put(s.client, local, remote, lambda n: setattr(t, "done", n), lambda: t.cancel)
                    return
                try:
                    sftp.stat(remote)
                    exists = True
                except IOError:
                    exists = False
                if exists:
                    raise XferError(f"{name} already exists there. Rename or delete it first.")
                try:
                    with local.open("rb") as fh:
                        sftp.putfo(fh, remote, file_size=t.size or 0, callback=self._progress(t))
                except Cancelled:
                    try:
                        sftp.remove(remote)
                    except IOError:
                        pass
                    raise
            finally:
                if cleanup:
                    local.unlink(missing_ok=True)

        self._run(s, t, work)
        return t.row()
