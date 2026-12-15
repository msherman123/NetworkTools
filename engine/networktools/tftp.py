"""A small TFTP server (RFC 1350) with the block size, transfer size and timeout options (RFC 2347, 2348, 2349).

Serves files from one folder, for switch and router firmware, configs and PXE. Uploads are off unless asked for,
names can never leave the folder, and an existing file is only replaced when overwrite is on.
"""

from __future__ import annotations

import asyncio
import os
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

RRQ, WRQ, DATA, ACK, ERROR, OACK = 1, 2, 3, 4, 5, 6
E_UNDEF, E_NOTFOUND, E_ACCESS, E_FULL, E_ILLEGAL, E_TID, E_EXISTS, E_USER, E_OPTION = range(9)
MAX_BLKSIZE = 65464
DEFAULT_BLKSIZE = 512


class TftpError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class Transfer:
    id: int
    client: str
    direction: str  # "Download" (client reads) or "Upload" (client writes)
    file: str
    size: int | None = None
    done: int = 0
    status: str = "Running"
    error: str = ""
    started: float = field(default_factory=time.time)
    finished: float | None = None

    def row(self) -> dict[str, Any]:
        secs = max((self.finished or time.time()) - self.started, 0.001)
        rate = self.done / secs
        return {"time": time.strftime("%H:%M:%S", time.localtime(self.started)), "client": self.client,
                "direction": self.direction, "file": self.file, "size": human(self.size if self.size is not None else self.done),
                "progress": (f"{min(100, round(self.done * 100 / self.size))}%" if self.size else human(self.done)),
                "speed": f"{human(int(rate))}/s", "status": self.status, "error": self.error}


def human(n: int | None) -> str:
    if n is None:
        return "—"
    v = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if v < 1024 or unit == "GB":
            return f"{int(v)} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024
    return f"{n} B"


def parse_request(pkt: bytes) -> tuple[int, str, str, dict[str, str]]:
    """(opcode, filename, mode, options) from a read or write request."""
    if len(pkt) < 4:
        raise TftpError(E_ILLEGAL, "Packet too short")
    op = struct.unpack("!H", pkt[:2])[0]
    if op not in (RRQ, WRQ):
        raise TftpError(E_ILLEGAL, "Expected a read or write request")
    parts = pkt[2:].split(b"\0")
    if len(parts) < 3:
        raise TftpError(E_ILLEGAL, "Malformed request")
    name = parts[0].decode("utf-8", "replace")
    mode = parts[1].decode("ascii", "replace").lower()
    if mode not in ("octet", "netascii"):
        raise TftpError(E_ILLEGAL, f"Transfer mode {mode!r} is not supported")
    opts: dict[str, str] = {}
    rest = [p for p in parts[2:]]
    for i in range(0, len(rest) - 1, 2):
        if rest[i]:
            opts[rest[i].decode("ascii", "replace").lower()] = rest[i + 1].decode("ascii", "replace")
    return op, name, mode, opts


def safe_path(root: Path, name: str) -> Path:
    """The file a request names, inside the served folder. Anything that would leave it is refused."""
    clean = name.replace("\\", "/").lstrip("/")
    if not clean or any(p in ("..",) for p in clean.split("/")) or ":" in clean:
        raise TftpError(E_ACCESS, "That file name is not allowed")
    root = root.resolve()
    path = (root / clean).resolve()
    if path != root and root not in path.parents:
        raise TftpError(E_ACCESS, "That file name is not allowed")
    return path


def packet_error(code: int, msg: str) -> bytes:
    return struct.pack("!HH", ERROR, code) + msg.encode("utf-8", "replace")[:200] + b"\0"


def to_netascii(data: bytes) -> bytes:
    # bare LF becomes CR LF, bare CR becomes CR NUL
    out = data.replace(b"\r\n", b"\n").replace(b"\r", b"\r\0").replace(b"\n", b"\r\n")
    return out


def negotiate(opts: dict[str, str], size: int | None) -> tuple[dict[str, str], int, float]:
    """Options this server agrees to: (reply, block size, timeout seconds)."""
    reply: dict[str, str] = {}
    blksize, timeout = DEFAULT_BLKSIZE, 3.0
    if "blksize" in opts:
        try:
            b = int(opts["blksize"])
            if 8 <= b:
                blksize = min(b, MAX_BLKSIZE)
                reply["blksize"] = str(blksize)
        except ValueError:
            pass
    if "timeout" in opts:
        try:
            t = int(opts["timeout"])
            if 1 <= t <= 255:
                timeout = float(t)
                reply["timeout"] = str(t)
        except ValueError:
            pass
    if "tsize" in opts:
        if size is not None:
            reply["tsize"] = str(size)
        else:
            try:
                reply["tsize"] = str(int(opts["tsize"]))
            except ValueError:
                pass
    return reply, blksize, timeout


def oack(reply: dict[str, str]) -> bytes:
    return struct.pack("!H", OACK) + b"".join(k.encode() + b"\0" + v.encode() + b"\0" for k, v in reply.items())


class TftpServer:
    def __init__(self, root: str | Path, *, host: str = "0.0.0.0", port: int = 69, allow_upload: bool = False,
                 overwrite: bool = False, retries: int = 5, on_change: Callable[[Transfer], None] | None = None,
                 max_upload: int = 4 * 1024 ** 3):
        self.root = Path(root)
        self.host, self.port = host, port
        self.allow_upload, self.overwrite = allow_upload, overwrite
        self.retries = retries
        self.on_change = on_change or (lambda t: None)
        self.max_upload = max_upload
        self.transfers: list[Transfer] = []
        self._sock: socket.socket | None = None
        self._tasks: set[asyncio.Task] = set()
        self._next = 1

    # ---- lifecycle ----------------------------------------------------------------------------------------------
    def open(self) -> int:
        """Bind the listening socket; returns the port (useful with port 0 in tests)."""
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        s = socket.socket(family, socket.SOCK_DGRAM)
        try:
            s.bind((self.host, self.port))
        except OSError as e:
            s.close()
            raise OSError(f"Could not listen on UDP port {self.port}: {e.strerror or e}. Another TFTP server may be "
                          "running, or the address is not on this PC.") from None
        s.setblocking(False)
        self._sock = s
        self.port = s.getsockname()[1]
        return self.port

    async def serve(self) -> None:
        if self._sock is None:
            self.open()
        loop = asyncio.get_running_loop()
        assert self._sock is not None
        try:
            while True:
                try:
                    pkt, addr = await loop.sock_recvfrom(self._sock, 65536)
                except OSError:  # Windows reports ICMP port unreachable from earlier replies as an error here
                    await asyncio.sleep(0.05)
                    continue
                task = asyncio.create_task(self._handle(pkt, addr))
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
        finally:
            for t in list(self._tasks):
                t.cancel()
            self._sock.close()

    # ---- one transfer -------------------------------------------------------------------------------------------
    async def _handle(self, pkt: bytes, addr: tuple) -> None:
        loop = asyncio.get_running_loop()
        family = socket.AF_INET6 if ":" in addr[0] else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        same_family = (":" in self.host) == (family == socket.AF_INET6)
        # answer from the address the request came to, so clients that check it accept the reply
        sock.bind((self.host if same_family and self.host not in ("0.0.0.0", "::") else "", 0))
        sock.setblocking(False)
        t: Transfer | None = None
        try:
            try:
                op, name, mode, opts = parse_request(pkt)
            except TftpError as e:
                await loop.sock_sendto(sock, packet_error(e.code, str(e)), addr)
                return
            t = Transfer(self._next, f"{addr[0]}:{addr[1]}", "Download" if op == RRQ else "Upload", name)
            self._next += 1
            self.transfers.append(t)
            del self.transfers[:-500]
            self.on_change(t)
            try:
                if op == RRQ:
                    await self._send_file(sock, addr, t, name, mode, opts)
                else:
                    await self._receive_file(sock, addr, t, name, mode, opts)
                t.status = "OK"
            except TftpError as e:
                t.status, t.error = "Problem", str(e)
                if e.code >= 0:
                    try:
                        await loop.sock_sendto(sock, packet_error(e.code, str(e)), addr)
                    except OSError:
                        pass
            except Exception as e:  # noqa: BLE001  (keep the server up whatever one transfer does)
                t.status, t.error = "Problem", str(e)[:200]
        finally:
            sock.close()
            if t:
                t.finished = time.time()
                self.on_change(t)

    async def _exchange(self, sock: socket.socket, addr: tuple, out: bytes, want: Callable[[bytes], bool],
                        timeout: float) -> bytes:
        """Send a packet and wait for the reply that `want` accepts, resending on timeout."""
        loop = asyncio.get_running_loop()
        for _ in range(self.retries):
            await loop.sock_sendto(sock, out, addr)
            deadline = loop.time() + timeout
            while True:
                left = deadline - loop.time()
                if left <= 0:
                    break
                try:
                    pkt, src = await asyncio.wait_for(loop.sock_recvfrom(sock, 65536), left)
                except asyncio.TimeoutError:
                    break
                except OSError:
                    continue
                if src[:2] != addr[:2]:  # someone else: tell them, keep waiting (RFC 1350 TID check)
                    await loop.sock_sendto(sock, packet_error(E_TID, "Unknown transfer ID"), src)
                    continue
                if len(pkt) >= 4 and struct.unpack("!H", pkt[:2])[0] == ERROR:
                    raise TftpError(-1, "Client stopped: " + pkt[4:].split(b"\0")[0].decode("utf-8", "replace"))
                if want(pkt):
                    return pkt
        raise TftpError(-1, "The client stopped answering")

    async def _send_file(self, sock, addr, t: Transfer, name: str, mode: str, opts: dict[str, str]) -> None:
        path = safe_path(self.root, name)
        if not path.is_file():
            raise TftpError(E_NOTFOUND, "File not found")
        try:
            data_file = open(path, "rb")
        except OSError:
            raise TftpError(E_ACCESS, "The file could not be opened") from None
        with data_file:
            if mode == "netascii":
                content = to_netascii(data_file.read())
                size: int | None = len(content)
                read = memoryview(content)
                pos = 0

                def chunk(n: int) -> bytes:
                    nonlocal pos
                    b = bytes(read[pos:pos + n])
                    pos += n
                    return b
            else:
                size = os.path.getsize(path)

                def chunk(n: int) -> bytes:
                    return data_file.read(n)
            t.size = size
            reply, blksize, timeout = negotiate(opts, size)
            if reply:
                await self._exchange(sock, addr, oack(reply), lambda p: p[:4] == struct.pack("!HH", ACK, 0), timeout)
            block = 1
            while True:
                data = chunk(blksize)
                pkt = struct.pack("!HH", DATA, block & 0xFFFF) + data
                want = struct.pack("!HH", ACK, block & 0xFFFF)
                await self._exchange(sock, addr, pkt, lambda p, w=want: p[:4] == w, timeout)
                t.done += len(data)
                if block % 64 == 0:
                    self.on_change(t)
                if len(data) < blksize:
                    return
                block += 1

    async def _receive_file(self, sock, addr, t: Transfer, name: str, mode: str, opts: dict[str, str]) -> None:
        if not self.allow_upload:
            raise TftpError(E_ACCESS, "Uploads are turned off on this server")
        path = safe_path(self.root, name)
        if path.exists() and not self.overwrite:
            raise TftpError(E_EXISTS, "A file with that name already exists")
        if path.exists() and not path.is_file():
            raise TftpError(E_ACCESS, "That name is a folder")
        reply, blksize, timeout = negotiate(opts, None)
        if "tsize" in reply:
            t.size = int(reply["tsize"])
            if t.size > self.max_upload:
                raise TftpError(E_FULL, "File too large")
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tftp-part")
        loop = asyncio.get_running_loop()
        ok = False
        try:
            with open(tmp, "wb") as fh:
                block = 1
                first = oack(reply) if reply else struct.pack("!HH", ACK, 0)
                out = first
                while True:
                    want = struct.pack("!HH", DATA, block & 0xFFFF)
                    pkt = await self._exchange(sock, addr, out, lambda p, w=want: p[:4] == w, timeout)
                    data = pkt[4:]
                    if mode == "netascii":
                        data = data.replace(b"\r\0", b"\r")
                    fh.write(data)
                    t.done += len(data)
                    if t.done > self.max_upload:
                        raise TftpError(E_FULL, "File too large")
                    if block % 64 == 0:
                        self.on_change(t)
                    out = struct.pack("!HH", ACK, block & 0xFFFF)
                    if len(pkt) - 4 < blksize:
                        await loop.sock_sendto(sock, out, addr)  # last ACK; a lost one is answered by a resend below
                        break
                    block += 1
            os.replace(tmp, path)
            ok = True
        finally:
            if not ok:
                try:
                    tmp.unlink()
                except OSError:
                    pass


def folder_listing(root: str | Path, limit: int = 300) -> list[dict[str, Any]]:
    """The files a client can ask for, with their TFTP names."""
    base = Path(root)
    rows: list[dict[str, Any]] = []
    for dirpath, dirnames, files in os.walk(base):
        dirnames.sort()
        for f in sorted(files):
            if f.endswith(".tftp-part"):
                continue
            p = Path(dirpath) / f
            try:
                size = p.stat().st_size
            except OSError:
                continue
            rows.append({"file": p.relative_to(base).as_posix(), "size": human(size)})
            if len(rows) >= limit:
                return rows
    return rows
