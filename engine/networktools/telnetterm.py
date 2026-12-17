"""Telnet client for Connect: a TCP connection with just enough Telnet option handling for switches, routers,
console servers and old appliances. Shaped like the serial channel (recv/send/resize_pty/send_break/close), so it
uses the same terminal, WebSocket and session list as SSH and Serial.

Telnet sends everything, passwords included, as plain text. The UI says so; the sign-in is typed in the terminal,
so this app never sees or stores it."""

from __future__ import annotations

import re
import socket
import threading
from typing import Any

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
NOP, BRK, AYT = 241, 243, 246
OPT_ECHO, OPT_SGA, OPT_TTYPE, OPT_NAWS = 1, 3, 24, 31
TTYPE_IS, TTYPE_SEND = 0, 1

HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9._:\-\[\]%]+$")
MODES = {"telnet": "Telnet", "raw": "Raw TCP (no Telnet negotiation)"}


class TelnetError(Exception):
    pass


def check_settings(p: dict[str, Any]) -> dict[str, Any]:
    host = str(p.get("host") or "").strip().strip("[]")
    if not host or not HOST_RE.match(host):
        raise TelnetError("Enter an IP address or host name")
    try:
        port = int(p.get("port") or 23)
    except (TypeError, ValueError):
        raise TelnetError("The port must be a number") from None
    if not 1 <= port <= 65535:
        raise TelnetError("The port must be between 1 and 65535")
    mode = str(p.get("mode") or "telnet")
    if mode not in MODES:
        raise TelnetError("Unknown connection mode")
    return {"host": host, "port": port, "mode": mode, "newline": "cr" if p.get("newline") == "cr" else "crlf",
            "cols": int(p.get("cols") or 120), "rows": int(p.get("rows") or 32)}


def label(s: dict[str, Any]) -> str:
    return ("Raw TCP" if s["mode"] == "raw" else "Telnet") + " · not encrypted"


class TelnetChannel:
    """Strips and answers Telnet commands on the way in; escapes IAC and fixes line endings on the way out."""

    def __init__(self, sock: socket.socket, mode: str = "telnet", newline: str = "crlf", cols: int = 120, rows: int = 32,
                 term: str = "XTERM") -> None:
        self.sock = sock
        self.telnet = mode == "telnet"
        self.newline = b"\r\n" if newline == "crlf" else b"\r\x00"
        self.size = (max(20, min(cols, 500)), max(5, min(rows, 200)))
        self.term = term.encode()
        self.naws = False  # the server asked for the window size
        self._lock = threading.Lock()
        self._state = "data"  # parser state across recv() calls: data | iac | opt | sb | sb_iac
        self._verb = 0
        self._sb = bytearray()
        self._closed = False
        if self.telnet:
            # offer the window size and suppress go-ahead up front; most devices ask anyway
            self._raw(bytes([IAC, WILL, OPT_NAWS, IAC, DO, OPT_SGA]))

    # ---- outgoing ----
    def _raw(self, data: bytes) -> None:
        with self._lock:
            self.sock.sendall(data)

    def send(self, data: bytes) -> None:
        if self.telnet:
            data = data.replace(bytes([IAC]), bytes([IAC, IAC]))
        # the terminal sends Enter as CR; Telnet's line ending is CR LF (or CR NUL)
        data = re.sub(rb"\r(?!\n)", self.newline, data) if self.telnet else data
        self._raw(data)

    def resize_pty(self, width: int = 80, height: int = 24) -> None:
        self.size = (max(20, min(width, 500)), max(5, min(height, 200)))
        if self.telnet and self.naws:
            self._send_naws()

    def _send_naws(self) -> None:
        w, h = self.size
        body = bytes([w >> 8, w & 255, h >> 8, h & 255]).replace(bytes([IAC]), bytes([IAC, IAC]))
        self._raw(bytes([IAC, SB, OPT_NAWS]) + body + bytes([IAC, SE]))

    def send_break(self) -> None:
        if not self.telnet:
            raise ValueError("Break needs Telnet mode; a raw TCP connection has no way to send one")
        self._raw(bytes([IAC, BRK]))

    # ---- incoming ----
    def _answer(self, verb: int, opt: int) -> None:
        if verb == DO:
            if opt == OPT_NAWS:
                self.naws = True
                self._send_naws()
            elif opt in (OPT_TTYPE, OPT_SGA):
                self._raw(bytes([IAC, WILL, opt]))
            else:
                self._raw(bytes([IAC, WONT, opt]))
        elif verb == WILL:
            # let the device echo and suppress go-ahead (character mode); refuse anything else
            self._raw(bytes([IAC, DO if opt in (OPT_ECHO, OPT_SGA) else DONT, opt]))
        elif verb == DONT and opt == OPT_NAWS:
            self.naws = False

    def _subneg(self, body: bytes) -> None:
        if len(body) >= 2 and body[0] == OPT_TTYPE and body[1] == TTYPE_SEND:
            self._raw(bytes([IAC, SB, OPT_TTYPE, TTYPE_IS]) + self.term + bytes([IAC, SE]))

    def feed(self, data: bytes) -> bytes:
        """Parse a chunk from the network: returns the text to show; answers option requests as a side effect."""
        if not self.telnet:
            return data
        out = bytearray()
        for b in data:
            st = self._state
            if st == "data":
                if b == IAC:
                    self._state = "iac"
                else:
                    out.append(b)
            elif st == "iac":
                if b == IAC:
                    out.append(IAC)
                    self._state = "data"
                elif b in (DO, DONT, WILL, WONT):
                    self._verb, self._state = b, "opt"
                elif b == SB:
                    self._sb.clear()
                    self._state = "sb"
                else:
                    self._state = "data"  # NOP, GA, AYT and friends: nothing to show
            elif st == "opt":
                self._answer(self._verb, b)
                self._state = "data"
            elif st == "sb":
                if b == IAC:
                    self._state = "sb_iac"
                elif len(self._sb) < 512:
                    self._sb.append(b)
            elif st == "sb_iac":
                if b == SE:
                    self._subneg(bytes(self._sb))
                    self._state = "data"
                else:
                    if b == IAC and len(self._sb) < 512:
                        self._sb.append(IAC)
                    self._state = "sb"
        # a bare NUL after CR is padding from the device
        return bytes(out).replace(b"\r\x00", b"\r")

    def recv(self, n: int) -> bytes:
        while not self._closed:
            try:
                chunk = self.sock.recv(n)
            except OSError:
                return b""
            if not chunk:
                return b""
            text = self.feed(chunk)
            if text:
                return text
        return b""

    def close(self) -> None:
        self._closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class Client:
    """sshterm.Session expects a client with close()."""

    def __init__(self, channel: TelnetChannel) -> None:
        self.channel = channel

    def close(self) -> None:
        self.channel.close()


def connect(s: dict[str, Any], timeout: float = 10) -> TelnetChannel:
    try:
        sock = socket.create_connection((s["host"], s["port"]), timeout=timeout)
    except socket.gaierror:
        raise TelnetError(f"Could not find {s['host']}: check the name") from None
    except TimeoutError:
        raise TelnetError(f"{s['host']} did not answer on port {s['port']}") from None
    except ConnectionRefusedError:
        raise TelnetError(f"{s['host']} refused the connection on port {s['port']}: Telnet may be turned off there") from None
    except OSError as e:
        raise TelnetError(f"Could not reach {s['host']}:{s['port']}: {e.strerror or e}") from None
    sock.settimeout(None)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    return TelnetChannel(sock, s["mode"], s["newline"], s["cols"], s["rows"])
