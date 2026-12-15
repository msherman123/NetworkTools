"""Serial console: list COM ports, guess a device's speed, and open a port as a terminal session.

A serial session is shaped like an SSH session (recv/send/resize_pty/close), so it uses the same terminal, WebSocket
and session list in Connect."""

from __future__ import annotations

import re
import time
from typing import Any

BAUDS = [9600, 115200, 19200, 38400, 57600, 4800, 2400, 1200, 230400, 460800, 921600]
PARITY = {"none": "N", "even": "E", "odd": "O", "mark": "M", "space": "S"}
STOPBITS = {"1": 1, "1.5": 1.5, "2": 2}
FLOWS = {"none": "None", "xonxoff": "XON/XOFF (software)", "rtscts": "RTS/CTS (hardware)", "dsrdtr": "DSR/DTR (hardware)"}
PRESET_BAUDS = [300, 1200, 2400, 4800, 9600, 14400, 19200, 38400, 57600, 115200, 230400, 460800, 921600]
PORT_RE = re.compile(r"^(COM\d{1,3}|/dev/[A-Za-z0-9._/-]{1,60})$")

# USB-to-serial chips seen on console cables, by USB vendor id
CHIPS = {0x0403: "FTDI", 0x067B: "Prolific", 0x10C4: "Silicon Labs CP210x", 0x1A86: "WCH CH340/CH341", 0x0557: "ATEN",
         0x2341: "Arduino", 0x239A: "Adafruit", 0x2E8A: "Raspberry Pi", 0x0483: "STMicroelectronics", 0x1366: "SEGGER J-Link",
         0x05C6: "Qualcomm (modem)", 0x1199: "Sierra Wireless (modem)", 0x2C7C: "Quectel (modem)", 0x0525: "Linux USB gadget",
         0x04E2: "Exar", 0x1546: "u-blox (GPS)", 0x303A: "Espressif (ESP32)"}


class SerialError(Exception):
    pass


def _serial():
    try:
        import serial  # type: ignore
        import serial.tools.list_ports  # type: ignore  # noqa: F401
    except ImportError:
        raise SerialError("The pyserial package is missing. Run start.ps1 once to reinstall the engine.") from None
    return serial


def describe_port(p: Any) -> dict[str, Any]:
    vid, pid = getattr(p, "vid", None), getattr(p, "pid", None)
    chip = CHIPS.get(vid or -1, "")
    desc = (getattr(p, "description", "") or "").strip()
    if desc in ("n/a", p.device):
        desc = ""
    hint = ""
    low = (desc + " " + (getattr(p, "manufacturer", "") or "")).lower()
    if "bluetooth" in low:
        hint = "Bluetooth serial link (usually not a console)"
    elif chip in ("FTDI", "Prolific", "Silicon Labs CP210x", "WCH CH340/CH341", "ATEN", "Exar"):
        hint = "USB console cable: try 9600 for network gear, 115200 for Linux boards"
    elif "modem" in chip:
        hint = "Cellular modem AT port (try 115200)"
    elif chip:
        hint = "Development board (usually 115200)"
    return {"port": p.device, "description": desc, "manufacturer": getattr(p, "manufacturer", "") or "",
            "chip": chip, "usb": f"{vid:04X}:{pid:04X}" if vid is not None and pid is not None else "",
            "serial_number": getattr(p, "serial_number", "") or "", "hint": hint}


def list_ports() -> list[dict[str, Any]]:
    serial = _serial()
    return sorted((describe_port(p) for p in serial.tools.list_ports.comports()),
                  key=lambda r: (int(re.sub(r"\D", "", r["port"]) or 0) if r["port"].upper().startswith("COM") else 0, r["port"]))


def check_settings(p: dict[str, Any]) -> dict[str, Any]:
    port = str(p.get("port") or "").strip()
    if not PORT_RE.match(port):
        raise SerialError("Choose a serial port such as COM3")
    try:
        baud = int(p.get("baud") or 9600)
    except (TypeError, ValueError):
        raise SerialError("The speed must be a number") from None
    if not 50 <= baud <= 4_000_000:
        raise SerialError("The speed must be between 50 and 4,000,000 baud")
    bits = int(p.get("data_bits") or 8)
    if bits not in (5, 6, 7, 8):
        raise SerialError("Data bits must be 5, 6, 7 or 8")
    parity = str(p.get("parity") or "none")
    stop = str(p.get("stop_bits") or "1")
    flow = str(p.get("flow") or "none")
    if parity not in PARITY or stop not in STOPBITS or flow not in FLOWS:
        raise SerialError("Unknown parity, stop bits or flow control")
    return {"port": port, "baud": baud, "data_bits": bits, "parity": parity, "stop_bits": stop, "flow": flow,
            "newline": "crlf" if p.get("newline") == "crlf" else "cr", "break_on_open": bool(p.get("break_on_open"))}


def label(s: dict[str, Any]) -> str:
    flow = {"rtscts": "RTS/CTS", "xonxoff": "XON/XOFF", "dsrdtr": "DSR/DTR"}.get(s["flow"], "")
    return f"{s['baud']} {s['data_bits']}-{PARITY[s['parity']]}-{s['stop_bits']}" + (f" {flow}" if flow else "")


def open_port(s: dict[str, Any], timeout: float = 0.2):
    serial = _serial()
    try:
        return serial.Serial(s["port"], s["baud"], bytesize=s["data_bits"], parity=PARITY[s["parity"]],
                             stopbits=STOPBITS[s["stop_bits"]], rtscts=s["flow"] == "rtscts", xonxoff=s["flow"] == "xonxoff", dsrdtr=s["flow"] == "dsrdtr",
                             timeout=timeout, write_timeout=2)
    except serial.SerialException as e:
        msg = str(e)
        if "PermissionError" in msg or "Access is denied" in msg or "busy" in msg.lower():
            msg = f"{s['port']} is in use by another program (PuTTY, a vendor tool, another session). Close it and try again."
        elif "FileNotFoundError" in msg or "could not open port" in msg:
            msg = f"{s['port']} is not there any more. Check the cable and refresh the port list."
        raise SerialError(msg) from None


def score(data: bytes) -> float:
    """How much a burst of bytes looks like text a console would print (0..1). Wrong speeds give mostly garbage."""
    if not data:
        return 0.0
    good = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    ratio = good / len(data)
    words = len(re.findall(rb"[A-Za-z]{3,}", data))
    return round(min(1.0, ratio * (0.7 + min(words, 10) * 0.03)), 3)


def port_options(ports: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Choices for the Serial ports tool's Port field."""
    opts = [{"value": "*", "label": "Every port (list only)"}]
    for p in ports:
        extra = " · ".join(x for x in (p["description"], p["chip"]) if x and x not in p["port"])
        opts.append({"value": p["port"], "label": p["port"] + (f" · {extra}" if extra else "")})
    return opts


def probe(s: dict[str, Any], listen: float = 1.5, opener=None) -> dict[str, Any]:
    """Open the port with these settings, send Enter and report what comes back."""
    port = (opener or open_port)(s)
    try:
        port.reset_input_buffer()
        port.write(b"\r\n" if s.get("newline") == "crlf" else b"\r")
        port.flush()
        data = b""
        end = time.monotonic() + listen
        while time.monotonic() < end and len(data) < 8192:
            data += port.read(512)
    finally:
        port.close()
    return {"bytes": len(data), "score": score(data), "text": data.decode("utf-8", "replace").replace("\r", "").strip()[-2000:]}


def detect_baud(s: dict[str, Any], bauds: list[int] | None = None, listen: float = 0.8, opener=None) -> list[dict[str, Any]]:
    """Try each speed: send Enter, read what comes back and score it. Best first."""
    results = []
    for baud in bauds or BAUDS:
        cfg = dict(s, baud=baud)
        port = (opener or open_port)(cfg)
        try:
            port.reset_input_buffer()
            port.write(b"\r")
            port.flush()
            data = b""
            end = time.monotonic() + listen
            while time.monotonic() < end and len(data) < 4096:
                data += port.read(512)
        finally:
            port.close()
        sample = data.decode("ascii", "replace").replace("\r", "").strip()[-80:]
        results.append({"baud": baud, "bytes": len(data), "score": score(data), "sample": sample})
    results.sort(key=lambda r: (-r["score"], -r["bytes"]))
    return results


class SerialChannel:
    """Make a pyserial port look like a paramiko channel for sshterm's pump loop."""

    def __init__(self, port, newline: str = "cr") -> None:
        self.port = port
        self.newline = b"\r\n" if newline == "crlf" else b"\r"
        self._closed = False

    def recv(self, n: int) -> bytes:
        while not self._closed:
            try:
                waiting = self.port.in_waiting
                data = self.port.read(min(max(waiting, 1), n))
            except Exception:
                return b""
            if data:
                return data
        return b""

    def send(self, data: bytes) -> None:
        if self.newline != b"\r":
            data = data.replace(b"\r", self.newline)
        self.port.write(data)

    def resize_pty(self, width: int = 80, height: int = 24) -> None:
        pass  # a serial line has no window size

    def send_break(self) -> None:
        self.port.send_break(0.3)

    def close(self) -> None:
        self._closed = True
        try:
            self.port.close()
        except Exception:
            pass


class _Client:
    """sshterm.Session expects a client with close()."""

    def __init__(self, channel: SerialChannel) -> None:
        self.channel = channel

    def close(self) -> None:
        self.channel.close()
