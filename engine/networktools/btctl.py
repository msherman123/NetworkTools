"""Paired Bluetooth devices on Windows: list them (no scan needed), and connect or disconnect one.

Listing reads Plug and Play (btclassic.SCRIPT) and, for Classic devices, asks the Bluetooth stack whether each
one is connected right now. Disconnect sends IOCTL_BTH_DISCONNECT_DEVICE to the radio, which drops the link.
Connect turns the device's services (audio, hands-free, keyboard...) off and on again with
BluetoothSetServiceState, which makes Windows reconnect them; this is what Windows itself does when you press
Connect in Settings. Bluetooth LE devices that are paired are connected by Windows whenever they are in range,
so for those Connect opens a connection with bleak.
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import re
import subprocess
import time
from ctypes import wintypes
from typing import Any

from . import btclassic, config

MAC = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
IOCTL_BTH_DISCONNECT_DEVICE = 0x0041000C  # CTL_CODE(FILE_DEVICE_BLUETOOTH, 0x03, METHOD_BUFFERED, FILE_ANY_ACCESS)
SERVICE_DISABLE, SERVICE_ENABLE = 0, 1
# services toggled to make Windows reconnect a device, when the stack cannot list what is installed
COMMON_SERVICES = [0x110B, 0x110E, 0x110C, 0x111E, 0x1108, 0x1124, 0x1101]


class BtError(Exception):
    """A failure with a message meant for the person using the app."""


def addr_int(address: str) -> int:
    if not MAC.match(address or ""):
        raise BtError("Enter a Bluetooth address like AA:BB:CC:DD:EE:FF")
    return int(re.sub(r"[:-]", "", address), 16)


def service_guid_text(short: int) -> str:
    return f"{{0000{short:04X}-0000-1000-8000-00805F9B34FB}}"


# ---- Win32 structures -------------------------------------------------------------------------------------------
class SYSTEMTIME(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ushort) for n in ("wYear", "wMonth", "wDayOfWeek", "wDay", "wHour", "wMinute", "wSecond",
                                                "wMilliseconds")]


class BLUETOOTH_DEVICE_INFO(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32), ("Address", ctypes.c_uint64), ("ulClassofDevice", ctypes.c_uint32),
                ("fConnected", ctypes.c_int32), ("fRemembered", ctypes.c_int32), ("fAuthenticated", ctypes.c_int32),
                ("stLastSeen", SYSTEMTIME), ("stLastUsed", SYSTEMTIME), ("szName", ctypes.c_wchar * 248)]


class BLUETOOTH_FIND_RADIO_PARAMS(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32)]


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16), ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def from_short(cls, short: int) -> "GUID":
        g = cls()
        g.Data1, g.Data2, g.Data3 = short, 0x0000, 0x1000
        g.Data4[:] = [0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB]
        return g

    def short(self) -> int | None:
        if (self.Data2, self.Data3, list(self.Data4)) == (0, 0x1000, [0x80, 0, 0, 0x80, 0x5F, 0x9B, 0x34, 0xFB]):
            return self.Data1 if self.Data1 <= 0xFFFF else None
        return None


def _api():
    if not config.IS_WINDOWS:
        raise BtError("Bluetooth control works on Windows only")
    for name in ("BluetoothApis.dll", "bthprops.cpl"):
        try:
            dll = ctypes.WinDLL(name)  # type: ignore[attr-defined]
            dll.BluetoothFindFirstRadio  # noqa: B018  (check the export exists)
            return dll
        except (OSError, AttributeError):
            continue
    raise BtError("Windows' Bluetooth library could not be loaded")


class _Radio:
    """The first Bluetooth radio, opened for the calls below."""

    def __enter__(self):
        self.api = _api()
        self.api.BluetoothFindFirstRadio.restype = wintypes.HANDLE
        params = BLUETOOTH_FIND_RADIO_PARAMS(ctypes.sizeof(BLUETOOTH_FIND_RADIO_PARAMS))
        self.handle = wintypes.HANDLE()
        find = self.api.BluetoothFindFirstRadio(ctypes.byref(params), ctypes.byref(self.handle))
        if not find:
            raise BtError("No Bluetooth radio was found. Turn Bluetooth on in Windows settings.")
        self.api.BluetoothFindRadioClose(wintypes.HANDLE(find))
        return self

    def __exit__(self, *exc):
        ctypes.windll.kernel32.CloseHandle(self.handle)  # type: ignore[attr-defined]

    def info(self, address: int) -> BLUETOOTH_DEVICE_INFO:
        d = BLUETOOTH_DEVICE_INFO()
        d.dwSize = ctypes.sizeof(BLUETOOTH_DEVICE_INFO)
        d.Address = address
        rc = self.api.BluetoothGetDeviceInfo(self.handle, ctypes.byref(d))
        if rc != 0:
            raise BtError("This device is not paired with this PC" if rc == 1168 else f"Windows could not read the device (error {rc})")
        return d

    def installed(self, d: BLUETOOTH_DEVICE_INFO) -> list[GUID]:
        n = wintypes.DWORD(32)
        buf = (GUID * 32)()
        rc = self.api.BluetoothEnumerateInstalledServices(self.handle, ctypes.byref(d), ctypes.byref(n), buf)
        if rc not in (0, 234):  # 234 = more data
            return []
        return [buf[i] for i in range(min(n.value, 32))]

    def set_service(self, d: BLUETOOTH_DEVICE_INFO, guid: GUID, on: bool) -> int:
        return self.api.BluetoothSetServiceState(self.handle, ctypes.byref(d), ctypes.byref(guid),
                                                 SERVICE_ENABLE if on else SERVICE_DISABLE)

    def disconnect(self, address: int) -> int:
        addr = ctypes.c_uint64(address)
        returned = wintypes.DWORD(0)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        ok = k32.DeviceIoControl(self.handle, IOCTL_BTH_DISCONNECT_DEVICE, ctypes.byref(addr), ctypes.sizeof(addr),
                                 None, 0, ctypes.byref(returned), None)
        return 0 if ok else ctypes.get_last_error()  # type: ignore[attr-defined]


def _connected_classic(addresses: list[str]) -> dict[str, bool]:
    out: dict[str, bool] = {}
    try:
        with _Radio() as r:
            for a in addresses:
                try:
                    out[a] = bool(r.info(addr_int(a)).fConnected)
                except BtError:
                    pass
    except BtError:
        pass
    return out


def _powershell(script: str, timeout: float = 90) -> list[dict[str, Any]]:
    from .plugins.base import PS_PREFIX, parse_ps_json

    import os
    import tempfile

    folder = config.data_dir() / "scripts"
    folder.mkdir(parents=True, exist_ok=True)
    fd, path = tempfile.mkstemp(prefix="bt-", suffix=".ps1", dir=str(folder))
    with os.fdopen(fd, "w", encoding="utf-8-sig") as fh:
        fh.write(PS_PREFIX + "\n" + script)
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path],
                           capture_output=True, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        raise BtError("Windows took too long to list the Bluetooth devices") from None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    try:
        return parse_ps_json((p.stdout or b"").decode("utf-8", errors="replace"))
    except (ValueError, json.JSONDecodeError):
        raise BtError("Windows returned something unexpected when listing Bluetooth devices") from None


def paired() -> dict[str, Any]:
    """Every paired device, with Connected for Classic devices from the Bluetooth stack."""
    if not config.IS_WINDOWS:
        raise BtError("Paired devices are read from Windows, so this works on Windows only")
    data = (_powershell(btclassic.SCRIPT) or [{}])[0]
    radio = data.get("radio") or []
    if isinstance(radio, dict):
        radio = [radio]
    rows = btclassic.parse_devices(data)
    links = _connected_classic([r["address"] for r in rows if "Classic" in r["type"]])
    for r in rows:
        r["connected"] = links.get(r["address"])
        r["can_connect"] = True
        if r["connected"] is True:
            r["state"] = "Connected"
        elif r["connected"] is False:
            r["state"] = "In range" if r["present"] == "OK" and r["type"] == "LE" else "Not connected"
        else:
            r["state"] = "Available" if r["present"] == "OK" else "Not present"
    rows.sort(key=lambda r: (r["state"] != "Connected", r["present"] != "OK", r["name"].lower()))
    return {"radio": (radio[0].get("FriendlyName") if radio else None), "devices": rows, "time": int(time.time())}


def _wait_link(address: str, want: bool, seconds: float) -> bool | None:
    deadline = time.time() + seconds
    state = None
    while time.time() < deadline:
        state = _connected_classic([address]).get(address)
        if state is want:
            return state
        time.sleep(1)
    return state


def connect(address: str, le: bool = False) -> dict[str, Any]:
    a = addr_int(address)
    if le:
        return _connect_le(address)
    with _Radio() as r:
        d = r.info(a)
        if d.fConnected:
            return {"connected": True, "note": "Already connected"}
        services = r.installed(d)
        tried = services or [GUID.from_short(s) for s in COMMON_SERVICES]
        ok = 0
        denied = False
        for g in tried:
            if services:
                r.set_service(d, g, False)
            rc = r.set_service(d, g, True)
            if rc == 0:
                ok += 1
            elif rc == 5:
                denied = True
        if not ok:
            if denied:
                raise BtError("Windows needs administrator rights to reconnect this device. Restart NetworkTools as "
                              "administrator, or connect from Windows Settings > Bluetooth & devices.")
            raise BtError("Windows could not reconnect this device. Check it is switched on and in range.")
    state = _wait_link(address, True, 15)
    if state:
        return {"connected": True}
    raise BtError("Windows asked the device to connect, but it did not answer. Check it is switched on, in range, "
                  "and not connected to another phone or PC.")


def _connect_le(address: str) -> dict[str, Any]:
    try:
        from bleak import BleakClient
    except ImportError:
        raise BtError("The Bluetooth library (bleak) is not installed") from None

    async def go() -> bool:
        client = BleakClient(address, timeout=15)
        await client.connect()
        ok = client.is_connected
        # Windows keeps a paired LE device connected while it is in use; leaving it to Windows from here
        await client.disconnect()
        return ok

    try:
        ok = asyncio.run(go())
    except Exception as e:  # noqa: BLE001  (bleak raises platform-specific errors)
        raise BtError(f"Could not reach {address}: {e}. Check it is switched on and in range.") from None
    return {"connected": ok, "note": "Bluetooth LE devices stay connected while Windows or an app is using them."}


def disconnect(address: str, le: bool = False) -> dict[str, Any]:
    a = addr_int(address)
    with _Radio() as r:
        rc = r.disconnect(a)
    if le:
        if rc != 0:
            raise BtError("Windows keeps paired Bluetooth LE devices connected while they are in range and in use, and "
                          f"would not drop this one (error {rc}). Turn the device off, or remove it in Windows Settings.")
        return {"disconnected": True, "note": "Windows reconnects paired LE devices when they are next used."}
    if rc == 5:
        raise BtError("Windows needs administrator rights to disconnect this device. Restart NetworkTools as administrator.")
    if rc not in (0, 1168):  # 1168 = not found: nothing to disconnect
        raise BtError(f"Windows could not disconnect the device (error {rc})")
    state = _wait_link(address, False, 5)
    return {"disconnected": state is not True,
            "note": "Some headphones and phones reconnect by themselves a few seconds later." if state is not True else
                    "The device reconnected straight away. Turn it off, or disconnect it from its own menu."}
