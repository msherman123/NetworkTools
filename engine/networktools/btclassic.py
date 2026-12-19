"""Bluetooth Classic and paired devices on Windows (from Plug and Play), and GATT value decoding for the explorer."""

from __future__ import annotations

import re
import struct
from typing import Any

# Paired Bluetooth devices and the services Windows set up for each. Classic devices are BTHENUM\DEV_<address>,
# their services BTHENUM\{uuid}_..._<address>_...; paired LE devices are BTHLE\DEV_<address>.
SCRIPT = r"""
$bt = '{2BD67D8B-8BEB-48D5-87E0-6CDA3428040A}'
$rows = @()
foreach ($d in @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'BTHENUM\*' -or $_.InstanceId -like 'BTHLE\DEV_*' })) {
  $p = @{}
  if ($d.InstanceId -like '*DEV_*') {
    foreach ($x in @(Get-PnpDeviceProperty -InstanceId $d.InstanceId -ErrorAction SilentlyContinue)) {
      if ($x.KeyName -like "$bt*" -or $x.KeyName -eq 'DEVPKEY_Device_LastArrivalDate' -or $x.KeyName -eq 'DEVPKEY_Device_LastRemovalDate') { $p[[string]$x.KeyName] = [string]$x.Data }
    }
  }
  $rows += [ordered]@{ Id = [string]$d.InstanceId; Name = [string]$d.FriendlyName; Status = [string]$d.Status; Class = [string]$d.Class; Props = $p }
}
$radio = @(Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'USB\*' -or $_.InstanceId -like 'PCI\*' } | Select-Object -First 1 FriendlyName, @{n='Status';e={[string]$_.Status}})
[ordered]@{ devices = $rows; radio = $radio } | ConvertTo-Json -Depth 5
"""

SERVICES = {0x1101: "Serial port", 0x1103: "Dial-up networking", 0x1105: "File push (OBEX)", 0x1106: "File transfer (OBEX)",
            0x1108: "Headset", 0x110A: "Audio source", 0x110B: "Audio sink (A2DP)", 0x110C: "Remote control target",
            0x110E: "Remote control (AVRCP)", 0x110F: "Remote control controller", 0x1112: "Headset audio gateway",
            0x1115: "Personal area network (PANU)", 0x1116: "Network access point (NAP)", 0x1117: "Group network (GN)",
            0x111E: "Hands-free", 0x111F: "Hands-free audio gateway", 0x1124: "Keyboard, mouse or controller (HID)",
            0x112D: "SIM access", 0x112F: "Phonebook (PBAP)", 0x1132: "Messages (MAP)", 0x1200: "Device ID (PnP info)",
            0x1203: "Generic audio", 0x1800: "Generic Access", 0x1801: "Generic Attribute"}
MAJOR = {0: "Miscellaneous", 1: "Computer", 2: "Phone", 3: "Network access point", 4: "Audio or video", 5: "Keyboard, mouse or controller",
         6: "Imaging (printer, camera, scanner)", 7: "Wearable", 8: "Toy", 9: "Health", 31: "Uncategorized"}
MINOR_AV = {1: "Headset", 2: "Hands-free", 4: "Microphone", 5: "Speaker", 6: "Headphones", 7: "Portable audio", 8: "Car audio",
            9: "Set-top box", 10: "Hi-fi audio", 11: "VCR", 12: "Video camera", 13: "Camcorder", 14: "Video monitor",
            15: "Display and speaker", 16: "Video conferencing", 18: "Gaming toy"}
MINOR_PHONE = {1: "Cell phone", 2: "Cordless phone", 3: "Smartphone", 4: "Modem or gateway", 5: "ISDN"}
MINOR_COMPUTER = {1: "Desktop", 2: "Server", 3: "Laptop", 4: "Handheld PC", 5: "Palm-size PC", 6: "Wearable computer", 7: "Tablet"}
ADDR = re.compile(r"(?:DEV_|_|&)([0-9A-F]{12})(?:[_&\\]|$)", re.I)
UUID16 = re.compile(r"\{0000([0-9A-F]{4})-0000-1000-8000-00805F9B34FB\}", re.I)
PROP = "{2BD67D8B-8BEB-48D5-87E0-6CDA3428040A}"


def fmt_addr(hex12: str) -> str:
    h = hex12.upper()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def cod_kind(cod: int | None) -> str:
    """Device type from a Class of Device number."""
    if not cod:
        return ""
    major = (cod >> 8) & 0x1F
    minor = (cod >> 2) & 0x3F
    if major == 4:
        return MINOR_AV.get(minor, "Audio or video")
    if major == 2:
        return MINOR_PHONE.get(minor, "Phone")
    if major == 1:
        return MINOR_COMPUTER.get(minor, "Computer")
    if major == 5:
        kind = {1: "Keyboard", 2: "Mouse", 3: "Keyboard and mouse"}.get(minor >> 4)
        sub = {1: "Joystick", 2: "Gamepad", 3: "Remote control"}.get(minor & 0x0F)
        return sub or kind or "Keyboard, mouse or controller"
    return MAJOR.get(major, "")


def _int(v: Any) -> int | None:
    try:
        s = str(v).strip()
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except (TypeError, ValueError):
        return None


def parse_devices(data: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per paired device: name, address, kind, LE or Classic, present now, and its services."""
    devs: dict[str, dict[str, Any]] = {}
    services: dict[str, list[str]] = {}
    for d in data.get("devices") or []:
        iid = d.get("Id") or ""
        m = ADDR.search(iid)
        if not m:
            continue
        addr = fmt_addr(m.group(1))
        if iid.upper().startswith("BTHLE\\DEV_") or iid.upper().startswith("BTHENUM\\DEV_"):
            props = d.get("Props") or {}
            cod = _int(props.get(f"{PROP} 10"))
            le = iid.upper().startswith("BTHLE")
            row = devs.setdefault(addr, {"address": addr, "name": "", "kind": "", "type": "", "present": "", "last_connected": "",
                                         "services": ""})
            row["name"] = row["name"] or d.get("Name") or ""
            row["type"] = "Classic and LE" if row["type"] and row["type"] != ("LE" if le else "Classic") else ("LE" if le else "Classic")
            row["kind"] = row["kind"] or cod_kind(cod)
            ok = (d.get("Status") or "").upper() == "OK"
            row["present"] = "OK" if ok or row["present"] == "OK" else "Info"
            last = props.get(f"{PROP} 11") or props.get("DEVPKEY_Device_LastArrivalDate") or ""
            row["last_connected"] = row["last_connected"] or last
        else:
            u = UUID16.search(iid)
            if u:
                name = SERVICES.get(int(u.group(1), 16), f"Service 0x{u.group(1).upper()}")
                lst = services.setdefault(addr, [])
                if name not in lst:
                    lst.append(name)
    for addr, row in devs.items():
        row["services"] = ", ".join(services.get(addr, []))
        if not row["kind"] and services.get(addr):
            s = services[addr]
            row["kind"] = ("Headphones or speaker" if "Audio sink (A2DP)" in s else "Phone" if "Hands-free audio gateway" in s
                           else "Keyboard, mouse or controller" if any("HID" in x for x in s) else "")
        row["present"] = "OK" if row["present"] == "OK" else "Info"
        row["status_text"] = "Connected or in range" if row["present"] == "OK" else "Paired, not present"
    return sorted(devs.values(), key=lambda r: (r["present"] != "OK", r["name"].lower()))


# ---- GATT ------------------------------------------------------------------------------------------------------
CHARS = {0x2A00: "Device name", 0x2A01: "Appearance", 0x2A19: "Battery level", 0x2A23: "System ID", 0x2A24: "Model number",
         0x2A25: "Serial number", 0x2A26: "Firmware version", 0x2A27: "Hardware version", 0x2A28: "Software version",
         0x2A29: "Manufacturer name", 0x2A2A: "Regulatory certification", 0x2A50: "PnP ID", 0x2A37: "Heart rate",
         0x2A38: "Body sensor location", 0x2A6E: "Temperature", 0x2A6F: "Humidity", 0x2A04: "Preferred connection parameters",
         0x2AA6: "Central address resolution", 0x2A05: "Service changed", 0x2B29: "Client supported features",
         0x2B2A: "Database hash", 0x2A4D: "HID report", 0x2A4B: "HID report map", 0x2A4A: "HID information",
         0x2A07: "Tx power level", 0x2A06: "Alert level"}
GATT_SERVICES = {0x1800: "Generic Access", 0x1801: "Generic Attribute", 0x180A: "Device Information", 0x180F: "Battery",
                 0x180D: "Heart Rate", 0x1812: "Human Interface Device", 0x1802: "Immediate Alert", 0x1803: "Link Loss",
                 0x1804: "Tx Power", 0x1809: "Health Thermometer", 0x181A: "Environmental Sensing", 0x1805: "Current Time",
                 0x1816: "Cycling Speed and Cadence", 0x1818: "Cycling Power", 0x1819: "Location and Navigation",
                 0xFE2C: "Google Fast Pair", 0xFD6F: "Exposure Notification", 0xFEAA: "Eddystone", 0xFE9F: "Google",
                 0xFE59: "Nordic DFU (firmware update)", 0x1827: "Mesh Provisioning", 0x1828: "Mesh Proxy"}
TEXT_CHARS = {0x2A00, 0x2A24, 0x2A25, 0x2A26, 0x2A27, 0x2A28, 0x2A29}
SENSITIVE = {0xFE59: "Firmware can be updated over the air (Nordic DFU). Check it requires bonding.",
             0x2A25: "Serial number readable without pairing."}


def short_uuid(uuid: str) -> int | None:
    m = re.match(r"^0000([0-9a-f]{4})-0000-1000-8000-00805f9b34fb$", (uuid or "").lower())
    return int(m.group(1), 16) if m else None


def uuid_name(uuid: str, table: dict[int, str], fallback: str = "") -> str:
    s = short_uuid(uuid)
    if s is None:
        return fallback or "Vendor-specific"
    return table.get(s) or f"0x{s:04X}"


def decode(uuid: str, value: bytes) -> str:
    """A readable form of a characteristic value."""
    s = short_uuid(uuid)
    if not value:
        return ""
    if s in TEXT_CHARS:
        return value.rstrip(b"\0").decode("utf-8", "replace")
    if s == 0x2A19 and len(value) >= 1:
        return f"{value[0]}%"
    if s == 0x2A50 and len(value) >= 7:
        src, vid, pid, ver = struct.unpack("<BHHH", value[:7])
        return f"{'USB' if src == 2 else 'Bluetooth SIG'} vendor 0x{vid:04X}, product 0x{pid:04X}, version {ver >> 8}.{ver & 0xFF}"
    if s == 0x2A01 and len(value) >= 2:
        a = struct.unpack("<H", value[:2])[0]
        cats = {0: "Unknown", 1: "Phone", 2: "Computer", 3: "Watch", 4: "Clock", 5: "Display", 6: "Remote control",
                7: "Eyeglasses", 8: "Tag", 9: "Keyring", 10: "Media player", 11: "Barcode scanner", 12: "Thermometer",
                13: "Heart-rate sensor", 15: "HID device", 16: "Glucose meter", 17: "Running sensor", 18: "Cycling sensor",
                49: "Pulse oximeter", 81: "Outdoor sports"}
        return cats.get(a >> 6, f"Appearance {a}")
    if s == 0x2A07 and len(value) >= 1:
        return f"{struct.unpack('<b', value[:1])[0]} dBm"
    text = value.decode("utf-8", "ignore")
    if len(value) >= 3 and all(32 <= b < 127 for b in value.rstrip(b"\0")):
        return text.rstrip("\0")
    return value[:64].hex(" ") + (" …" if len(value) > 64 else "")
