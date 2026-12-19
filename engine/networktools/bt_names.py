"""Turn Bluetooth LE advertisements into readable product names.

Two sources:
- The Bluetooth SIG's public assigned numbers (company identifiers and member service UUIDs), downloaded once
  into the data folder. They name the maker of almost any device.
- Decoders for well-known advertisement formats (Apple Continuity, Microsoft CDP and Swift Pair, Find My,
  Tile, Samsung SmartTag, Google Fast Pair, iBeacon, Eddystone and standard GATT services), which name the product.
"""

from __future__ import annotations

import re
import urllib.request
from typing import Any

from . import config

SIG_BASE = "https://bitbucket.org/bluetooth-SIG/public/raw/main/assigned_numbers/"
SIG_FILES = {
    "company_identifiers.yaml": "company_identifiers/company_identifiers.yaml",
    "member_uuids.yaml": "uuids/member_uuids.yaml",
    "service_uuids.yaml": "uuids/service_uuids.yaml",
}

# Built in, so the common makers are named even before the download
COMPANIES = {0x004C: "Apple", 0x0006: "Microsoft", 0x0075: "Samsung", 0x00E0: "Google", 0x0087: "Garmin",
             0x0157: "Huami (Amazfit)", 0x038F: "Xiaomi", 0x0059: "Nordic Semiconductor", 0x02E5: "Espressif",
             0x000F: "Broadcom", 0x0131: "Cypress", 0x012D: "Sony", 0x00C4: "LG Electronics"}

# Apple proximity-pairing model codes (AirPods and Beats), as published by Continuity protocol research
APPLE_AUDIO = {
    "0220": "AirPods", "0F20": "AirPods (2nd gen)", "1320": "AirPods (3rd gen)", "0E20": "AirPods Pro",
    "1420": "AirPods Pro (2nd gen)", "2420": "AirPods Pro (2nd gen, USB-C)", "0A20": "AirPods Max",
    "0320": "Powerbeats3", "0B20": "Powerbeats Pro", "0520": "BeatsX", "0620": "Beats Solo3", "0920": "Beats Studio3",
    "0C20": "Beats Solo Pro", "1020": "Beats Flex", "1120": "Beats Studio Buds", "1220": "Beats Fit Pro",
    "1620": "Beats Studio Buds+", "1720": "Beats Studio Pro",
}

# Microsoft Connected Devices Platform device types ([MS-CDP] beacon)
MS_CDP = {1: "Xbox One", 6: "iPhone", 7: "iPad", 8: "Android device", 9: "Windows desktop", 11: "Windows phone",
          12: "Linux device", 13: "Windows IoT device", 14: "Surface Hub", 15: "Windows laptop", 16: "Windows tablet"}

# Standard GATT services that say what a device is
SERVICES = {0x180D: "Heart rate monitor", 0x1812: "Keyboard, mouse or game controller", 0x1810: "Blood pressure monitor",
            0x1808: "Glucose meter", 0x181D: "Weight scale", 0x1826: "Fitness machine", 0x1816: "Cycling speed sensor",
            0x1818: "Cycling power meter", 0x1814: "Running sensor", 0x181A: "Environmental sensor",
            0x1809: "Thermometer", 0x1822: "Pulse oximeter", 0x1819: "Location and navigation device",
            0x1803: "Proximity tag", 0x1802: "Alert tag"}

_cache: dict[str, dict[int, str]] = {}


def _folder():
    path = config.data_dir() / "bluetooth"
    path.mkdir(exist_ok=True)
    return path


def available() -> bool:
    return all((_folder() / f).exists() for f in SIG_FILES)


def download() -> int:
    """Fetch the SIG assigned-number files. Returns the number of companies known afterwards."""
    for local, remote in SIG_FILES.items():
        req = urllib.request.Request(SIG_BASE + remote, headers={"User-Agent": "NetworkTools"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read()
        (_folder() / local).write_bytes(data)
    _cache.clear()
    return len(_table("company_identifiers.yaml"))


def _table(name: str) -> dict[int, str]:
    if name not in _cache:
        table: dict[int, str] = {}
        path = _folder() / name
        if path.exists():
            text = path.read_text(encoding="utf-8", errors="replace")
            for m in re.finditer(r"(?:value|uuid):\s*0x([0-9A-Fa-f]+)\s*\n\s*name:\s*['\"]?(.*?)['\"]?\s*$", text, re.M):
                table[int(m.group(1), 16)] = m.group(2).strip()
        _cache[name] = table
    return _cache[name]


def company(cid: int) -> str:
    return _table("company_identifiers.yaml").get(cid) or COMPANIES.get(cid) or f"Company 0x{cid:04X}"


def _short_uuid(uuid: str) -> int | None:
    m = re.match(r"^0000([0-9a-f]{4})-0000-1000-8000-00805f9b34fb$", uuid.lower())
    return int(m.group(1), 16) if m else None


FIND_MY_TYPES = {0: "Apple device in Find My (iPhone, iPad or Mac)", 1: "AirTag", 2: "Find My accessory (third-party tag)",
                 3: "AirPods in Find My"}


def apple_items(data: bytes) -> dict[int, bytes]:
    """Apple manufacturer data is a list of type/length/value items."""
    found: dict[int, bytes] = {}
    i = 0
    while i + 2 <= len(data):
        kind, length = data[i], data[i + 1]
        found.setdefault(kind, data[i + 2:i + 2 + length])
        i += 2 + length
    return found


def _apple(data: bytes) -> tuple[str | None, str | None]:
    """(product, LAN IP address if the advertisement carries one)."""
    found = apple_items(data)
    ip = None
    if 0x09 in found and len(found[0x09]) >= 6:
        b = found[0x09][2:6]
        if b[0] in (10, 172, 192):
            ip = ".".join(str(x) for x in b)
    if 0x07 in found and len(found[0x07]) >= 3:
        model = found[0x07][1:3].hex().upper()
        return APPLE_AUDIO.get(model, f"AirPods or Beats (model {model})"), ip
    if 0x12 in found and found[0x12]:
        # Find My: bits 4-5 of the status byte say what kind of device is sending
        kind = FIND_MY_TYPES[(found[0x12][0] >> 4) & 0x03]
        away = len(found[0x12]) >= 22
        return f"{kind}{' (away from its owner)' if away else ''}", ip
    if 0x02 in found and len(found[0x02]) == 21:
        return "iBeacon", ip
    if 0x0B in found:
        return "Apple Watch", ip
    if 0x09 in found:
        return "AirPlay receiver (Apple TV, HomePod, Mac or speaker)", ip
    if 0x0E in found:
        return "iPhone or iPad (Personal Hotspot)", ip
    if 0x10 in found or 0x0C in found:
        return "iPhone, iPad, Mac or Apple Watch", ip
    return "Apple device", ip


# What a maker's devices usually are, when the advertisement says nothing more specific
COMPANY_PRODUCTS = {0x0087: "Garmin watch, bike computer or sensor", 0x006B: "Polar heart-rate sensor or watch",
                    0x009E: "Bose headphones or speaker", 0x012D: "Sony headphones, speaker or camera",
                    0x0057: "JBL or Harman headphones or speaker", 0x01DA: "Logitech mouse, keyboard or presenter",
                    0x0553: "Nintendo controller", 0x01AB: "Meta device (Quest headset or smart glasses)"}
# 16-bit service UUIDs the SIG assigned to one maker's product family
SERVICE_PRODUCTS = {0xFE95: ("Xiaomi", "Xiaomi smart-home sensor or band (Mi Beacon)"),
                    0xFE03: ("Amazon", "Amazon Echo or Alexa device"), 0xFE0F: ("Signify", "Philips Hue light"),
                    0xFE07: ("Sonos", "Sonos speaker"), 0xFEF3: ("Google", "Google device (Nest, Chromecast or Pixel)")}
# Names devices broadcast, for makers whose advertisements carry no model
NAME_PRODUCTS = [
    (r"galaxy buds", "Samsung Galaxy Buds"), (r"galaxy watch", "Samsung Galaxy Watch"), (r"^\[tv\]|samsung .*tv", "Samsung TV"),
    (r"^pixel buds", "Google Pixel Buds"), (r"^pixel watch", "Google Pixel Watch"), (r"^(le_)?w[hf]-\w+", "Sony headphones"),
    (r"\bjbl\b", "JBL speaker or headphones"), (r"^bose\b", "Bose headphones or speaker"), (r"^beats|powerbeats", "Beats headphones"),
    (r"fitbit|^charge \d|^versa|^inspire", "Fitbit tracker"), (r"mi (smart )?band|^amazfit", "Fitness band"),
    (r"xbox wireless controller", "Xbox controller"), (r"pro controller|joy-con", "Nintendo controller"),
    (r"dualsense|wireless controller", "PlayStation controller"), (r"\bmx (master|keys|anywhere)|^logi", "Logitech mouse or keyboard"),
    (r"^echo|^alexa", "Amazon Echo"), (r"chromecast|^nest", "Google Nest or Chromecast"), (r"^tile\b", "Tile tracker"),
    (r"chipolo", "Chipolo tracker"), (r"^oura", "Oura ring"), (r"^whoop", "WHOOP band"), (r"^govee|^ihoment", "Govee light or sensor"),
    (r"^tesla", "Tesla car key or vehicle"), (r"^hue\b", "Philips Hue light"), (r"^kindle", "Amazon Kindle"),
    (r"^(oneplus|nothing) (buds|ear)", "Earbuds"), (r"airpods", "AirPods"), (r"^soundcore|^anker", "Anker Soundcore audio"),
]


def name_product(name: str | None) -> str | None:
    import re

    text = (name or "").strip().lower()
    if not text:
        return None
    for pattern, product in NAME_PRODUCTS:
        if re.search(pattern, text):
            return product
    return None


def describe(manufacturer_data: dict[int, bytes], service_uuids: list[str], service_data: dict[str, bytes],
             name: str | None = None) -> dict[str, Any]:
    """Returns {"vendor", "product", "ip"}; any may be None. "ip" is a LAN address the device announced.
    name is the name the device broadcasts, used when nothing else says what it is."""
    vendor = product = ip = None
    for cid, data in (manufacturer_data or {}).items():
        vendor = vendor or company(cid)
        if cid == 0x004C:
            p, ip = _apple(bytes(data))
            product = product or p
        elif cid == 0x0006 and len(data) >= 2:
            if data[0] == 0x03:
                product = product or "Swift Pair device (ready to pair with Windows)"
            elif data[0] == 0x01:
                product = product or MS_CDP.get(data[1] & 0x1F, "Windows device")
    shorts = {s for s in (_short_uuid(u) for u in [*(service_uuids or []), *(service_data or {}).keys()]) if s}
    if shorts & {0xFEED, 0xFEEC}:
        product = product or "Tile tracker"
        vendor = vendor or "Tile"
    if 0xFD5A in shorts:
        product = product or "Samsung SmartTag"
        vendor = vendor or "Samsung"
    if 0xFE2C in shorts:
        model = next((d for u, d in (service_data or {}).items() if _short_uuid(u) == 0xFE2C), b"")
        product = product or (f"Google Fast Pair device (model {bytes(model[:3]).hex().upper()})" if len(model) == 3
                              else "Google Fast Pair device")
    if 0xFCB2 in shorts:
        product = product or "Location tracker (separated from its owner)"
    if 0xFEAA in shorts:
        product = product or "Eddystone beacon"
    for s in sorted(shorts):
        if s in SERVICE_PRODUCTS:
            vendor = vendor or SERVICE_PRODUCTS[s][0]
            product = product or SERVICE_PRODUCTS[s][1]
    product = product or name_product(name)
    for s in sorted(shorts):
        if s in SERVICES:
            product = product or SERVICES[s]
    for cid in (manufacturer_data or {}):
        product = product or COMPANY_PRODUCTS.get(cid)
    members = _table("member_uuids.yaml")
    for s in sorted(shorts):
        if s in members:
            vendor = vendor or members[s]
    return {"vendor": vendor, "product": product, "ip": ip}
