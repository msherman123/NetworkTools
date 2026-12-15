"""MAC address vendor lookup from the IEEE public OUI list (downloaded on request)."""

from __future__ import annotations

import csv
import re
import urllib.request
from functools import lru_cache
from pathlib import Path

from . import config

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"


def oui_path() -> Path:
    return config.data_dir() / "oui.csv"


def normalize_mac(mac: str) -> str | None:
    hexes = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(hexes) != 12:
        return None
    return ":".join(hexes[i:i + 2] for i in range(0, 12, 2)).upper()


def is_locally_administered(mac: str) -> bool:
    """Randomized (private) MAC addresses set the locally administered bit."""
    norm = normalize_mac(mac)
    return bool(norm) and bool(int(norm[:2], 16) & 0x02)  # type: ignore[index]


@lru_cache(maxsize=1)
def _table() -> dict[str, str]:
    path = oui_path()
    if not path.exists():
        return {}
    table: dict[str, str] = {}
    with path.open(newline="", encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            prefix = (row.get("Assignment") or "").strip().upper()
            org = (row.get("Organization Name") or "").strip()
            if len(prefix) == 6 and org:
                table[prefix] = org
    return table


def available() -> bool:
    return bool(_table())


def lookup(mac: str) -> str | None:
    norm = normalize_mac(mac)
    if not norm:
        return None
    return _table().get(norm.replace(":", "")[:6])


def download() -> int:
    """Download the IEEE list. Returns the number of vendors loaded."""
    tmp = oui_path().with_suffix(".tmp")
    req = urllib.request.Request(OUI_URL, headers={"User-Agent": "NetworkTools/0.1"})
    with urllib.request.urlopen(req, timeout=60) as resp, tmp.open("wb") as out:
        out.write(resp.read())
    tmp.replace(oui_path())
    _table.cache_clear()
    return len(_table())
