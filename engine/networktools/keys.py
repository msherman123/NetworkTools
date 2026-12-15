"""Optional API keys for the online reputation sources, stored in the settings table.

Everything that needs a key is opt-in: with no key the lookup is skipped cleanly. Keys are set in
Settings > Integrations and never leave this machine except in the request to that one service.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .db import Database

# key name -> (label, help, whether a "secret" partner field exists)
KEYS = {
    "abuseipdb": ("AbuseIPDB", "Free key from abuseipdb.com/account/api. Adds an abuse-confidence score and reports."),
    "virustotal": ("VirusTotal", "Free key from virustotal.com/gui/my-apikey. Adds vendor detections for an IP."),
    "shodan": ("Shodan", "Key from account.shodan.io. Adds full host data; without it the keyless InternetDB is used."),
    "greynoise": ("GreyNoise", "Optional key from greynoise.io. Without it the free Community endpoint is used."),
    "censys_id": ("Censys API ID", "From search.censys.io/account/api. Pairs with the Censys secret below."),
    "censys_secret": ("Censys secret", "The secret that goes with the Censys API ID."),
}
SECRET_KEYS = {"abuseipdb", "virustotal", "shodan", "greynoise", "censys_secret"}


def get(db: "Database", name: str) -> str:
    return (db.get_setting(f"key:{name}") or "").strip()


def all_set(db: "Database") -> dict[str, bool]:
    """Which keys have a value, for the Settings page (never returns the values themselves)."""
    return {name: bool(get(db, name)) for name in KEYS}


def set_key(db: "Database", name: str, value: str) -> None:
    if name not in KEYS:
        raise ValueError(f"Unknown key {name!r}")
    db.set_setting(f"key:{name}", (value or "").strip())
