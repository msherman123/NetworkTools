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


TEST_IP = "8.8.8.8"  # a well-known public address every service knows


async def test(db: "Database", name: str) -> tuple[bool, str]:
    """Make one small request with a saved key to see whether the service accepts it."""
    from . import httpclient, reputation

    if name in ("censys_id", "censys_secret"):
        api_id, secret = get(db, "censys_id"), get(db, "censys_secret")
        if not (api_id and secret):
            return False, "Save both the Censys API ID and secret first."
        ok = await reputation.censys(TEST_IP, api_id, secret) is not None
        return ok, "Censys accepted the key." if ok else "Censys refused the key or did not answer."
    key = get(db, name)
    if not key:
        return False, "No key saved."
    label = KEYS[name][0]
    if name == "abuseipdb":
        ok = await reputation.abuseipdb(TEST_IP, key) is not None
    elif name == "virustotal":
        ok = await reputation.virustotal(TEST_IP, key) is not None
    elif name == "greynoise":
        ok = await reputation.greynoise(TEST_IP, key) is not None
    elif name == "shodan":
        ok = await httpclient.get_json("https://api.shodan.io/api-info", params={"key": key}) is not None
    else:
        return False, "This key cannot be tested."
    return ok, f"{label} accepted the key." if ok else f"{label} refused the key or did not answer."
