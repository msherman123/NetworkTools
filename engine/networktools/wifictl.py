"""Connect to and disconnect from Wi-Fi networks on Windows, through netsh.

Saved networks (Windows profiles) connect by name. A new network gets a profile for the current user only,
built from the security the scan reported and the password given; the password never reaches a log or the
job history, and the temporary profile file is removed straight away. A new profile that fails to connect
(usually a wrong password) is removed again, so Windows does not keep retrying it.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
from typing import Any
from xml.sax.saxutils import escape

from . import config
from .parsers import parse_netsh_interfaces


class WifiError(Exception):
    """A failure with a message meant for the person using the app."""


# netsh's Authentication text -> (profile authentication, needs a password)
AUTH = {
    "open": ("open", False),
    "wpa2-personal": ("WPA2PSK", True),
    "wpa-personal": ("WPAPSK", True),
    "wpa3-personal": ("WPA3SAE", True),
    "wpa3-sae": ("WPA3SAE", True),
    "owe": ("OWE", False),
}
ENTERPRISE = re.compile(r"enterprise|802\.1x|wpa2$|wpa$|wpa3$", re.I)


def profile_security(auth: str, encryption: str) -> tuple[str, str, bool]:
    """(authentication, encryption, needs password) for a profile, from the scan's Authentication and Encryption."""
    a = (auth or "").strip().lower()
    e = (encryption or "").strip().lower()
    if a in ("open", "") and e == "wep":
        return "open", "WEP", True
    if a not in AUTH:
        if ENTERPRISE.search(a):
            raise WifiError(f"{auth} networks need a user name or certificate. Connect once from the Windows Wi-Fi menu; "
                            "after that, Connect here uses the saved network.")
        raise WifiError(f"This app cannot set up {auth or 'this'} security yet. Connect once from the Windows Wi-Fi menu; "
                        "after that, Connect here uses the saved network.")
    prof_auth, needs_key = AUTH[a]
    if prof_auth == "open":
        enc = "none"
    elif e == "tkip":
        enc = "TKIP"
    else:
        enc = "AES"  # CCMP and GCMP
    return prof_auth, enc, needs_key


def profile_xml(ssid: str, auth: str, encryption: str, password: str | None, auto: bool = True) -> str:
    prof_auth, enc, needs_key = profile_security(auth, encryption)
    if needs_key and not password:
        raise WifiError("This network needs a password")
    if needs_key and prof_auth != "open":
        if not 8 <= len(password or "") <= 63 and not re.fullmatch(r"[0-9A-Fa-f]{64}", password or ""):
            raise WifiError("Wi-Fi passwords are 8 to 63 characters")
    key = ""
    if needs_key:
        key_type = "networkKey" if enc == "WEP" or len(password or "") == 64 else "passPhrase"
        key = (f"<sharedKey><keyType>{key_type}</keyType><protected>false</protected>"
               f"<keyMaterial>{escape(password or '')}</keyMaterial></sharedKey>")
    hexname = ssid.encode("utf-8").hex().upper()
    return (
        '<?xml version="1.0"?>\n'
        '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
        f"<name>{escape(ssid)}</name>"
        f"<SSIDConfig><SSID><hex>{hexname}</hex><name>{escape(ssid)}</name></SSID></SSIDConfig>"
        "<connectionType>ESS</connectionType>"
        f"<connectionMode>{'auto' if auto else 'manual'}</connectionMode>"
        "<MSM><security><authEncryption>"
        f"<authentication>{prof_auth}</authentication><encryption>{enc}</encryption><useOneX>false</useOneX>"
        f"</authEncryption>{key}</security></MSM>"
        "</WLANProfile>"
    )


def parse_profiles(output: str) -> list[str]:
    """Saved network names from `netsh wlan show profiles` (English Windows)."""
    names = []
    for line in output.splitlines():
        m = re.match(r"^\s*(?:All User Profile|User Profile|Current User Profile)\s*:\s*(.+?)\s*$", line)
        if m:
            names.append(m.group(1))
    return names


def _netsh(*args: str, timeout: float = 30) -> tuple[int, str]:
    if not config.IS_WINDOWS:
        raise WifiError("Wi-Fi control works on Windows only")
    kwargs: dict[str, Any] = {"creationflags": subprocess.CREATE_NO_WINDOW}  # type: ignore[attr-defined]
    try:
        p = subprocess.run(["netsh", "wlan", *args], capture_output=True, timeout=timeout, **kwargs)
    except FileNotFoundError:
        raise WifiError("netsh was not found") from None
    except subprocess.TimeoutExpired:
        raise WifiError("netsh did not answer") from None
    out = (p.stdout or b"").decode("oem", errors="replace") + (p.stderr or b"").decode("oem", errors="replace")
    return p.returncode, out


def _arg(key: str, value: str) -> str:
    # netsh reads key="value with spaces"; quotes inside names cannot be passed, so refuse them
    if '"' in value:
        raise WifiError("Network names with double quotes cannot be used from here")
    return f'{key}="{value}"'


def status() -> dict[str, Any]:
    """The Wi-Fi adapters and what each is connected to, and the saved networks."""
    _, out = _netsh("show", "interfaces")
    low = out.lower()
    if "wireless autoconfig service" in low and "not running" in low:
        raise WifiError("The WLAN AutoConfig service is not running")
    interfaces = parse_netsh_interfaces(out)
    _, pout = _netsh("show", "profiles")
    return {"interfaces": [{k: i.get(k) for k in ("name", "state", "ssid", "bssid", "signal_pct", "channel", "band", "radio",
                                                       "auth", "rx_mbps", "tx_mbps", "description")} for i in interfaces],
            "profiles": parse_profiles(pout)}


def _connected_to(ssid: str, interface: str | None) -> dict[str, Any] | None:
    for i in status()["interfaces"]:
        if interface and i.get("name") != interface:
            continue
        if (i.get("state") or "").lower() == "connected" and i.get("ssid") == ssid:
            return i
    return None


def connect(ssid: str, *, password: str | None = None, auth: str = "", encryption: str = "", interface: str | None = None,
            wait: float = 20) -> dict[str, Any]:
    ssid = (ssid or "").strip()
    if not ssid:
        raise WifiError("Hidden networks have no name to connect to. Connect from the Windows Wi-Fi menu instead.")
    saved = set(status()["profiles"])
    added = False
    if password or ssid not in saved:
        xml = profile_xml(ssid, auth, encryption, password)
        folder = config.data_dir() / "scripts"
        folder.mkdir(parents=True, exist_ok=True)
        fd, path = tempfile.mkstemp(prefix="wlan-", suffix=".xml", dir=str(folder))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(xml)
            args = ["add", "profile", f"filename={path}", "user=current"]
            if interface:
                args.append(_arg("interface", interface))
            code, out = _netsh(*args)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        if code != 0:
            raise WifiError("Windows did not accept the network settings: " + out.strip()[:300])
        added = ssid not in saved
    args = ["connect", _arg("name", ssid), _arg("ssid", ssid)]
    if interface:
        args.append(_arg("interface", interface))
    code, out = _netsh(*args)
    if code != 0:
        if added:
            _netsh("delete", "profile", _arg("name", ssid))
        raise WifiError("Windows could not start the connection: " + out.strip()[:300])
    deadline = time.time() + wait
    while time.time() < deadline:
        time.sleep(1.5)
        link = _connected_to(ssid, interface)
        if link:
            return {"connected": True, "ssid": ssid, "interface": link.get("name"), "signal_pct": link.get("signal_pct"),
                    "saved": True}
    if added:  # most often a wrong password; do not leave a profile Windows keeps retrying
        _netsh("delete", "profile", _arg("name", ssid))
        raise WifiError(f"Could not connect to {ssid}. Check the password and that the network is in range.")
    raise WifiError(f"Could not connect to {ssid} within {int(wait)} seconds. If the saved password has changed, "
                    "enter the new one.")


def disconnect(interface: str | None = None) -> dict[str, Any]:
    args = ["disconnect"]
    if interface:
        args.append(_arg("interface", interface))
    code, out = _netsh(*args)
    if code != 0:
        raise WifiError("Windows could not disconnect: " + out.strip()[:300])
    return {"disconnected": True}
