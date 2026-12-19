"""Wi-Fi analyzer: watches nearby access points for a while, then shows channel overlap and congestion,
signal over time, and flags hidden networks, weak security and possible evil twins."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from .. import config, oui
from ..parsers import parse_netsh_interfaces, parse_netsh_wlan
from . import register
from .base import Field, Tool, ToolError

NON_OVERLAP_24 = (1, 6, 11)


def band_of(ap: dict[str, Any]) -> str:
    b = (ap.get("band") or "").replace(" ", "")
    if b.startswith("6"):
        return "6 GHz"
    if b.startswith("5"):
        return "5 GHz"
    if b.startswith("2.4"):
        return "2.4 GHz"
    ch = ap.get("channel") or 0
    return "2.4 GHz" if 0 < ch <= 14 else "5 GHz" if ch else "?"


SHORT = {"Open network": "Open", "Enhanced Open": "OWE", "WEP": "WEP", "TKIP": "TKIP", "WPA (version 1)": "WPA1",
         "WPA2-Personal": "WPA2", "WPA3": "WPA3", "Hidden network": "Hidden", "The same network name": "Evil twin?",
         "Channel": "Busy channel", "Uses your network's name": "Evil twin?", "New access point for your network": "New AP"}


def short_label(text: str) -> str:
    for k, v in SHORT.items():
        if text.startswith(k):
            return v
    return text.split(":")[0][:20]


def security_flags(auth: str, encryption: str) -> list[tuple[str, str]]:
    """(level, text) for weak or notable security."""
    a, e = (auth or "").lower(), (encryption or "").lower()
    flags = []
    if a in ("open", "") and e in ("none", ""):
        flags.append(("bad", "Open network: no encryption, anyone nearby can read the traffic"))
    elif "owe" in a or "enhanced open" in a:
        flags.append(("ok", "Enhanced Open (OWE): encrypted without a password"))
    if e == "wep" or a == "shared":
        flags.append(("bad", "WEP: broken encryption, can be cracked in minutes"))
    if "tkip" in e:
        flags.append(("warn", "TKIP: outdated encryption (WPA1 era); use AES/CCMP"))
    if a.startswith("wpa-") or a == "wpa-personal" or a == "wpa-enterprise":
        flags.append(("warn", "WPA (version 1): outdated; use WPA2 or WPA3"))
    if "wpa2-personal" in a and "wpa3" not in a:
        flags.append(("info", "WPA2-Personal: fine with a strong password; WPA3 is better"))
    if "wpa3" in a:
        flags.append(("ok", "WPA3"))
    return flags


def overlap_24(a: int, b: int) -> bool:
    """20 MHz channels in 2.4 GHz overlap when they are fewer than 5 channels apart."""
    return abs(a - b) < 5


def randomized_mac(mac: str) -> bool:
    """Locally administered (randomized or made-up) MAC: second hex digit is 2, 6, A or E."""
    try:
        return bool(int(mac.replace("-", ":").split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def twin_flags(ap: dict[str, Any], mine: list[dict[str, Any]], known: set[str]) -> list[dict[str, str]]:
    """Signs that an access point imitates the network this PC is connected to. `mine` are the APs this PC uses
    (with vendor), `known` the BSSIDs seen for that network on earlier runs."""
    if not mine or ap["mine"] or ap["ssid"] not in {m["ssid"] for m in mine}:
        return []
    out = []
    own_vendors = {m.get("vendor") for m in mine if m.get("vendor")}
    if randomized_mac(ap["bssid"]) and not any(randomized_mac(m["bssid"]) for m in mine):
        out.append({"level": "bad", "text": "Uses your network's name from a randomized MAC address: possible evil twin "
                                            "(a phone hotspot or an attack tool)"})
    elif ap.get("vendor") and own_vendors and ap["vendor"] not in own_vendors:
        out.append({"level": "warn", "text": f"Uses your network's name but is made by {ap['vendor']}, not "
                                             f"{', '.join(sorted(own_vendors))} like your access point: possible evil twin, "
                                             "or an extender from another maker"})
    if known and ap["bssid"] not in known:
        out.append({"level": "warn", "text": "New access point for your network since the last scan"})
    return out


def analyze(samples: list[dict[str, Any]], connected: list[dict[str, Any]],
            known: dict[str, list[str]] | None = None) -> dict[str, Any]:
    """samples: [{t, aps: [parsed netsh entries]}]. Builds per-AP stats, channel use and flags.
    known: BSSIDs seen earlier for each network name this PC connects to (evil twin checks)."""
    aps: dict[str, dict[str, Any]] = {}
    for s in samples:
        for ap in s["aps"]:
            e = aps.setdefault(ap["bssid"], {"bssid": ap["bssid"], "ssid": ap["ssid"], "auth": ap["auth"],
                                             "encryption": ap["encryption"], "radio": ap.get("radio"), "history": []})
            e.update(channel=ap.get("channel"), band=band_of(ap), radio=ap.get("radio") or e["radio"])
            if ap.get("stations") is not None:
                e["stations"] = ap["stations"]
            if ap.get("utilization_pct") is not None:
                e["utilization_pct"] = ap["utilization_pct"]
            e["history"].append([round(s["t"], 1), ap.get("signal_pct")])
    my_bssids = {c.get("bssid") for c in connected if c.get("state", "").lower() == "connected"}
    my_channels = {(band_of(c), c.get("channel")) for c in connected if c.get("state", "").lower() == "connected"}
    by_ssid_auth: dict[str, set[str]] = {}
    for e in aps.values():
        if e["ssid"]:
            by_ssid_auth.setdefault(e["ssid"], set()).add(e["auth"])
    out = []
    for e in aps.values():
        sig = [v for _, v in e["history"] if v is not None]
        e["signal"] = sig[-1] if sig else None
        e["signal_min"], e["signal_max"] = (min(sig), max(sig)) if sig else (None, None)
        e["signal_avg"] = round(sum(sig) / len(sig)) if sig else None
        e["seen"] = len(sig)
        e["vendor"] = oui.lookup(e["bssid"]) if oui.available() else None
        e["mine"] = e["bssid"] in my_bssids
        flags = [{"level": lvl, "text": t} for lvl, t in security_flags(e["auth"], e["encryption"])]
        if not e["ssid"]:
            flags.insert(0, {"level": "info", "text": "Hidden network (does not broadcast its name)"})
        if e["ssid"] and len(by_ssid_auth.get(e["ssid"], ())) > 1:
            flags.append({"level": "bad", "text": "The same network name is offered with different security "
                                                  f"({', '.join(sorted(by_ssid_auth[e['ssid']]))}): possible evil twin"})
        if e.get("utilization_pct") is not None and e["utilization_pct"] >= 70:
            flags.append({"level": "warn", "text": f"Channel {e['utilization_pct']}% busy (reported by the access point)"})
        e["flags"] = flags
        out.append(e)
    mine = [e for e in out if e["mine"]]
    for e in out:
        e["flags"] += twin_flags(e, mine, set((known or {}).get(e["ssid"], [])))
        for f in e["flags"]:
            f["short"] = short_label(f["text"])
    out.sort(key=lambda e: -(e["signal"] or 0))

    channels: dict[str, list[dict[str, Any]]] = {}
    for band in ("2.4 GHz", "5 GHz", "6 GHz"):
        here = [e for e in out if e["band"] == band and e["channel"]]
        if not here:
            continue
        used = sorted({e["channel"] for e in here})
        rows = []
        for ch in (range(1, 14) if band == "2.4 GHz" else used):
            same = [e for e in here if e["channel"] == ch]
            near = [e for e in here if band == "2.4 GHz" and e["channel"] != ch and overlap_24(e["channel"], ch)]
            load = sum((e["signal"] or 0) for e in same) + 0.5 * sum((e["signal"] or 0) for e in near)
            rows.append({"channel": ch, "aps": len(same), "overlapping": len(near), "load": round(load),
                         "mine": (band, ch) in my_channels})
        channels[band] = rows
    recommend = {}
    if "2.4 GHz" in channels:
        best = min((r for r in channels["2.4 GHz"] if r["channel"] in NON_OVERLAP_24), key=lambda r: r["load"])
        recommend["2.4 GHz"] = best["channel"]
    if "5 GHz" in channels:
        candidates = [36, 40, 44, 48, 149, 153, 157, 161]
        loads = {r["channel"]: r["load"] for r in channels["5 GHz"]}
        recommend["5 GHz"] = min(candidates, key=lambda c: loads.get(c, 0))
    return {"aps": out, "channels": channels, "recommend": recommend, "connected": connected,
            "duration": round(samples[-1]["t"] - samples[0]["t"]) if samples else 0, "samples": len(samples)}


def trigger_scan() -> bool:
    """Ask Windows to rescan now (netsh only shows the last scan). Best effort, through wlanapi.dll."""
    if not config.IS_WINDOWS:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        wlan = ctypes.windll.wlanapi  # type: ignore[attr-defined]

        class GUID(ctypes.Structure):
            _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD), ("d3", wintypes.WORD), ("d4", ctypes.c_ubyte * 8)]

        class INFO(ctypes.Structure):
            _fields_ = [("guid", GUID), ("desc", ctypes.c_wchar * 256), ("state", ctypes.c_int)]

        class LIST(ctypes.Structure):
            _fields_ = [("n", wintypes.DWORD), ("idx", wintypes.DWORD), ("items", INFO * 16)]

        handle, ver = wintypes.HANDLE(), wintypes.DWORD()
        if wlan.WlanOpenHandle(2, None, ctypes.byref(ver), ctypes.byref(handle)) != 0:
            return False
        try:
            plist = ctypes.POINTER(LIST)()
            if wlan.WlanEnumInterfaces(handle, None, ctypes.byref(plist)) != 0:
                return False
            ok = False
            for i in range(min(plist.contents.n, 16)):
                ok = wlan.WlanScan(handle, ctypes.byref(plist.contents.items[i].guid), None, None, None) == 0 or ok
            wlan.WlanFreeMemory(plist)
            return ok
        finally:
            wlan.WlanCloseHandle(handle, None)
    except Exception:
        return False


class WifiAnalyzer(Tool):
    id = "wifi_analyzer"
    tagline = "Find the clearest Wi-Fi channel and watch signal strength over time."
    section = "wireless"
    order = 20
    basic = ['duration']
    subgroup = "Wi-Fi"
    name = "Wi-Fi analyzer"
    category = "Wireless"
    icon = "wifi"
    view = "wifi"
    stoppable = True
    windows_only = True
    description = ("Watches nearby Wi-Fi for a while: channel overlap and congestion with a channel suggestion, signal "
                   "over time for every access point, and flags for hidden networks, weak security and possible evil twins.")
    fields = [
        Field("duration", "Watch for (seconds)", "int", 60, help="0 = until you press Stop"),
        Field("interval", "Rescan every (seconds)", "int", 5),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        duration = max(0, int(params.get("duration") or 0))
        interval = max(3, min(int(params.get("interval") or 5), 120))
        loop = asyncio.get_running_loop()
        start = time.time()
        samples: list[dict[str, Any]] = []
        first = True
        connected: list[dict[str, Any]] = []
        while True:
            await loop.run_in_executor(None, trigger_scan)
            if first:
                await asyncio.sleep(3)  # let the first scan finish
            _, out = await ctx.run_process(["netsh", "wlan", "show", "networks", "mode=bssid"], stream=False,
                                           timeout=30, show=first)
            if first:
                low = out.lower()
                if "location" in low and "permission" in low:
                    raise ToolError("Windows is blocking Wi-Fi scan results. Turn on Settings > Privacy & security > Location, "
                                    "and allow 'Let desktop apps access your location', then try again.")
                _, iface_out = await ctx.run_process(["netsh", "wlan", "show", "interfaces"], stream=False, timeout=30)
                connected = parse_netsh_interfaces(iface_out)
            aps = parse_netsh_wlan(out)
            if first and not aps:
                raise ToolError("No Wi-Fi networks could be read. Is Wi-Fi on? If Windows is not set to English, this "
                                "version cannot read its netsh output yet.")
            first = False
            samples.append({"t": time.time() - start, "aps": aps})
            del samples[:-2000]  # keep memory bounded on very long runs
            elapsed = time.time() - start
            await ctx.progress(int(elapsed), duration or 0, f"{len(samples)} scans · {len(aps)} access points in view")
            if len(samples) % 3 == 1:
                await ctx.data("wifi", analyze(samples, connected, ctx.db.get_setting("wifi_known_bssids", {}) or {}) | {"live": True})
            if duration and elapsed >= duration:
                break
            if await ctx.sleep_or_stop(interval):
                break
        known = ctx.db.get_setting("wifi_known_bssids", {}) or {}
        result = analyze(samples, connected, known)
        await ctx.data("wifi", result)
        my_ssids = {a["ssid"] for a in result["aps"] if a["mine"] and a["ssid"]}
        if my_ssids:  # remember the access points of the networks this PC uses, so a newcomer stands out next time
            for ssid in my_ssids:
                seen = [a["bssid"] for a in result["aps"] if a["ssid"] == ssid and not any(
                    "randomized" in f["text"] for f in a["flags"])]
                known[ssid] = sorted(set(known.get(ssid, [])) | set(seen))[:64]
            ctx.db.set_setting("wifi_known_bssids", known)
        flagged = sum(1 for a in result["aps"] if any(f["level"] in ("bad", "warn") for f in a["flags"]))
        rec = ", ".join(f"{b} channel {c}" for b, c in result["recommend"].items())
        return f"{len(result['aps'])} access points, {flagged} flagged" + (f" · quietest: {rec}" if rec else "")


register(WifiAnalyzer())
