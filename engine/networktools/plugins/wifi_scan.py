from __future__ import annotations

from typing import Any

from .. import oui
from ..parsers import parse_netsh_wlan
from . import register
from .base import Tool, ToolError


class WifiScan(Tool):
    id = "wifi_scan"
    tagline = "See nearby Wi-Fi networks, and connect to or disconnect from them."
    section = "wireless"
    order = 10
    basic = []
    subgroup = "Wi-Fi"
    name = "Wi-Fi scanner"
    category = "Wireless"
    icon = "wifi"
    description = ("Nearby Wi-Fi networks with SSID, BSSID, channel, band, signal and security, and Connect and "
                   "Disconnect for each.")
    windows_only = True
    view = "wifiscan"
    panel = "wifi"
    fields = []

    async def run(self, ctx, params: dict[str, Any]) -> str:
        _, out = await ctx.run_process(["netsh", "wlan", "show", "networks", "mode=bssid"], stream=False, timeout=30)
        lowered = out.lower()
        if "location" in lowered and "permission" in lowered:
            raise ToolError("Windows is blocking Wi-Fi scan results. Turn on Settings > Privacy & security > Location, "
                            "and allow 'Let desktop apps access your location', then try again.")
        if "wireless autoconfig service" in lowered and "not running" in lowered:
            raise ToolError("The WLAN AutoConfig service is not running.")
        aps = parse_netsh_wlan(out)
        if not aps and out.strip():
            await ctx.log(out[:2000])
            raise ToolError("No networks could be read. If Windows is not set to English, this version cannot read "
                            "its netsh output yet.")
        owned_ssids = {n["value"] for n in ctx.db.list_networks() if n["kind"] == "ssid"}
        # Access points often send several networks from one radio, with BSSIDs that differ only in the first
        # byte (a locally administered copy). That links a hidden network to the named one beside it, and lets
        # a randomized BSSID borrow the maker of its real one.
        by_tail: dict[str, list[dict[str, Any]]] = {}
        for ap in aps:
            by_tail.setdefault(ap["bssid"][3:], []).append(ap)

        def sibling_named(ap: dict[str, Any]) -> str | None:
            near = [a for a in by_tail.get(ap["bssid"][3:], []) if a["ssid"] and a is not ap]
            if not near:
                tail = int(ap["bssid"][-2:], 16)
                near = [a for a in aps if a["ssid"] and a["bssid"][3:-3] == ap["bssid"][3:-3]
                        and abs(int(a["bssid"][-2:], 16) - tail) <= 2 and a["band"] == ap["band"]]
            return near[0]["ssid"] if near else None

        def vendor_for(ap: dict[str, Any]) -> str | None:
            found = oui.lookup(ap["bssid"])
            if found:
                return found
            for a in by_tail.get(ap["bssid"][3:], []):
                if not oui.is_locally_administered(a["bssid"]) and oui.lookup(a["bssid"]):
                    return oui.lookup(a["bssid"])
            for a in aps:  # same radio, neighbouring BSSID
                if a["bssid"][3:-3] == ap["bssid"][3:-3] and oui.lookup(a["bssid"]):
                    return oui.lookup(a["bssid"])
            return None

        rows = []
        view: list[dict[str, Any]] = []
        for ap in sorted(aps, key=lambda a: -(a["signal_pct"] or 0)):
            if ap["ssid"]:
                label = ap["ssid"]
            else:
                twin = sibling_named(ap)
                label = f"Hidden (AP of {twin})" if twin else "Hidden network"
            vendor = vendor_for(ap)
            dev = ctx.db.upsert_device({"bssid": ap["bssid"], "name": None, "kind": "Wi-Fi network", "vendor": vendor,
                                        "rssi": ap["rssi_est"], "extra": {"ssid": ap["ssid"], "auth": ap["auth"],
                                        "encryption": ap["encryption"], "channel": ap["channel"], "band": ap["band"],
                                        "radio": ap["radio"], "signal_pct": ap["signal_pct"], "label": label}}, "Wi-Fi")
            if not dev["name"] or dev["name"] in ("(hidden network)",) or dev["name"].startswith("Hidden network"):
                ctx.db.update_device(dev["id"], name=label)
            if ap["ssid"] and ap["ssid"] in owned_ssids and not dev["owned"]:
                ctx.db.update_device(dev["id"], owned=True)
            rows.append({"ssid": label, "bssid": ap["bssid"], "signal": f"{ap['signal_pct']}%",
                         "channel": ap["channel"] or "—", "band": ap["band"] or "—", "security": ap["auth"],
                         "radio": ap["radio"], "vendor": vendor or "—"})
            view.append({"label": label, "ssid": ap["ssid"], "bssid": ap["bssid"], "signal": ap["signal_pct"],
                         "channel": ap["channel"], "band": ap["band"], "auth": ap["auth"], "encryption": ap["encryption"],
                         "radio": ap["radio"], "vendor": vendor, "mine": ap["ssid"] in owned_ssids if ap["ssid"] else False})
        # the view draws the networks with Connect buttons; the table stays for CSV export and copy
        await ctx.data("wifiscan", {"networks": view})
        await ctx.table("Nearby networks", [
            {"key": "ssid", "label": "SSID"}, {"key": "bssid", "label": "BSSID"}, {"key": "signal", "label": "Signal", "kind": "signal"},
            {"key": "channel", "label": "Channel"}, {"key": "band", "label": "Band"}, {"key": "security", "label": "Security"},
            {"key": "radio", "label": "Radio"}, {"key": "vendor", "label": "Maker"},
        ], rows, hidden=True)
        ssids = {a["ssid"] for a in aps if a["ssid"]}
        hidden = sum(1 for a in aps if not a["ssid"])
        return f"{len(ssids)} named networks, {hidden} hidden ({len(aps)} access points)"


register(WifiScan())
