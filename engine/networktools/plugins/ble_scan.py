from __future__ import annotations

import time
from typing import Any

from .. import bt_names, netcheck
from . import register
from .base import Field, Tool, ToolError

class BleScan(Tool):
    id = "ble_scan"
    tagline = "See paired and nearby Bluetooth devices, and connect or disconnect them."
    section = "wireless"
    order = 30
    basic = []
    subgroup = "Bluetooth"
    name = "Bluetooth devices"
    category = "Wireless"
    icon = "bluetooth"
    panel = "bluetooth"
    view = "ble"
    run_label = "Scan nearby"
    description = ("The devices paired with this PC, shown straight away, with Connect and Disconnect; and a scan for "
                   "Bluetooth LE devices nearby with product names (AirTag, AirPods, Galaxy Buds, trackers, watches), maker, "
                   "signal, and devices that keep turning up wherever you go.")
    fields = [Field("seconds", "Scan time (seconds)", "int", 10)]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        try:
            from bleak import BleakScanner
        except ImportError:
            raise ToolError("The Bluetooth library (bleak) is not installed") from None
        seconds = max(3, min(int(params["seconds"] or 10), 60))
        await ctx.log(f"Scanning for {seconds} seconds…")
        cols = [
            {"key": "name", "label": "Name"}, {"key": "product", "label": "Product"}, {"key": "maker", "label": "Maker"},
            {"key": "rssi", "label": "Signal", "kind": "signal"}, {"key": "seen", "label": "Seen with me", "kind": "status"},
            {"key": "address", "label": "Address"}, {"key": "lan", "label": "Also on LAN at"},
        ]
        devices = ctx.db.list_devices()
        lan_by_ip = {d["ip"]: d for d in devices if d.get("ip")}
        places_before = {d["bt_address"]: (d.get("extra") or {}).get("places") or {} for d in devices if d.get("bt_address")}
        place = await netcheck.place_id()
        now = int(time.time())

        def seen_with_me(address: str) -> tuple[str, dict[str, int]]:
            places = dict(places_before.get(address) or {})
            if place:
                places[place] = now
            n = len(places)
            return (f"Check: {n} places" if n >= 2 else ""), places
        found: dict[str, tuple[Any, Any]] = {}

        def rows_of(save: bool) -> list[dict[str, Any]]:
            rows = []
            for address, (device, adv) in list(found.items()):
                info = bt_names.describe(adv.manufacturer_data or {}, list(adv.service_uuids or []),
                                         {k: bytes(v) for k, v in (adv.service_data or {}).items()},
                                         adv.local_name or device.name)
                seen, places = seen_with_me(address)
                lan = lan_by_ip.get(info["ip"]) if info["ip"] else None
                lan_name = (lan.get("name") or lan.get("hostname")) if lan else None
                name = adv.local_name or device.name or lan_name or ""
                product = info["product"]
                if save:
                    extra = {"services": list(adv.service_uuids or []), "tx_power": adv.tx_power,
                             "manufacturer_data": {f"0x{k:04X}": bytes(v).hex() for k, v in (adv.manufacturer_data or {}).items()}}
                    if info["ip"]:
                        extra["lan_ip"] = info["ip"]
                    if places:
                        extra["places"] = dict(sorted(places.items(), key=lambda kv: -kv[1])[:20])
                    ctx.db.upsert_device({"bt_address": address, "name": name or None, "kind": product or "Bluetooth LE device",
                                          "rssi": adv.rssi, "vendor": info["vendor"], "extra": extra}, "Bluetooth LE")
                rows.append({"name": name or "(no name)", "product": product or "—", "maker": info["vendor"] or "—",
                             "address": address, "rssi": f"{adv.rssi} dBm", "rssi_dbm": adv.rssi, "lan": info["ip"] or "—", "seen": seen})
            rows.sort(key=lambda r: -int(r["rssi"].split()[0]))
            return rows

        def heard(device: Any, adv: Any) -> None:  # called by bleak for every advertisement
            found[device.address] = (device, adv)

        # devices appear in the table as they are heard, then the list is saved once the scan ends
        try:
            scanner = BleakScanner(detection_callback=heard)
            await scanner.start()
            try:
                for i in range(seconds):
                    if await ctx.sleep_or_stop(1):
                        break
                    await ctx.progress(i + 1, seconds, f"{len(found)} devices heard")
                    await ctx.data("ble", {"devices": rows_of(False), "live": True}, live=True)
            finally:
                await scanner.stop()
        except Exception as e:
            raise ToolError(f"Bluetooth scan failed: {e}. Check that Bluetooth is turned on.") from None
        rows = rows_of(True)
        # the view draws the devices with a menu (GATT explorer, copy); the table stays for CSV export and copy
        await ctx.data("ble", {"devices": rows})
        await ctx.table("Bluetooth LE devices", cols, rows, hidden=True)
        named = sum(1 for r in rows if r["product"] != "—")
        following = [r for r in rows if r["seen"]]
        if not place:
            await ctx.log("Could not tell where this PC is (no gateway), so 'Seen with me' was not updated this time.")
        if following:
            await ctx.log(f"{len(following)} device(s) were also heard at other places you scanned from. Your own phone and "
                          "watch will show here; anything else that follows you is worth a look. Apple and Samsung trackers "
                          "change address every few minutes, so also check for 'away from its owner'.")
        if not bt_names.available():
            await ctx.log("Tip: run MAC vendor lookup once to download the Bluetooth maker list for more names.")
        return f"{len(rows)} Bluetooth LE devices, {named} identified" + (f", {len(following)} seen at other places" if following else "")


register(BleScan())
