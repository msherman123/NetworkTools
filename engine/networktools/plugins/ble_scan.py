from __future__ import annotations

from typing import Any

from .. import bt_names
from . import register
from .base import Field, Tool, ToolError

class BleScan(Tool):
    id = "ble_scan"
    section = "wireless"
    order = 30
    basic = []
    subgroup = "Bluetooth"
    name = "Bluetooth LE scanner"
    category = "Wireless"
    icon = "bluetooth"
    description = "Bluetooth LE devices nearby with product names (AirTag, AirPods, trackers, watches), maker and signal."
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
            {"key": "rssi", "label": "Signal"}, {"key": "address", "label": "Address"}, {"key": "lan", "label": "Also on LAN at"},
        ]
        lan_by_ip = {d["ip"]: d for d in ctx.db.list_devices() if d.get("ip")}
        found: dict[str, tuple[Any, Any]] = {}

        def rows_of(save: bool) -> list[dict[str, Any]]:
            rows = []
            for address, (device, adv) in list(found.items()):
                info = bt_names.describe(adv.manufacturer_data or {}, list(adv.service_uuids or []),
                                         {k: bytes(v) for k, v in (adv.service_data or {}).items()})
                lan = lan_by_ip.get(info["ip"]) if info["ip"] else None
                lan_name = (lan.get("name") or lan.get("hostname")) if lan else None
                name = adv.local_name or device.name or lan_name or ""
                product = info["product"]
                if save:
                    extra = {"services": list(adv.service_uuids or []), "tx_power": adv.tx_power,
                             "manufacturer_data": {f"0x{k:04X}": bytes(v).hex() for k, v in (adv.manufacturer_data or {}).items()}}
                    if info["ip"]:
                        extra["lan_ip"] = info["ip"]
                    ctx.db.upsert_device({"bt_address": address, "name": name or None, "kind": product or "Bluetooth LE device",
                                          "rssi": adv.rssi, "vendor": info["vendor"], "extra": extra}, "Bluetooth LE")
                rows.append({"name": name or "(no name)", "product": product or "—", "maker": info["vendor"] or "—",
                             "address": address, "rssi": f"{adv.rssi} dBm", "lan": info["ip"] or "—"})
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
                    await ctx.table("Bluetooth LE devices", cols, rows_of(False), live=True)
            finally:
                await scanner.stop()
        except Exception as e:
            raise ToolError(f"Bluetooth scan failed: {e}. Check that Bluetooth is turned on.") from None
        rows = rows_of(True)
        await ctx.table("Bluetooth LE devices", cols, rows)
        named = sum(1 for r in rows if r["product"] != "—")
        if not bt_names.available():
            await ctx.log("Tip: run MAC vendor lookup once to download the Bluetooth maker list for more names.")
        return f"{len(rows)} Bluetooth LE devices, {named} identified"


register(BleScan())
