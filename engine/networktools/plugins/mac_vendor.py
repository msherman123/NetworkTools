from __future__ import annotations

import asyncio
from typing import Any

from .. import bt_names, oui
from . import register
from .base import Field, Tool, ToolError


class MacVendor(Tool):
    id = "mac_vendor"
    tagline = "Find out who made a device from its MAC address."
    section = "utilities"
    order = 20
    basic = ['mac']
    subgroup = "Utilities"
    name = "MAC vendor lookup"
    category = "Utilities"
    icon = "tag"
    description = "Finds the maker of a MAC address. Also downloads the IEEE and Bluetooth vendor lists that name devices everywhere in the app."
    fields = [
        Field("mac", "MAC address", placeholder="AA:BB:CC:DD:EE:FF"),
        Field("update", "Download the latest vendor lists first (IEEE and Bluetooth SIG)", "bool", False),
    ]

    def status(self) -> tuple[bool, str]:
        return True, "Ready" if oui.available() and bt_names.available() else "Vendor lists not downloaded yet"

    async def run(self, ctx, params: dict[str, Any]) -> str:
        loop = asyncio.get_running_loop()
        if params["update"] or not oui.available():
            await ctx.log(f"Downloading {oui.OUI_URL}")
            try:
                n = await loop.run_in_executor(None, oui.download)
            except Exception as e:
                raise ToolError(f"Could not download the vendor list: {e}") from None
            await ctx.log(f"Loaded {n:,} network vendors")
        if params["update"] or not bt_names.available():
            await ctx.log(f"Downloading Bluetooth company and service names from {bt_names.SIG_BASE}")
            try:
                n = await loop.run_in_executor(None, bt_names.download)
                await ctx.log(f"Loaded {n:,} Bluetooth companies")
            except Exception as e:
                await ctx.log(f"Could not download the Bluetooth lists: {e}")
        filled = ctx.db.backfill_vendors(oui.lookup)
        if filled:
            await ctx.log(f"Filled in the vendor for {filled} devices already in your list")
        if not params["mac"]:
            return "Vendor list is up to date"
        norm = oui.normalize_mac(params["mac"])
        if not norm:
            raise ToolError(f"'{params['mac']}' is not a valid MAC address")
        vendor = oui.lookup(norm)
        random = oui.is_locally_administered(norm)
        await ctx.table("Result", [{"key": "mac", "label": "MAC"}, {"key": "vendor", "label": "Vendor"},
                                   {"key": "note", "label": "Note"}],
                        [{"mac": norm, "vendor": vendor or "Not found",
                          "note": "Locally administered: likely a randomized (private) address" if random else ""}])
        return f"{norm}: {vendor or 'vendor not found'}"


register(MacVendor())
