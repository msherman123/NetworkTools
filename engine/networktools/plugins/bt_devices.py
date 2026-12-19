"""GATT explorer for Bluetooth LE devices. Paired devices are listed by the Bluetooth devices tool (btctl.py)."""

from __future__ import annotations

import asyncio
import re
from typing import Any

from .. import btclassic
from . import register
from .base import Field, Tool, ToolError

MAC = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")


class GattExplorer(Tool):
    id = "gatt_explorer"
    tagline = "Read a Bluetooth LE device's services, model, firmware and battery level."
    section = "wireless"
    order = 40
    subgroup = "Bluetooth"
    name = "Bluetooth GATT explorer"
    category = "Wireless"
    icon = "bluetooth"
    basic = ["address", "read"]
    note = ("What is GATT? It is how a Bluetooth LE device lists what it offers: services (such as Battery or Heart "
            "Rate) made of characteristics, single values that can be read, written or sent on change. Use it to see what "
            "a device really is (model, firmware, serial number, battery), what it reveals to anyone nearby without "
            "pairing, and which settings or firmware updates can be written.")
    description = ("Connects to a Bluetooth LE device and lists its services and characteristics, reading the ones that "
                   "allow it: model, firmware, serial number, battery and anything readable without pairing.")
    fields = [
        Field("address", "Device address", required=True, placeholder="AA:BB:CC:DD:EE:FF",
              help="From the Bluetooth devices scan. Devices using random addresses change them every few minutes."),
        Field("read", "Read values", "bool", True, help="Read every characteristic that allows reading (no writes are ever made)"),
        Field("timeout", "Connect timeout (seconds)", "int", 15),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        address = (params.get("address") or "").strip()
        if not MAC.match(address):
            raise ToolError("Enter a Bluetooth address like AA:BB:CC:DD:EE:FF")
        try:
            from bleak import BleakClient
        except ImportError:
            raise ToolError("The Bluetooth library (bleak) is not installed") from None
        timeout = max(5, min(int(params.get("timeout") or 15), 60))
        await ctx.log(f"Connecting to {address} (up to {timeout} seconds)…")
        rows: list[dict[str, Any]] = []
        info: dict[str, str] = {}
        notes: list[dict[str, str]] = []
        try:
            async with BleakClient(address, timeout=timeout) as client:
                services = client.services
                for svc in services:
                    sname = btclassic.uuid_name(svc.uuid, btclassic.GATT_SERVICES, getattr(svc, "description", ""))
                    s16 = btclassic.short_uuid(svc.uuid)
                    if s16 in btclassic.SENSITIVE:
                        notes.append({"item": sname, "note": btclassic.SENSITIVE[s16]})
                    for ch in svc.characteristics:
                        props = list(ch.properties)
                        cname = btclassic.uuid_name(ch.uuid, btclassic.CHARS, getattr(ch, "description", ""))
                        value, status = "", ""
                        if params.get("read", True) and "read" in props:
                            try:
                                raw = await asyncio.wait_for(client.read_gatt_char(ch), timeout=5)
                                value = btclassic.decode(ch.uuid, bytes(raw))
                                status = "Open"
                                c16 = btclassic.short_uuid(ch.uuid)
                                if c16 in (0x2A00, 0x2A24, 0x2A25, 0x2A26, 0x2A27, 0x2A28, 0x2A29, 0x2A19) and value:
                                    info[cname] = value
                                if c16 in btclassic.SENSITIVE and value:
                                    notes.append({"item": cname, "note": btclassic.SENSITIVE[c16]})
                            except asyncio.TimeoutError:
                                status, value = "Check", "No answer"
                            except Exception as e:  # noqa: BLE001  (bleak raises platform-specific errors)
                                msg = str(e)
                                auth = any(w in msg.lower() for w in ("auth", "encrypt", "insufficient", "protected"))
                                status, value = ("Blocked", "Needs pairing") if auth else ("Check", msg[:80])
                        rows.append({"service": sname, "characteristic": cname, "uuid": ch.uuid, "handle": ch.handle,
                                     "properties": ", ".join(props), "status": status, "value": value})
                await ctx.table("Device", [{"key": "field", "label": "Field"}, {"key": "value", "label": "Value"}],
                                [{"field": k, "value": v} for k, v in info.items()] or [{"field": "Address", "value": address}])
        except asyncio.TimeoutError:
            raise ToolError(f"{address} did not accept a connection. It may be out of range, connected to something "
                            "else, or using a new random address (scan again).") from None
        except Exception as e:  # noqa: BLE001
            raise ToolError(f"Could not connect to {address}: {e}") from None
        await ctx.table("Services and characteristics", [
            {"key": "service", "label": "Service"}, {"key": "characteristic", "label": "Characteristic"},
            {"key": "properties", "label": "Allows"}, {"key": "status", "label": "Read", "kind": "status"},
            {"key": "value", "label": "Value"}, {"key": "uuid", "label": "UUID"}, {"key": "handle", "label": "Handle"}], rows)
        writable = [r for r in rows if "write" in r["properties"]]
        if notes:
            await ctx.table("Worth a look", [{"key": "item", "label": "Item"}, {"key": "note", "label": "Why"}], notes)
        services = len({r["service"] for r in rows})
        opened = sum(r["status"] == "Open" for r in rows)
        return (f"{services} services, {len(rows)} characteristics; {opened} readable without pairing, "
                f"{len(writable)} accept writes")


register(GattExplorer())
