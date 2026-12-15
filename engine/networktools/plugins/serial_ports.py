"""Serial ports: the COM ports on this PC (USB console cables, dev boards, modems) and, optionally, the speed a
console is talking at. Open one as a terminal from Connect > Serial."""

from __future__ import annotations

import asyncio
from typing import Any

from .. import serialterm
from . import register
from .base import Field, Tool, ToolError


class SerialPorts(Tool):
    id = "serial_ports"
    tagline = "List COM ports and find the speed a serial console uses."
    section = "infrastructure"
    order = 30
    name = "Serial ports"
    category = "Infrastructure"
    icon = "terminal"
    basic = ["port", "detect"]
    description = ("Lists COM ports and the USB console cable or board behind each one, and can find the speed a "
                   "console uses by trying the common ones. Open the port as a terminal in Connect > Serial.")
    fields = [
        Field("port", "Port", placeholder="COM3", help="Leave empty to list every port"),
        Field("detect", "Find the speed", "bool", False,
              help="Try common speeds on this port, sending Enter at each, and rank them by how readable the reply is"),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        try:
            ports = await asyncio.to_thread(serialterm.list_ports)
        except serialterm.SerialError as e:
            raise ToolError(str(e)) from None
        await ctx.table("Serial ports", [
            {"key": "port", "label": "Port"}, {"key": "description", "label": "Description"}, {"key": "chip", "label": "Chip"},
            {"key": "usb", "label": "USB id"}, {"key": "serial_number", "label": "Serial number"}, {"key": "hint", "label": "Tip"}], ports)
        port = (params.get("port") or "").strip().upper()
        if not port:
            if not ports:
                return "No serial ports. Plug in the console cable; Windows may need its driver (FTDI, Prolific, CP210x, CH340)."
            return f"{len(ports)} serial port{'s' if len(ports) != 1 else ''}"
        if not params.get("detect"):
            return f"{len(ports)} serial port{'s' if len(ports) != 1 else ''}"
        try:
            cfg = serialterm.check_settings({"port": port})
            await ctx.log(f"Trying {len(serialterm.BAUDS)} speeds on {port}: sending Enter and reading for under a second at each.")
            res = await asyncio.to_thread(serialterm.detect_baud, cfg)
        except serialterm.SerialError as e:
            raise ToolError(str(e)) from None
        for r in res:
            r["readable"] = f"{round(r['score'] * 100)}%"
        await ctx.table(f"Speeds tried on {port}", [
            {"key": "baud", "label": "Speed (baud)"}, {"key": "readable", "label": "Readable"}, {"key": "bytes", "label": "Bytes back"},
            {"key": "sample", "label": "What came back"}], res)
        best = res[0] if res else None
        if not best or best["bytes"] == 0:
            return f"Nothing came back from {port} at any speed. Check the cable (a rollover or null-modem may be needed) and that the device is on."
        if best["score"] < 0.5:
            return f"{port} replied, but nothing was clearly readable. The best guess is {best['baud']} baud."
        return f"{port} talks at {best['baud']} baud (8N1). Open it in Connect > Serial."


register(SerialPorts())
