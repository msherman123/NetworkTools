"""Serial ports: the COM ports on this PC (USB console cables, dev boards, modems), the speed a console talks at,
and a quick test of chosen line settings. Open a port as a terminal from Connect > Serial."""

from __future__ import annotations

import asyncio
from typing import Any

from .. import serialterm
from . import register
from .base import Field, Tool, ToolError

BAUD_OPTIONS = [{"value": str(b), "label": f"{b:,}"} for b in serialterm.PRESET_BAUDS] + [{"value": "custom", "label": "Custom…"}]


class SerialPorts(Tool):
    id = "serial_ports"
    tagline = "Find the COM ports on this PC, the speed a console uses, and test line settings."
    section = "utilities"
    order = 80
    subgroup = "Consoles and add-ons"
    name = "Serial ports"
    category = "Utilities"
    icon = "terminal"
    basic = ["port", "action", "baud", "custom_baud", "data_bits", "parity", "stop_bits", "flow"]
    description = ("Detects the COM ports on this PC and the USB console cable or board behind each. Pick one to find "
                   "the speed its console uses, or to test your own speed, data bits, parity, stop bits and flow "
                   "control. Open the port as a terminal in Connect > Serial.")
    fields = [
        Field("port", "Port", "select", "*", [], options_from="/api/serial/port_options",
              help="Detected on this PC. Use the refresh button after plugging in a cable."),
        Field("action", "What to do", "select", "list", [
            {"value": "list", "label": "List the ports"},
            {"value": "detect", "label": "Find the speed (tries common speeds)"},
            {"value": "test", "label": "Test these settings"}]),
        Field("baud", "Speed (baud)", "select", "9600", BAUD_OPTIONS, show_if={"action": ["test"]}),
        Field("custom_baud", "Custom speed", "int", None, placeholder="e.g. 74880", show_if={"action": ["test"], "baud": ["custom"]}),
        Field("data_bits", "Data bits", "select", "8", [{"value": v, "label": v} for v in ("8", "7", "6", "5")],
              show_if={"action": ["detect", "test"]}),
        Field("parity", "Parity", "select", "none", [{"value": k, "label": k.capitalize()} for k in serialterm.PARITY],
              show_if={"action": ["detect", "test"]}),
        Field("stop_bits", "Stop bits", "select", "1", [{"value": v, "label": v} for v in serialterm.STOPBITS],
              show_if={"action": ["detect", "test"]}),
        Field("flow", "Flow control", "select", "none", [{"value": k, "label": v} for k, v in serialterm.FLOWS.items()],
              show_if={"action": ["detect", "test"]}),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        try:
            ports = await asyncio.to_thread(serialterm.list_ports)
        except serialterm.SerialError as e:
            raise ToolError(str(e)) from None
        await ctx.table("Serial ports", [
            {"key": "port", "label": "Port"}, {"key": "description", "label": "Description"}, {"key": "chip", "label": "Chip"},
            {"key": "usb", "label": "USB id"}, {"key": "serial_number", "label": "Serial number"}, {"key": "hint", "label": "Tip"}], ports)
        count = f"{len(ports)} serial port{'s' if len(ports) != 1 else ''}"
        port = (params.get("port") or "*").strip()
        action = params.get("action") or ("detect" if params.get("detect") else "list")
        if port in ("", "*") or action == "list":
            if action != "list":
                raise ToolError("Choose a port to find its speed or test settings")
            if not ports:
                return "No serial ports. Plug in the console cable; Windows may need its driver (FTDI, Prolific, CP210x, CH340)."
            return count
        baud = params.get("baud") or "9600"
        if baud == "custom":
            baud = params.get("custom_baud")
            if not baud:
                raise ToolError("Enter a custom speed")
        try:
            cfg = serialterm.check_settings({"port": port, "baud": baud, "data_bits": params.get("data_bits") or 8,
                                             "parity": params.get("parity"), "stop_bits": params.get("stop_bits"),
                                             "flow": params.get("flow")})
        except serialterm.SerialError as e:
            raise ToolError(str(e)) from None
        line = serialterm.label(cfg).split(" ", 1)[1]
        if action == "test":
            await ctx.log(f"Opening {port} at {serialterm.label(cfg)} and sending Enter.")
            try:
                r = await asyncio.to_thread(serialterm.probe, cfg)
            except serialterm.SerialError as e:
                raise ToolError(str(e)) from None
            readable = round(r["score"] * 100)
            await ctx.table(f"Reply from {port}", [{"key": "setting", "label": "Setting"}, {"key": "value", "label": "Value"}], [
                {"setting": "Line settings", "value": serialterm.label(cfg)},
                {"setting": "Bytes back", "value": r["bytes"]},
                {"setting": "Readable", "value": f"{readable}%"},
                {"setting": "What came back", "value": r["text"] or "Nothing"}])
            if not r["bytes"]:
                return f"Nothing came back from {port} at {serialterm.label(cfg)}. Try Find the speed, or check the cable."
            if r["score"] < 0.5:
                return f"{port} replied with unreadable text at {cfg['baud']} baud: the speed or line settings are probably wrong."
            return f"{port} works at {serialterm.label(cfg)}. Open it in Connect > Serial."
        await ctx.log(f"Trying {len(serialterm.BAUDS)} speeds on {port} ({line}): sending Enter and reading for under a second at each.")
        try:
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
        return f"{port} talks at {best['baud']} baud ({line}). Open it in Connect > Serial."


register(SerialPorts())
