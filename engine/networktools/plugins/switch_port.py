"""Which switch and port is this PC plugged into? Listens for the LLDP and CDP announcements that managed
switches (and phones and access points) send every 30 to 60 seconds."""

from __future__ import annotations

import asyncio
import subprocess
import time
from typing import Any

from .. import capture, config
from . import register
from .base import Field, Tool, ToolError
from .packet_capture import dumpcap_interfaces

FILTER = "ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc"


class SwitchPort(Tool):
    id = "switch_port"
    tagline = "Find out which switch and port this PC is plugged into."
    section = "infrastructure"
    order = 20
    basic = ['interface', 'duration']
    subgroup = "Switches and routers"
    name = "Switch port finder"
    category = "Infrastructure"
    icon = "lan"
    view = "neighbors"
    stoppable = True
    description = ("Listens for LLDP and CDP announcements on a network card to show which switch and port this PC is "
                   "plugged into, with VLAN, voice VLAN, management address and model.")
    admin_note = "Needs Wireshark (with Npcap). Switches announce every 30 to 60 seconds, so give it at least a minute."
    fields = [
        Field("interface", "Network card", "select", "", []),
        Field("duration", "Listen for up to (seconds)", "int", 90),
        Field("stop_first", "Stop as soon as a switch is heard", "bool", True),
    ]

    def setup_addon(self) -> str | None:
        return "wireshark"

    def status(self) -> tuple[bool, str]:
        if not capture.find_dumpcap():
            return False, "Needs Wireshark, which includes the capture program and the Npcap driver."
        return True, "Ready"

    def describe(self) -> dict[str, Any]:
        d = super().describe()
        ifaces = [i for i in dumpcap_interfaces() if "loopback" not in i["name"].lower() and "etw" not in i["device"].lower()]
        for f in d["fields"]:
            if f["name"] == "interface":
                f["options"] = [{"value": i["device"], "label": i["name"]} for i in ifaces] or [{"value": "", "label": "First network card"}]
                f["default"] = f["options"][0]["value"]
        return d

    async def run(self, ctx, params: dict[str, Any]) -> str:
        exe = capture.find_dumpcap()
        if not exe:
            raise ToolError("Install Wireshark from Settings > Add-ons first")
        iface = params.get("interface") or ""
        if not iface:
            found = [i for i in dumpcap_interfaces() if "loopback" not in i["name"].lower()]
            if not found:
                raise ToolError("Wireshark could not list any interfaces. Install Npcap from Settings > Add-ons.")
            iface = found[0]["device"]
        if iface.startswith("-"):
            raise ToolError("That interface name is not valid")
        duration = max(10, min(int(params.get("duration") or 90), 1800))
        argv = [exe, "-i", iface, "-f", FILTER, "-a", f"duration:{duration}", "-w", "-", "-q"]
        await ctx.command(argv)
        kwargs: dict[str, Any] = {}
        if config.IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
        proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, **kwargs)
        reader = capture.CaptureReader()
        found: dict[tuple, dict[str, Any]] = {}
        start = time.time()
        try:
            assert proc.stdout is not None
            while True:
                try:
                    chunk = await asyncio.wait_for(proc.stdout.read(65536), 1)
                except asyncio.TimeoutError:
                    chunk = None
                if chunk == b"":
                    break
                for raw in reader.feed(chunk or b""):
                    p = capture.decode(raw)
                    if p.neighbor:
                        n = p.neighbor | {"source_mac": p.src_mac, "heard": time.time()}
                        key = (n["protocol"], n.get("chassis_id") or n.get("name"), n.get("port_id"))
                        if key not in found:
                            await ctx.log(f"{n['protocol']}: {n.get('name') or n.get('chassis_id')} port {n.get('port_id')}")
                        found[key] = n
                        await ctx.data("neighbors", {"interface": iface, "neighbors": list(found.values()), "live": True})
                elapsed = int(time.time() - start)
                await ctx.progress(elapsed, duration, f"Listening · {len(found)} heard")
                if (found and params.get("stop_first")) or ctx.stopping:
                    proc.terminate()
                    break
        except asyncio.CancelledError:
            if proc.returncode is None:
                proc.kill()
            raise
        await proc.wait()
        name = next((i["name"] for i in dumpcap_interfaces() if i["device"] == iface), iface)
        await ctx.data("neighbors", {"interface": name, "neighbors": list(found.values()), "live": False})
        if not found:
            return (f"Nothing heard on {name} in {int(time.time() - start)} s. The switch may not be managed, may have "
                    "LLDP/CDP turned off, or this may be Wi-Fi.")
        n = next(iter(found.values()))
        vlan = f", VLAN {n['vlan']}" if n.get("vlan") else ""
        return f"{n.get('name') or n.get('chassis_id')} port {n.get('port_desc') or n.get('port_id')}{vlan}"


register(SwitchPort())
