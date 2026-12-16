from __future__ import annotations

import shutil
from typing import Any

from .. import winactions
from . import register
from .base import Field, Tool, ToolError

LABELS = {"nmap": "Nmap (deeper port and service scans; includes Npcap)", "npcap": "Npcap (packet capture driver)",
          "wireshark": "Wireshark (packet analysis)",
          "testdisk": "TestDisk and PhotoRec (recover deleted files and lost partitions)",
          "winfr": "Windows File Recovery (Microsoft's deleted-file recovery)"}


class InstallComponent(Tool):
    id = "install_component"
    tagline = "Install the optional programs that unlock more features."
    section = "utilities"
    order = 90
    subgroup = "Consoles and add-ons"
    basic = ['item']
    raw_open = True
    name = "Install add-ons"
    category = "Utilities"
    icon = "install"
    description = "Installs optional programs that unlock more features, using Windows Package Manager (winget)."
    windows_only = True
    fields = [Field("item", "Add-on", "select", "nmap", [{"value": k, "label": v} for k, v in LABELS.items()])]

    def status(self) -> tuple[bool, str]:
        ready, msg = super().status()
        if not ready:
            return ready, msg
        return (True, "Ready") if shutil.which("winget") else (False, "Windows Package Manager (winget) is not installed")

    async def run(self, ctx, params: dict[str, Any]) -> str:
        argv = winactions.winget_install_argv(params["item"])
        await ctx.log("The add-on's own setup window will open. Follow it to finish; this job waits for it.")
        code, out = await ctx.run_process(argv, timeout=1800)
        if code != 0 and "already installed" not in out.lower():
            raise ToolError(f"winget exited with code {code}. See the output above.")
        return f"{LABELS[params['item']].split(' (')[0]} installed. Restart NetworkTools if a tool still says it is missing."


register(InstallComponent())
