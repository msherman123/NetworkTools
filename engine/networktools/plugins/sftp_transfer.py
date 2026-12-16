"""SFTP / SCP file transfer: sign in to a device, browse its folders, and upload and download files. The whole tool is a
live panel in the UI (ui/src/sftp.tsx) backed by /api/sftp/*; there is nothing to Run."""

from __future__ import annotations

from typing import Any

from . import register
from .base import Tool, ToolError


class SftpTransfer(Tool):
    id = "sftp_transfer"
    tagline = "Browse a device over SFTP and upload or download files, with SCP for devices that only offer that."
    section = "utilities"
    order = 50
    subgroup = "File transfer"
    name = "SFTP / SCP transfer"
    category = "Utilities"
    icon = "folder"
    panel = "sftp"
    panel_only = True
    description = ("Signs in over SSH with the same options as Connect (password, key or agent, encryption presets, "
                   "trusted host keys), then browses the device's folders over SFTP to upload, download, rename and "
                   "delete. Devices that only offer SCP, such as many switches and routers, can still send and receive "
                   "single files by path.")
    fields = []

    async def run(self, ctx, params: dict[str, Any]) -> str:
        raise ToolError("Use the SFTP / SCP transfer panel to connect and transfer files")


register(SftpTransfer())
