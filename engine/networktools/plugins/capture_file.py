"""Capture file viewer: open a pcap or pcapng file (from Wireshark, tcpdump, a firewall or this app) in the same
analyzer Packet capture uses: protocols, conversations, endpoints, DNS, DHCP and logins sent in clear text."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

from .. import capture
from . import register
from .base import Field, Tool, ToolError

MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")


def check_file(text: str) -> Path:
    """The capture file to open. Raises ToolError with a plain reason when it can't be used."""
    raw = (text or "").strip().strip('"').strip("'")
    if not raw:
        raise ToolError("Enter the path of a .pcap or .pcapng file")
    path = Path(os.path.expandvars(os.path.expanduser(raw)))
    if not path.is_file():
        raise ToolError(f"No file was found at {path}")
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError as e:
        raise ToolError(f"Could not read {path}: {e.strerror or e}") from None
    if head not in MAGICS:
        raise ToolError(f"{path.name} is not a pcap or pcapng capture file. In Wireshark, use File > Save As and pick "
                        "pcapng (compressed .gz files must be unpacked first).")
    return path


def read_limited(path: Path, max_packets: int, local: set[str]) -> tuple[dict[str, Any], bool]:
    an = capture.Analyzer(local=local)
    truncated = False
    for i, raw in enumerate(capture.read_file(path)):
        if i >= max_packets:
            truncated = True
            break
        an.add(capture.decode(raw))
    return an.result(), truncated


def recent_captures(limit: int = 8) -> list[Path]:
    try:
        files = [p for p in capture.captures_dir().glob("*.pcap*") if p.is_file()]
    except OSError:
        return []
    return sorted(files, key=lambda p: -p.stat().st_mtime)[:limit]


class CaptureFile(Tool):
    id = "capture_file"
    tagline = "Open a saved pcap or pcapng file and see what traffic it holds."
    section = "capture"
    order = 20
    subgroup = "Capture"
    name = "Capture file viewer"
    category = "Capture"
    icon = "file"
    view = "capture"
    basic = ["path"]
    description = ("Opens a pcap or pcapng file from Wireshark, tcpdump, a firewall or an earlier capture and shows its "
                   "protocols, conversations, DNS, DHCP and any logins sent without encryption.")
    fields = [
        Field("path", "Capture file", required=True, placeholder=r"C:\Users\you\Downloads\capture.pcapng",
              help="The full path of a .pcap or .pcapng file. Tip: in File Explorer, Shift + right-click the file and "
                   "choose Copy as path, then paste it here."),
        Field("max_packets", "Read at most this many packets", "int", 1_000_000),
    ]

    def describe(self) -> dict[str, Any]:
        d = super().describe()
        recent = recent_captures()
        if recent:
            for f in d["fields"]:
                if f["name"] == "path":
                    f["help"] += " Recent captures from this app: " + "; ".join(str(p) for p in recent[:3])
        return d

    async def run(self, ctx, params: dict[str, Any]) -> str:
        path = check_file(params["path"])
        max_packets = max(1, min(int(params.get("max_packets") or 1_000_000), 5_000_000))
        size = path.stat().st_size
        await ctx.log(f"Reading {path} ({size / 1048576:.1f} MB)…")
        loop = asyncio.get_running_loop()
        local = await loop.run_in_executor(None, capture.local_ips)
        try:
            result, truncated = await loop.run_in_executor(None, read_limited, path, max_packets, local)
        except ValueError as e:
            raise ToolError(f"Could not read the capture: {e}") from None
        result.update(engine="", file=str(path), file_size=size, filter="", opened_file=True, truncated=truncated)
        await ctx.data("capture", result)
        if truncated:
            await ctx.log(f"Stopped after {max_packets:,} packets. Raise the limit to read the rest.")
        creds = len(result["cleartext"])
        return (f"{path.name}: {result['packets']:,} packets, {result['conversation_count']:,} conversations"
                + (f", {creds} clear-text login{'s' if creds != 1 else ''}" if creds else ""))


register(CaptureFile())
