"""Sections of the UI's Tools area. Each tool names its section (Tool.section); the UI draws one sidebar
line per section and one tab per tool. A section with 7 or more tools shows a side menu instead of tabs,
grouped under the tools' subgroup headings. Adding a tool needs no UI change."""

from __future__ import annotations

from typing import Any

# Default order of the sidebar groups (This PC first); a person can drag them into their own order.
SECTIONS: list[dict[str, Any]] = [
    {"id": "thispc", "name": "This PC", "icon": "monitor",
     "description": "This computer's network settings and hardening, its event logs and sign-ins, and everything that starts automatically.",
     "shared": []},
    {"id": "discover", "name": "Discover", "icon": "discover",
     "description": "Find the devices and services on a network, the ports they have open, and anyone spoofing names or the gateway.", "shared": []},
    {"id": "troubleshoot", "name": "Troubleshoot", "icon": "route",
     "description": "Check that a host answers, map the path to it, and test web requests and the network you are on.",
     "shared": []},
    {"id": "capture", "name": "Capture", "icon": "capture",
     "description": "Capture traffic, or open a capture file, and see protocols, conversations and the programs behind them.",
     "shared": []},
    {"id": "dns", "name": "DNS", "icon": "globe",
     "description": "Look up records, check propagation worldwide, and test for DNS leaks.", "shared": ["name", "rtype"]},
    {"id": "wireless", "name": "Wireless", "icon": "wifi",
     "description": "Nearby Wi-Fi networks, channel and signal analysis, and Bluetooth devices.", "shared": []},
    {"id": "infrastructure", "name": "Infrastructure", "icon": "router",
     "description": "Read switches, routers and firewalls, and find the switch port this PC is plugged into.", "shared": []},
    {"id": "recover", "name": "Recover files", "icon": "history",
     "description": "Get deleted files back from drives, memory cards and USB sticks, from the Recycle Bin and previous versions, "
                    "and find lost partitions. Recovered files always go to a different drive.", "shared": []},
    {"id": "utilities", "name": "Utilities", "icon": "tools",
     "description": "Subnet maths, MAC vendor lookups and the optional add-ons other tools use.", "shared": []},
]
OTHER = {"id": "other", "name": "More tools", "icon": "tools", "description": "Tools without a section yet.", "shared": []}

# For tools that do not name a section
BY_CATEGORY = {"Troubleshooting": "troubleshoot", "Scan": "discover", "DNS": "dns", "Wireless": "wireless",
               "Discovery": "discover", "Infrastructure": "infrastructure", "Utilities": "utilities",
               "Forensics": "thispc", "This PC": "thispc", "Capture": "capture", "Recover": "recover"}


def section_for(tool: Any) -> str:
    if not getattr(tool, "nav", True):
        return ""
    ids = {s["id"] for s in SECTIONS}
    if tool.section in ids:
        return tool.section
    return BY_CATEGORY.get(tool.category, OTHER["id"])


def describe(tools: list[Any]) -> list[dict[str, Any]]:
    """Sections that have tools, each with its tools' ids in tab order."""
    out = []
    for s in [*SECTIONS, OTHER]:
        members = sorted((t for t in tools if section_for(t) == s["id"]), key=lambda t: (t.order, t.name))
        if members:
            out.append({**s, "hidden": bool(s.get("hidden")), "tools": [t.id for t in members],
                        "layout": "menu" if len(members) >= 7 else "tabs"})
    return out
