"""Sections of the UI's Tools area. Each tool names its section (Tool.section); the UI draws one sidebar
line per section and one tab per tool. A section with 7 or more tools shows a side menu instead of tabs,
grouped under the tools' subgroup headings. Adding a tool needs no UI change."""

from __future__ import annotations

from typing import Any

SECTIONS: list[dict[str, Any]] = [
    {"id": "capture", "name": "Capture and trace", "icon": "capture",
     "description": "Capture packets, trace the path to a host, ping, and scan for open ports.", "shared": []},
    {"id": "dns", "name": "DNS", "icon": "globe",
     "description": "Look up records, check propagation worldwide, and test for DNS leaks.", "shared": ["name", "rtype"]},
    {"id": "wireless", "name": "Wireless", "icon": "wifi",
     "description": "Nearby Wi-Fi networks, channel and signal analysis, and Bluetooth LE devices.", "shared": []},
    {"id": "infrastructure", "name": "Infrastructure", "icon": "router",
     "description": "Find devices and services, read switches and routers, and work out subnets.", "shared": []},
    {"id": "forensics", "name": "Forensics", "icon": "shield",
     "description": "Windows event logs, sign-ins, services, scheduled tasks and everything that starts automatically.",
     "shared": []},
    {"id": "utilities", "name": "Utilities", "icon": "tools", "hidden": True,
     "description": "Add-ons the other tools use.", "shared": []},
]
OTHER = {"id": "other", "name": "More tools", "icon": "tools", "description": "Tools without a section yet.", "shared": []}

# For tools that do not name a section
BY_CATEGORY = {"Troubleshooting": "capture", "Scan": "capture", "DNS": "dns", "Wireless": "wireless",
               "Discovery": "infrastructure", "Infrastructure": "infrastructure", "Utilities": "infrastructure",
               "Forensics": "forensics"}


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
