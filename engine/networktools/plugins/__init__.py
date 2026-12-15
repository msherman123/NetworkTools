"""Tool registry. Each module in this package defines one or more Tool classes."""

from __future__ import annotations

from .base import Tool

_tools: dict[str, Tool] = {}


def register(tool: Tool) -> None:
    _tools[tool.id] = tool


def get(tool_id: str) -> Tool | None:
    _load()
    return _tools.get(tool_id)


def all_tools() -> list[Tool]:
    _load()
    return list(_tools.values())


_loaded = False


def _load() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    from . import (  # noqa: F401  (importing registers the tools)
        ble_scan, capture_file, dns_lookup, install, investigate, lan_discovery, mac_vendor, network_check, network_settings,
        packet_capture, ping, port_scan, service_discovery, snmp_walk, spoof_detector, switch_port, web_request,
        subnet, traceroute, wifi_analyzer, wifi_scan, windows_artifacts,
    )
