"""Network settings of this PC in one place: adapters, addresses, gateways and routes, DNS servers and cache,
the ARP table, the hosts file, proxy settings and saved Wi-Fi profiles, plus the quick fixes people usually
type into a command prompt (flush DNS, renew DHCP, restart an adapter, clear the ARP cache)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from .. import config
from ..parsers import parse_netsh_interfaces
from . import register
from .base import Field, Tool, ToolError

ACTIONS = [
    {"value": "show", "label": "Show settings"},
    {"value": "flush_dns", "label": "Flush the DNS cache"},
    {"value": "renew", "label": "Renew the DHCP lease"},
    {"value": "release_renew", "label": "Release and renew the DHCP lease (drops the connection briefly)"},
    {"value": "reset_adapter", "label": "Restart a network adapter (needs admin)"},
    {"value": "clear_arp", "label": "Clear the ARP cache (needs admin)"},
]

SCRIPT = r"""
$o = [ordered]@{}
$o.adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, InterfaceDescription, @{n='Status';e={[string]$_.Status}}, MacAddress, LinkSpeed, ifIndex, @{n='Virtual';e={[bool]$_.Virtual}}, @{n='Media';e={[string]$_.PhysicalMediaType}})
$o.ipif = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, InterfaceMetric, @{n='Dhcp';e={[string]$_.Dhcp}})
$o.addresses = @(Get-NetIPAddress -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, @{n='Family';e={[string]$_.AddressFamily}}, IPAddress, PrefixLength, @{n='Origin';e={[string]$_.PrefixOrigin}}, @{n='State';e={[string]$_.AddressState}}, @{n='Lifetime';e={[string]$_.ValidLifetime}})
$o.routes = @(Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -notlike 'ff00::*' -and $_.DestinationPrefix -ne '224.0.0.0/4' -and $_.DestinationPrefix -notlike '*/32' -and $_.DestinationPrefix -notlike '*/128' } | Select-Object DestinationPrefix, NextHop, InterfaceAlias, RouteMetric, @{n='Family';e={[string]$_.AddressFamily}}, @{n='Protocol';e={[string]$_.Protocol}})
$o.dns = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 } | Select-Object InterfaceAlias, @{n='Family';e={if ($_.AddressFamily -eq 2) {'IPv4'} else {'IPv6'}}}, @{n='Servers';e={$_.ServerAddresses -join ', '}})
$o.suffix = @(Get-DnsClient -ErrorAction SilentlyContinue | Where-Object { $_.ConnectionSpecificSuffix } | Select-Object InterfaceAlias, ConnectionSpecificSuffix)
$o.cache = if ($skipCache) { @() } else { @(Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry, RecordName, @{n='Type';e={[string]$_.Type}}, @{n='Status';e={[string]$_.Status}}, TimeToLive, Data) }
$o.neighbors = @(Get-NetNeighbor -ErrorAction SilentlyContinue | Where-Object { $_.State -ne 'Unreachable' -and $_.State -ne 'Permanent' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' } | Select-Object IPAddress, LinkLayerAddress, @{n='State';e={[string]$_.State}}, InterfaceAlias, @{n='Family';e={[string]$_.AddressFamily}})
$ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
$o.proxy = [ordered]@{ ProxyEnable = [int]$ie.ProxyEnable; ProxyServer = [string]$ie.ProxyServer; ProxyOverride = [string]$ie.ProxyOverride; AutoConfigURL = [string]$ie.AutoConfigURL }
$o.winhttp = ((netsh winhttp show proxy) -join "`n")
$o.wlan = ((netsh wlan show profiles) -join "`n")
$o.wlanif = ((netsh wlan show interfaces) -join "`n")
$o.profiles = @()
foreach ($m in [regex]::Matches($o.wlan, 'All User Profile\s*:\s*(.+)')) {
  $n = $m.Groups[1].Value.Trim()
  $p = (netsh wlan show profile name="$n") -join "`n"
  $o.profiles += [ordered]@{ Name = $n; Detail = $p }
}
$o | ConvertTo-Json -Depth 4
"""


def parse_wlan_profiles(listing: str, details: list[dict[str, str]] | None = None) -> list[dict[str, str]]:
    """Saved Wi-Fi profiles from `netsh wlan show profiles` (and each `show profile name=...`, English Windows)."""
    detail = {d.get("Name", ""): d.get("Detail", "") for d in details or []}
    out = []
    for name in re.findall(r"All User Profile\s*:\s*(.+)", listing or ""):
        name = name.strip()
        text = detail.get(name, "")

        def field(label: str) -> str:
            m = re.search(rf"^\s*{label}\s*:\s*(.+)$", text, re.M)
            return m.group(1).strip() if m else ""

        out.append({"name": name, "auth": field("Authentication"), "cipher": field("Cipher"),
                    "connect": field("Connection mode"), "mac_random": field("MAC Randomization")})
    return out


def parse_hosts(text: str) -> list[dict[str, str]]:
    """Active entries of a hosts file (comments and blank lines skipped)."""
    out = []
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            out.append({"address": parts[0], "names": " ".join(parts[1:])})
    return out


def parse_winhttp(text: str) -> str:
    """The WinHTTP proxy in one line ('Direct access' when there is none)."""
    if not text:
        return ""
    if re.search(r"Direct access", text, re.I):
        return "Direct access (no proxy)"
    server = re.search(r"Proxy Server\(s\)\s*:\s*(.+)", text)
    bypass = re.search(r"Bypass List\s*:\s*(.+)", text)
    return (server.group(1).strip() if server else text.strip().splitlines()[-1].strip()) + \
        (f" (bypass: {bypass.group(1).strip()})" if bypass else "")


def hosts_path() -> Path:
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts" \
        if config.IS_WINDOWS else Path("/etc/hosts")


def check_adapter(name: str) -> str:
    name = (name or "").strip()
    if not name:
        raise ToolError("Enter the adapter's name, for example Wi-Fi or Ethernet (see the Adapters table)")
    if len(name) > 120 or any(c in name for c in "'\"`$;|&<>\r\n"):
        raise ToolError("That adapter name has characters that aren't allowed")
    return name


def _list(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    v = data.get(key) or []
    return v if isinstance(v, list) else [v]


def link_type(adapter: dict[str, Any]) -> str:
    """Wi-Fi, Ethernet, VPN, Cellular, Bluetooth or Virtual, from the adapter's media type and description."""
    media = str(adapter.get("Media") or "").lower()
    text = f"{adapter.get('Name') or ''} {adapter.get('InterfaceDescription') or ''}".lower()
    if re.search(r"vpn|wireguard|openvpn|tap-|tap |tunnel|anyconnect|fortinet|globalprotect|tailscale|zerotier", text):
        return "VPN"
    if "802.11" in media or re.search(r"wi-?fi|wireless|wlan|802\.11", text):
        return "Wi-Fi"
    if "bluetooth" in media or "bluetooth" in text:
        return "Bluetooth"
    if re.search(r"\b(wwan|cellular|mobile broadband|lte|5g)\b", media + " " + text):
        return "Cellular"
    if adapter.get("Virtual") or re.search(r"hyper-v|vethernet|virtual|vmware|virtualbox|loopback", text):
        return "Virtual"
    if "802.3" in media or "ethernet" in text or "gbe" in text:
        return "Ethernet"
    return media.title() if media and media != "unspecified" else "Network"


def _mask(prefix: Any) -> str:
    try:
        n = int(prefix)
    except (TypeError, ValueError):
        return ""
    if not 0 <= n <= 32:
        return ""
    v = (0xFFFFFFFF << (32 - n)) & 0xFFFFFFFF
    return ".".join(str((v >> s) & 255) for s in (24, 16, 8, 0))


def connection_summary(data: dict[str, Any]) -> dict[str, Any]:
    """The connection this PC uses to reach other networks, in a few lines: the adapter behind the preferred
    default route, its addresses, gateway, DNS servers and (on Wi-Fi) the network and access point."""
    adapters = {a.get("Name"): a for a in _list(data, "adapters")}
    up = {n for n, a in adapters.items() if a.get("Status") == "Up"}
    metric = {i.get("InterfaceAlias"): i.get("InterfaceMetric") or 0 for i in _list(data, "ipif")}
    dhcp = {i.get("InterfaceAlias"): i.get("Dhcp") for i in _list(data, "ipif")}
    addrs = [a for a in _list(data, "addresses") if a.get("IPAddress")]

    def v4(alias: str) -> list[dict[str, Any]]:
        out = [a for a in addrs if a.get("InterfaceAlias") == alias and a.get("Family") == "IPv4"
               and not str(a["IPAddress"]).startswith("127.")]
        real = [a for a in out if not str(a["IPAddress"]).startswith("169.254.")]
        return real or out

    gws = [r for r in _list(data, "routes") if r.get("DestinationPrefix") in ("0.0.0.0/0", "::/0")
           and r.get("NextHop") not in (None, "", "0.0.0.0", "::") and r.get("InterfaceAlias") in up]
    gws.sort(key=lambda r: (r.get("Family") != "IPv4", int(r.get("RouteMetric") or 0) + int(metric.get(r.get("InterfaceAlias")) or 0)))
    alias = gws[0].get("InterfaceAlias") if gws else next((n for n in sorted(up) if v4(n) and link_type(adapters[n]) != "Virtual"), None)
    wifi_ifs = parse_netsh_interfaces(data.get("wlanif") or "")
    if not alias:
        return {"connected": False, "others": [], "wifi": None}

    ad = adapters.get(alias, {})
    mine = v4(alias)
    v6 = [a["IPAddress"] for a in addrs if a.get("InterfaceAlias") == alias and a.get("Family") == "IPv6"
          and not str(a["IPAddress"]).lower().startswith("fe80") and a.get("State") in (None, "", "Preferred")]
    dns: list[str] = []
    for d in sorted((d for d in _list(data, "dns") if d.get("InterfaceAlias") == alias), key=lambda d: d.get("Family") != "IPv4"):
        dns += [s.strip() for s in str(d.get("Servers") or "").split(",") if s.strip() and not s.strip().startswith("fec0:0:0:ffff")]
    suffix = next((s.get("ConnectionSpecificSuffix") for s in _list(data, "suffix") if s.get("InterfaceAlias") == alias), "")
    kind = link_type(ad)
    wifi = None
    if kind == "Wi-Fi" or any(w.get("name") == alias for w in wifi_ifs):
        w = next((w for w in wifi_ifs if w.get("name") == alias), None) or \
            next((w for w in wifi_ifs if str(w.get("state", "")).lower() == "connected"), None)
        if w and w.get("ssid"):
            wifi = {k: w.get(k) for k in ("ssid", "bssid", "signal_pct", "band", "channel", "radio", "auth", "cipher", "rx_mbps", "tx_mbps")}
            kind = "Wi-Fi"
    origin = mine[0].get("Origin") if mine else ""
    others = []
    for n in sorted(up - {alias}):
        ips = [a["IPAddress"] for a in v4(n)]
        if ips:
            others.append({"name": n, "type": link_type(adapters[n]), "ip": ", ".join(ips)})
    return {
        "connected": True, "adapter": alias, "type": kind, "hardware": ad.get("InterfaceDescription") or "",
        "mac": (ad.get("MacAddress") or "").replace("-", ":"), "speed": ad.get("LinkSpeed") or "",
        "ipv4": [f"{a['IPAddress']}/{a.get('PrefixLength')}" for a in mine], "mask": _mask(mine[0].get("PrefixLength")) if mine else "",
        "ipv6": v6[:3], "gateway": next((r.get("NextHop") for r in gws if r.get("InterfaceAlias") == alias and r.get("Family") == "IPv4"), ""),
        "gateway6": next((r.get("NextHop") for r in gws if r.get("InterfaceAlias") == alias and r.get("Family") == "IPv6"), ""),
        "dns": list(dict.fromkeys(dns)), "suffix": suffix or "",
        "addressing": "DHCP" if origin == "Dhcp" or dhcp.get(alias) == "Enabled" else ("Static" if origin == "Manual" else (origin or "")),
        "wifi": wifi, "others": others,
    }


class NetworkSettings(Tool):
    id = "network_settings"
    tagline = "See this PC's address, gateway, DNS and Wi-Fi at a glance, and fix common problems."
    section = "thispc"
    order = 5
    name = "Network settings"
    category = "This PC"
    icon = "lan"
    view = "netsettings"
    windows_only = True
    basic = ["action", "adapter"]
    description = ("This PC's adapters, addresses, gateways, routes, DNS servers and cache, ARP table, hosts file, proxy "
                   "and saved Wi-Fi profiles in one place, with quick fixes: flush DNS, renew DHCP, restart an adapter.")
    admin_note = "Restarting an adapter and clearing the ARP cache need NetworkTools started as administrator."
    fields = [
        Field("action", "What to do", "select", "show", ACTIONS),
        Field("adapter", "Adapter", placeholder="Wi-Fi or Ethernet",
              help="The adapter's name as listed under Adapters. Leave empty to renew every adapter.",
              show_if={"action": ["renew", "release_renew", "reset_adapter"]}),
        Field("dns_cache", "List the DNS cache", "bool", True, show_if={"action": ["show"]}),
    ]

    async def _act(self, ctx, action: str, adapter: str) -> str:
        if action == "flush_dns":
            code, out = await ctx.run_process(["ipconfig", "/flushdns"], timeout=30)
            return "Flushed the DNS cache" if code == 0 else f"ipconfig could not flush the cache: {out[-200:]}"
        if action in ("renew", "release_renew"):
            target = [check_adapter(adapter)] if adapter.strip() else []
            if action == "release_renew":
                await ctx.log("Releasing the lease. The connection drops until the renew finishes.")
                await ctx.run_process(["ipconfig", "/release", *target], timeout=60)
            code, out = await ctx.run_process(["ipconfig", "/renew", *target], timeout=120)
            if code != 0:
                raise ToolError("The DHCP server did not answer the renew request. " + out.strip().splitlines()[-1][:200]
                                if out.strip() else "The renew failed.")
            return "Renewed the DHCP lease" + (f" on {target[0]}" if target else " on every adapter")
        if action == "reset_adapter":
            name = check_adapter(adapter)
            if not config.is_admin():
                raise ToolError("Restarting an adapter needs administrator rights. Use Restart as administrator in "
                                "Settings > Add-ons, then try again.")
            await ctx.powershell(f"Restart-NetAdapter -Name '{name}' -Confirm:$false -ErrorAction Stop; '{{}}'", timeout=90)
            return f"Restarted {name}"
        if action == "clear_arp":
            if not config.is_admin():
                raise ToolError("Clearing the ARP cache needs administrator rights. Use Restart as administrator in "
                                "Settings > Add-ons, then try again.")
            code, out = await ctx.run_process(["netsh", "interface", "ip", "delete", "arpcache"], timeout=30)
            if code != 0:
                raise ToolError(f"netsh could not clear the ARP cache: {out[-200:]}")
            return "Cleared the ARP cache"
        return ""

    async def run(self, ctx, params: dict[str, Any]) -> str:
        action = params.get("action") or "show"
        done = await self._act(ctx, action, params.get("adapter") or "")
        if done:
            await ctx.log(done + ". Current settings follow.")
        skip = action == "show" and not params.get("dns_cache", True)
        script = ("$skipCache = $true" if skip else "$skipCache = $false") + SCRIPT
        data = (await ctx.powershell(script, timeout=120) or [{}])[0]

        def rows(key: str) -> list[dict[str, Any]]:
            v = data.get(key) or []
            return v if isinstance(v, list) else [v]

        adapters = rows("adapters")
        summary_card = connection_summary(data)
        await ctx.data("netsettings", summary_card)
        await ctx.table("Adapters", [{"key": "name", "label": "Name"}, {"key": "status", "label": "Status"},
                                     {"key": "desc", "label": "Hardware"}, {"key": "mac", "label": "MAC address"},
                                     {"key": "speed", "label": "Speed"}],
                        sorted(({"name": a.get("Name"), "status": a.get("Status"), "desc": a.get("InterfaceDescription"),
                                 "mac": (a.get("MacAddress") or "").replace("-", ":"), "speed": a.get("LinkSpeed") or ""}
                                for a in adapters), key=lambda r: (r["status"] != "Up", r["name"] or "")), group="Adapters and addresses")
        await ctx.table("Addresses", [{"key": "adapter", "label": "Adapter"}, {"key": "address", "label": "Address"},
                                      {"key": "family", "label": "Family"}, {"key": "origin", "label": "From"},
                                      {"key": "state", "label": "State"}],
                        [{"adapter": a.get("InterfaceAlias"), "address": f"{a.get('IPAddress')}/{a.get('PrefixLength')}",
                          "family": a.get("Family"), "origin": {"Dhcp": "DHCP", "RouterAdvertisement": "Router advertisement",
                                                                "WellKnown": "Built in", "Manual": "Set by hand"}.get(a.get("Origin") or "", a.get("Origin")),
                          "state": a.get("State")} for a in rows("addresses") if not str(a.get("IPAddress", "")).startswith("127.")
                         and a.get("IPAddress") != "::1"], group="Adapters and addresses")
        routes = rows("routes")
        gws = [r for r in routes if r.get("DestinationPrefix") in ("0.0.0.0/0", "::/0")]
        await ctx.table("Default gateways", [{"key": "gateway", "label": "Gateway"}, {"key": "adapter", "label": "Adapter"},
                                             {"key": "family", "label": "Family"}, {"key": "metric", "label": "Metric"}],
                        [{"gateway": r.get("NextHop"), "adapter": r.get("InterfaceAlias"), "family": r.get("Family"),
                          "metric": r.get("RouteMetric")} for r in gws], group="Gateways and routes")
        await ctx.table("DNS servers", [{"key": "adapter", "label": "Adapter"}, {"key": "family", "label": "Family"},
                                        {"key": "servers", "label": "Servers"}],
                        [{"adapter": d.get("InterfaceAlias"), "family": d.get("Family"), "servers": d.get("Servers")}
                         for d in rows("dns") if not str(d.get("Servers", "")).startswith("fec0:0:0:ffff")], group="DNS")
        await ctx.table("Routes", [{"key": "dest", "label": "Destination"}, {"key": "via", "label": "Next hop"},
                                   {"key": "adapter", "label": "Adapter"}, {"key": "metric", "label": "Metric"},
                                   {"key": "source", "label": "Source"}],
                        [{"dest": r.get("DestinationPrefix"), "via": r.get("NextHop"), "adapter": r.get("InterfaceAlias"),
                          "metric": r.get("RouteMetric"), "source": r.get("Protocol")} for r in routes], group="Gateways and routes")
        await ctx.table("ARP and neighbors", [{"key": "ip", "label": "Address"}, {"key": "mac", "label": "MAC address"},
                                                    {"key": "state", "label": "State"}, {"key": "adapter", "label": "Adapter"}],
                        [{"ip": n.get("IPAddress"), "mac": (n.get("LinkLayerAddress") or "").replace("-", ":"),
                          "state": n.get("State"), "adapter": n.get("InterfaceAlias")} for n in rows("neighbors")], group="ARP and neighbors")
        cache = rows("cache")
        if cache:
            await ctx.table("DNS cache", [{"key": "name", "label": "Name"}, {"key": "type", "label": "Type"},
                                          {"key": "data", "label": "Answer"}, {"key": "ttl", "label": "Expires in (s)"}],
                            [{"name": c.get("Entry"), "type": c.get("Type"), "data": c.get("Data") or c.get("Status"),
                              "ttl": c.get("TimeToLive")} for c in cache], group="DNS")

        try:
            hosts = parse_hosts(hosts_path().read_text(encoding="utf-8", errors="replace"))
        except OSError:
            hosts = []
        await ctx.table("Hosts file entries", [{"key": "address", "label": "Address"}, {"key": "names", "label": "Names"}], hosts, group="DNS")

        px = data.get("proxy") or {}
        proxy_rows = [
            {"setting": "Proxy for this user", "value": (px.get("ProxyServer") or "—") if px.get("ProxyEnable") else "Off"},
            {"setting": "Bypass list", "value": px.get("ProxyOverride") or "—"},
            {"setting": "Automatic configuration script (PAC)", "value": px.get("AutoConfigURL") or "None"},
            {"setting": "System proxy (WinHTTP)", "value": parse_winhttp(data.get("winhttp") or "") or "—"},
        ]
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
            if os.environ.get(k) or os.environ.get(k.lower()):
                proxy_rows.append({"setting": f"Environment {k}", "value": os.environ.get(k) or os.environ.get(k.lower())})
        await ctx.table("Proxy", [{"key": "setting", "label": "Setting"}, {"key": "value", "label": "Value"}], proxy_rows, group="Proxy")

        details = data.get("profiles") or []
        profiles = parse_wlan_profiles(data.get("wlan") or "", details if isinstance(details, list) else [details])
        summary_card.update(profiles=len(profiles), arp=len(rows("neighbors")), routes=len(routes), cache=len(cache),
                            adapters_up=sum(1 for a in adapters if a.get("Status") == "Up"), adapters=len(adapters))
        await ctx.data("netsettings", summary_card)
        await ctx.table("Saved Wi-Fi networks", [{"key": "name", "label": "Network"}, {"key": "auth", "label": "Security"},
                                                 {"key": "cipher", "label": "Cipher"}, {"key": "connect", "label": "Connects"},
                                                 {"key": "mac_random", "label": "Random MAC"}], profiles, group="Saved Wi-Fi networks")

        c = summary_card
        if c.get("connected"):
            via = f"{c['type']} {c['wifi']['ssid']}" if c.get("wifi") else f"{c['type']} ({c['adapter']})"
            summary = f"{via}, {(c.get('ipv4') or ['no IPv4 address'])[0]}, gateway {c.get('gateway') or 'none'}"
        else:
            summary = "Not connected to a network"
        return f"{done}. {summary}" if done else summary


register(NetworkSettings())
