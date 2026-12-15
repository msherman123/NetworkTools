"""SNMP walk of a switch or router: system info, interfaces, LLDP/CDP neighbors, VLANs, MAC table and ARP."""

from __future__ import annotations

from typing import Any

from .. import oui, snmp, snmp_profiles
from . import base as _base
from . import register
from ._util import check_host
from .base import Field, Tool, ToolError

SECTIONS = {
    "interfaces": [f"{snmp.IF_TABLE[0]}.{c}" for c in snmp.IF_TABLE[1]] + [f"{snmp.IFX_TABLE[0]}.{c}" for c in snmp.IFX_TABLE[1]]
    + [f"{snmp.IP_ADDR[0]}.{c}" for c in snmp.IP_ADDR[1]],
    "neighbors": [f"{snmp.LLDP_REM[0]}.{c}" for c in snmp.LLDP_REM[1]] + [f"{snmp.LLDP_LOC_PORT[0]}.{c}" for c in snmp.LLDP_LOC_PORT[1]]
    + [snmp.LLDP_MAN_ADDR] + [f"{snmp.CDP_CACHE[0]}.{c}" for c in snmp.CDP_CACHE[1]],
    "vlans": [snmp.Q_VLAN_NAME, snmp.Q_PVID, snmp.CISCO_VTP_VLAN, snmp.CISCO_ACCESS_VLAN, snmp.BASE_PORT_IFINDEX],
    "macs": [snmp.Q_FDB_PORT, snmp.Q_FDB_STATUS, snmp.D_FDB_PORT, snmp.BASE_PORT_IFINDEX],
    "arp": [f"{snmp.ARP[0]}.{c}" for c in snmp.ARP[1]],
}


class SnmpWalk(Tool):
    id = "snmp_walk"
    tagline = "Read interfaces, neighbors, VLANs and MAC tables from a switch or router."
    section = "infrastructure"
    order = 10
    basic = ['host', 'profile', 'version', 'community', 'user', 'auth', 'auth_key', 'priv', 'priv_key', 'save_as']
    subgroup = "Switches and routers"
    name = "SNMP walk"
    category = "Infrastructure"
    icon = "router"
    view = "snmp"
    description = ("Reads a switch, router or firewall over SNMP (v1, v2c or v3): system details, interfaces with status "
                   "and traffic, LLDP and CDP neighbors, VLANs, the MAC address table and the ARP table.")
    fields = [
        Field("host", "Device", required=True, placeholder="192.168.1.2"),
        Field("profile", "Credentials", "select", "", [{"value": "", "label": "Type them in"}],
              help="Saved credentials are kept encrypted for your Windows account. Manage them in Settings > Integrations."),
        Field("version", "SNMP version", "select", "v2c", [{"value": "v2c", "label": "v2c"}, {"value": "v1", "label": "v1"},
                                                          {"value": "v3", "label": "v3"}], show_if={"profile": [""]}),
        Field("community", "Community", "password", "", help="Leave empty to use 'public'.",
              show_if={"version": ["v1", "v2c"], "profile": [""]}),
        Field("user", "v3 user name", show_if={"version": ["v3"], "profile": [""]}),
        Field("auth", "v3 authentication", "select", "SHA", [{"value": k, "label": k} for k in snmp.AUTH], show_if={"version": ["v3"], "profile": [""]}),
        Field("auth_key", "v3 authentication password", "password", show_if={"version": ["v3"], "profile": [""]}),
        Field("priv", "v3 encryption", "select", "AES", [{"value": k, "label": k} for k in snmp.PRIV], show_if={"version": ["v3"], "profile": [""]}),
        Field("priv_key", "v3 encryption password", "password", show_if={"version": ["v3"], "profile": [""]}),
        Field("save_as", "Save these credentials as", placeholder="Core switches", show_if={"profile": [""]},
              help="Optional. Saved only if the device answers, encrypted for your Windows account."),
        Field("port", "Port", "int", 161),
        Field("interfaces", "Interfaces and IP addresses", "bool", True),
        Field("neighbors", "LLDP and CDP neighbors", "bool", True),
        Field("vlans", "VLANs", "bool", True),
        Field("macs", "MAC address table", "bool", True),
        Field("arp", "ARP table", "bool", False),
        Field("oid", "Also walk this OID", placeholder="1.3.6.1.2.1.47.1.1.1.1.2",
              help="Any subtree, shown raw under 'Custom walk'"),
    ]

    def describe(self) -> dict[str, Any]:
        d = super().describe()
        db = _base.CONTEXT_DB
        try:
            saved = snmp_profiles.public(db) if db is not None else []
        except Exception:  # the app's database is closed (tests, shutdown)
            saved = []
        for f in d["fields"]:
            if f["name"] == "profile":
                f["options"] = [{"value": "", "label": "Type them in"}] + [
                    {"value": p["name"], "label": f"{p['name']} ({p['version']}{', ' + p['user'] if p['user'] else ''})"} for p in saved]
        return d

    async def run(self, ctx, params: dict[str, Any]) -> str:
        host = check_host(params["host"])
        if params.get("profile"):
            try:
                params = {**params, **snmp_profiles.load(ctx.db, params["profile"])}
            except ValueError as e:
                raise ToolError(str(e)) from None
            await ctx.log(f"Using saved credentials '{params['profile']}'")
        oid = (params.get("oid") or "").strip().lstrip(".")
        if oid and not all(p.isdigit() for p in oid.split(".")):
            raise ToolError("The extra OID must be numbers and dots, for example 1.3.6.1.2.1.47")
        s = snmp.Session(host, int(params.get("port") or 161), params["version"], params.get("community") or "public",
                         params.get("user") or "", params.get("auth") or "none", params.get("auth_key") or "",
                         params.get("priv") or "none", params.get("priv_key") or "")
        who = f"user {params.get('user')}" if params["version"] == "v3" else "community ••••"
        await ctx.log(f"SNMP {params['version']} to {host}:{s.port} ({who})")
        try:
            await s.open()
            system = await s.get(list(snmp.SYSTEM))
            if not any(v is not None for v in system.values()):
                raise ToolError("The device answered but returned no system information")
            sysinfo = {snmp.SYSTEM[k]: (snmp.text(v) if isinstance(v, bytes) else v) for k, v in system.items()}
            sysinfo["uptime"] = snmp.uptime_text(sysinfo.get("uptime_ticks"))
            await ctx.log(f"Connected: {sysinfo.get('name') or host}")
            await ctx.data("snmp", {"host": host, "system": sysinfo, "custom": [], "custom_oid": oid}, live=True)
            wanted = [k for k in SECTIONS if params.get(k)]
            bases = list(dict.fromkeys([b for k in wanted for b in SECTIONS[k]] + [f"{snmp.IFX_TABLE[0]}.1", f"{snmp.IF_TABLE[0]}.2"]))
            walked: snmp.Walked = {}
            for i, base in enumerate(bases):
                await ctx.progress(i, len(bases) + (1 if oid else 0), f"Walking {base}")
                walked[base] = await s.walk(base)
            custom = []
            if oid:
                await ctx.progress(len(bases), len(bases) + 1, f"Walking {oid}")
                custom = [{"oid": f"{oid}.{'.'.join(map(str, idx))}", "value": snmp.text(v) if isinstance(v, bytes) else v}
                          for idx, v in await s.walk(oid, limit=5000)]
        except snmp.SnmpError as e:
            raise ToolError(str(e)) from None
        finally:
            s.close()
        ifs = snmp.interfaces(walked)
        names = {i["index"]: i["name"] for i in ifs}
        out = {"host": host, "system": sysinfo, "custom": custom, "custom_oid": oid}
        if params.get("interfaces"):
            out["interfaces"] = ifs
            out["ip_addresses"] = snmp.ip_addresses(walked)
        if params.get("neighbors"):
            out["neighbors"] = snmp.lldp_neighbors(walked, names) + snmp.cdp_neighbors(walked, names)
        if params.get("vlans"):
            out["vlans"] = snmp.vlans(walked, names)
        if params.get("macs"):
            out["macs"] = snmp.mac_table(walked, names, oui.lookup if oui.available() else None)
        if params.get("arp"):
            out["arp"] = snmp.arp_table(walked, names)
        name = sysinfo.get("name") or host
        ctx.db.upsert_device({"ip": host, "name": None, "hostname": name if name != host else None,
                              "kind": "Network device", "extra": {"snmp": {k: sysinfo.get(k) for k in ("name", "description", "location")}}}, "LAN")
        await ctx.data("snmp", out)
        if params.get("save_as") and not params.get("profile"):
            try:
                snmp_profiles.save(ctx.db, params["save_as"], params)
                await ctx.log(f"Saved these credentials as '{params['save_as'].strip()}'. Pick them under Credentials next time.")
            except ValueError as e:
                await ctx.log(f"Could not save the credentials: {e}")
        parts = [f"{len(ifs)} interfaces" if params.get("interfaces") else "",
                 f"{len(out.get('neighbors', []))} neighbors" if params.get("neighbors") else "",
                 f"{len(out.get('vlans', []))} VLANs" if params.get("vlans") else "",
                 f"{len(out.get('macs', []))} MACs" if params.get("macs") else ""]
        return f"{name}: " + ", ".join(p for p in parts if p)


register(SnmpWalk())
