"""SNMP v1/v2c/v3 reads (pysnmp) and turning the standard MIB tables into readable rows:
system, interfaces, IP addresses, LLDP and CDP neighbors, VLANs, the MAC address table and ARP."""

from __future__ import annotations

import string
from typing import Any

# ---- OIDs -------------------------------------------------------------------------------------
SYSTEM = {"1.3.6.1.2.1.1.1.0": "description", "1.3.6.1.2.1.1.2.0": "object_id", "1.3.6.1.2.1.1.3.0": "uptime_ticks",
          "1.3.6.1.2.1.1.4.0": "contact", "1.3.6.1.2.1.1.5.0": "name", "1.3.6.1.2.1.1.6.0": "location"}
IF_TABLE = ("1.3.6.1.2.1.2.2.1", {2: "descr", 3: "type", 5: "speed", 6: "mac", 7: "admin", 8: "oper", 14: "in_errors", 20: "out_errors"})
IFX_TABLE = ("1.3.6.1.2.1.31.1.1.1", {1: "name", 6: "in_octets", 10: "out_octets", 15: "high_speed", 18: "alias"})
IP_ADDR = ("1.3.6.1.2.1.4.20.1", {2: "if_index", 3: "mask"})
LLDP_REM = ("1.0.8802.1.1.2.1.4.1.1", {4: "chassis_subtype", 5: "chassis_id", 6: "port_subtype", 7: "port_id",
                                        8: "port_desc", 9: "sys_name", 10: "sys_desc", 12: "caps"})
LLDP_LOC_PORT = ("1.0.8802.1.1.2.1.3.7.1", {3: "port_id", 4: "port_desc"})
LLDP_MAN_ADDR = "1.0.8802.1.1.2.1.4.2.1.3"
CDP_CACHE = ("1.3.6.1.4.1.9.9.23.1.2.1.1", {3: "addr_type", 4: "address", 5: "version", 6: "device_id", 7: "device_port",
                                             8: "platform", 11: "native_vlan"})
Q_VLAN_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"
Q_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
CISCO_VTP_VLAN = "1.3.6.1.4.1.9.9.46.1.3.1.1.4"
CISCO_ACCESS_VLAN = "1.3.6.1.4.1.9.9.68.1.2.2.1.2"
BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
Q_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
Q_FDB_STATUS = "1.3.6.1.2.1.17.7.1.2.2.1.3"
D_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
ARP = ("1.3.6.1.2.1.4.22.1", {1: "if_index", 2: "mac", 4: "type"})

IF_TYPES = {6: "Ethernet", 24: "Loopback", 53: "Virtual", 131: "Tunnel", 135: "VLAN (L2)", 136: "VLAN (L3)", 161: "Port-channel",
            71: "Wi-Fi", 23: "PPP", 1: "Other"}
STATUS = {1: "up", 2: "down", 3: "testing", 5: "dormant", 6: "not present", 7: "lower layer down"}
LLDP_CAPS = ["Other", "Repeater", "Bridge", "Wi-Fi AP", "Router", "Phone", "DOCSIS", "Station", "C-VLAN", "S-VLAN", "TPMR"]


# ---- value conversion -------------------------------------------------------------------------
def mac_text(b: bytes) -> str:
    return ":".join(f"{x:02X}" for x in b)


def to_python(v: Any) -> Any:
    """pysnmp value -> int, str or bytes."""
    kind = type(v).__name__
    if kind in ("NoSuchObject", "NoSuchInstance", "EndOfMibView", "Null"):
        return None
    if kind == "OctetString" or hasattr(v, "asOctets"):
        if kind == "IpAddress":
            return ".".join(str(x) for x in bytes(v.asOctets()))
        return bytes(v.asOctets())
    if kind in ("ObjectIdentifier", "ObjectName"):
        return str(v)
    try:
        return int(v)
    except (TypeError, ValueError):
        return str(v)


def text(v: Any) -> str:
    """Readable text for an octet string: printable text, a MAC for 6 bytes, otherwise hex."""
    if v is None:
        return ""
    if isinstance(v, bytes):
        try:
            s = v.decode("utf-8").rstrip("\x00")
            if all(c in string.printable for c in s):
                return s.strip()
        except UnicodeDecodeError:
            pass
        return mac_text(v) if len(v) == 6 else v.hex(" ").upper()
    return str(v)


def as_mac(v: Any) -> str:
    if isinstance(v, bytes) and len(v) == 6:
        return mac_text(v)
    return text(v)


def as_ip(v: Any) -> str:
    if isinstance(v, bytes) and len(v) == 4:
        return ".".join(str(x) for x in v)
    return text(v)


# ---- building tables from walked columns ---------------------------------------------------------
Walked = dict[str, list[tuple[tuple[int, ...], Any]]]  # base OID -> [(index after the base, value)]


def rows_of(walked: Walked, table: tuple[str, dict[int, str]]) -> dict[tuple[int, ...], dict[str, Any]]:
    base, cols = table
    out: dict[tuple[int, ...], dict[str, Any]] = {}
    for col, name in cols.items():
        for idx, val in walked.get(f"{base}.{col}", []):
            out.setdefault(idx, {})[name] = val
    return out


def interfaces(walked: Walked) -> list[dict[str, Any]]:
    base = rows_of(walked, IF_TABLE)
    ext = rows_of(walked, IFX_TABLE)
    out = []
    for idx in sorted(set(base) | set(ext)):
        b, x = base.get(idx, {}), ext.get(idx, {})
        mbps = x.get("high_speed") or (int(b["speed"]) // 1_000_000 if b.get("speed") else None)
        out.append({"index": idx[0], "name": text(x.get("name")) or text(b.get("descr")), "description": text(b.get("descr")),
                    "alias": text(x.get("alias")), "type": IF_TYPES.get(b.get("type"), str(b.get("type") or "")),
                    "admin": STATUS.get(b.get("admin"), ""), "oper": STATUS.get(b.get("oper"), ""), "speed_mbps": mbps,
                    "mac": as_mac(b.get("mac")) if b.get("mac") else "", "in_octets": x.get("in_octets"),
                    "out_octets": x.get("out_octets"), "in_errors": b.get("in_errors"), "out_errors": b.get("out_errors")})
    return out


def ip_addresses(walked: Walked) -> list[dict[str, Any]]:
    return [{"ip": ".".join(map(str, idx)), "if_index": r.get("if_index"), "mask": as_ip(r.get("mask"))}
            for idx, r in sorted(rows_of(walked, IP_ADDR).items())]


def lldp_neighbors(walked: Walked, if_names: dict[int, str]) -> list[dict[str, Any]]:
    local = rows_of(walked, LLDP_LOC_PORT)
    man: dict[tuple[int, ...], list[str]] = {}
    for idx, _ in walked.get(LLDP_MAN_ADDR, []):
        # index: timeMark.localPort.remIndex.addrSubtype.addrLen.addr...
        if len(idx) >= 9 and idx[3] == 1 and idx[4] == 4:
            man.setdefault(idx[:3], []).append(".".join(map(str, idx[5:9])))
    out = []
    for idx, r in sorted(rows_of(walked, LLDP_REM).items()):
        if len(idx) < 3:
            continue
        port = idx[1]
        loc = local.get((port,), {})
        caps = r.get("caps")
        cap_names = []
        if isinstance(caps, bytes) and caps:
            bits = int.from_bytes(caps[:2].ljust(2, b"\0"), "big")
            cap_names = [n for i, n in enumerate(LLDP_CAPS) if bits & (0x8000 >> i)]
        out.append({"protocol": "LLDP", "local_port": text(loc.get("port_desc")) or text(loc.get("port_id")) or if_names.get(port, str(port)),
                    "neighbor": text(r.get("sys_name")) or as_mac(r.get("chassis_id")),
                    "chassis_id": as_mac(r.get("chassis_id")) if r.get("chassis_subtype") == 4 else text(r.get("chassis_id")),
                    "neighbor_port": as_mac(r.get("port_id")) if r.get("port_subtype") == 3 else text(r.get("port_id")),
                    "port_desc": text(r.get("port_desc")), "platform": text(r.get("sys_desc"))[:200],
                    "address": ", ".join(man.get(idx[:3], [])), "capabilities": ", ".join(cap_names)})
    return out


def cdp_neighbors(walked: Walked, if_names: dict[int, str]) -> list[dict[str, Any]]:
    out = []
    for idx, r in sorted(rows_of(walked, CDP_CACHE).items()):
        out.append({"protocol": "CDP", "local_port": if_names.get(idx[0], str(idx[0])), "neighbor": text(r.get("device_id")),
                    "chassis_id": "", "neighbor_port": text(r.get("device_port")), "port_desc": "",
                    "platform": text(r.get("platform")), "version": text(r.get("version"))[:200],
                    "address": as_ip(r.get("address")) if r.get("addr_type") == 1 else text(r.get("address")),
                    "native_vlan": r.get("native_vlan"), "capabilities": ""})
    return out


def vlans(walked: Walked, if_names: dict[int, str]) -> list[dict[str, Any]]:
    names: dict[int, str] = {}
    for idx, v in walked.get(Q_VLAN_NAME, []):
        names[idx[-1]] = text(v)
    for idx, v in walked.get(CISCO_VTP_VLAN, []):
        names.setdefault(idx[-1], text(v))
    port_if = {idx[0]: v for idx, v in walked.get(BASE_PORT_IFINDEX, [])}
    access: dict[int, list[str]] = {}
    for idx, v in walked.get(Q_PVID, []):
        ifi = port_if.get(idx[0], idx[0])
        access.setdefault(int(v), []).append(if_names.get(ifi, str(ifi)))
    for idx, v in walked.get(CISCO_ACCESS_VLAN, []):
        access.setdefault(int(v), []).append(if_names.get(idx[0], str(idx[0])))
    out = []
    for vid in sorted(set(names) | set(access)):
        ports = sorted(set(access.get(vid, [])))
        out.append({"vlan": vid, "name": names.get(vid, ""), "untagged_ports": ports, "port_count": len(ports)})
    return out


def mac_table(walked: Walked, if_names: dict[int, str], vendor=None) -> list[dict[str, Any]]:
    port_if = {idx[0]: v for idx, v in walked.get(BASE_PORT_IFINDEX, [])}
    status = {idx: v for idx, v in walked.get(Q_FDB_STATUS, [])}
    out = []
    seen = set()
    for idx, port in walked.get(Q_FDB_PORT, []):
        if len(idx) < 7 or status.get(idx) == 4:  # 4 = the switch's own address
            continue
        mac = mac_text(bytes(idx[1:7]))
        seen.add(mac)
        ifi = port_if.get(port, port)
        out.append({"mac": mac, "vlan": idx[0], "port": if_names.get(ifi, str(ifi)), "vendor": vendor(mac) if vendor else None})
    for idx, port in walked.get(D_FDB_PORT, []):
        if len(idx) < 6:
            continue
        mac = mac_text(bytes(idx[:6]))
        if mac in seen:
            continue
        ifi = port_if.get(port, port)
        out.append({"mac": mac, "vlan": None, "port": if_names.get(ifi, str(ifi)), "vendor": vendor(mac) if vendor else None})
    out.sort(key=lambda r: (str(r["port"]), r["mac"]))
    return out


def arp_table(walked: Walked, if_names: dict[int, str]) -> list[dict[str, Any]]:
    out = []
    for idx, r in sorted(rows_of(walked, ARP).items()):
        if len(idx) < 5:
            continue
        out.append({"ip": ".".join(map(str, idx[1:5])), "mac": as_mac(r.get("mac")), "interface": if_names.get(idx[0], str(idx[0])),
                    "type": {3: "dynamic", 4: "static"}.get(r.get("type"), "")})
    return out


def uptime_text(ticks: Any) -> str:
    try:
        s = int(ticks) // 100
    except (TypeError, ValueError):
        return ""
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    return f"{d} days {h} h {s // 60} min"


# ---- talking to the device ---------------------------------------------------------------------------
AUTH = {"none": None, "MD5": "usmHMACMD5AuthProtocol", "SHA": "usmHMACSHAAuthProtocol", "SHA-224": "usmHMAC128SHA224AuthProtocol",
        "SHA-256": "usmHMAC192SHA256AuthProtocol", "SHA-384": "usmHMAC256SHA384AuthProtocol", "SHA-512": "usmHMAC384SHA512AuthProtocol"}
PRIV = {"none": None, "DES": "usmDESPrivProtocol", "3DES": "usm3DESEDEPrivProtocol", "AES": "usmAesCfb128Protocol",
        "AES-192": "usmAesCfb192Protocol", "AES-256": "usmAesCfb256Protocol"}


class SnmpError(Exception):
    pass


class Session:
    def __init__(self, host: str, port: int = 161, version: str = "v2c", community: str = "public", user: str = "",
                 auth: str = "none", auth_key: str = "", priv: str = "none", priv_key: str = "", timeout: float = 3,
                 retries: int = 1):
        self.host, self.port, self.version = host, port, version
        self.community, self.user, self.auth, self.auth_key, self.priv, self.priv_key = community, user, auth, auth_key, priv, priv_key
        self.timeout, self.retries = timeout, retries
        self._engine = self._auth = self._target = None

    async def open(self) -> None:
        from pysnmp.hlapi.v3arch import asyncio as h

        self._h = h
        self._engine = h.SnmpEngine()
        if self.version == "v3":
            if not self.user:
                raise SnmpError("SNMPv3 needs a user name")
            kw: dict[str, Any] = {}
            if AUTH.get(self.auth):
                kw["authProtocol"] = getattr(h, AUTH[self.auth])
                kw["authKey"] = self.auth_key
            if PRIV.get(self.priv):
                if not AUTH.get(self.auth):
                    raise SnmpError("SNMPv3 encryption (privacy) also needs authentication")
                kw["privProtocol"] = getattr(h, PRIV[self.priv])
                kw["privKey"] = self.priv_key
            self._auth = h.UsmUserData(self.user, **kw)
        else:
            self._auth = h.CommunityData(self.community, mpModel=0 if self.version == "v1" else 1)
        try:
            self._target = await h.UdpTransportTarget.create((self.host, self.port), timeout=self.timeout, retries=self.retries)
        except Exception as e:
            raise SnmpError(f"Cannot reach {self.host}: {e}") from None

    def close(self) -> None:
        try:
            if self._engine is not None:
                self._engine.close_dispatcher()
        except Exception:
            pass

    @staticmethod
    def _check(err_ind, err_stat, err_idx) -> None:
        if err_ind:
            msg = str(err_ind)
            if "timeout" in msg.lower() or "no snmp response" in msg.lower():
                raise SnmpError("No answer. Check the address, that SNMP is enabled, the community or v3 credentials, "
                                "and that the device accepts SNMP from this PC (ACLs).")
            raise SnmpError(msg)
        if err_stat and str(err_stat) not in ("noSuchName",):
            raise SnmpError(f"The device returned an error: {err_stat.prettyPrint() if hasattr(err_stat, 'prettyPrint') else err_stat}")

    async def get(self, oids: list[str]) -> dict[str, Any]:
        h = self._h
        ei, es, ex, vbs = await h.get_cmd(self._engine, self._auth, self._target, h.ContextData(),
                                          *[h.ObjectType(h.ObjectIdentity(o)) for o in oids])
        self._check(ei, es, ex)
        return {str(name): to_python(val) for name, val in vbs}

    async def walk(self, base: str, limit: int = 20000) -> list[tuple[tuple[int, ...], Any]]:
        h = self._h
        out: list[tuple[tuple[int, ...], Any]] = []
        prefix = tuple(int(x) for x in base.split("."))
        fn = h.walk_cmd if self.version == "v1" else h.bulk_walk_cmd
        args = (0, 30) if self.version != "v1" else ()
        async for ei, es, ex, vbs in fn(self._engine, self._auth, self._target, h.ContextData(), *args,
                                       h.ObjectType(h.ObjectIdentity(base)), lexicographicMode=False):
            self._check(ei, es, ex)
            for name, val in vbs:
                oid = tuple(name)
                if oid[:len(prefix)] != prefix:
                    return out
                v = to_python(val)
                if v is not None:
                    out.append((oid[len(prefix):], v))
            if len(out) >= limit:
                break
        return out
