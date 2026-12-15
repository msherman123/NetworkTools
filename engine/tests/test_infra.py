import asyncio
import socket
import struct
import sys
import time

import pytest
from fastapi.testclient import TestClient

from networktools import capture, snmp
from networktools.main import create_app

from test_capture import write_pcapng


def tlv(t, v):
    return struct.pack("!H", (t << 9) | len(v)) + v


LLDP = (tlv(1, b"\x04" + bytes.fromhex("001122334455")) + tlv(2, b"\x05" + b"Gi1/0/12") + tlv(3, b"\x00\x78")
        + tlv(4, b"Desk 12") + tlv(5, b"core-sw1") + tlv(6, b"Cisco IOS XE 17.9") + tlv(7, b"\x00\x14\x00\x04")
        + tlv(8, b"\x05\x01" + socket.inet_aton("10.0.0.2") + b"\x02\x00\x00\x00\x01\x00")
        + tlv(127, b"\x00\x80\xc2\x01" + b"\x00\x0a") + tlv(127, b"\x00\x12\xbb\x02" + bytes([1]) + ((1 << 22) | (40 << 9) | 46).to_bytes(3, "big"))
        + tlv(0, b""))


def cdp_tlv(t, v):
    return struct.pack("!HH", t, len(v) + 4) + v


CDP = (b"\x02\xb4\x00\x00" + cdp_tlv(1, b"access-sw2.example") + cdp_tlv(3, b"GigabitEthernet0/5")
       + cdp_tlv(2, struct.pack("!I", 1) + b"\x01\x01\xcc" + struct.pack("!H", 4) + socket.inet_aton("10.0.0.3"))
       + cdp_tlv(4, struct.pack("!I", 0x28)) + cdp_tlv(6, b"cisco WS-C2960X-48FPD-L") + cdp_tlv(0x0A, b"\x00\x14")
       + cdp_tlv(0x0E, b"\x01\x00\x32"))


def lldp_frame():
    return bytes.fromhex("0180c200000e") + bytes.fromhex("001122334455") + b"\x88\xcc" + LLDP


def cdp_frame():
    payload = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + CDP
    return bytes.fromhex("01000ccccccc") + bytes.fromhex("001122334466") + struct.pack("!H", len(payload)) + payload


def test_decode_lldp():
    n = capture.decode(capture.RawPacket(0, 1, lldp_frame(), 100)).neighbor
    assert n["name"] == "core-sw1" and n["port_id"] == "Gi1/0/12" and n["port_desc"] == "Desk 12"
    assert n["chassis_id"] == "00:11:22:33:44:55" and n["vlan"] == 10 and n["voice_vlan"] == 40
    assert n["addresses"] == ["10.0.0.2"] and n["capabilities"] == ["Bridge"]  # enabled, not just supported


def test_decode_cdp():
    p = capture.decode(capture.RawPacket(0, 1, cdp_frame(), 100))
    n = p.neighbor
    assert p.proto == "CDP" and n["name"] == "access-sw2.example" and n["port_id"] == "GigabitEthernet0/5"
    assert n["addresses"] == ["10.0.0.3"] and n["vlan"] == 20 and n["voice_vlan"] == 50
    assert n["platform"] == "cisco WS-C2960X-48FPD-L" and n["capabilities"] == ["Switch", "IGMP"]


def test_snmp_tables():
    w = {
        "1.3.6.1.2.1.2.2.1.2": [((1,), b"GigabitEthernet1/0/1"), ((2,), b"Vlan10")],
        "1.3.6.1.2.1.2.2.1.3": [((1,), 6), ((2,), 136)],
        "1.3.6.1.2.1.2.2.1.7": [((1,), 1), ((2,), 1)],
        "1.3.6.1.2.1.2.2.1.8": [((1,), 1), ((2,), 2)],
        "1.3.6.1.2.1.2.2.1.6": [((1,), bytes.fromhex("aabbccddeeff"))],
        "1.3.6.1.2.1.31.1.1.1.1": [((1,), b"Gi1/0/1"), ((2,), b"Vl10")],
        "1.3.6.1.2.1.31.1.1.1.15": [((1,), 1000)],
        "1.3.6.1.2.1.31.1.1.1.18": [((1,), b"Uplink to core")],
        "1.0.8802.1.1.2.1.4.1.1.4": [((0, 1, 3), 4)],
        "1.0.8802.1.1.2.1.4.1.1.5": [((0, 1, 3), bytes.fromhex("001122334455"))],
        "1.0.8802.1.1.2.1.4.1.1.6": [((0, 1, 3), 5)],
        "1.0.8802.1.1.2.1.4.1.1.7": [((0, 1, 3), b"Te1/1/1")],
        "1.0.8802.1.1.2.1.4.1.1.9": [((0, 1, 3), b"core-sw1")],
        "1.0.8802.1.1.2.1.4.1.1.12": [((0, 1, 3), b"\x28\x00")],
        "1.0.8802.1.1.2.1.4.2.1.3": [((0, 1, 3, 1, 4, 10, 0, 0, 1), 2)],
        "1.0.8802.1.1.2.1.3.7.1.4": [((1,), b"Gi1/0/1")],
        "1.3.6.1.4.1.9.9.23.1.2.1.1.3": [((1, 7), 1)],
        "1.3.6.1.4.1.9.9.23.1.2.1.1.4": [((1, 7), socket.inet_aton("10.0.0.9"))],
        "1.3.6.1.4.1.9.9.23.1.2.1.1.6": [((1, 7), b"ap-lobby")],
        "1.3.6.1.4.1.9.9.23.1.2.1.1.7": [((1, 7), b"GigabitEthernet0")],
        "1.3.6.1.2.1.17.7.1.4.3.1.1": [((10,), b"USERS"), ((20,), b"VOICE")],
        "1.3.6.1.2.1.17.7.1.4.5.1.1": [((1,), 10)],
        "1.3.6.1.2.1.17.1.4.1.2": [((1,), 1)],
        "1.3.6.1.2.1.17.7.1.2.2.1.2": [((10, 0x3c, 0x22, 0x33, 0x44, 0x55, 0x66), 1), ((10, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff), 0)],
        "1.3.6.1.2.1.17.7.1.2.2.1.3": [((10, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff), 4)],
        "1.3.6.1.2.1.4.22.1.2": [((2, 10, 0, 0, 50), bytes.fromhex("3c2233445566"))],
        "1.3.6.1.2.1.4.22.1.4": [((2, 10, 0, 0, 50), 3)],
    }
    ifs = snmp.interfaces(w)
    assert ifs[0]["name"] == "Gi1/0/1" and ifs[0]["speed_mbps"] == 1000 and ifs[0]["alias"] == "Uplink to core"
    assert ifs[0]["mac"] == "AA:BB:CC:DD:EE:FF" and ifs[1]["type"] == "VLAN (L3)" and ifs[1]["oper"] == "down"
    names = {i["index"]: i["name"] for i in ifs}
    lldp = snmp.lldp_neighbors(w, names)
    assert lldp[0]["neighbor"] == "core-sw1" and lldp[0]["neighbor_port"] == "Te1/1/1" and lldp[0]["local_port"] == "Gi1/0/1"
    assert lldp[0]["address"] == "10.0.0.1" and lldp[0]["capabilities"] == "Bridge, Router"
    cdp = snmp.cdp_neighbors(w, names)
    assert cdp[0]["neighbor"] == "ap-lobby" and cdp[0]["address"] == "10.0.0.9" and cdp[0]["local_port"] == "Gi1/0/1"
    v = snmp.vlans(w, names)
    assert v[0] == {"vlan": 10, "name": "USERS", "untagged_ports": ["Gi1/0/1"], "port_count": 1} and v[1]["name"] == "VOICE"
    macs = snmp.mac_table(w, names)
    assert macs == [{"mac": "3C:22:33:44:55:66", "vlan": 10, "port": "Gi1/0/1", "vendor": None}]
    arp = snmp.arp_table(w, names)
    assert arp == [{"ip": "10.0.0.50", "mac": "3C:22:33:44:55:66", "interface": "Vl10", "type": "dynamic"}]
    assert snmp.uptime_text(8640000 + 360000) == "1 days 1 h 0 min"
    assert snmp.text(b"\x01\x02\x03") == "01 02 03"


def _snmpd_up(port=16161):
    async def probe():
        s = snmp.Session("127.0.0.1", port, timeout=1, retries=0)
        await s.open()
        try:
            return await s.get(["1.3.6.1.2.1.1.5.0"])
        finally:
            s.close()
    try:
        return bool(asyncio.run(probe()))
    except Exception:
        return False


@pytest.mark.skipif(not _snmpd_up(), reason="needs a local snmpd on udp 16161 (public / ntuser v3)")
def test_snmp_walk_job_against_real_agent(tmp_path):
    with TestClient(create_app(db_path=tmp_path / "s.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        for params in ({"host": "127.0.0.1", "port": 16161, "version": "v2c", "community": "public"},
                       {"host": "127.0.0.1", "port": 16161, "version": "v3", "user": "ntuser", "auth": "SHA",
                        "auth_key": "authpass123", "priv": "AES", "priv_key": "privpass123", "oid": "1.3.6.1.2.1.1"}):
            job = c.post("/api/jobs", json={"tool": "snmp_walk", "params": params}).json()
            end = time.time() + 30
            while time.time() < end and c.get(f"/api/jobs/{job['id']}").json()["status"] == "running":
                time.sleep(0.1)
            j = c.get(f"/api/jobs/{job['id']}").json()
            assert j["status"] == "done", j
            d = next(e["data"]["value"] for e in j["events"] if e["kind"] == "data")
            assert d["system"]["location"] == "Lab rack 3" and any(i["name"] == "lo" for i in d["interfaces"])
            assert "privpass123" not in str(j["params"]) and "authpass123" not in str(j["params"])
        assert len(d["custom"]) >= 6
        job = c.post("/api/jobs", json={"tool": "snmp_walk", "params": {"host": "127.0.0.1", "port": 16161, "community": "wrong"}}).json()
        end = time.time() + 30
        while time.time() < end and c.get(f"/api/jobs/{job['id']}").json()["status"] == "running":
            time.sleep(0.1)
        assert "No answer" in c.get(f"/api/jobs/{job['id']}").json()["error"]


@pytest.mark.skipif(sys.platform == "win32", reason="uses a shell script as a stand-in for dumpcap")
def test_switch_port_job(tmp_path, monkeypatch):
    from networktools.plugins import packet_capture as pc

    data = tmp_path / "n.pcapng"
    write_pcapng(data, [lldp_frame(), cdp_frame()])
    fake = tmp_path / "dumpcap"
    fake.write_text(f'#!/bin/sh\nif [ "$1" = "-D" ]; then echo "1. eth0 (Ethernet)"; exit 0; fi\ncat "{data}"; sleep 1\n')
    fake.chmod(0o755)
    monkeypatch.setattr(capture, "find_dumpcap", lambda: str(fake))
    monkeypatch.setattr(pc, "_iface_cache", (0.0, []))
    with TestClient(create_app(db_path=tmp_path / "p.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        job = c.post("/api/jobs", json={"tool": "switch_port", "params": {"interface": "eth0", "duration": 10, "stop_first": False}}).json()
        end = time.time() + 15
        while time.time() < end and c.get(f"/api/jobs/{job['id']}").json()["status"] == "running":
            time.sleep(0.05)
        j = c.get(f"/api/jobs/{job['id']}").json()
        assert j["status"] == "done", j
        d = [e["data"]["value"] for e in j["events"] if e["kind"] == "data"][-1]
        assert {n["name"] for n in d["neighbors"]} == {"core-sw1", "access-sw2.example"} and not d["live"]
        assert "core-sw1 port Desk 12, VLAN 10" in j["summary"]
