"""Wi-Fi connect profiles, Bluetooth control helpers, and the merged Bluetooth tool."""

from __future__ import annotations

import ctypes
import sys

import pytest

from networktools import btctl, wifictl
from test_api import client, wait_job  # noqa: F401  (fixture)


def test_profile_for_wpa2_and_escaping():
    xml = wifictl.profile_xml("Café & <Lab>", "WPA2-Personal", "CCMP", "pa<ss>&word")
    assert "<authentication>WPA2PSK</authentication><encryption>AES</encryption>" in xml
    assert "<name>Café &amp; &lt;Lab&gt;</name>" in xml
    assert "<hex>" + "Café & <Lab>".encode().hex().upper() + "</hex>" in xml
    assert "<keyMaterial>pa&lt;ss&gt;&amp;word</keyMaterial>" in xml and "passPhrase" in xml


def test_profile_security_variants():
    assert wifictl.profile_security("Open", "None") == ("open", "none", False)
    assert wifictl.profile_security("WPA3-Personal", "GCMP") == ("WPA3SAE", "AES", True)
    assert wifictl.profile_security("WPA-Personal", "TKIP") == ("WPAPSK", "TKIP", True)
    assert wifictl.profile_security("Open", "WEP") == ("open", "WEP", True)
    xml = wifictl.profile_xml("Guest", "Open", "None", None)
    assert "sharedKey" not in xml and "<encryption>none</encryption>" in xml
    for auth in ("WPA2-Enterprise", "WPA2"):
        with pytest.raises(wifictl.WifiError, match="user name or certificate"):
            wifictl.profile_xml("Corp", auth, "CCMP", "x" * 10)
    with pytest.raises(wifictl.WifiError, match="needs a password"):
        wifictl.profile_xml("Home", "WPA2-Personal", "CCMP", None)
    with pytest.raises(wifictl.WifiError, match="8 to 63"):
        wifictl.profile_xml("Home", "WPA2-Personal", "CCMP", "short")


def test_parse_profiles():
    out = """
Profiles on interface Wi-Fi:

Group policy profiles (read only)
---------------------------------
    <None>

User profiles
-------------
    All User Profile     : Home Net
    All User Profile     : Café 5G
    Current User Profile : Guest
"""
    assert wifictl.parse_profiles(out) == ["Home Net", "Café 5G", "Guest"]


def test_netsh_args_refuse_quotes():
    with pytest.raises(wifictl.WifiError):
        wifictl._arg("name", 'a"b')
    assert wifictl._arg("name", "My Net") == 'name="My Net"'


def test_bluetooth_address_and_guid():
    assert btctl.addr_int("AA:BB:CC:DD:EE:FF") == 0xAABBCCDDEEFF
    assert btctl.addr_int("00-1a-7d-da-71-13") == 0x001A7DDA7113
    with pytest.raises(btctl.BtError):
        btctl.addr_int("not a mac")
    g = btctl.GUID.from_short(0x110B)
    assert g.short() == 0x110B and ctypes.sizeof(g) == 16
    assert btctl.service_guid_text(0x110B) == "{0000110B-0000-1000-8000-00805F9B34FB}"


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 layout (2-byte WCHAR)")
def test_device_info_layout_matches_windows():
    assert ctypes.sizeof(btctl.BLUETOOTH_DEVICE_INFO) == 560


def test_merged_bluetooth_tool_and_gatt_note():
    from networktools import plugins

    ids = {t.id for t in plugins.all_tools()}
    assert "bt_devices" not in ids and {"ble_scan", "gatt_explorer"} <= ids
    ble = plugins.get("ble_scan").describe()
    assert ble["panel"] == "bluetooth" and ble["run_label"] == "Scan nearby" and ble["name"] == "Bluetooth devices"
    assert "GATT" in plugins.get("gatt_explorer").describe()["note"]
    assert plugins.get("wifi_scan").describe()["panel"] == "wifi"


@pytest.mark.skipif(sys.platform == "win32", reason="checks the message off Windows")
def test_link_endpoints_explain_off_windows(client):
    r = client.get("/api/wifi/status")
    assert r.status_code == 400 and "Windows" in r.json()["detail"]
    r = client.get("/api/bluetooth/paired")
    assert r.status_code == 400 and "Windows" in r.json()["detail"]
    r = client.post("/api/bluetooth/zz/connect", json={})
    assert r.status_code == 400


def test_tftp_tool_runs_until_stop(client, tmp_path):
    import socket
    import struct
    import time

    root = tmp_path / "tftp"
    root.mkdir()
    (root / "boot.bin").write_bytes(b"x" * 700)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    job = client.post("/api/jobs", json={"tool": "tftp_server", "params": {"folder": str(root), "address": "0.0.0.0",
                                                                           "port": port}}).json()
    time.sleep(0.5)
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.settimeout(3)
    c.sendto(struct.pack("!H", 1) + b"boot.bin\0octet\0", ("127.0.0.1", port))
    got = b""
    while True:
        pkt, addr = c.recvfrom(1000)
        got += pkt[4:]
        c.sendto(struct.pack("!HH", 4, struct.unpack("!H", pkt[2:4])[0]), addr)
        if len(pkt) - 4 < 512:
            break
    c.close()
    assert got == b"x" * 700
    time.sleep(1.5)
    client.post(f"/api/jobs/{job['id']}/stop", json={})
    done = wait_job(client, job["id"])
    assert done["status"] == "done", done
    assert "1 completed" in done["summary"]
    tables = {e["data"]["title"]: e["data"] for e in done["events"] if e["kind"] == "table"}
    assert tables["Files on offer"]["rows"] == [{"file": "boot.bin", "size": "700 B"}]
    assert tables["Transfers"]["rows"][0]["status"] == "OK"


def test_this_pc_is_the_first_tools_group():
    from networktools import plugins
    from networktools.plugins import sections

    assert sections.SECTIONS[0]["id"] == "thispc"
    assert sections.describe(plugins.all_tools())[0]["id"] == "thispc"


def test_pairing_helpers():
    assert btctl.address_from_id("Bluetooth#Bluetooth00:1a:7d:da:71:13-ac:80:0a:11:22:33") == "AC:80:0A:11:22:33"
    assert btctl.address_from_id("BluetoothLE#BluetoothLE00:1a:7d:da:71:13-f4:73:35:44:55:66") == "F4:73:35:44:55:66"
    assert btctl.address_from_id("nonsense") == ""
    from networktools import plugins

    assert plugins.get("ble_scan").describe()["view"] == "ble"


@pytest.mark.skipif(sys.platform == "win32", reason="checks the message off Windows")
def test_pairing_endpoints_explain_off_windows(client):
    r = client.get("/api/bluetooth/discover")
    assert r.status_code == 400 and "Windows" in r.json()["detail"]
    r = client.post("/api/bluetooth/pair", json={"id": "Bluetooth#Bluetooth00:00:00:00:00:00-aa:bb:cc:dd:ee:ff"})
    assert r.status_code == 400


def test_tftp_listen_on_lists_active_interfaces(client):
    r = client.get("/api/tftp/interfaces").json()
    assert r[0]["value"] == "0.0.0.0" and r[0]["label"].startswith("All active interfaces")
    assert all(not o["value"].startswith(("127.", "169.254.")) for o in r[1:])
    from networktools import plugins

    d = plugins.get("tftp_server").describe()
    assert "address" in d["basic"]
    f = next(x for x in d["fields"] if x["name"] == "address")
    assert f["type"] == "select" and f["options_from"] == "/api/tftp/interfaces"
    job = client.post("/api/jobs", json={"tool": "tftp_server", "params": {"folder": ".", "address": "203.0.113.9", "port": 0}}).json()
    done = wait_job(client, job["id"])
    assert done["status"] == "failed" and "not on an active interface" in done["error"]
