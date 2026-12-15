import pytest

from networktools import oui, scope
from networktools.db import Database
from networktools.plugins.base import ToolError
from networktools.plugins.subnet import subnet_info
from networktools.plugins._util import check_host


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "t.db")
    yield d
    d.close()


def test_subnet_info():
    i = subnet_info("192.168.1.77/24")
    assert i["network"] == "192.168.1.0" and i["netmask"] == "255.255.255.0"
    assert i["broadcast"] == "192.168.1.255" and i["usable"] == 254
    assert i["first_host"] == "192.168.1.1" and i["last_host"] == "192.168.1.254"
    assert subnet_info("10.0.0.0/31")["usable"] == 2
    with pytest.raises(ToolError):
        subnet_info("not a subnet")


def test_host_validation_blocks_options():
    assert check_host("example.com") == "example.com"
    for bad in ["-t", "--help", "a b", "x;rm", ""]:
        with pytest.raises(ToolError):
            check_host(bad)


def test_device_merge_by_ip_then_mac(db):
    a = db.upsert_device({"ip": "192.168.1.20", "name": "nas-01"}, "mDNS")
    b = db.upsert_device({"ip": "192.168.1.20", "mac": "00:11:32:aa:bb:cc"}, "LAN")
    assert a["id"] == b["id"]
    assert b["mediums"] == ["mDNS", "LAN"] and b["name"] == "nas-01" and b["mac"] == "00:11:32:aa:bb:cc"
    assert len(db.list_devices()) == 1


def test_owned_is_only_a_label(db):
    # Saved networks and the owned flag are labels; nothing in scope gates a tool any more.
    assert not hasattr(scope, "require_owned_ip") and not hasattr(scope, "NotOwnedError")
    db.add_network("subnet", "192.168.1.0/24")
    assert scope.ip_is_owned(db, "192.168.1.20")
    d = db.upsert_device({"ip": "10.0.0.5"}, "LAN")
    db.update_device(d["id"], owned=True)
    assert [x["ip"] for x in scope.describe(db)["owned_devices"]] == ["10.0.0.5"]


def test_mac_helpers():
    assert oui.normalize_mac("a4-2b-b0-11-22-33") == "A4:2B:B0:11:22:33"
    assert oui.normalize_mac("nope") is None
    assert oui.is_locally_administered("DA:A1:19:00:00:01")
    assert not oui.is_locally_administered("A4:2B:B0:11:22:33")


def test_loopback_is_not_a_device_and_first_scan_is_baseline(db):
    import time as _t
    db.upsert_device({"ip": "127.0.0.1"}, "LAN")
    a = db.upsert_device({"ip": "192.168.1.10", "mac": "aa:bb:cc:00:00:01"}, "LAN")
    b = db.upsert_device({"ip": "192.168.1.11", "mac": "aa:bb:cc:00:00:02"}, "LAN")
    ips = [d["ip"] for d in db.list_devices()]
    assert "127.0.0.1" not in ips and len(ips) == 2
    assert not any(d["is_new"] for d in db.list_devices())  # the first discovery is the baseline
    # a device that joins later than the baseline window is new
    db.execute("UPDATE devices SET first_seen = ? WHERE id IN (?, ?)", (_t.time() - 3000, a["id"], b["id"]))
    db.upsert_device({"ip": "192.168.1.12", "mac": "aa:bb:cc:00:00:03"}, "LAN")
    new = [d["ip"] for d in db.list_devices() if d["is_new"]]
    assert new == ["192.168.1.12"]


def test_setup_addon_only_when_not_ready():
    from networktools import plugins
    tools = {t.id: t.describe() for t in plugins.all_tools()}
    for d in tools.values():
        assert d["tab"] == d["name"]
        if d["ready"]:
            assert d["addon"] is None
    if not tools["packet_capture"]["ready"]:
        assert tools["packet_capture"]["addon"] in ("wireshark", "npcap")
