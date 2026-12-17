import asyncio

from networktools import netpos


def test_ttl_guess():
    g = netpos.ttl_guess(117)
    assert g["initial"] == 128 and g["hops_away"] == 11 and g["os"] == "Windows"
    assert netpos.ttl_guess(64)["hops_away"] == 0
    assert netpos.ttl_guess(250)["initial"] == 255
    assert netpos.ttl_guess(None) is None


def test_find_mtu_bisects():
    async def run(limit):
        async def probe(size):
            return size <= limit
        return await netpos.find_mtu(probe)
    assert asyncio.run(run(1472)) == 1500
    assert asyncio.run(run(1452)) == 1480
    assert asyncio.run(run(1000)) == 1028
    assert asyncio.run(run(100)) is None  # even the floor fails: ICMP blocked, not a tiny MTU


def test_df_ping_ok():
    assert netpos.df_ping_ok("Reply from 1.1.1.1: bytes=1472 time=9ms TTL=57")
    assert not netpos.df_ping_ok("Packet needs to be fragmented but DF set.")
    assert not netpos.df_ping_ok("Request timed out.")
    assert not netpos.df_ping_ok("ping: local error: message too long, mtu=1400")


def test_describe_mtu():
    assert "Standard" in netpos.describe_mtu(1500) and "PPPoE" in netpos.describe_mtu(1492)
    assert netpos.describe_mtu(None) == ""


def test_shared_mac():
    n = {"10.0.0.2": "aa-bb-cc-00-00-01", "10.0.0.3": "AA:BB:CC:00:00:01", "10.0.0.4": "aa:bb:cc:00:00:02"}
    assert netpos.shared_mac("10.0.0.2", "aa:bb:cc:00:00:01", n) == ["10.0.0.3"]
    assert netpos.shared_mac("10.0.0.2", None, n) == []


def test_mac_privacy():
    assert netpos.mac_privacy("da:a1:19:00:00:01")["randomized"] is True
    assert netpos.mac_privacy("00:1a:2b:00:00:01")["randomized"] is False
    assert netpos.mac_privacy("bad") is None


def test_same_name(tmp_path):
    from networktools.db import Database
    db = Database(tmp_path / "t.db")
    db.upsert_device({"ip": "10.0.0.9", "mac": "aa:bb:cc:00:00:09", "hostname": "Printer.local"}, "LAN")
    db.upsert_device({"ip": "10.0.0.8", "mac": "aa:bb:cc:00:00:08", "hostname": "other"}, "LAN")
    out = netpos.same_name(db, "10.0.0.7", ["printer"])
    assert [o["ip"] for o in out] == ["10.0.0.9"]
    assert netpos.same_name(db, "10.0.0.9", ["printer"]) == []
    db.close()
