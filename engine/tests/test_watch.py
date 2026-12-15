import asyncio
import socket

from fastapi.testclient import TestClient

from networktools import capture
from networktools.db import Database
from networktools.main import create_app
from networktools.watch import NetworkWatch, parse_ipconfig_dhcp

from test_capture import MAC_A, arp_reply, dhcp_offer, eth, ipv4, udp


def run(coro):
    return asyncio.run(coro)


def make(tmp_path):
    db = Database(tmp_path / "w.db")
    sent = []

    async def bc(m):
        sent.append(m)
    return db, NetworkWatch(db, bc), sent


def pkt(raw):
    return capture.decode(capture.RawPacket(0, 1, raw, len(raw)))


def test_rogue_dhcp_alert_once(tmp_path):
    db, w, sent = make(tmp_path)
    db.set_setting("watch", {"enabled": True, "known_dhcp": ["192.168.1.1"], "baseline_done": True})
    good = pkt(eth(ipv4(17, "192.168.1.1", "255.255.255.255", udp(67, 68, dhcp_offer("192.168.1.1", "192.168.1.50")))))
    rogue = pkt(eth(ipv4(17, "192.168.1.66", "255.255.255.255", udp(67, 68, dhcp_offer("192.168.1.66", "192.168.1.51")))))
    for p in (good, rogue, rogue):
        run(w.handle(p))
    alerts = db.list_alerts()
    assert len(alerts) == 1 and alerts[0]["title"] == "Unexpected DHCP server: 192.168.1.66"
    assert "gateway 192.168.1.66" in alerts[0]["detail"] and alerts[0]["level"] == "bad"
    servers = {d["ip"]: d for d in w.describe()["dhcp_servers"]}
    assert servers["192.168.1.1"]["known"] and not servers["192.168.1.66"]["known"]
    assert servers["192.168.1.66"]["count"] == 2


def test_new_device_after_baseline(tmp_path):
    db, w, sent = make(tmp_path)
    db.set_setting("watch", {"enabled": True, "baseline_done": False})
    arp = pkt(eth(arp_reply("192.168.1.30", bytes.fromhex("3c2233445566")), et=0x0806))
    run(w.handle(arp))  # before the baseline: learned quietly
    assert db.list_alerts() == []
    db.set_setting("watch", {"enabled": True, "baseline_done": True})
    run(w.handle(pkt(eth(arp_reply("192.168.1.31", bytes.fromhex("3c2233445577")), et=0x0806))))
    run(w.handle(pkt(eth(arp_reply("192.168.1.31", bytes.fromhex("3c2233445577")), et=0x0806))))
    alerts = db.list_alerts()
    assert [a["title"] for a in alerts] == ["New device on the network: 192.168.1.31"]
    assert any(m["type"] == "devices_changed" for m in sent)
    assert db.query("SELECT COUNT(*) AS n FROM devices")[0]["n"] == 2


def test_ipconfig_parser():
    out = ("Wireless LAN adapter Wi-Fi:\n   DHCP Enabled. . . . . . . . . . . : Yes\n"
           "   DHCP Server . . . . . . . . . . . : 192.168.1.1\n   DNS Servers . . . . . : 1.1.1.1\n")
    assert parse_ipconfig_dhcp(out) == ["192.168.1.1"]


def test_watch_api(tmp_path):
    with TestClient(create_app(db_path=tmp_path / "a.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        d = c.get("/api/watch").json()
        assert d["settings"]["enabled"] is False and d["status"]["running"] is False
        assert c.put("/api/watch", json={"known_dhcp": ["not-an-ip"]}).status_code == 400
        d = c.put("/api/watch", json={"known_dhcp": ["192.168.1.1", " 10.0.0.1 "]}).json()
        assert d["settings"]["known_dhcp"] == ["10.0.0.1", "192.168.1.1"]
        d = c.put("/api/watch", json={"enabled": True}).json()
        assert d["status"]["running"] is True
        d = c.put("/api/watch", json={"enabled": False}).json()
        assert d["status"]["running"] is False


def test_first_dhcp_server_learned_when_none_set(tmp_path):
    db, w, _ = make(tmp_path)
    db.set_setting("watch", {"enabled": True, "known_dhcp": [], "baseline_done": True})
    for src in ("192.168.1.1", "192.168.1.66"):
        run(w.handle(pkt(eth(ipv4(17, src, "255.255.255.255", udp(67, 68, dhcp_offer(src, "192.168.1.50")))))))
    assert w.settings()["known_dhcp"] == ["192.168.1.1"]
    assert [a["title"] for a in reversed(db.list_alerts())] == ["Learned DHCP server 192.168.1.1", "Unexpected DHCP server: 192.168.1.66"]
