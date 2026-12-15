import asyncio
import socket
import time

import pytest
from fastapi.testclient import TestClient

from networktools.db import Database
from networktools.main import create_app
from networktools.monitor import Monitor, duration_text, tcp_once


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(db_path=tmp_path / "m.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        yield c


def test_down_and_up_alerts(tmp_path):
    db = Database(tmp_path / "x.db")
    t = db.add_target({"name": "NAS", "host": "192.168.1.5", "kind": "ping", "interval_s": 5, "fail_after": 2})
    results = iter([(True, 3.0), (False, None), (False, None), (False, None), (True, 4.0)])
    sent = []

    async def fake_probe(_):
        return next(results)

    async def bc(m):
        sent.append(m)

    async def go():
        m = Monitor(db, bc, fake_probe)
        now = time.time()
        for i in range(5):
            tasks = await m.tick(now + i * 10)
            await asyncio.gather(*tasks)
        return m

    m = asyncio.run(go())
    alerts = db.list_alerts()
    assert [a["title"] for a in reversed(alerts)] == ["NAS (192.168.1.5) is down", "NAS (192.168.1.5) is back up"]
    assert alerts[1]["level"] == "bad" and "2 pings in a row failed" in alerts[1]["detail"]
    assert m.state(t["id"]).status == "up"
    s = m.summary()[0]
    assert s["uptime_24h"] == 40.0 and s["avg_1h"] == 3.5
    h = m.history(t["id"], 3600, buckets=60)
    assert h["checks"] == 5 and h["uptime"] == 40.0 and len(h["points"]) == 60
    assert sum(1 for a in sent if a["type"] == "alert") == 2


def test_paused_target_is_not_checked(tmp_path):
    db = Database(tmp_path / "y.db")
    t = db.add_target({"host": "10.0.0.1", "kind": "ping"})
    db.update_target(t["id"], {"enabled": False})
    calls = []

    async def fake_probe(x):
        calls.append(x)
        return True, 1.0

    async def bc(_):
        pass

    async def go():
        m = Monitor(db, bc, fake_probe)
        assert await m.tick() == []
        return m

    assert asyncio.run(go()).state(t["id"]).status == "paused" and not calls


def test_tcp_check_real_socket():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    ok, ms = asyncio.run(tcp_once("127.0.0.1", port))
    srv.close()
    assert ok and ms is not None
    assert asyncio.run(tcp_once("127.0.0.1", port, 1))[0] is False


def test_monitor_api(client):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    assert client.post("/api/monitor", json={"host": "127.0.0.1", "kind": "tcp"}).status_code == 400
    assert client.post("/api/monitor", json={"host": "-oops", "kind": "ping"}).status_code == 400
    t = client.post("/api/monitor", json={"name": "local", "host": "127.0.0.1", "kind": "tcp", "port": port, "interval_s": 5}).json()
    end = time.time() + 5
    while time.time() < end:
        s = client.get("/api/monitor").json()[0]
        if s["status"] == "up":
            break
        time.sleep(0.1)
    assert s["status"] == "up" and s["last_latency"] is not None
    assert client.get(f"/api/monitor/{t['id']}/history?seconds=3600").json()["checks"] >= 1
    assert client.patch(f"/api/monitor/{t['id']}", json={"enabled": False}).json()["enabled"] is False
    assert client.delete(f"/api/monitor/{t['id']}").json() == {"deleted": True}
    assert client.get("/api/monitor").json() == []
    srv.close()


def test_alerts_api(client):
    assert client.get("/api/alerts").json() == {"alerts": [], "unseen": 0}
    assert client.delete("/api/alerts").json() == {"removed": 0}


def test_duration_text():
    assert duration_text(30) == "30 s" and duration_text(600) == "10 min" and duration_text(7200) == "2.0 h"
