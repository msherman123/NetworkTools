import asyncio

import pytest

from networktools import changes, recheck
from networktools.db import Database
from networktools.plugins.base import ToolError


def snap(**kw):
    base = {"ports": [22, 80], "services": {"22": "ssh", "80": "http"}, "shares": [], "risk_ids": [], "risk_titles": {}}
    base.update(kw)
    return base


def test_diff_no_change():
    assert changes.diff_snapshots(snap(), snap()) == []


def test_diff_ports_and_findings():
    prev = snap()
    now = snap(ports=[22, 6379], services={"22": "ssh", "6379": "redis"},
               risk_ids=["Databases:Redis reachable without authentication:6379"],
               risk_titles={"Databases:Redis reachable without authentication:6379": "Redis reachable without authentication [critical]"})
    out = changes.diff_snapshots(prev, now)
    tags = {(c["tag"], c["tone"]) for c in out}
    assert ("opened", "warn") in tags and ("closed", "ok") in tags and ("finding+", "bad") in tags
    assert any("Port 6379 (redis)" in c["text"] for c in out)


def test_diff_identity_changes():
    prev = snap(cert_sha={"443": "aa"}, ssh_hostkey="SHA256:a", mac="aa:bb:cc:00:00:01", ja3s={"443": "x"})
    now = snap(cert_sha={"443": "bb"}, ssh_hostkey="SHA256:b", mac="aa:bb:cc:00:00:02", ja3s={"443": "y"})
    tags = {c["tag"] for c in changes.diff_snapshots(prev, now)}
    assert {"cert", "ssh", "mac", "tls"} <= tags


def test_resolved_finding_is_ok():
    prev = snap(risk_ids=["a"], risk_titles={"a": "Telnet [high]"})
    out = changes.diff_snapshots(prev, snap())
    assert out == [{"tag": "finding-", "tone": "ok", "text": "Resolved: Telnet [high]"}]


class FakeJobs:
    def __init__(self, db, ip, new_snapshot):
        self.db, self.ip, self.new = db, ip, new_snapshot
        self.started = []

    def start(self, tool, params):
        self.started.append((tool, params))
        self.db.save_snapshot(self.ip, self.new.pop(0))
        return {"id": f"job{len(self.started)}"}

    async def wait(self, job_id):
        return None


def make(tmp_path, snaps):
    db = Database(tmp_path / "t.db")
    sent = []

    async def broadcast(m):
        sent.append(m)

    jobs = FakeJobs(db, "127.0.0.1", snaps)
    return db, jobs, recheck.Rechecker(db, jobs, broadcast), sent


def test_add_validates_and_dedupes(tmp_path):
    db, jobs, r, _ = make(tmp_path, [])
    item = r.add("127.0.0.1", 6)
    assert item["interval_hours"] == 6 and r.list()[0]["target"] == "127.0.0.1"
    with pytest.raises(ToolError):
        r.add("127.0.0.1", 6)
    with pytest.raises(ToolError):
        r.add("not a host!!", 6)
    assert r.add("localhost", 0.1)["interval_hours"] == 1  # clamped to the minimum
    r.remove(item["id"])
    assert [i["target"] for i in r.list()] == ["localhost"]


def test_baseline_then_change_raises_alert(tmp_path):
    db, jobs, r, sent = make(tmp_path, [snap(), snap(ports=[22, 80, 23], services={"22": "ssh", "80": "http", "23": "telnet"})])
    rid = r.add("127.0.0.1", 1)["id"]
    asyncio.run(r.run_item(rid))
    assert r.list()[0]["last_result"] == "baseline saved" and db.list_alerts() == []
    asyncio.run(r.run_item(rid))
    item = r.list()[0]
    assert item["last_result"] == "1 change" and item["last_changes"] == 1
    alerts = db.list_alerts(source="recheck")
    assert len(alerts) == 1 and "Port 23 (telnet) is now open" in alerts[0]["detail"]
    assert any(m.get("type") == "alert" for m in sent)
    assert jobs.started[0] == ("investigate", {"target": "127.0.0.1"})


def test_unchanged_run_is_quiet(tmp_path):
    db, jobs, r, _ = make(tmp_path, [snap(), snap()])
    rid = r.add("127.0.0.1", 1)["id"]
    asyncio.run(r.run_item(rid))
    asyncio.run(r.run_item(rid))
    assert r.list()[0]["last_result"] == "no changes" and db.list_alerts() == []


def test_api_roundtrip(tmp_path):
    from fastapi.testclient import TestClient
    from networktools.main import create_app
    app = create_app(db_path=tmp_path / "api.db", token="t")
    with TestClient(app, headers={"x-nt-token": "t"}) as c:
        item = c.post("/api/rechecks", json={"target": "10.1.2.3", "interval_hours": 12}).json()
        assert item["interval_hours"] == 12
        assert c.post("/api/rechecks", json={"target": "10.1.2.3"}).status_code == 400
        assert c.patch(f"/api/rechecks/{item['id']}", json={"enabled": False}).json()["enabled"] is False
        assert [i["target"] for i in c.get("/api/rechecks").json()] == ["10.1.2.3"]
        assert c.get("/api/snapshots/10.1.2.3/diff").json() == {"available": False, "changes": []}
        assert c.delete(f"/api/rechecks/{item['id']}").json() == {"deleted": True}
        assert c.get("/api/rechecks").json() == []
