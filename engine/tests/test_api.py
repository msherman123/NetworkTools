import time

import pytest
from fastapi.testclient import TestClient

from networktools.main import create_app

TOKEN = "test-token"


@pytest.fixture
def client(tmp_path):
    app = create_app(db_path=tmp_path / "api.db", token=TOKEN)
    with TestClient(app) as c:
        c.headers["x-nt-token"] = TOKEN
        yield c


def wait_job(client, job_id, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] != "running":
            return job
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def test_token_required(client):
    r = client.get("/api/tools", headers={"x-nt-token": "wrong"})
    assert r.status_code == 401


def test_foreign_host_refused(client):
    r = client.get("/api/tools", headers={"host": "evil.example:8765"})
    assert r.status_code == 403


def test_tools_listed(client):
    ids = {t["id"] for t in client.get("/api/tools").json()}
    assert {"ping", "dns_lookup", "subnet", "lan_discovery", "port_scan", "wifi_scan", "ble_scan"} <= ids


def test_subnet_job_runs(client):
    job = client.post("/api/jobs", json={"tool": "subnet", "params": {"cidr": "10.1.2.3/30"}}).json()
    done = wait_job(client, job["id"])
    assert done["status"] == "done", done
    table = next(e for e in done["events"] if e["kind"] == "table")
    assert {"field": "Usable hosts", "value": 2} in table["data"]["rows"]


def test_bad_input_is_a_400(client):
    r = client.post("/api/jobs", json={"tool": "subnet", "params": {}})
    assert r.status_code == 400 and "required" in r.json()["detail"]


def test_tools_have_no_ownership_gate(client):
    tools = client.get("/api/tools").json()
    assert tools and all("owned_only" not in t for t in tools)
    ping = next(t for t in tools if t["id"] == "ping")
    assert all(f["name"] != "add_owned" for f in ping["fields"])


def test_port_scan_runs_without_saved_networks(client):
    assert client.get("/api/networks").json()["networks"] == []
    job = client.post("/api/jobs", json={"tool": "port_scan", "params": {"target": "127.0.0.1", "versions": False}}).json()
    done = wait_job(client, job["id"], timeout=120)
    assert done["status"] == "done", done


@pytest.mark.skipif(__import__('shutil').which('ping') is None, reason='no ping program here')
def test_lan_discovery_runs_without_saved_networks(client):
    job = client.post("/api/jobs", json={"tool": "lan_discovery", "params": {"network": "127.0.0.0/30", "resolve_names": False}}).json()
    done = wait_job(client, job["id"], timeout=60)
    assert "owned" not in (done.get("error") or ""), done


def test_networks_and_devices(client):
    r = client.post("/api/networks", json={"kind": "subnet", "value": "192.168.50.7/24", "label": "Lab"})
    assert r.json()["value"] == "192.168.50.0/24"
    assert client.post("/api/networks", json={"kind": "subnet", "value": "nope"}).status_code == 400
    nets = client.get("/api/networks").json()["networks"]
    assert len(nets) == 1
    client.delete(f"/api/networks/{nets[0]['id']}")
    assert client.get("/api/networks").json()["networks"] == []


def test_connect_any_device_web(client, monkeypatch):
    opened = []
    monkeypatch.setattr("webbrowser.open", opened.append)
    r = client.post("/api/connect", json={"kind": "web", "host": "192.168.1.20", "port": 8443, "scheme": "https"})
    assert r.status_code == 200 and opened == ["https://192.168.1.20:8443/"]
    r = client.post("/api/connect", json={"kind": "web", "host": "-oProxyCommand=x", "scheme": "http"})
    assert r.status_code == 400


def test_password_not_stored_in_job(client):
    r = client.post("/api/jobs", json={"tool": "investigate", "params": {"target": "192.0.2.1", "password": "s3cret"}})
    job_id = r.json()["id"]
    # masked from the start: the run itself can take long (on Windows every probe of 192.0.2.1 waits for a timeout)
    assert client.get(f"/api/jobs/{job_id}").json()["params"]["password"] == "••••"
    client.post(f"/api/jobs/{job_id}/cancel")
    job = wait_job(client, job_id)
    # Investigate no longer refuses unowned hosts; the password is still masked in history.
    assert job["params"]["password"] == "••••"
    assert job["status"] in ("done", "failed", "cancelled")


def test_ip_only_record_merges_into_mac_record(client):
    from networktools.main import state

    a = state.db.upsert_device({"ip": "192.168.1.9", "mac": "AA:BB:CC:00:11:22"}, "LAN")
    b = state.db.upsert_device({"ip": "192.168.1.9", "name": "nas"}, "mDNS")
    assert a["id"] == b["id"] and b["name"] == "nas" and set(b["mediums"]) == {"LAN", "mDNS"}
    # a user's name is kept when discovery finds another one later
    state.db.update_device(a["id"], name="My NAS")
    c = state.db.upsert_device({"ip": "192.168.1.9", "mac": "AA:BB:CC:00:11:22", "name": "other"}, "LAN")
    assert c["name"] == "My NAS"


def test_merge_duplicates_from_older_versions(client):
    from networktools.main import state

    state.db.execute("INSERT INTO devices (key, ip, mediums, extra, first_seen, last_seen) VALUES "
                     "('ip:10.0.0.5', '10.0.0.5', '[\"SSDP\"]', '{\"announced\": [\"UPnP\"]}', 1, 2)")
    state.db.execute("INSERT INTO devices (key, ip, mac, mediums, extra, first_seen, last_seen) VALUES "
                     "('mac:aa:aa:aa:aa:aa:aa', '10.0.0.5', 'AA:AA:AA:AA:AA:AA', '[\"LAN\"]', '{}', 1, 3)")
    assert state.db.merge_duplicates() == 1
    [d] = [x for x in state.db.list_devices() if x["ip"] == "10.0.0.5"]
    assert d["mediums"] == ["LAN", "SSDP"] and d["extra"]["announced"] == ["UPnP"]


def test_connections_snapshot(client):
    snap = client.get("/api/connections").json()
    assert "rows" in snap and "stats" in snap


def test_overview(client):
    o = client.get("/api/overview").json()
    assert o["devices"] == 0 and "connections" in o


@pytest.mark.skipif(__import__('shutil').which('ping') is None, reason='no ping program here')
def test_ping_sweep_localhost_range(client):
    job = client.post("/api/jobs", json={"tool": "ping", "params": {
        "host": "127.0.0.1-3", "timeout": 300}}).json()
    job = wait_job(client, job["id"], timeout=30)
    assert job["status"] == "done", job
    assert "answered" in job["summary"]
    # Sweeping a network no longer saves it anywhere.
    assert client.get("/api/networks").json()["networks"] == []


def test_jobs_dedupe_and_clear(client):
    # same tool + same params run twice -> only the newest remains
    for _ in range(2):
        j = client.post("/api/jobs", json={"tool": "subnet", "params": {"cidr": "10.9.9.0/30"}}).json()
        wait_job(client, j["id"])
    jobs = [j for j in client.get("/api/jobs").json() if j["tool"] == "subnet" and j["params"].get("cidr") == "10.9.9.0/30"]
    assert len(jobs) == 1, jobs
    # a different param is kept separately
    j = client.post("/api/jobs", json={"tool": "subnet", "params": {"cidr": "10.9.9.4/30"}}).json()
    wait_job(client, j["id"])
    subnet_jobs = [j for j in client.get("/api/jobs").json() if j["tool"] == "subnet"]
    assert len(subnet_jobs) == 2
    # clear just this tool
    r = client.delete("/api/jobs?tool=subnet").json()
    assert r["removed"] == 2
    assert not [j for j in client.get("/api/jobs").json() if j["tool"] == "subnet"]


def test_leftover_running_job_closed_at_startup(tmp_path):
    """A run the engine never finished (app closed mid-run) must not show as running after the next start."""
    from networktools.db import Database
    db = Database(tmp_path / "orphan.db")
    db.create_job("ghost0000001", "wifi_analyzer", {"duration": 60})
    db._conn.close()
    app = create_app(db_path=tmp_path / "orphan.db", token=TOKEN)
    with TestClient(app) as c:
        c.headers["x-nt-token"] = TOKEN
        job = c.get("/api/jobs/ghost0000001").json()
        assert job["status"] == "failed"
        assert "closed before" in job["error"]
        listed = next(j for j in c.get("/api/jobs").json() if j["id"] == "ghost0000001")
        assert listed["running"] is False
