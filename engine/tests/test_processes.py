import os
import subprocess
import sys
import time

import psutil
import pytest
from fastapi.testclient import TestClient

from networktools import processes
from networktools.main import create_app


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(db_path=tmp_path / "p.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        yield c


@pytest.fixture
def sleeper():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    yield p
    for proc in psutil.process_iter():
        try:
            if proc.cmdline()[-1:] == ["import time; time.sleep(120)"]:
                proc.kill()
        except (psutil.Error, IndexError):
            pass
    p.kill()


def _wait_gone(pid, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        if not psutil.pid_exists(pid) or psutil.Process(pid).status() == psutil.STATUS_ZOMBIE:
            return True
        time.sleep(0.05)
    return False


def test_details_shows_plan(client, sleeper):
    d = client.get(f"/api/processes/{sleeper.pid}").json()
    assert d["pid"] == sleeper.pid and d["can_act"] and d["can_restart"] and not d["is_service"]
    assert "time.sleep(120)" in d["cmdline_text"]
    assert d["plans"]["terminate"][0].startswith(f"taskkill /PID {sleeper.pid} /F")
    assert d["plans"]["restart"][1].startswith("Start again:")


def test_terminate(client, sleeper):
    started = psutil.Process(sleeper.pid).create_time()
    r = client.post(f"/api/processes/{sleeper.pid}/terminate", json={"started": started})
    assert r.status_code == 200, r.text
    assert r.json()["ok"]
    sleeper.wait(5)


def test_restart_relaunches_same_command(client, sleeper):
    r = client.post(f"/api/processes/{sleeper.pid}/restart", json={})
    assert r.status_code == 200, r.text
    new = r.json()["new_pid"]
    assert new and new != sleeper.pid
    sleeper.wait(5)
    time.sleep(0.3)
    assert psutil.Process(new).cmdline()[-1] == "import time; time.sleep(120)"


def test_reused_pid_refused(client, sleeper):
    r = client.post(f"/api/processes/{sleeper.pid}/terminate", json={"started": 1.0})
    assert r.status_code == 400 and "different program" in r.json()["detail"]
    assert sleeper.poll() is None


def test_refuses_engine_and_core(client):
    r = client.post(f"/api/processes/{os.getpid()}/terminate", json={})
    assert r.status_code == 400 and "engine itself" in r.json()["detail"]
    assert client.post("/api/processes/4/terminate", json={}).status_code == 400
    assert not client.get(f"/api/processes/{os.getpid()}").json()["can_act"]


def test_missing_process(client):
    r = client.get("/api/processes/999999")
    assert r.status_code == 400 and "no longer running" in r.json()["detail"]


def test_sc_errors_are_readable():
    assert "administrator" in processes.sc_error(5, "[SC] OpenService FAILED 5:\n\nAccess is denied.", "Spooler")
    assert "depend" in processes.sc_error(1051, "[SC] ControlService FAILED 1051", "LanmanWorkstation")
    assert "disabled" in processes.sc_error(1058, "", "X")


def test_relaunch_argv():
    assert processes.relaunch_argv(["app.exe", "-x"], r"C:\\Apps\\app.exe") == [r"C:\\Apps\\app.exe", "-x"]
    assert processes.relaunch_argv([], "/usr/bin/x") == ["/usr/bin/x"]
    with pytest.raises(processes.ProcessError):
        processes.relaunch_argv([], "")


# ---- Processes page: the list, core-service protection, Start again ------------------------------------------------

SLEEP_CODE = "import time; time.sleep(120)"


def _row(listing, pid):
    return next((r for r in listing["rows"] if r["pid"] == pid), None)


def test_listing_has_every_process(client, sleeper):
    d = client.get("/api/processes").json()
    r = _row(d, sleeper.pid)
    assert r is not None, "the test process is missing from the list"
    assert r["name"].startswith("python") and SLEEP_CODE in r["cmdline"]
    assert r["ppid"] == os.getpid() and r["started"] and r["memory_mb"] is not None and r["cpu"] is not None
    assert r["protected"] == "" and r["mine"] and r["services"] == []
    assert _row(d, os.getpid())["protected"] == "NetworkTools engine"
    assert all(x["pid"] != 0 for x in d["rows"])  # System Idle Process is left out
    s = d["stats"]
    assert s["total"] == len(d["rows"]) and s["mine"] >= 1
    names = [(x["name"].lower(), x["pid"]) for x in d["rows"]]
    assert names == sorted(names)


def test_listing_counts_connections(client, sleeper):
    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    cli = socket.create_connection(srv.getsockname())
    try:
        me = _row(client.get("/api/processes").json(), os.getpid())
        assert me["listening"] >= 1 and me["connections"] >= 1 and me["internet"] == 0
    finally:
        cli.close()
        srv.close()


def test_listing_marks_core_service_host(client, sleeper, monkeypatch):
    monkeypatch.setattr(processes, "_services_by_pid", lambda: {sleeper.pid: ["Dnscache"]})
    r = _row(client.get("/api/processes").json(), sleeper.pid)
    assert r["services"] == ["Dnscache"] and r["protected"] == "Runs a core Windows service"


def test_core_service_host_refused(client, sleeper, monkeypatch):
    svc = [{"name": "Dnscache", "display_name": "DNS Client", "status": "running", "start_type": "automatic"}]
    monkeypatch.setattr(processes, "_services_for", lambda pid: svc if pid == sleeper.pid else [])
    d = client.get(f"/api/processes/{sleeper.pid}").json()
    assert d["core_services"] == ["Dnscache"] and not d["can_act"] and not d["can_restart"]
    assert any("Windows needs" in w for w in d["warnings"])
    for action in ("terminate", "restart"):
        r = client.post(f"/api/processes/{sleeper.pid}/{action}", json={})
        assert r.status_code == 400 and "Windows needs" in r.json()["detail"]
    assert sleeper.poll() is None


def test_ended_route_is_not_a_pid(client):
    r = client.get("/api/processes/ended")
    assert r.status_code == 200 and isinstance(r.json(), list)


def test_end_then_start_again(client, sleeper):
    started = psutil.Process(sleeper.pid).create_time()
    r = client.post(f"/api/processes/{sleeper.pid}/terminate", json={"started": started}).json()
    eid = r["ended_id"]
    assert eid
    sleeper.wait(5)
    listed = client.get("/api/processes/ended").json()
    e = next(x for x in listed if x["id"] == eid)
    assert e["pid"] == sleeper.pid and SLEEP_CODE in e["command"] and e["services"] == [] and "argv" not in e
    assert e["steps"] == [e["command"]] and e["note"] == ""
    r = client.post(f"/api/processes/ended/{eid}/start")
    assert r.status_code == 200, r.text
    new = r.json()["new_pid"]
    time.sleep(0.3)
    assert psutil.Process(new).cmdline()[-1] == SLEEP_CODE
    assert all(x["id"] != eid for x in client.get("/api/processes/ended").json())
    again = client.post(f"/api/processes/ended/{eid}/start")
    assert again.status_code == 400 and "no longer in the list" in again.json()["detail"]


def test_start_again_unknown_and_forget(client, sleeper):
    assert client.post("/api/processes/ended/nope/start").status_code == 400
    eid = client.post(f"/api/processes/{sleeper.pid}/terminate", json={}).json()["ended_id"]
    sleeper.wait(5)
    assert client.delete(f"/api/processes/ended/{eid}").json()["ok"]
    assert all(x["id"] != eid for x in client.get("/api/processes/ended").json())


def test_ended_without_command_is_not_remembered(client, sleeper, monkeypatch):
    def unknown(cmd, exe):
        raise processes.ProcessError("unknown")
    monkeypatch.setattr(processes, "relaunch_argv", unknown)
    r = client.post(f"/api/processes/{sleeper.pid}/terminate", json={}).json()
    assert r["ok"] and r["ended_id"] is None
    sleeper.wait(5)


def test_ended_list_is_capped_and_notes_other_user(monkeypatch):
    monkeypatch.setattr(processes, "_ended", processes.OrderedDict())
    ids = [processes.remember_ended(f"p{i}", 1000 + i, "", argv=["x"]) for i in range(25)]
    listed = processes.ended_list()
    assert len(listed) == 20 and listed[0]["id"] == ids[-1] and listed[-1]["id"] == ids[5]
    monkeypatch.setattr(processes, "_current_user", lambda: "PC\\me")
    processes.remember_ended("other", 1, "PC\\admin", argv=["x"])
    processes.remember_ended("svc", 2, "NT AUTHORITY\\SYSTEM", services=["Spooler"])
    top = processes.ended_list()
    assert "runs it as you" in top[1]["note"] and top[0]["note"] == ""
    assert top[0]["steps"] == ["sc.exe start Spooler"]


def test_start_again_service_uses_sc(monkeypatch):
    monkeypatch.setattr(processes, "_ended", processes.OrderedDict())
    calls = []
    monkeypatch.setattr(processes, "_run_sc", lambda argv: (calls.append(argv), (0, ""))[1])
    eid = processes.remember_ended("svchost.exe", 1, "", services=["Spooler"])
    r = processes.start_ended(eid)
    assert calls == [["sc.exe", "start", "Spooler"]] and r["ok"] and "Spooler" in r["message"]
    eid = processes.remember_ended("svchost.exe", 1, "", services=["Spooler"])
    monkeypatch.setattr(processes, "_run_sc", lambda argv: (1058, "FAILED 1058"))
    with pytest.raises(processes.ProcessError, match="disabled"):
        processes.start_ended(eid)
    assert any(e["id"] == eid for e in processes.ended_list())  # kept, so it can be tried again


def test_services_by_pid_reads_only_name_and_pid(monkeypatch):
    class Svc:
        def __init__(self, name, pid):
            self._n, self._p = name, pid

        def name(self):
            return self._n

        def pid(self):
            if self._p == "denied":
                raise psutil.AccessDenied()
            return self._p

        def as_dict(self):
            raise AssertionError("as_dict reads the whole configuration and is too slow for a live list")

    monkeypatch.setattr(processes.config, "IS_WINDOWS", True)
    monkeypatch.setattr(processes, "_svc_cache", (0.0, {}))
    monkeypatch.setattr(psutil, "win_service_iter", lambda: [Svc("Dnscache", 900), Svc("Dhcp", 900), Svc("Spooler", 0),
                                                            Svc("X", "denied"), Svc("Audiosrv", 901)], raising=False)
    assert processes._services_by_pid() == {900: ["Dnscache", "Dhcp"], 901: ["Audiosrv"]}
    assert processes.core_services(["Dnscache", "Spooler"]) == ["Dnscache"]
