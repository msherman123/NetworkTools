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
