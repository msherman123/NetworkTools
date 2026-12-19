"""The engine's side of the desktop app: shell state for the tray, the desktop flag, and the restart path."""

import pytest
from fastapi.testclient import TestClient

from networktools import desktop
from networktools.main import create_app

TOKEN = "test-token"


@pytest.fixture
def client(tmp_path):
    app = create_app(db_path=tmp_path / "desk.db", token=TOKEN)
    with TestClient(app) as c:
        c.headers["x-nt-token"] = TOKEN
        yield c


def test_shell_state_for_the_tray(client):
    r = client.get("/api/shell/state")
    assert r.status_code == 200
    body = r.json()
    assert set(body) >= {"background", "monitoring", "watching", "alerts", "running", "admin"}
    assert body["background"] is False and body["alerts"] == 0


def test_shell_state_needs_the_token(client):
    assert client.get("/api/shell/state", headers={"x-nt-token": "nope"}).status_code == 401


def test_background_when_a_monitor_check_is_on(client):
    r = client.post("/api/monitor", json={"name": "gw", "host": "127.0.0.1", "kind": "ping", "interval_s": 3600})
    assert r.status_code == 200, r.text
    body = client.get("/api/shell/state").json()
    assert body["monitoring"] is True and body["background"] is True


def test_browser_mode_has_no_desktop_flag(client, monkeypatch):
    monkeypatch.delenv(desktop.SHELL_ENV, raising=False)
    assert client.get("/api/status").json()["desktop"] is False


def test_desktop_mode_marks_status_and_page(client, monkeypatch):
    monkeypatch.setenv(desktop.SHELL_ENV, "1")
    assert client.get("/api/status").json()["desktop"] is True
    page = client.get("/").text
    if "nt-token" in page:  # only when ui/dist is built
        assert 'name="nt-desktop"' in page


def test_restart_admin_in_the_app_restarts_the_app(client, monkeypatch):
    from networktools import config, winactions

    calls = []
    monkeypatch.setenv(desktop.SHELL_ENV, "1")
    monkeypatch.setenv("NETWORKTOOLS_SHELL_EXE", r"C:\Program Files\NetworkTools\NetworkTools.exe")
    monkeypatch.setattr(config, "is_admin", lambda: False)
    monkeypatch.setattr(config, "IS_WINDOWS", True)
    monkeypatch.setattr(winactions, "relaunch_app_elevated", lambda exe: calls.append(exe) or True)
    monkeypatch.setattr(winactions, "relaunch_elevated", lambda: pytest.fail("browser restart used in the app"))
    quits = []
    monkeypatch.setattr(desktop, "request_quit", lambda: quits.append(1))
    r = client.post("/api/restart-admin", json={})
    assert r.status_code == 200 and r.json()["restarting"] is True
    assert calls == [r"C:\Program Files\NetworkTools\NetworkTools.exe"]
