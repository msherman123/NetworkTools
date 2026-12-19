"""Connect page: saved passwords (only on request) and not keeping typed passwords after sign-in."""

import pytest
from fastapi.testclient import TestClient

from networktools import credstore, sshterm
from networktools.main import create_app

TOKEN = "test-token"


@pytest.fixture(autouse=True)
def empty_store(monkeypatch):
    monkeypatch.setattr(credstore.config, "IS_WINDOWS", False)
    credstore._mem.clear()
    yield
    credstore._mem.clear()


@pytest.fixture
def client(tmp_path):
    app = create_app(db_path=tmp_path / "api.db", token=TOKEN)
    with TestClient(app) as c:
        c.headers["x-nt-token"] = TOKEN
        yield c


@pytest.fixture
def fake_ssh(monkeypatch):
    seen: list[dict] = []

    def fake_open(self, p, loop):
        seen.append({"password": p.get("password"), "passphrase": p.get("passphrase")})
        if p.get("password") != "right":
            raise ValueError("Authentication failed: check the user name, password or key")
        sess = sshterm.Session("abc123", f"{p['username']}@{p['host']}", None, None)
        self.sessions[sess.id] = sess
        p["password"] = ""  # what the real open() does once signed in
        return sess

    monkeypatch.setattr(sshterm.SessionManager, "open", fake_open)
    monkeypatch.setattr(sshterm.SessionManager, "close_all", lambda self: None)
    return seen


def test_target_round_trip():
    t = credstore.target("ssh", "192.168.1.1", 22, "admin")
    assert t == "NetworkTools/ssh/admin@192.168.1.1:22"
    assert credstore.parse(t) == {"id": t, "proto": "ssh", "user": "admin", "host": "192.168.1.1", "port": 22}
    v6 = credstore.target("smb", "fe80::1", 445, "DOMAIN\\me")
    assert credstore.parse(v6)["host"] == "fe80::1"
    with pytest.raises(credstore.CredError):
        credstore.target("rdp", "h", 1, "u")
    with pytest.raises(credstore.CredError):
        credstore.delete("Some/Other/App")


def test_ssh_password_not_saved_by_default(client, fake_ssh):
    r = client.post("/api/ssh/sessions", json={"host": "10.0.0.5", "username": "pi", "password": "right"})
    assert r.status_code == 200 and "saved_note" not in r.json()
    assert client.get("/api/credentials").json()["saved"] == []
    assert credstore._mem == {}


def test_ssh_save_and_reuse(client, fake_ssh):
    r = client.post("/api/ssh/sessions", json={"host": "10.0.0.5", "username": "pi", "password": "right", "save_password": True})
    assert r.status_code == 200 and r.json()["saved_note"].startswith("Password saved")
    listed = client.get("/api/credentials").json()
    assert listed["secure"] is False
    assert listed["saved"] == [{"id": "NetworkTools/ssh/pi@10.0.0.5:22", "proto": "ssh", "user": "pi", "host": "10.0.0.5", "port": 22}]
    assert "right" not in str(listed)  # the UI never gets the password back

    r = client.post("/api/ssh/sessions", json={"host": "10.0.0.5", "username": "pi", "password": "", "use_saved": True})
    assert r.status_code == 200
    assert fake_ssh[-1]["password"] == "right"

    client.delete("/api/credentials", params={"id": "NetworkTools/ssh/pi@10.0.0.5:22"})
    r = client.post("/api/ssh/sessions", json={"host": "10.0.0.5", "username": "pi", "password": "", "use_saved": True})
    assert r.status_code == 400 and "no saved password" in r.json()["detail"]


def test_failed_sign_in_saves_nothing(client, fake_ssh):
    r = client.post("/api/ssh/sessions", json={"host": "10.0.0.5", "username": "pi", "password": "wrong", "save_password": True})
    assert r.status_code == 400
    assert credstore._mem == {}


def test_paramiko_password_dropped_after_connect():
    """The real open() clears the password paramiko keeps on its auth handler."""
    src = open(sshterm.__file__, encoding="utf-8").read()
    assert "tr.auth_handler.password = None" in src
