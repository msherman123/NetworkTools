import pytest
from fastapi.testclient import TestClient

from networktools import savedsessions
from networktools.db import Database
from networktools.main import create_app

TOKEN = "t" * 32


def test_save_update_folders(tmp_path):
    db = Database(tmp_path / "t.db")
    a = savedsessions.save(db, {"proto": "ssh", "host": "10.0.0.1", "user": "admin", "folder": "Lab", "password": "secret",
                                "encryption": "modern", "ciphers": ["aes128-ctr"], "window": "yes"})
    assert "password" not in a and a["port"] == 22 and a["name"] == "SSH admin@10.0.0.1"
    assert "window" not in a  # wrong type dropped
    assert a["ciphers"] == ["aes128-ctr"]
    b = savedsessions.save(db, {"proto": "web", "host": "nas.local", "name": "NAS"})
    assert b["port"] == 443 and b["folder"] == ""
    st = savedsessions.state(db)
    assert st["folders"] == ["Lab"] and len(st["sessions"]) == 2
    savedsessions.save(db, a | {"name": "Core switch", "port": 2222})
    st = savedsessions.state(db)
    assert [s["name"] for s in st["sessions"]] == ["Core switch", "NAS"]
    assert st["sessions"][0]["created"] == a["created"]
    savedsessions.rename_folder(db, "Lab", "Home lab")
    assert savedsessions.state(db)["sessions"][0]["folder"] == "Home lab"
    savedsessions.add_folder(db, "Empty")
    assert savedsessions.state(db)["folders"] == ["Empty", "Home lab"]
    assert savedsessions.delete_folder(db, "Home lab") == 1
    st = savedsessions.state(db)
    assert st["folders"] == ["Empty"] and st["sessions"][0]["folder"] == ""
    savedsessions.touch(db, a["id"])
    assert savedsessions.state(db)["sessions"][0]["last_used"]
    savedsessions.delete(db, b["id"])
    assert len(savedsessions.state(db)["sessions"]) == 1


def test_validation(tmp_path):
    db = Database(tmp_path / "t.db")
    for bad in [{"proto": "ftp", "host": "x"}, {"proto": "ssh", "host": " "}, {"proto": "ssh", "host": "x", "port": 70000}]:
        with pytest.raises(ValueError):
            savedsessions.save(db, bad)
    with pytest.raises(KeyError):
        savedsessions.save(db, {"id": "nope", "proto": "ssh", "host": "x"})


def test_import_skips_duplicates(tmp_path):
    db = Database(tmp_path / "t.db")
    favs = [{"id": "a", "label": "SSH pi@10.0.0.5", "proto": "ssh", "host": "10.0.0.5", "port": 22, "user": "pi"},
            {"id": "b", "label": "dup", "proto": "ssh", "host": "10.0.0.5", "port": 22, "user": "pi"},
            {"id": "c", "label": "bad", "proto": "serial", "host": "COM3", "port": 0, "user": ""}]
    assert savedsessions.import_many(db, favs) == 1
    assert savedsessions.import_many(db, favs) == 0
    assert savedsessions.state(db)["sessions"][0]["name"] == "SSH pi@10.0.0.5"


def test_api(tmp_path):
    app = create_app(db_path=tmp_path / "api.db", token=TOKEN)
    with TestClient(app) as c:
        c.headers["x-nt-token"] = TOKEN
        r = c.post("/api/saved-sessions", json={"proto": "rdp", "host": "10.0.0.9", "folder": "Servers"})
        assert r.status_code == 200, r.text
        sid = r.json()["id"]
        assert c.put(f"/api/saved-sessions/{sid}", json={"proto": "rdp", "host": "10.0.0.9", "name": "DC"}).json()["name"] == "DC"
        assert c.put("/api/saved-sessions/nope", json={"proto": "rdp", "host": "x"}).status_code == 404
        assert c.post("/api/saved-sessions", json={"proto": "rdp", "host": ""}).status_code == 400
        assert c.post(f"/api/saved-sessions/{sid}/used").status_code == 200
        assert c.post("/api/session-folders", json={"name": "Lab"}).status_code == 200
        assert c.put("/api/session-folders", json={"old": "Lab", "new": "Home"}).status_code == 200
        st = c.get("/api/saved-sessions").json()
        assert st["folders"] == ["Home", "Servers"] and st["sessions"][0]["last_used"]
        assert c.delete("/api/session-folders", params={"name": "Servers"}).json() == {"moved": 0}
        assert c.delete(f"/api/saved-sessions/{sid}").status_code == 200
        assert c.post("/api/saved-sessions/import", json={"sessions": [{"proto": "ssh", "host": "h"}]}).json() == {"imported": 1}
