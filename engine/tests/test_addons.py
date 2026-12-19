"""Add-ons NetworkTools installed itself: records, Run history backfill, Uninstall plans and the uninstall tool."""

import asyncio

import pytest
from fastapi.testclient import TestClient

from networktools import addons, config, programs
from networktools.db import Database
from networktools.main import create_app
from networktools.plugins import install, uninstall
from networktools.plugins.base import ToolError

TOKEN = "test-token"


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "a.db")


class Ctx:
    def __init__(self, db, results=None):
        self.db = db
        self.ran: list[list[str]] = []
        self.logs: list[str] = []
        self.results = list(results or [])

    async def log(self, text):
        self.logs.append(text)

    async def run_process(self, argv, **kw):
        self.ran.append(argv)
        return self.results.pop(0) if self.results else (0, "")


def run(coro):
    return asyncio.run(coro)


def test_record_and_forget(db):
    addons.record(db, "nmap", **addons.winget_entry("nmap"))
    got = addons.load(db)["nmap"]
    assert got["kind"] == "winget" and got["package"] == "Insecure.Nmap" and got["source"] == "winget"
    assert addons.winget_entry("winfr")["source"] == "msstore"
    assert addons.forget(db, "nmap") and not addons.forget(db, "nmap")
    assert addons.load(db) == {}


def test_backfill_only_counts_real_installs(db):
    def job(jid, item, summary, log=""):
        db.create_job(jid, "install_component", {"item": item})
        if log:
            db.add_event(jid, "log", log)
        db.finish_job(jid, "done", summary)
    job("1", "testdisk", "TestDisk and PhotoRec installed. Restart NetworkTools if a tool still says it is missing.")
    job("2", "nmap", "Nmap installed. Restart…", "Found an existing package already installed. Trying to upgrade")
    job("3", "rpcclient_wsl", "WSL already has rpcclient. Nothing to install.")
    job("4", "wsl", "WSL with Ubuntu is installed. Restart Windows if it asked")
    db.create_job("5", "install_component", {"item": "chrome"})
    db.finish_job("5", "failed", error="winget exited with code 1")
    assert addons.backfill(db) == 2
    got = addons.load(db)
    assert set(got) == {"testdisk", "wsl"}
    assert got["wsl"]["wsl_added"] is False  # unknown, so WSL itself is never offered for removal
    assert got["testdisk"]["origin"] == "history"
    assert addons.backfill(db) == 0  # only once


def test_plans():
    winget = addons.plan("wireshark", addons.winget_entry("wireshark"))
    assert winget[0]["argv"][:6] == ["winget", "uninstall", "--id", "WiresharkFoundation.Wireshark", "--exact", "--source"]
    assert "--interactive" in winget[0]["argv"]
    assert "--interactive" not in addons.plan("testdisk", addons.winget_entry("testdisk"))[0]["argv"]
    apt = addons.plan("rpcclient_wsl", {"kind": "apt", "distro": "Ubuntu"}, autoremove=False)[0]["argv"]
    assert apt[1:5] == ["-d", "Ubuntu", "-u", "root"] and "remove -y smbclient" in apt[-1] and "autoremove" not in apt[-1]
    wsl = addons.plan("wsl", {"kind": "wsl", "distro": "Ubuntu"})
    assert wsl[0]["argv"][1:] == ["--unregister", "Ubuntu"] and len(wsl) == 2
    assert addons.plan("wsl", {"kind": "wsl", "distro": "Ubuntu"}, remove_wsl=True)[-1]["admin"] is True


def test_helpers():
    assert install.winget_found_existing("Found an existing package already installed. Trying to upgrade the installed package...")
    assert not install.winget_found_existing("Successfully installed")
    assert install.parse_apt_check("Ubuntu\ninstall ok installed") == ("Ubuntu", True)
    assert install.parse_apt_check("Ubuntu\n") == ("Ubuntu", False)
    assert addons._decode("Ubuntu\r\nDebian\r\n".encode("utf-16-le")).split() == ["Ubuntu", "Debian"]


def test_install_records_only_new_winget_installs(db, monkeypatch):
    monkeypatch.setattr(install.shutil, "which", lambda n: "winget")
    tool = install.InstallComponent()
    run(tool.run(Ctx(db, [(0, "Successfully installed")]), {"item": "testdisk"}))
    assert "testdisk" in addons.load(db)
    msg = run(tool.run(Ctx(db, [(-1978335189, "Found an existing package already installed.")]), {"item": "chrome"}))
    assert "already installed" in msg and "chrome" not in addons.load(db)


def test_uninstall_refuses_unrecorded(db):
    with pytest.raises(ToolError, match="didn't install"):
        run(uninstall.UninstallAddon().run(Ctx(db), {"item": "nmap"}))


def test_uninstall_winget(db, monkeypatch):
    monkeypatch.setattr(uninstall.shutil, "which", lambda n: "winget")
    addons.record(db, "testdisk", **addons.winget_entry("testdisk"))
    ctx = Ctx(db, [(0, "Successfully uninstalled")])
    run(uninstall.UninstallAddon().run(ctx, {"item": "testdisk"}))
    assert ctx.ran[0][:2] == ["winget", "uninstall"] and "testdisk" not in addons.load(db)
    addons.record(db, "nmap", **addons.winget_entry("nmap"))
    msg = run(uninstall.UninstallAddon().run(Ctx(db, [(1, "No installed package found matching input criteria.")]), {"item": "nmap"}))
    assert "already gone" in msg and "nmap" not in addons.load(db)


def test_uninstall_wsl_guards(db, monkeypatch):
    monkeypatch.setattr(programs, "wsl_exe", lambda: "wsl.exe")
    monkeypatch.setattr(addons, "wsl_distros", lambda: ["Ubuntu", "Debian"])
    addons.record(db, "wsl", kind="wsl", distro="Ubuntu", wsl_added=True)
    addons.record(db, "rpcclient_wsl", kind="apt", package="smbclient", distro="Ubuntu")
    tool = uninstall.UninstallAddon()
    with pytest.raises(ToolError, match="Tick the confirmation"):
        run(tool.run(Ctx(db), {"item": "wsl"}))
    with pytest.raises(ToolError, match="Other Linux distributions"):
        run(tool.run(Ctx(db), {"item": "wsl", "confirm_delete": True, "remove_wsl": True}))
    ctx = Ctx(db)
    msg = run(tool.run(ctx, {"item": "wsl", "confirm_delete": True}))
    assert ctx.ran[0] == ["wsl.exe", "--unregister", "Ubuntu"] and len(ctx.ran) == 2
    assert "unregistered" in msg and addons.load(db) == {}  # the Samba tools went with the distribution


def test_uninstall_wsl_never_removes_wsl_it_did_not_add(db, monkeypatch):
    monkeypatch.setattr(programs, "wsl_exe", lambda: "wsl.exe")
    monkeypatch.setattr(addons, "wsl_distros", lambda: ["Ubuntu"])
    addons.record(db, "wsl", kind="wsl", distro="Ubuntu", wsl_added=False)
    with pytest.raises(ToolError, match="already on this PC"):
        run(uninstall.UninstallAddon().run(Ctx(db), {"item": "wsl", "confirm_delete": True, "remove_wsl": True}))


def test_uninstall_samba_tools(db, monkeypatch):
    monkeypatch.setattr(programs, "wsl_exe", lambda: "wsl.exe")
    monkeypatch.setattr(addons, "wsl_distros", lambda: ["Ubuntu"])
    addons.record(db, "rpcclient_wsl", kind="apt", package="smbclient", distro="Ubuntu")
    ctx = Ctx(db)
    run(uninstall.UninstallAddon().run(ctx, {"item": "rpcclient_wsl", "autoremove": True}))
    assert ctx.ran[0][:5] == ["wsl.exe", "-d", "Ubuntu", "-u", "root"] and "autoremove" in ctx.ran[0][-1]
    assert addons.load(db) == {}


def test_api(tmp_path):
    app = create_app(db_path=tmp_path / "api.db", token=TOKEN)
    with TestClient(app) as c:
        c.headers["x-nt-token"] = TOKEN
        assert c.get("/api/addons/installed").json()["items"] == []
        from networktools.main import state
        addons.record(state.db, "nmap", **addons.winget_entry("nmap"))
        items = c.get("/api/addons/installed").json()["items"]
        assert items[0]["name"] == "Nmap" and items[0]["steps"][0]["command"].startswith("winget uninstall")
        assert c.delete("/api/addons/installed/nmap").json() == {"ok": True}
        assert c.delete("/api/addons/installed/nmap").status_code == 404
        assert "uninstall_addon" not in c.get("/api/sections").text
