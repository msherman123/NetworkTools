"""Clean-up actions: which items may be touched, what each action plans to do, backups and restore. PowerShell and
sc.exe are replaced, so nothing on the machine running the tests is changed."""

import pytest
from fastapi.testclient import TestClient

from networktools import artifacts as A
from networktools import config
from networktools import manage as M
from networktools.main import create_app

ENV = {"SystemRoot": "C:\\Windows", "APPDATA": "C:\\Users\\m\\AppData\\Roaming", "ProgramData": "C:\\ProgramData"}
RUN = "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"


def test_registry_paths():
    assert M.norm_key("HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run") == RUN
    assert M.norm_key("Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\X") == "HKLM\\SOFTWARE\\X"
    assert M.ps_key(RUN) == "Registry::HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
    with pytest.raises(M.ManageError):
        M.norm_key("C:\\Windows")
    with pytest.raises(M.ManageError):
        M.norm_key("HKLM\\SOFTWARE\\..\\SAM")
    run, approved = M.run_key_for("HKU\\S-1-5-21-1-2-3-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")
    assert approved == "HKU\\S-1-5-21-1-2-3-1001\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run"
    assert M.run_key_for("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce")[1] == ""
    assert M.run_key_for("HKLM\\SYSTEM\\CurrentControlSet\\Services") is None


def test_only_known_locations_are_accepted():
    with pytest.raises(M.ManageError, match="not an autostart"):
        M.validate({"kind": "run_value", "key": "HKLM\\SYSTEM\\CurrentControlSet\\Control", "name": "x"})
    with pytest.raises(M.ManageError, match="Startup folder"):
        M.validate({"kind": "startup_file", "folder": "C:\\Windows\\System32", "name": "cmd.exe"}, ENV)
    with pytest.raises(M.ManageError, match="Startup folder"):
        M.validate({"kind": "startup_file", "folder": ENV["APPDATA"] + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
                    "name": "..\\..\\x.lnk"}, ENV)
    with pytest.raises(M.ManageError, match="Image File"):
        M.validate({"kind": "ifeo", "key": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "name": "x"})
    with pytest.raises(M.ManageError, match="Uninstall"):
        M.validate({"kind": "software", "key": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion", "name": "x"})
    with pytest.raises(M.ManageError, match="Uninstall"):  # the Uninstall key itself, not one entry under it
        M.validate({"kind": "software", "key": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "name": "x"})
    with pytest.raises(M.ManageError, match="service name"):
        M.validate({"kind": "service", "name": "a\"; calc"})
    ok = M.validate({"kind": "startup_file", "folder": ENV["APPDATA"] + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
                     "name": "Tool.lnk"}, ENV)
    assert ok["approved"].endswith("StartupApproved\\StartupFolder") and ok["approved"].startswith("HKCU")


def test_core_windows_items_are_refused():
    svc = {"kind": "service", "name": "RpcSs", "command": "C:\\Windows\\system32\\svchost.exe -k rpcss"}
    assert "core Windows service" in M.check(svc, "stop", ENV)
    win = {"kind": "service", "name": "Spooler", "command": "C:\\Windows\\System32\\spoolsv.exe", "image": "C:\\Windows\\System32\\spoolsv.exe"}
    assert M.check(win, "restart", ENV) is None
    assert "Windows' own" in M.check(win, "delete", ENV) and "Windows' own" in M.check(win, "disable", ENV)
    third = {"kind": "service", "name": "FooSvc", "command": "C:\\Program Files\\Foo\\foo.exe", "image": "C:\\Program Files\\Foo\\foo.exe"}
    assert M.check(third, "delete", ENV) is None
    ms_task = {"kind": "task", "folder": "\\Microsoft\\Windows\\Defrag\\", "name": "ScheduledDefrag", "state": "Ready"}
    assert "built-in" in M.check(ms_task, "delete", ENV) and M.check(ms_task, "run", ENV) is None
    assert "already" in M.check({"kind": "task", "folder": "\\", "name": "x", "enabled": False}, "disable", ENV)
    assert "NetworkTools itself" in M.check({"kind": "run_value", "name": "NT", "command": "powershell -File D:\\Projects\\NetworkTools\\start.ps1"}, "delete")
    os_run = {"kind": "run_value", "name": "SecurityHealth", "approved": "x", "command": "C:\\Windows\\system32\\SecurityHealthSystray.exe", "os_file": True}
    assert "part of Windows" in M.check(os_run, "delete") and M.check(os_run, "disable") is None
    assert "no on/off switch" in M.check({"kind": "run_value", "name": "x", "approved": ""}, "disable")
    for cat in ("Winlogon", "LSA packages", "Boot execute", "Drivers", "WMI"):
        assert M.hands_off(cat)
    assert M.check({"kind": "software", "name": "Foo", "uninstaller": True, "broken": False}, "remove_entry")
    assert M.check({"kind": "software", "name": "Foo", "uninstaller": True, "broken": True}, "remove_entry") is None


def test_autorun_items_from_persistence_entries():
    e = {"category": "Run keys", "location": "HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "name": "Up",
         "command": "C:\\gone\\up.exe", "missing": True, "broken": True, "enabled": True}
    it = M.autorun_item(e)
    assert it["kind"] == "run_value" and it["key"] == RUN and it["approved"].endswith("StartupApproved\\Run") and it["broken"]
    d = M.describe(it)
    acts = {a["id"]: a for a in d["actions"]}
    assert acts["delete"]["blocked"] is None and "already enabled" in acts["enable"]["blocked"]
    svc = M.autorun_item({"category": "Services", "location": "x", "name": "Foo (Foo Service)", "key": "Foo", "command": "c:\\a.exe"})
    assert svc["kind"] == "service" and svc["name"] == "Foo" and svc["display"] == "Foo (Foo Service)"
    hj = M.autorun_item({"category": "Image hijack", "location": "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
                         "name": "sethc.exe", "command": "cmd.exe"})
    assert hj["kind"] == "ifeo" and hj["key"].endswith("Image File Execution Options\\sethc.exe") and hj["value"] == "Debugger"
    assert M.autorun_item({"category": "Image hijack", "location": "SilentProcessExit", "name": "x.exe", "command": "y"})["kind"] == "silent_exit"
    assert M.autorun_item({"category": "Winlogon", "location": "x", "name": "Shell", "command": "explorer.exe"}) is None
    task = M.autorun_item({"category": "Scheduled tasks", "location": "\\Vendor\\", "name": "Upd", "command": "x", "state": "Ready"})
    assert task["kind"] == "task" and task["folder"] == "\\Vendor\\"


def test_startup_rows_from_windows_artifacts():
    it = M.startup_item({"name": "Tool", "command": "Tool.lnk", "location": "Startup", "file_name": "Tool.lnk"}, ENV)
    assert it["kind"] == "startup_file" and it["name"] == "Tool.lnk" and it["folder"].startswith(ENV["APPDATA"])
    it = M.startup_item({"name": "OneDrive", "command": "x", "location": "HKU\\S-1-5-21-9\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"}, ENV)
    assert it["kind"] == "run_value" and it["key"].startswith("HKU\\S-1-5-21-9")
    assert M.startup_item({"name": "x", "command": "y", "location": "Startup", "file_name": ""}, ENV) is None


def test_broken_and_failed_detection():
    assert A.task_failed(1) and A.task_failed(0x80070002) and not A.task_failed(0) and not A.task_failed(0x41303)
    assert not A.task_failed(None) and not A.task_failed(0x800710E0)
    assert A.service_failed({"state": "Stopped", "exit_code": 1067}) and not A.service_failed({"state": "Stopped", "exit_code": 1077})
    e = A.judge({"category": "Scheduled tasks", "name": "x", "command": "C:\\a.exe", "image": "C:\\a.exe", "file": "C:\\a.exe",
                 "sig_status": "Valid", "signer": "X", "last_result": 2147942402})
    assert e["broken"] and "Last run failed" in {f["short"] for f in e["flags"]}
    e = A.judge({"category": "Run keys", "name": "x", "command": "C:\\a.exe", "file": "C:\\a.exe", "missing": True})
    assert e["broken"]
    assert M.software_broken("C:\\Program Files\\Gone\\uninst.exe", "", exists=lambda p: False)
    assert not M.software_broken("MsiExec.exe /X{11111111-2222-3333-4444-555555555555}", "", exists=lambda p: False)
    assert not M.software_broken('"C:\\Program Files\\Foo\\uninst.exe" /S', "", exists=lambda p: True)
    assert M.software_broken("", "C:\\Program Files\\Gone", exists=lambda p: False)
    assert M.uninstall_argv("MsiExec.exe /I{11111111-2222-3333-4444-555555555555}") == ["msiexec.exe", "/x", "{11111111-2222-3333-4444-555555555555}"]
    assert M.uninstall_argv('"C:\\Program Files\\Foo\\uninst.exe" /S') == ["C:\\Program Files\\Foo\\uninst.exe", "/S"]


def test_plans_describe_backup_and_admin(monkeypatch):
    monkeypatch.setattr(config, "is_admin", lambda: False)
    p = M.plan({"kind": "service", "name": "FooSvc", "command": "C:\\Program Files\\Foo\\foo.exe"}, "delete", ENV)
    assert p["backup"] and p["needs_admin"] and any("administrator" in w for w in p["warnings"])
    assert any(s.startswith("sc.exe delete FooSvc") for s in p["steps"]) and p["destructive"]
    p = M.plan({"kind": "run_value", "key": RUN, "name": "Up", "command": "x"}, "delete")
    assert not p["needs_admin"] and "Delete its on/off switch" in p["steps"][-1] and p["blocked"] is None
    p = M.plan({"kind": "task", "folder": "\\", "name": "Upd", "command": "x"}, "delete")
    assert "Export-ScheduledTask" in p["steps"][1]


# ---- running, with PowerShell replaced ---------------------------------------------------------------------------
@pytest.fixture
def fake(tmp_path, monkeypatch):
    calls = []

    def run_ps(params, timeout=120):
        calls.append(params)
        if params.get("backup") and params["op"] in ("reg_value_delete", "task", "key_delete", "reg_export"):
            (__import__("pathlib").Path(params["backup"]) / "data.txt").write_text("saved")
        if params["op"] == "software_read":
            return {"ok": True, "name": "Gone app", "uninstall": "C:\\Program Files\\Gone\\uninst.exe", "location": ""}
        return {"ok": True, "message": "done " + params["op"]}

    monkeypatch.setattr(M, "run_ps", run_ps)
    monkeypatch.setattr(config, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(config, "is_admin", lambda: True)
    return calls


def test_delete_keeps_a_backup_and_restores(fake, tmp_path):
    r = M.run({"kind": "run_value", "key": RUN, "name": "Up", "command": "C:\\gone\\up.exe", "approved": "x", "exact": True}, "delete")
    assert r["ok"] and r["backup"]
    op = fake[-1]
    assert op["op"] == "reg_value_delete" and op["key"].startswith("Registry::HKEY_CURRENT_USER") and op["expect"] == "C:\\gone\\up.exe"
    bl = M.list_backups()
    assert len(bl) == 1 and bl[0]["item"]["name"] == "Up" and not bl[0]["restored"] and bl[0]["label"].startswith("Delete")
    r = M.restore(bl[0]["id"])
    assert r["ok"] and fake[-1]["op"] == "reg_value_restore"
    assert M.list_backups()[0]["restored"]
    with pytest.raises(M.ManageError, match="already restored"):
        M.restore(bl[0]["id"])
    M.delete_backup(bl[0]["id"])
    assert M.list_backups() == []
    with pytest.raises(M.ManageError):
        M.restore("../../etc")


def test_failed_action_leaves_no_backup(fake, monkeypatch):
    def boom(params, timeout=120):
        raise M.ManageError("It is no longer there.")

    monkeypatch.setattr(M, "run_ps", boom)
    with pytest.raises(M.ManageError):
        M.run({"kind": "task", "folder": "\\", "name": "Upd", "command": "x"}, "delete")
    assert M.list_backups() == []


def test_refused_actions_do_nothing(fake):
    with pytest.raises(M.ManageError, match="built-in"):
        M.run({"kind": "task", "folder": "\\Microsoft\\Windows\\X\\", "name": "Y"}, "delete")
    assert fake == []


def test_leftover_program_entry_is_removed_with_backup(fake, monkeypatch):
    monkeypatch.setattr(M.os.path, "exists", lambda p: False)
    key = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Gone"
    r = M.run({"kind": "software", "key": key, "name": "Gone app", "uninstaller": True, "broken": True}, "remove_entry")
    assert r["backup"] and fake[-1]["op"] == "key_delete" and fake[-1]["regkey"] == key


def test_ps_errors_are_readable():
    assert "administrator" in M.ps_error("Requested registry access is not allowed.")
    assert M.ps_error("CHANGED: It now runs 'x', not what was shown.").endswith("Run the check again first.")


def test_api(tmp_path, monkeypatch, fake):
    with TestClient(create_app(db_path=tmp_path / "a.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        r = c.post("/api/manage/plan", json={"item": {"kind": "service", "name": "RpcSs", "command": "svchost.exe"}, "action": "stop"})
        assert r.status_code == 200 and "core Windows" in r.json()["blocked"]
        r = c.post("/api/manage/run", json={"item": {"kind": "service", "name": "RpcSs"}, "action": "stop"})
        assert r.status_code == 400 and "core Windows" in r.json()["detail"]
        r = c.post("/api/manage/plan", json={"item": {"kind": "run_value", "key": "HKLM\\SAM", "name": "x"}, "action": "delete"})
        assert r.status_code == 400
        r = c.post("/api/manage/run", json={"item": {"kind": "run_value", "key": RUN, "name": "Up", "command": "x"}, "action": "delete"})
        assert r.status_code == 200 and r.json()["backup"]
        bl = c.get("/api/manage/backups").json()
        assert len(bl) == 1
        assert c.post(f"/api/manage/backups/{bl[0]['id']}/restore").json()["ok"]
        assert c.delete(f"/api/manage/backups/{bl[0]['id']}").json()["deleted"]
        assert c.delete("/api/captures/abcdef12/file").status_code == 404
        (tmp_path / "captures").mkdir(exist_ok=True)
        (tmp_path / "captures" / "capture-abcdef12.pcapng").write_bytes(b"x")
        assert c.delete("/api/captures/abcdef12/file").json()["deleted"]
        assert not (tmp_path / "captures" / "capture-abcdef12.pcapng").exists()
