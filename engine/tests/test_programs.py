"""External programs: the shared list, Browse overrides, rpcclient through WSL, and the install items."""

import os

import pytest
from fastapi.testclient import TestClient

from networktools import plugins, programs, progpaths, winactions
from networktools.main import create_app
from networktools.plugins import install

TOKEN = "test-token"


@pytest.fixture(autouse=True)
def no_overrides():
    progpaths.load({})
    programs.forget_wsl()
    yield
    progpaths.load({})
    programs.forget_wsl()


@pytest.fixture
def client(tmp_path):
    app = create_app(db_path=tmp_path / "api.db", token=TOKEN)
    with TestClient(app) as c:
        c.headers["x-nt-token"] = TOKEN
        yield c


def test_every_program_has_a_way_and_used_by_real_tools():
    ids = {t.id for t in plugins.all_tools()} | {"watch"}
    for p in programs.PROGRAMS:
        assert p.enables.endswith(".") and len(p.enables) < 140
        assert p.ways, p.id
        assert set(p.used_by) <= ids, p.id
        for w in p.ways:
            assert w.install or w.link or w.steps, (p.id, w.title)
            if w.install:
                assert w.install in install.LABELS, (p.id, w.install)
            if w.link:
                assert w.link.startswith("https://"), w.link
        assert sum(w.recommended for w in p.ways) <= 1


def test_tools_point_at_known_programs():
    for t in plugins.all_tools():
        for pid in t.needs_programs + t.extra_programs:
            assert pid in programs.BY_ID, (t.id, pid)


def test_npcap_is_not_a_winget_item():
    assert "npcap" not in winactions.WINGET_IDS
    assert install.InstallComponent().clean({"item": "npcap"})["item"] == "wireshark"


def test_winget_argv_for_new_items():
    assert winactions.winget_install_argv("chrome")[:4] == ["winget", "install", "--id", "Google.Chrome"]
    assert "--interactive" in winactions.winget_install_argv("wireshark")
    with pytest.raises(winactions.ActionError):
        winactions.winget_install_argv("npcap")


def test_wsl_install_items():
    import base64
    import re
    script = install.wsl_install_argv(r"C:\Data\it's\wsl.log")[-1]
    assert "RunAs" in script and "NT-ELEVATION-FAILED" in script
    inner = base64.b64decode(re.search(r"'-EncodedCommand','([A-Za-z0-9+/=]+)'", script).group(1)).decode("utf-16-le")
    assert "wsl.exe --install -d Ubuntu --no-launch" in inner and "WSL_UTF8" in inner
    assert "'C:\\Data\\it''s\\wsl.log'" in inner  # quote doubled for PowerShell
    argv = install.rpcclient_wsl_argv("wsl.exe")
    assert argv[:3] == ["wsl.exe", "-u", "root"] and "smbclient" in argv[-1]


def test_override_finds_sibling_exe(tmp_path):
    folder = tmp_path / "Wireshark"
    folder.mkdir()
    (folder / "Wireshark.exe").write_text("x")
    (folder / "dumpcap.exe").write_text("x")
    progpaths.put("wireshark", str(folder / "Wireshark.exe"))
    assert progpaths.exe("wireshark", "dumpcap.exe") == str(folder / "dumpcap.exe")
    progpaths.put("wireshark", str(folder))
    assert progpaths.exe("wireshark", "Wireshark.exe") == str(folder / "Wireshark.exe")
    progpaths.put("wireshark", str(tmp_path / "gone" / "dumpcap.exe"))
    assert progpaths.exe("wireshark", "dumpcap.exe") is None
    assert progpaths.exe("nmap", "nmap.exe") is None


def test_finders_use_override(tmp_path):
    from networktools.capture import find_dumpcap
    from networktools.plugins.port_scan import find_nmap
    from networktools.recovery import find_photorec

    (tmp_path / "nmap.exe").write_text("x")
    (tmp_path / "dumpcap.exe").write_text("x")
    (tmp_path / "photorec_win.exe").write_text("x")
    progpaths.load({"nmap": str(tmp_path / "nmap.exe"), "wireshark": str(tmp_path / "dumpcap.exe"),
                    "testdisk": str(tmp_path / "photorec_win.exe")})
    assert find_nmap() == str(tmp_path / "nmap.exe")
    assert find_dumpcap() == str(tmp_path / "dumpcap.exe")
    assert find_photorec() == str(tmp_path / "photorec_win.exe")


def test_rpcclient_override_and_wsl(tmp_path, monkeypatch):
    monkeypatch.setattr(programs, "wsl_exe", lambda: r"C:\Windows\System32\wsl.exe")
    monkeypatch.setattr(programs.shutil, "which", lambda name: None)
    monkeypatch.setattr(programs, "rpcclient_places", lambda: [])
    programs._WSL_CACHE.update(at=10**12, path="/usr/bin/rpcclient")  # a fresh cached answer from WSL
    assert programs.find_rpcclient() == "WSL: /usr/bin/rpcclient"
    assert programs.rpcclient_argv() == [r"C:\Windows\System32\wsl.exe", "-e", "/usr/bin/rpcclient"]
    exe = tmp_path / "rpcclient.exe"
    exe.write_text("x")
    progpaths.put("rpcclient", str(exe))
    assert programs.rpcclient_argv() == [str(exe)]


def test_rpcclient_common_places(tmp_path, monkeypatch):
    exe = tmp_path / "rpcclient.exe"
    exe.write_text("x")
    monkeypatch.setattr(programs.config, "IS_WINDOWS", True)
    monkeypatch.setattr(programs.shutil, "which", lambda name: None)
    monkeypatch.setattr(programs, "rpcclient_places", lambda: [str(tmp_path / "missing.exe"), str(exe)])
    monkeypatch.setattr(programs, "wsl_exe", lambda: None)
    assert programs.find_rpcclient() == str(exe)


def test_quick_find_never_waits_for_wsl(monkeypatch):
    calls = []
    monkeypatch.setattr(programs, "wsl_exe", lambda: "wsl.exe")
    monkeypatch.setattr(programs.shutil, "which", lambda name: None)
    monkeypatch.setattr(programs, "rpcclient_places", lambda: [])
    monkeypatch.setattr(programs, "_check_wsl_in_background", lambda: calls.append(1))
    monkeypatch.setattr(programs.threading, "Thread", lambda target, daemon: type("T", (), {"start": lambda self: target()})())
    assert programs.find("rpcclient", quick=True) is None
    assert calls == [1]


def test_check_path(tmp_path):
    exe = tmp_path / "rpcclient.exe"
    exe.write_text("x")
    assert programs.check_path("rpcclient", f'"{exe}"') == str(exe)
    with pytest.raises(ValueError, match="Choose rpcclient.exe"):
        other = tmp_path / "notepad.exe"
        other.write_text("x")
        programs.check_path("rpcclient", str(other))
    with pytest.raises(ValueError, match="not found"):
        programs.check_path("rpcclient", str(tmp_path / "nope" / "rpcclient.exe"))
    with pytest.raises(ValueError, match="driver"):
        programs.check_path("npcap", str(exe))


def test_describe_lists_missing_extras(monkeypatch):
    monkeypatch.setattr(programs, "find", lambda pid, quick=False: None)
    d = plugins.get("port_scan").describe()
    assert d["ready"] and d["needs"] == [{"id": "nmap", "required": False}]


def test_programs_api_and_path(client, tmp_path):
    r = client.get("/api/programs").json()
    ids = [p["id"] for p in r["programs"]]
    assert ids == ["nmap", "npcap", "wireshark", "testdisk", "winfr", "browser", "rpcclient"]
    rpc = next(p for p in r["programs"] if p["id"] == "rpcclient")
    assert [u["name"] for u in rpc["used_by"]] == ["Host dossier"]
    assert any("Cygwin" in w["title"] for w in rpc["ways"])
    exe = tmp_path / "rpcclient.exe"
    exe.write_text("x")
    r = client.put("/api/programs/rpcclient/path", json={"path": str(exe)})
    assert r.status_code == 200 and r.json()["found"] == str(exe) and r.json()["custom"] == str(exe)
    assert client.put("/api/programs/rpcclient/path", json={"path": str(tmp_path / "x.exe")}).status_code == 400
    assert client.delete("/api/programs/rpcclient/path").json()["custom"] is None
    assert client.delete("/api/programs/nothing/path").status_code == 404


def test_program_paths_survive_restart(tmp_path):
    exe = tmp_path / "nmap.exe"
    exe.write_text("x")
    app = create_app(db_path=tmp_path / "keep.db", token=TOKEN)
    with TestClient(app) as c:
        c.headers["x-nt-token"] = TOKEN
        assert c.put("/api/programs/nmap/path", json={"path": str(exe)}).status_code == 200
    progpaths.load({})
    app = create_app(db_path=tmp_path / "keep.db", token=TOKEN)
    with TestClient(app) as c:
        assert progpaths.get("nmap") == str(exe)
        assert os.path.isfile(progpaths.get("nmap"))


@pytest.mark.parametrize("text,want", [
    ("A distribution with the supplied name already exists.\nError code: Wsl/InstallDistro/ERROR_ALREADY_EXISTS", "already"),
    ("NT-ELEVATION-FAILED: The operation was canceled by the user.", "admin prompt"),
    ("Error code: Wsl/0x80370102", "virtualization"),
    ("The requested operation requires a reboot.", "restart"),
    ("Error: 0x80072ee7", "download"),
    ("something new", ""),
])
def test_explain_wsl(text, want):
    got = install.explain_wsl(text)
    assert (got == want) if want in ("already", "") else (want in got.lower())


def test_wsl_text_decodes_utf16_and_utf8():
    assert programs.wsl_text("Ubuntu\r\n".encode("utf-16-le")).strip() == "Ubuntu"
    assert programs.wsl_text(b"\xff\xfe" + "Ubuntu".encode("utf-16-le")) == "Ubuntu"
    assert programs.wsl_text("Ubuntu\n".encode()) == "Ubuntu\n"
    assert programs.parse_distros("Ubuntu\ndocker-desktop\n\nDebian\n") == ["Ubuntu", "Debian"]


def test_install_wsl_skips_when_a_distro_exists(monkeypatch):
    import asyncio

    logs = []

    class Ctx:
        async def log(self, t):
            logs.append(t)

        async def run_process(self, *a, **k):
            raise AssertionError("must not run wsl --install")

    from networktools import addons

    monkeypatch.setattr(programs, "wsl_exe", lambda: "wsl.exe")
    monkeypatch.setattr(programs, "wsl_rpcclient", lambda fresh=False, wait=True: None)
    monkeypatch.setattr(addons, "wsl_distros", lambda: ["docker-desktop", "Ubuntu"])
    out = asyncio.run(install.InstallComponent()._install_wsl(Ctx()))
    assert "already installed with Ubuntu" in out and "Samba tools" in out
