"""Review batch 4 part 2: hardening check, serial console, Bluetooth paired devices and GATT explorer."""

import asyncio
import json

import pytest

from networktools import btclassic, config, hardening, manage, serialterm, sshterm
from networktools.plugins import get as get_tool

GOOD = {"fw": [{"Name": "Domain", "Enabled": True}, {"Name": "Private", "Enabled": True}, {"Name": "Public", "Enabled": True}],
        "llmnr": 0, "netbios": [{"Description": "Wi-Fi", "SettingID": "{11111111-2222-3333-4444-555555555555}", "Option": 2}],
        "smb1": False, "smbsign": True, "rdp_off": 1, "nla": 1, "guest": {"Name": "Guest", "SID": "S-1-5-21-1-2-3-501", "Enabled": False},
        "uac": 1, "autorun": 255, "remreg": {"Status": "Stopped", "StartType": "Disabled"}, "wdigest": None, "bitlocker": "On",
        "defender": {"RealTime": True, "Antivirus": True, "SigAge": 1}}


def bad_settings():
    s = json.loads(json.dumps(GOOD))
    s["fw"][2]["Enabled"] = False
    s["llmnr"] = None
    s["netbios"][0]["Option"] = 0
    s["smb1"] = True
    s["guest"]["Enabled"] = True
    s["remreg"] = {"Status": "Running", "StartType": "Automatic"}
    s["wdigest"] = 1
    s["rdp_off"] = 0
    s["nla"] = 0
    return s


def test_hardening_judge_good_and_bad():
    rows = {r["id"]: r for r in hardening.judge(GOOD)}
    assert all(r["status"] in ("ok", "info") for r in rows.values()), [r for r in rows.values() if r["status"] not in ("ok", "info")]
    assert not any(r["fix"] for r in rows.values())
    rows = {r["id"]: r for r in hardening.judge(bad_settings())}
    for cid in ("firewall", "smb1", "guest", "wdigest", "nla"):
        assert rows[cid]["status"] == "bad" and rows[cid]["fix"], cid
    for cid in ("llmnr", "netbios", "remreg"):
        assert rows[cid]["status"] == "warn" and rows[cid]["fix"], cid
    assert "Public" in rows["firewall"]["current"]


def test_hardening_plans_put_old_values_back():
    s = bad_settings()
    fix, undo = hardening.plan("llmnr", s)
    assert "EnableMulticast" in fix and "-Value 0" in fix and "Remove-ItemProperty" in undo
    fix, undo = hardening.plan("wdigest", s)
    assert "-Value 0" in fix and "-Value 1" in undo
    fix, undo = hardening.plan("firewall", s)
    assert "Public -Enabled False" in undo and "Domain -Enabled True" in undo
    fix, undo = hardening.plan("netbios", s)
    assert "NetbiosOptions" in fix and "-Value 2" in fix and "-Value 0" in undo
    fix, undo = hardening.plan("guest", s)
    assert "Disable-LocalUser -SID 'S-1-5-21-1-2-3-501'" == fix and "Enable-LocalUser" in undo
    fix, undo = hardening.plan("remreg", s)
    assert "Disabled" in fix and "Automatic" in undo and "Start-Service" in undo
    with pytest.raises(hardening.HardeningError):
        hardening.plan("defender", s)
    s["netbios"][0]["SettingID"] = "x'; Remove-Item C:\\ -Recurse; '"
    with pytest.raises(hardening.HardeningError):
        hardening.plan("netbios", s)


def test_hardening_fix_backs_up_and_undo_restores(tmp_path, monkeypatch):
    monkeypatch.setenv("NETWORKTOOLS_DATA", str(tmp_path))
    monkeypatch.setattr(config, "IS_WINDOWS", True)
    monkeypatch.setattr(config, "is_admin", lambda: True)
    state = {"s": bad_settings()}
    ran = []

    def runner(script):
        ran.append(script)
        if "Set-ItemProperty" in script and "WDigest" in script:
            state["s"]["wdigest"] = 0 if "-Value 0" in script else 1
        return 0, ""

    monkeypatch.setattr(hardening, "run_ps", runner)
    r = hardening.fix("wdigest", runner=runner, collector=lambda: json.loads(json.dumps(state["s"])))
    assert r["ok"] and r["row"]["status"] == "ok" and r["backup"]
    backups = manage.list_backups()
    assert backups and backups[0]["kind"] == "hardening"
    out = manage.restore(r["backup"])
    assert out["ok"] and state["s"]["wdigest"] == 1
    with pytest.raises(hardening.HardeningError):
        hardening.fix("wdigest", runner=runner, collector=lambda: GOOD)


def test_hardening_fix_refused_off_windows_or_without_admin(monkeypatch):
    monkeypatch.setattr(config, "IS_WINDOWS", False)
    with pytest.raises(hardening.HardeningError, match="Windows"):
        hardening.fix("llmnr")
    monkeypatch.setattr(config, "IS_WINDOWS", True)
    monkeypatch.setattr(config, "is_admin", lambda: False)
    with pytest.raises(hardening.HardeningError, match="administrator"):
        hardening.fix("llmnr")


def test_hardening_tool_registered():
    t = get_tool("hardening_check")
    assert t.section == "thispc" and t.view == "hardening" and t.windows_only


# ---- serial -----------------------------------------------------------------------------------------------------
def test_serial_settings_checked():
    s = serialterm.check_settings({"port": "COM3", "baud": 115200})
    assert s["data_bits"] == 8 and s["parity"] == "none" and serialterm.label(s) == "115200 8-N-1"
    s = serialterm.check_settings({"port": "COM12", "baud": 9600, "parity": "even", "data_bits": 7, "stop_bits": "2", "flow": "rtscts"})
    assert serialterm.label(s) == "9600 7-E-2 RTS/CTS"
    s = serialterm.check_settings({"port": "COM1", "flow": "dsrdtr"})
    assert s["flow"] == "dsrdtr" and serialterm.label(s).endswith("DSR/DTR")
    for bad in ({"port": "COM3; del"}, {"port": "COM3", "baud": 10}, {"port": "COM3", "data_bits": 9}, {"port": "COM3", "parity": "x"}):
        with pytest.raises(serialterm.SerialError):
            serialterm.check_settings(bad)


def test_serial_score_prefers_text():
    assert serialterm.score(b"Router>\r\nPassword: ") > 0.7
    assert serialterm.score(bytes([0xF0, 0x80, 0x00, 0xFE, 0x7F, 0x99] * 10)) < 0.3
    assert serialterm.score(b"") == 0


class FakePort:
    def __init__(self, cfg, replies):
        self.reply = replies.get(cfg["baud"], b"")
        self.closed = False
        self.written = b""

    def reset_input_buffer(self):
        pass

    def write(self, b):
        self.written += b

    def flush(self):
        pass

    def read(self, n):
        out, self.reply = self.reply[:n], self.reply[n:]
        return out

    def close(self):
        self.closed = True


def test_serial_detect_baud_ranks_readable_speed_first():
    replies = {9600: b"\r\nSwitch>", 115200: bytes([0xE0, 0x00, 0xFC, 0x1C] * 5)}
    res = serialterm.detect_baud({"port": "COM3", "baud": 0, "data_bits": 8, "parity": "none", "stop_bits": "1", "flow": "none"},
                                 bauds=[115200, 9600, 19200], listen=0.05, opener=lambda c: FakePort(c, replies))
    assert res[0]["baud"] == 9600 and "Switch>" in res[0]["sample"]
    assert res[-1]["bytes"] == 0


def test_serial_channel_newline_and_session_info():
    p = FakePort({"baud": 9600}, {9600: b"hello"})
    p.in_waiting = 5
    p.send_break = lambda d: None
    ch = serialterm.SerialChannel(p, "crlf")
    ch.send(b"show ver\r")
    assert p.written == b"show ver\r\n"
    assert ch.recv(100) == b"hello"
    sess = sshterm.Session("x", "COM3", serialterm._Client(ch), ch)
    sess.serial = "COM3"
    assert sess.info()["kind"] == "serial"
    ch.close()
    assert ch.recv(10) == b""


def test_serial_ports_described():
    class P:
        device, description, manufacturer, vid, pid, serial_number = "COM4", "USB Serial Port (COM4)", "FTDI", 0x0403, 0x6001, "A1"
    d = serialterm.describe_port(P())
    assert d["chip"] == "FTDI" and d["usb"] == "0403:6001" and "9600" in d["hint"]


# ---- Bluetooth -------------------------------------------------------------------------------------------------
def test_bt_classic_paired_devices_parsed():
    data = {"devices": [
        {"Id": "BTHENUM\\DEV_A0B1C2D3E4F5\\7&1&0&BLUETOOTHDEVICE_A0B1C2D3E4F5", "Name": "WH-1000XM4", "Status": "OK",
         "Props": {btclassic.PROP + " 10": "2360344"}},
        {"Id": "BTHENUM\\{0000110b-0000-1000-8000-00805f9b34fb}_LOCALMFG&000f\\7&2a3d5b0f&0&A0B1C2D3E4F5_C00000000", "Name": "Audio", "Status": "OK"},
        {"Id": "BTHENUM\\{0000111e-0000-1000-8000-00805f9b34fb}_LOCALMFG&000f\\7&2a3d5b0f&0&A0B1C2D3E4F5_C00000000", "Name": "HF", "Status": "OK"},
        {"Id": "BTHLE\\DEV_112233445566\\7&abc&0&112233445566", "Name": "MX Master 3", "Status": "Unknown", "Props": {}},
    ]}
    rows = {r["address"]: r for r in btclassic.parse_devices(data)}
    head = rows["A0:B1:C2:D3:E4:F5"]
    assert head["name"] == "WH-1000XM4" and head["type"] == "Classic" and head["present"] == "OK"
    assert head["kind"] == "Headphones" and "Audio sink (A2DP)" in head["services"] and "Hands-free" in head["services"]
    mouse = rows["11:22:33:44:55:66"]
    assert mouse["type"] == "LE" and mouse["present"] == "Info" and mouse["status_text"] == "Paired, not present"


def test_cod_kinds():
    assert btclassic.cod_kind(0x240418) == "Headphones"
    assert btclassic.cod_kind(0x5A020C) == "Smartphone"
    assert btclassic.cod_kind(0x000540) == "Keyboard"
    assert btclassic.cod_kind(None) == ""


def test_gatt_decoding():
    u = lambda n: f"0000{n:04x}-0000-1000-8000-00805f9b34fb"
    assert btclassic.decode(u(0x2A19), b"\x57") == "87%"
    assert btclassic.decode(u(0x2A29), b"Acme\x00") == "Acme"
    assert "vendor 0x004C" in btclassic.decode(u(0x2A50), bytes([2, 0x4C, 0, 0x20, 0x02, 0x01, 0x05]))
    assert btclassic.decode(u(0x2A01), (3 << 6).to_bytes(2, "little")) == "Watch"
    assert btclassic.decode("12345678-1234-1234-1234-123456789abc", b"\x01\x02") == "01 02"
    assert btclassic.uuid_name(u(0x180F), btclassic.GATT_SERVICES) == "Battery"
    assert btclassic.uuid_name("12345678-1234-1234-1234-123456789abc", btclassic.GATT_SERVICES) == "Vendor-specific"


def test_gatt_explorer_rejects_bad_address():
    from networktools.plugins.base import ToolError

    t = get_tool("gatt_explorer")
    with pytest.raises(ToolError):
        asyncio.run(t.run(None, {"address": "not-a-mac"}))


def test_serial_probe_and_port_options():
    cfg = serialterm.check_settings({"port": "COM3", "baud": 9600})
    r = serialterm.probe(cfg, listen=0.05, opener=lambda c: FakePort(c, {9600: b"\r\nRouter>"}))
    assert r["bytes"] == 9 and r["text"] == "Router>" and r["score"] > 0.5
    opts = serialterm.port_options([{"port": "COM4", "description": "USB Serial Port (COM4)", "chip": "FTDI"}])
    assert opts[0]["value"] == "*" and opts[1] == {"value": "COM4", "label": "COM4 · USB Serial Port (COM4) · FTDI"}


def test_serial_ports_tool_test_action(monkeypatch):
    from networktools.plugins.base import ToolError

    seen = {}
    monkeypatch.setattr(serialterm, "list_ports", lambda: [{"port": "COM3", "description": "", "chip": "", "usb": "", "serial_number": "", "hint": ""}])

    def fake_probe(cfg):
        seen.update(cfg)
        return {"bytes": 7, "score": 0.9, "text": "Switch>"}
    monkeypatch.setattr(serialterm, "probe", fake_probe)

    class Ctx:
        async def table(self, *a, **k): pass
        async def log(self, *a, **k): pass

    t = get_tool("serial_ports")
    out = asyncio.run(t.run(Ctx(), {"port": "COM3", "action": "test", "baud": "custom", "custom_baud": 74880, "data_bits": "7",
                                     "parity": "even", "stop_bits": "1", "flow": "dsrdtr"}))
    assert seen["baud"] == 74880 and seen["data_bits"] == 7 and seen["flow"] == "dsrdtr" and "works at 74880 7-E-1 DSR/DTR" in out
    with pytest.raises(ToolError):
        asyncio.run(t.run(Ctx(), {"port": "*", "action": "test"}))
    assert "1 serial port" in asyncio.run(t.run(Ctx(), {"port": "*", "action": "list"}))
