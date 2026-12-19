import socket
import struct

from networktools import netusage


def _ev4(pid, size, d, s):
    return struct.pack("<II", pid, size) + socket.inet_aton(d) + socket.inet_aton(s) + struct.pack(">HH", 443, 50000) + b"\0" * 16


def test_parse_event_ipv4_and_ipv6():
    assert netusage.parse_event(10, _ev4(1200, 1500, "142.250.1.1", "192.168.1.5")) == (1200, 1500, "TCP", "tx", "142.250.1.1", "192.168.1.5")
    assert netusage.parse_event(43, _ev4(7, 90, "192.168.1.5", "192.168.1.1"))[2:4] == ("UDP", "rx")
    v6 = struct.pack("<II", 9, 64) + socket.inet_pton(socket.AF_INET6, "2606:4700::1") + socket.inet_pton(socket.AF_INET6, "fe80::1") + b"\0" * 8
    assert netusage.parse_event(27, v6) == (9, 64, "TCP", "rx", "2606:4700::1", "fe80::1")
    assert netusage.parse_event(12, _ev4(1, 1, "1.1.1.1", "2.2.2.2")) is None
    assert netusage.parse_event(10, b"\0" * 10) is None


def test_meter_window_and_rank():
    m = netusage.Meter()
    m.own = {"192.168.1.5"}
    t = 1000.0
    for i in range(10):
        m.add(t + i, 100, 1_000_000, "rx", "142.250.1.1", "192.168.1.5")    # chrome download
        m.add(t + i, 101, 10_000, "tx", "142.250.1.2", "192.168.1.5")       # second chrome process
        m.add(t + i, 200, 200_000, "tx", "192.168.1.5", "192.168.1.30")     # remote picked from the non-own side
        m.add(t + i, 300, 999, "tx", "127.0.0.1", "127.0.0.1")              # loopback left out
    m.add(t + 10.5, 100, 5_000_000, "rx", "142.250.1.1", "192.168.1.5")    # current partial second left out
    per = m.window(t + 10.5, 10)
    names = {100: {"name": "chrome.exe", "exe": ""}, 101: {"name": "chrome.exe", "exe": ""}, 200: {"name": "backup.exe", "exe": ""}}
    out = netusage.rank(per, 10, names)
    assert [a["process"] for a in out] == ["chrome.exe", "backup.exe"]
    c, b = out
    assert c["rx_bps"] == 1_000_000 and c["tx_bps"] == 10_000 and c["pids"] == [100, 101] and c["internet_bps"] == 1_010_000
    assert c["top"][0] == {"ip": "142.250.1.1", "scope": "internet", "bps": 1_000_000}
    assert b["top"][0]["ip"] == "192.168.1.30" and b["lan_bps"] == 200_000


def test_snapshot_off_windows_says_why(monkeypatch):
    from networktools import config

    monkeypatch.setattr(config, "IS_WINDOWS", False)  # on Windows the real trace would start
    assert netusage.snapshot()["mode"] == "unavailable"
