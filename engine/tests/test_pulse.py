from networktools import pulse


def test_ping_ms_windows_and_linux():
    assert pulse.ping_ms("Reply from 1.1.1.1: bytes=32 time=12ms TTL=57") == 12
    assert pulse.ping_ms("Reply from 192.168.1.1: bytes=32 time<1ms TTL=64") == 0.5
    assert pulse.ping_ms("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=9.84 ms") == 9.84
    assert pulse.ping_ms("Request timed out.") is None


def test_group_talkers_busiest_first():
    row = lambda p, ip, pid=1, scope="public", state="Established": {"process": p, "pid": pid, "exe": "", "remote_ip": ip,
                                                                      "remote_scope": scope, "state": state}
    rows = [row("chrome.exe", "142.250.1.1"), row("chrome.exe", "142.250.1.1", 2), row("chrome.exe", "104.16.0.1"),
            row("Teams.exe", "52.112.0.1"), row("svchost.exe", "192.168.1.1", scope="private"),
            row("Teams.exe", "52.112.0.2", state="Time Wait")]
    out = pulse.group_talkers(rows)
    assert [t["process"] for t in out] == ["chrome.exe", "Teams.exe"]
    assert out[0]["connections"] == 3 and out[0]["hosts"] == 2 and out[0]["top"][0] == "142.250.1.1"
    assert out[0]["pids"] == [1, 2]


def _r(proto, local, state, remote="", pid=10, process="svc.exe", scope=None):
    rip = remote.rsplit(":", 1)[0] if remote else None
    return {"protocol": proto, "local": local, "local_port": int(local.rsplit(":", 1)[1]), "state": state, "remote": remote,
            "remote_ip": rip, "remote_scope": scope or ("" if not rip else "private"), "pid": pid, "process": process, "exe": ""}


def test_group_listeners_exposed_first_then_fixed_ports():
    rows = [_r("TCP", "127.0.0.1:9000", "Listen", process="local.exe"),
            _r("TCP", "0.0.0.0:50001", "Listen", process="lsass.exe"),
            _r("TCP", "0.0.0.0:445", "Listen", process="System"),
            _r("TCP", ":::445", "Listen", process="System"),
            _r("TCP", "0.0.0.0:3389", "Listen", process="svchost.exe"),
            _r("TCP", "192.168.1.5:3389", "Established", remote="192.168.1.20:51000", process="svchost.exe"),
            _r("UDP", "0.0.0.0:5353", "", process="chrome.exe")]
    out = pulse.group_listeners(rows)
    assert out["total"] == 5 and out["exposed"] == 4
    assert [(e["protocol"], e["port"]) for e in out["top"]] == [("TCP", 3389), ("TCP", 445), ("UDP", 5353), ("TCP", 50001), ("TCP", 9000)]
    assert out["top"][0]["inbound"] == 1 and out["top"][0]["name"] == "RDP"
    assert out["top"][1]["bound"] == ["0.0.0.0", "::"]
    assert out["top"][-1]["exposed"] is False


def test_group_by_connections_lan_and_internet_skips_own():
    rows = [_r("TCP", "192.168.1.5:50010", "Established", remote="192.168.1.10:443", process="chrome.exe"),
            _r("TCP", "192.168.1.5:50011", "Established", remote="142.250.1.1:443", process="chrome.exe", scope="public"),
            _r("TCP", "192.168.1.5:50012", "Established", remote="142.250.1.1:443", process="chrome.exe", scope="public"),
            _r("TCP", "192.168.1.5:50013", "Established", remote="192.168.1.30:445", process="explorer.exe"),
            _r("TCP", "192.168.1.5:50014", "Time Wait", remote="192.168.1.40:80"),
            _r("TCP", "192.168.1.5:50015", "Established", remote="192.168.1.5:7000")]
    out = pulse.group_by_connections(rows, {"192.168.1.5"})
    assert [a["process"] for a in out] == ["chrome.exe", "explorer.exe"]
    assert out[0]["connections"] == 3 and out[0]["lan"] == 1 and out[0]["internet"] == 2
    assert out[0]["top"][0] == {"ip": "142.250.1.1", "scope": "internet", "connections": 2}


def test_summarize_wifi_one_row_per_name_and_channel_crowding():
    ap = lambda ssid, bssid, sig, ch, band="2.4 GHz": {"ssid": ssid, "bssid": bssid, "auth": "WPA2-Personal", "encryption": "CCMP",
                                                       "signal_pct": sig, "radio": "802.11n", "band": band, "channel": ch}
    aps = [ap("Home", "AA:00:00:00:00:01", 90, 6), ap("Home", "AA:00:00:00:00:02", 40, 36, "5 GHz"),
           ap("Neighbor", "BB:00:00:00:00:01", 70, 6), ap("Cafe", "CC:00:00:00:00:01", 50, 4), ap("", "DD:00:00:00:00:01", 30, 11)]
    connected = [{"state": "connected", "ssid": "Home", "bssid": "AA:00:00:00:00:01", "channel": 6, "band": "2.4 GHz", "signal_pct": 90}]
    out = pulse.summarize_wifi(aps, connected)
    assert out["networks_total"] == 4 and out["aps_total"] == 5
    home = out["top"][0]
    assert home["ssid"] == "Home" and home["mine"] and home["aps"] == 2 and home["same_channel"] == 1 and home["overlapping"] == 1
    assert [n["ssid"] for n in out["top"]] == ["Home", "Neighbor", "Cafe", ""]
    assert out["connected"]["channel"] == 6 and out["connected"]["same_channel"] == 1 and out["connected"]["quietest"] in (1, 11)
