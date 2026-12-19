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
