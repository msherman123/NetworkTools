from networktools.parsers import parse_netsh_interfaces, parse_netsh_wlan
from networktools.plugins.wifi_analyzer import analyze, band_of, overlap_24, security_flags

NETSH = """
SSID 1 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:00:00:01
         Signal             : 80%
         Radio type         : 802.11ax
         Band               : 2.4 GHz
         Channel            : 6
         Bss Load:
             Connected Stations:        4
             Channel Utilization:       200 (78 %)
    BSSID 2                 : aa:bb:cc:00:00:02
         Signal             : 60%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 44
SSID 2 :
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:00:00:03
         Signal             : 40%
         Channel            : 1
SSID 3 : HomeNet
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : de:ad:be:ef:00:01
         Signal             : 90%
         Channel            : 4
SSID 4 : OldCafe
    Authentication          : WPA-Personal
    Encryption              : TKIP
    BSSID 1                 : 12:34:56:78:9a:bc
         Signal             : 30%
         Channel            : 11
"""

IFACES = """
    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : connected
    SSID                   : HomeNet
    AP BSSID               : aa:bb:cc:00:00:01
    Band                   : 2.4 GHz
    Channel                : 6
    Receive rate (Mbps)    : 286.8
    Signal                 : 80%
"""


def test_parse_load_and_interfaces():
    aps = parse_netsh_wlan(NETSH)
    assert aps[0]["stations"] == 4 and aps[0]["utilization_pct"] == 78
    c = parse_netsh_interfaces(IFACES)[0]
    assert c["bssid"] == "AA:BB:CC:00:00:01" and c["channel"] == 6 and c["signal_pct"] == 80 and c["state"] == "connected"


def test_analyze_flags_channels_and_history():
    aps1 = parse_netsh_wlan(NETSH)
    aps2 = parse_netsh_wlan(NETSH.replace("80%", "70%"))
    r = analyze([{"t": 0, "aps": aps1}, {"t": 5, "aps": aps2}], parse_netsh_interfaces(IFACES))
    by = {a["bssid"]: a for a in r["aps"]}
    home = by["AA:BB:CC:00:00:01"]
    assert home["mine"] and home["signal"] == 70 and home["signal_max"] == 80 and home["history"] == [[0, 80], [5, 70]]
    texts = lambda b: " | ".join(f["text"] for f in by[b]["flags"])
    assert "evil twin" in texts("DE:AD:BE:EF:00:01") and "Open network" in texts("DE:AD:BE:EF:00:01")
    assert "Hidden network" in texts("AA:BB:CC:00:00:03")
    assert "TKIP" in texts("12:34:56:78:9A:BC") and "WPA (version 1)" in texts("12:34:56:78:9A:BC")
    assert "78% busy" in texts("AA:BB:CC:00:00:01")
    ch6 = next(c for c in r["channels"]["2.4 GHz"] if c["channel"] == 6)
    assert ch6["aps"] == 1 and ch6["overlapping"] == 1 and ch6["mine"]  # channel 4 overlaps 6
    assert r["recommend"]["2.4 GHz"] in (1, 6, 11) and r["recommend"]["2.4 GHz"] != 6
    assert [c["channel"] for c in r["channels"]["5 GHz"]] == [44]


def test_helpers():
    assert band_of({"channel": 11}) == "2.4 GHz" and band_of({"channel": 36}) == "5 GHz" and band_of({"band": "6 GHz", "channel": 5}) == "6 GHz"
    assert overlap_24(1, 4) and not overlap_24(1, 6)
    assert security_flags("WPA3-Personal", "CCMP") == [("ok", "WPA3")]
