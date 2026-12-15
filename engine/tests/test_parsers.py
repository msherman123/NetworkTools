from networktools.parsers import parse_neighbors, parse_netsh_wlan, parse_nmap_xml, parse_ping, parse_traceroute

WIN_PING = """
Pinging 192.168.1.1 with 32 bytes of data:
Reply from 192.168.1.1: bytes=32 time=3ms TTL=64
Reply from 192.168.1.1: bytes=32 time<1ms TTL=64
Request timed out.
Reply from 192.168.1.1: bytes=32 time=5ms TTL=64

Ping statistics for 192.168.1.1:
    Packets: Sent = 4, Received = 3, Lost = 1 (25% loss),
"""

LINUX_PING = """PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.
64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=14.2 ms
64 bytes from 8.8.8.8: icmp_seq=2 ttl=117 time=15.8 ms

--- 8.8.8.8 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1001ms
"""

UNREACHABLE = """Pinging 192.168.1.99 with 32 bytes of data:
Reply from 192.168.1.42: Destination host unreachable.

Ping statistics for 192.168.1.99:
    Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),
"""


def test_windows_ping():
    r = parse_ping(WIN_PING)
    assert r["sent"] == 4 and r["received"] == 3 and r["loss_pct"] == 25
    assert r["min_ms"] == 1 and r["max_ms"] == 5


def test_linux_ping():
    r = parse_ping(LINUX_PING)
    assert r["sent"] == 2 and r["received"] == 2 and r["avg_ms"] == 15.0


def test_unreachable_is_not_a_reply():
    assert parse_ping(UNREACHABLE)["received"] == 0


ARP = """
Interface: 192.168.1.42 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           a4-2b-b0-11-22-33     dynamic
  192.168.1.20          00-11-32-aa-bb-cc     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""


def test_arp_table():
    n = parse_neighbors(ARP)
    assert n == [{"ip": "192.168.1.1", "mac": "A4:2B:B0:11:22:33"}, {"ip": "192.168.1.20", "mac": "00:11:32:AA:BB:CC"}]


def test_ip_neigh():
    out = "192.168.1.1 dev wlan0 lladdr a4:2b:b0:11:22:33 REACHABLE\n192.168.1.9 dev wlan0 FAILED\n"
    assert parse_neighbors(out) == [{"ip": "192.168.1.1", "mac": "A4:2B:B0:11:22:33"}]


NETSH = """
Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : HomeNet-5G
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:a1:3c:02
         Signal             : 96%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 36
         Basic rates (Mbps) : 6 12 24
    BSSID 2                 : aa:bb:cc:a1:3c:03
         Signal             : 40%
         Radio type         : 802.11ax
         Band               : 2.4 GHz
         Channel            : 6

SSID 2 :
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 11:22:33:7e:11:9b
         Signal             : 20%
         Radio type         : 802.11n
         Channel            : 11
"""


def test_netsh():
    aps = parse_netsh_wlan(NETSH)
    assert len(aps) == 3
    assert aps[0]["ssid"] == "HomeNet-5G" and aps[0]["auth"] == "WPA3-Personal"
    assert aps[0]["bssid"] == "AA:BB:CC:A1:3C:02" and aps[0]["signal_pct"] == 96 and aps[0]["channel"] == 36
    assert aps[0]["band"] == "5 GHz" and aps[0]["rssi_est"] == -52
    assert aps[1]["band"] == "2.4 GHz"
    assert aps[2]["ssid"] == "" and aps[2]["auth"] == "WPA2-Personal" and aps[2]["band"] == ""


TRACERT = """
Tracing route to 8.8.8.8 over a maximum of 30 hops

  1     1 ms    <1 ms    <1 ms  192.168.1.1
  2     *        *        *     Request timed out.
  3    12 ms    11 ms    13 ms  8.8.8.8

Trace complete.
"""


def test_tracert():
    hops = parse_traceroute(TRACERT)
    assert [h["hop"] for h in hops] == [1, 2, 3]
    assert hops[0]["address"] == "192.168.1.1" and hops[1]["timed_out"] and hops[2]["avg_ms"] == 12.0


NMAP = """<?xml version="1.0"?>
<nmaprun>
<host><status state="up"/>
<address addr="192.168.1.20" addrtype="ipv4"/><address addr="00:11:32:AA:BB:CC" addrtype="mac" vendor="Synology Incorporated"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2"/></port>
<port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
<port protocol="tcp" portid="5001"><state state="open"/><service name="https"/></port>
</ports>
<os><osmatch name="Linux 4.15 - 5.8" accuracy="96"/></os>
</host>
</nmaprun>"""


def test_nmap():
    h = parse_nmap_xml(NMAP)[0]
    assert h["ip"] == "192.168.1.20" and h["up"] and h["vendor"] == "Synology Incorporated"
    assert [p["port"] for p in h["ports"]] == [22, 5001]
    assert h["ports"][0]["product"] == "OpenSSH 8.2"
    assert h["os"] == "Linux 4.15 - 5.8" and h["os_accuracy"] == 96


def test_ping_sweep_targets():
    import pytest
    from networktools.plugins.base import ToolError
    from networktools.plugins.ping import parse_targets, range_networks
    assert parse_targets("192.168.1.1") is None
    assert parse_targets("example.com") is None
    label, hosts = parse_targets("192.168.1.0/30")
    assert label == "192.168.1.0/30" and hosts == ["192.168.1.1", "192.168.1.2"]
    label, hosts = parse_targets("10.0.0.250-10.0.1.2")
    assert len(hosts) == 9 and hosts[-1] == "10.0.1.2"
    _, hosts = parse_targets("192.168.1.10-12")
    assert hosts == ["192.168.1.10", "192.168.1.11", "192.168.1.12"]
    assert range_networks(["192.168.1.10", "192.168.1.11"]) == ["192.168.1.10/31"]
    for bad in ("10.0.0.0/8", "192.168.1.20-10", "300.1.1.1/24"):
        with pytest.raises(ToolError):
            parse_targets(bad)


def test_check_host_rejects_bad_ip():
    import pytest
    from networktools.plugins._util import check_host
    from networktools.plugins.base import ToolError
    assert check_host("192.168.1.1") == "192.168.1.1"
    assert check_host("example.com") == "example.com"
    for bad in ("10.8.12.240.187", "1.2.3.4.5", "999.1.1.1"):
        with pytest.raises(ToolError):
            check_host(bad)
