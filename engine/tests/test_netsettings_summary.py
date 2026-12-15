"""The connection summary at the top of Network settings."""

from networktools.plugins.network_settings import _mask, connection_summary, link_type

WLANIF = """
    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : connected
    SSID                   : Home
    AP BSSID               : 5c:a6:e6:aa:bb:cc
    Band                   : 5 GHz
    Channel                : 44
    Radio type             : 802.11ax
    Authentication         : WPA2-Personal
    Signal                 : 86%
"""


def data(**over):
    d = {
        "adapters": [
            {"Name": "Wi-Fi", "InterfaceDescription": "Intel(R) Wi-Fi 6 AX201", "Status": "Up", "MacAddress": "3C-E9-F7-12-34-56",
             "LinkSpeed": "1.2 Gbps", "Media": "Native 802.11"},
            {"Name": "Ethernet", "InterfaceDescription": "Realtek PCIe GbE", "Status": "Up", "MacAddress": "D8-BB-C1-00-11-22",
             "LinkSpeed": "1 Gbps", "Media": "802.3"},
            {"Name": "vEthernet (WSL)", "InterfaceDescription": "Hyper-V Virtual Ethernet Adapter", "Status": "Up", "Virtual": True},
        ],
        "ipif": [{"InterfaceAlias": "Wi-Fi", "InterfaceMetric": 35, "Dhcp": "Enabled"},
                 {"InterfaceAlias": "Ethernet", "InterfaceMetric": 25, "Dhcp": "Disabled"}],
        "addresses": [
            {"InterfaceAlias": "Wi-Fi", "Family": "IPv4", "IPAddress": "192.168.1.50", "PrefixLength": 24, "Origin": "Dhcp"},
            {"InterfaceAlias": "Ethernet", "Family": "IPv4", "IPAddress": "10.0.0.5", "PrefixLength": 16, "Origin": "Manual"},
            {"InterfaceAlias": "vEthernet (WSL)", "Family": "IPv4", "IPAddress": "172.24.96.1", "PrefixLength": 20, "Origin": "Manual"},
        ],
        "routes": [
            {"DestinationPrefix": "0.0.0.0/0", "NextHop": "192.168.1.1", "InterfaceAlias": "Wi-Fi", "RouteMetric": 0, "Family": "IPv4"},
            {"DestinationPrefix": "0.0.0.0/0", "NextHop": "10.0.0.1", "InterfaceAlias": "Ethernet", "RouteMetric": 100, "Family": "IPv4"},
        ],
        "dns": [{"InterfaceAlias": "Wi-Fi", "Family": "IPv6", "Servers": "fec0:0:0:ffff::1, 2600::1"},
                {"InterfaceAlias": "Wi-Fi", "Family": "IPv4", "Servers": "192.168.1.1, 1.1.1.1"}],
        "wlanif": WLANIF,
    }
    d.update(over)
    return d


def test_picks_the_preferred_default_route_and_reads_wifi():
    s = connection_summary(data())
    assert s["connected"] and s["adapter"] == "Wi-Fi" and s["type"] == "Wi-Fi"  # metric 0+35 beats 100+25
    assert s["ipv4"] == ["192.168.1.50/24"] and s["mask"] == "255.255.255.0" and s["gateway"] == "192.168.1.1"
    assert s["dns"] == ["192.168.1.1", "1.1.1.1", "2600::1"]  # IPv4 first, site-local placeholder dropped
    assert s["addressing"] == "DHCP" and s["mac"] == "3C:E9:F7:12:34:56"
    assert s["wifi"]["ssid"] == "Home" and s["wifi"]["bssid"] == "5C:A6:E6:AA:BB:CC" and s["wifi"]["signal_pct"] == 86
    assert [o["name"] for o in s["others"]] == ["Ethernet", "vEthernet (WSL)"]


def test_wired_connection_has_no_wifi_block():
    d = data(routes=[{"DestinationPrefix": "0.0.0.0/0", "NextHop": "10.0.0.1", "InterfaceAlias": "Ethernet", "RouteMetric": 0, "Family": "IPv4"}])
    s = connection_summary(d)
    assert s["adapter"] == "Ethernet" and s["type"] == "Ethernet" and s["wifi"] is None and s["addressing"] == "Static"


def test_no_route_out_and_no_address_means_not_connected():
    s = connection_summary(data(routes=[], addresses=[]))
    assert s["connected"] is False


def test_link_types_and_masks():
    assert link_type({"Name": "NordLynx", "InterfaceDescription": "WireGuard Tunnel"}) == "VPN"
    assert link_type({"Name": "Ethernet 2", "InterfaceDescription": "Realtek USB GbE", "Media": "802.3"}) == "Ethernet"
    assert link_type({"Name": "vEthernet (Default Switch)", "InterfaceDescription": "Hyper-V Virtual Ethernet Adapter", "Virtual": True}) == "Virtual"
    assert _mask(20) == "255.255.240.0" and _mask(None) == ""
