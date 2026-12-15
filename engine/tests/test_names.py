from networktools import bt_names, netnames, probes, winactions
from networktools.parsers import parse_netsh_wlan


def test_apple_products():
    d = lambda h: bt_names.describe({0x004C: bytes.fromhex(h)}, [], {})
    assert d("07190702200000")["product"] == "AirPods"
    assert d("0719070e200000")["product"] == "AirPods Pro"
    assert d("12191000" + "00" * 23)["product"] == "AirTag (away from its owner)"
    assert d("12020001")["product"].startswith("Apple device in Find My")
    airplay = d("090813e6c0a8012b1b58160800b395b869b87ab4")
    assert airplay["ip"] == "192.168.1.43" and airplay["product"].startswith("AirPlay")
    assert d("10060b1dc22f9858")["product"] == "iPhone, iPad, Mac or Apple Watch"


def test_other_products():
    sd = lambda u: {f"0000{u}-0000-1000-8000-00805f9b34fb": b"\x01\x02\x03"}
    assert bt_names.describe({}, [], sd("fcb2"))["product"].startswith("Location tracker")
    assert bt_names.describe({}, ["0000feed-0000-1000-8000-00805f9b34fb"], {})["product"] == "Tile tracker"
    assert bt_names.describe({}, [], sd("fd5a"))["product"] == "Samsung SmartTag"
    assert bt_names.describe({0x0006: bytes([0x01, 0x09, 0, 0])}, [], {})["product"] == "Windows desktop"
    assert bt_names.describe({0x00C4: b"\x3b"}, [], {})["vendor"] == "LG Electronics"


def test_nbstat_parse():
    names = [(b"NAS".ljust(15), 0x00, 0x0400), (b"WORKGROUP".ljust(15), 0x00, 0x8400), (b"NAS".ljust(15), 0x20, 0x0400)]
    body = bytes([len(names)]) + b"".join(n + bytes([s]) + f.to_bytes(2, "big") for n, s, f in names) + bytes.fromhex("001132aabbcc")
    pkt = b"\x00" * 12 + b"\x20" + b"A" * 32 + b"\x00" + b"\x00\x21\x00\x01" + b"\x00" * 4 + len(body).to_bytes(2, "big") + body
    r = netnames.parse_nbstat(pkt)
    assert r["name"] == "NAS" and r["workgroup"] == "WORKGROUP" and r["file_server"] and r["mac"] == "00:11:32:AA:BB:CC"


def test_snmp_roundtrip():
    def tlv(t, v):
        return bytes([t, len(v)]) + v
    vb = tlv(0x30, probes._oid("1.3.6.1.2.1.1.1.0") + tlv(0x04, b"Linux router 5.10")) + \
        tlv(0x30, probes._oid("1.3.6.1.2.1.1.5.0") + tlv(0x04, b"archer"))
    pdu = tlv(0xA2, tlv(0x02, b"\x4e\x54") + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x30, vb))
    msg = tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, b"public") + pdu)
    assert probes.parse_snmp(msg) == {"description": "Linux router 5.10", "name": "archer"}
    assert probes.snmp_get_packet("public").startswith(b"\x30")


def test_net_view_parse():
    out = """Shared resources at \\\\192.168.1.10

Share name  Type  Used as  Comment

-------------------------------------------------------------------------------
Media       Disk  Z:
photo       Disk           System default shared folder
IPC$        IPC            Remote IPC
The command completed successfully.
"""
    shares = winactions.parse_net_view(out)
    assert [s["name"] for s in shares] == ["Media", "photo", "IPC$"]
    assert shares[0]["mounted_as"] == "Z:" and shares[1]["comment"] == "System default shared folder"


NETSH = """Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : msherman-5g
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : CCMP
    BSSID 1                 : 18:69:45:1d:b4:c7
         Signal             : 79%
         Radio type         : 802.11be
         Band               : 5 GHz
         Channel            : 36
         Details            :  (H2E supported)
         Colocated APs:    : 2
            BSSID: 3a:69:45:1d:b4:c8,  Band: 6 GHz,  Channel: 85

SSID 2 :
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : CCMP
    BSSID 1                 : 3a:69:45:1d:b4:c7
         Signal             : 78%
         Radio type         : 802.11be
         Band               : 5 GHz
         Channel            : 36
"""


def test_netsh_with_colocated_aps():
    aps = parse_netsh_wlan(NETSH)
    assert [(a["ssid"], a["bssid"], a["channel"]) for a in aps] == [
        ("msherman-5g", "18:69:45:1D:B4:C7", 36), ("", "3A:69:45:1D:B4:C7", 36)]


def test_http_extra_and_fetch():
    import asyncio
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from networktools import probes

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/robots.txt":
                b = b"User-agent: *\nDisallow: /private\n"
                self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers(); self.wfile.write(b)
            elif self.path == "/admin":
                self.send_response(200); self.end_headers(); self.wfile.write(b"<form><input type=password></form>")
            else:
                self.send_response(404); self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        x = asyncio.run(probes.http_extra("127.0.0.1", port, False))
    finally:
        srv.shutdown()
    assert "content-security-policy" in x["missing_security_headers"]
    assert x["robots"].startswith("User-agent")
    assert any(p["path"] == "/admin" and p["status"] == "200" for p in x["paths"])
    assert all(p["path"] != "/.env" for p in x.get("paths", []))  # 404 filtered out


def test_netinfo_parsers():
    from networktools import netinfo
    o = netinfo.parse_cymru_origin('15169 | 8.8.8.0/24 | US | arin | 1992-12-01')
    assert o["asn"] == "15169" and o["country"] == "US"
    assert netinfo.parse_cymru_asname('15169 | US | arin | 2000-03-30 | GOOGLE, US') == "GOOGLE, US"
    assert netinfo.is_public("8.8.8.8") and not netinfo.is_public("192.168.1.5")
    assert netinfo.shodan_url("8.8.8.8").endswith("/8.8.8.8")
    assert netinfo.shodan_url("10.0.0.1") is None
    w = netinfo.parse_whois("% comment\nnetname: GOGL\nOrgName: Google LLC\nCountry: US\nCIDR: 8.8.8.0/24\n")
    assert w == {"netname": "GOGL", "org": "Google LLC", "country": "US", "range": "8.8.8.0/24"}
    assert netinfo._referral("refer: whois.arin.net") == "whois.arin.net"


def test_cve_extract_and_parse():
    from networktools import cve
    prods = cve.extract_products(
        [{"server": "Apache/2.4.58 (Ubuntu)"}],
        [{"port": 21, "banner": "220 ProFTPD 1.3.8 Server"}],
        {"ssh": {"banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu"}})
    pv = {(p["product"], p["version"]) for p in prods}
    assert ("OpenSSH", "9.6p1") in pv
    assert ("Apache httpd", "2.4.58") in pv
    assert ("ProFTPD", "1.3.8") in pv
    sample = {"vulnerabilities": [{"cve": {"id": "CVE-2024-6387",
              "descriptions": [{"lang": "en", "value": "OpenSSH regreSSHion"}],
              "metrics": {"cvssMetricV31": [{"baseSeverity": "HIGH", "cvssData": {"baseScore": 8.1}}]}}}]}
    out = cve.parse_nvd(sample)
    assert out[0]["id"] == "CVE-2024-6387" and out[0]["cvss"] == 8.1 and out[0]["severity"] == "HIGH"


def test_rpcclient_parsers():
    from networktools import winactions as w
    assert w.parse_rpc_users("user:[Administrator] rid:[0x1f4]\nuser:[mike] rid:[0x3e8]") == ["Administrator", "mike"]
    assert w.parse_rpc_groups("group:[Domain Admins] rid:[0x200]") == ["Domain Admins"]
    pw = w.parse_rpc_pwinfo("min_password_length: 7\npassword_properties: 0x1 DOMAIN_PASSWORD_COMPLEX")
    assert pw["min_password_length"] == 7 and "COMPLEX" in pw["password_properties"]
    dom = w.parse_rpc_dominfo("Domain:\tWORKGROUP\nServer:\tNAS01\nTotal Users:\t3")
    assert dom["domain"] == "WORKGROUP" and dom["server"] == "NAS01" and dom["total_users"] == "3"
