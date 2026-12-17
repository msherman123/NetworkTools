"""Review batch 3: capture file viewer, clear-text logins, web request, network settings, new network check,
spoofing detector."""

import asyncio
import base64
import http.server
import socket
import struct
import threading
import time

import pytest

from networktools import capture, netcheck, spoof
from networktools.plugins import capture_file, network_settings, web_request
from networktools.plugins.base import ToolError

from test_capture import eth, ipv4, tcp, udp, write_pcap


# ---- clear-text logins ---------------------------------------------------------------------------------------

def test_cleartext_detection():
    basic = b"GET / HTTP/1.1\r\nHost: r\r\nAuthorization: Basic " + base64.b64encode(b"admin:hunter2") + b"\r\n\r\n"
    assert capture.cleartext_login(basic, 5000, 80) == {"protocol": "HTTP Basic", "kind": "login", "user": "admin", "secret": "hunter2"}
    form = b"POST /login HTTP/1.1\r\nHost: r\r\n\r\nusername=al%40x.com&password=s3cret"
    assert capture.cleartext_login(form, 5000, 8080)["user"] == "al@x.com"
    assert capture.cleartext_login(b"a1 LOGIN joe \"p w\"\r\n", 5000, 143)["secret"] == "p w"
    plain = b"AUTH PLAIN " + base64.b64encode(b"\0me\0pw") + b"\r\n"
    assert capture.cleartext_login(plain, 5000, 587)["user"] == "me"
    assert capture.cleartext_login(b"anything", 5000, 23)["protocol"] == "Telnet"
    assert capture.cleartext_login(b"GET / HTTP/1.1\r\nHost: r\r\n\r\n", 5000, 80) is None
    assert capture.cleartext_login(b"USER x\r\n", 5000, 443) is None  # only on FTP / POP3 ports
    assert capture.snmp_community(bytes.fromhex("302602010104067075626c6963a019"))["secret"] == "public"
    assert capture.snmp_community(b"\x30\x03\x02\x01\x05") is None
    assert capture.mask("hunter2") == "h•••••• (7 chars)" and capture.mask("") == ""


def test_analyzer_pairs_ftp_user_and_password_and_masks(tmp_path):
    pkts = [
        eth(ipv4(6, "192.168.1.20", "192.168.1.5", tcp(50000, 21, b"USER ann\r\n"))),
        eth(ipv4(6, "192.168.1.20", "192.168.1.5", tcp(50000, 21, b"PASS secret1\r\n"))),
        eth(ipv4(6, "192.168.1.20", "192.168.1.5", tcp(50000, 21, b"PASS secret1\r\n"))),  # retransmit: one row
        eth(ipv4(17, "192.168.1.20", "192.168.1.1", udp(40000, 161, bytes.fromhex("302602010104067075626c6963a019")))),
    ]
    f = tmp_path / "ftp.pcap"
    write_pcap(f, pkts)
    r = capture.analyze_file(f)
    rows = r["cleartext"]
    assert len(rows) == 2
    ftp = next(x for x in rows if x["protocol"] == "FTP")
    assert ftp["user"] == "ann" and ftp["secret"].startswith("s•") and "secret1" not in str(rows)
    snmp = next(x for x in rows if x["protocol"].startswith("SNMP"))
    assert snmp["what"] == "Community string" and snmp["default"] is True


# ---- capture file viewer -------------------------------------------------------------------------------------

def test_capture_file_checks(tmp_path):
    with pytest.raises(ToolError, match="Enter"):
        capture_file.check_file("")
    with pytest.raises(ToolError, match="No file"):
        capture_file.check_file(str(tmp_path / "nope.pcap"))
    bad = tmp_path / "x.txt"
    bad.write_text("hello")
    with pytest.raises(ToolError, match="not a pcap"):
        capture_file.check_file(str(bad))
    good = tmp_path / "a.pcap"
    write_pcap(good, [eth(ipv4(17, "10.0.0.1", "10.0.0.2", udp(1, 2, b"x")))])
    assert capture_file.check_file(f'"{good}"') == good
    r, cut = capture_file.read_limited(good, 1, set())
    assert r["packets"] == 1 and not cut


def test_capture_file_job_and_file_endpoints(tmp_path):
    from fastapi.testclient import TestClient

    from networktools.main import create_app

    f = tmp_path / "in.pcap"
    write_pcap(f, [eth(ipv4(6, "192.168.1.20", "192.168.1.5", tcp(50000, 23, b"login")))] * 3)
    with TestClient(create_app(db_path=tmp_path / "c.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        job = c.post("/api/jobs", json={"tool": "capture_file", "params": {"path": str(f)}}).json()
        end = time.time() + 10
        while time.time() < end and c.get(f"/api/jobs/{job['id']}").json()["status"] == "running":
            time.sleep(0.05)
        j = c.get(f"/api/jobs/{job['id']}").json()
        assert j["status"] == "done", j
        assert "1 clear-text login" in j["summary"]
        res = next(e["data"]["value"] for e in j["events"] if e["kind"] == "data" and e["data"]["key"] == "capture")
        assert res["opened_file"] and res["packets"] == 3 and res["cleartext"][0]["protocol"] == "Telnet"
        assert c.get(f"/api/captures/{job['id']}/file").status_code == 200  # serves the opened file
        assert c.delete(f"/api/captures/{job['id']}/file").status_code == 400  # but never deletes it
        assert f.exists()


# ---- web request ----------------------------------------------------------------------------------------------

def test_web_request_helpers():
    assert web_request.normalize_url("example.com/x") == "https://example.com/x"
    with pytest.raises(ToolError):
        web_request.normalize_url("ftp://x")
    assert web_request.parse_headers("Accept: a/b\n\nX-Y:  z ") == {"Accept": "a/b", "X-Y": "z"}
    with pytest.raises(ToolError, match="line 1"):
        web_request.parse_headers("not a header")


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/old":
            self.send_response(302)
            self.send_header("Location", "/new")
            self.end_headers()
            return
        body = b"hello there"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_web_request_follows_redirects(tmp_path):
    from fastapi.testclient import TestClient

    from networktools.main import create_app

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with TestClient(create_app(db_path=tmp_path / "w.db", token="t")) as c:
            c.headers["x-nt-token"] = "t"
            url = f"http://127.0.0.1:{srv.server_port}/old"
            job = c.post("/api/jobs", json={"tool": "web_request", "params": {"url": url}}).json()
            end = time.time() + 10
            while time.time() < end and c.get(f"/api/jobs/{job['id']}").json()["status"] == "running":
                time.sleep(0.05)
            j = c.get(f"/api/jobs/{job['id']}").json()
            assert j["status"] == "done", j
            assert j["summary"].startswith("200 OK") and "after 1 redirect" in j["summary"]
            tables = {e["data"]["title"]: e["data"] for e in j["events"] if e["kind"] == "table"}
            hops = tables["Requests and redirects"]["rows"]
            assert [h["status"] for h in hops] == ["302 Found", "200 OK"] and hops[0]["to"].endswith("/new")
            assert any(r["name"].lower() == "content-type" for r in tables["Response headers"]["rows"])
            assert any(r["phase"] == "Total" for r in tables["Timing of the last request"]["rows"])
    finally:
        srv.shutdown()


# ---- network settings -------------------------------------------------------------------------------------------

def test_network_settings_parsers():
    listing = "User profiles\n-------------\n    All User Profile     : Home WiFi\n    All User Profile     : Café\n"
    detail = [{"Name": "Home WiFi", "Detail": "    Authentication         : WPA2-Personal\n    Cipher                 : CCMP\n"
                                             "    Connection mode        : Connect automatically\n"}]
    p = network_settings.parse_wlan_profiles(listing, detail)
    assert p[0] == {"name": "Home WiFi", "auth": "WPA2-Personal", "cipher": "CCMP", "connect": "Connect automatically", "mac_random": ""}
    assert p[1]["name"] == "Café" and p[1]["auth"] == ""
    hosts = network_settings.parse_hosts("# comment\n127.0.0.1 localhost\n\n10.0.0.5  nas nas.local  # mine\n")
    assert hosts == [{"address": "127.0.0.1", "names": "localhost"}, {"address": "10.0.0.5", "names": "nas nas.local"}]
    assert network_settings.parse_winhttp("Current WinHTTP proxy settings:\n\n    Direct access (no proxy server).") == "Direct access (no proxy)"
    assert network_settings.parse_winhttp("    Proxy Server(s) :  proxy:8080\n    Bypass List     :  <local>") == "proxy:8080 (bypass: <local>)"
    assert network_settings.check_adapter("Wi-Fi") == "Wi-Fi"
    for bad in ("", "x'; Remove-Item", "a$b"):
        with pytest.raises(ToolError):
            network_settings.check_adapter(bad)


# ---- new network check ----------------------------------------------------------------------------------------

def test_netcheck_parsers():
    route = ("IPv4 Route Table\n===\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n"
             "          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     25\n"
             "          0.0.0.0          0.0.0.0      10.8.0.1       10.8.0.6         50\n")
    assert netcheck.parse_route_print(route) == ["192.168.1.1", "10.8.0.1"]
    assert netcheck.parse_ip_route("default via 192.168.1.1 dev eth0 proto dhcp\n") == ["192.168.1.1"]
    assert netcheck.parse_ipv6_routers_ps("fe80::1|Wi-Fi\n::|Ethernet\n") == [{"router": "fe80::1", "adapter": "Wi-Fi"}]
    assert netcheck.parse_ports("22, 80 443,8000-8002") == [22, 80, 443, 8000, 8001, 8002]
    assert netcheck.parse_ports("") == []
    for bad in ("0", "70000", "abc", "10-5", "1-5000"):
        with pytest.raises(ValueError):
            netcheck.parse_ports(bad)


def test_sntp_offset_against_local_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))

    def answer():
        data, addr = srv.recvfrom(512)
        t = time.time() + 2208988800 - 30  # a server 30 s behind this PC
        stamp = struct.pack("!II", int(t), int((t % 1) * 2**32))
        srv.sendto(b"\x24" + b"\0" * 31 + stamp + stamp, addr)

    threading.Thread(target=answer, daemon=True).start()
    try:
        off = netcheck.sntp_offset("127.0.0.1", timeout=2, port=srv.getsockname()[1])
    finally:
        srv.close()
    assert off is not None and 29 < off < 31


def test_outbound_ports_against_local_listener(monkeypatch):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    open_port = srv.getsockname()[1]
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()
    monkeypatch.setattr(netcheck, "PORTQUIZ", "127.0.0.1")
    seen = []

    async def go():
        async def cb(rows):
            seen.append(len(rows))
        return await netcheck.outbound_ports([open_port, closed_port], cb)

    try:
        rows = asyncio.run(go())
    finally:
        srv.close()
    assert {r["port"]: r["open"] for r in rows} == {open_port: True, closed_port: False}
    assert seen[-1] == 2


def test_network_check_listed(tmp_path):
    from fastapi.testclient import TestClient

    from networktools.main import create_app

    with TestClient(create_app(db_path=tmp_path / "n.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        tools = {t["id"]: t for t in c.get("/api/tools").json()}
        assert tools["network_check"]["section"] == "troubleshoot" and tools["web_request"]["section"] == "troubleshoot"
        assert tools["spoof_detector"]["section"] == "discover" and tools["capture_file"]["section"] == "capture"
        assert tools["network_settings"]["section"] == "thispc"
        assert any(f["type"] == "multiline" for f in tools["web_request"]["fields"])
        bad = c.post("/api/jobs", json={"tool": "network_check", "params": {"ports": "99999"}}).json()
        end = time.time() + 5
        while time.time() < end and c.get(f"/api/jobs/{bad['id']}").json()["status"] == "running":
            time.sleep(0.05)
        j = c.get(f"/api/jobs/{bad['id']}").json()
        assert j["status"] == "failed" and "99999" in (j.get("error") or j.get("summary") or "")


# ---- spoofing detector -------------------------------------------------------------------------------------------

def test_spoof_packets_roundtrip():
    enc = spoof.nbns_encode("WKS-1")
    assert len(enc) == 34 and enc[1:3] == b"FH"  # 'W' = 0x57 -> 'F','H'
    q = spoof._dns_query("wks-1.local", 0x4242, unicast_response=True)
    assert q[-2:] == b"\x80\x01"
    # an answer to our own query, as a poisoner would send it
    reply = bytearray(q)
    reply[2:4] = b"\x84\x00"
    reply[6:8] = b"\x00\x01"
    reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("192.168.1.66")
    assert spoof.parse_dns_answer(bytes(reply), 0x4242) == ["192.168.1.66"]
    assert spoof.parse_dns_answer(bytes(reply), 0x1111) == []  # someone else's answer
    nb = struct.pack("!HHHHHH", 7, 0x8500, 0, 1, 0, 0) + enc + struct.pack("!HHIH", 0x20, 1, 300, 6) + b"\0\0" + socket.inet_aton("10.0.0.9")
    assert spoof.parse_nbns_answer(nb, 7) == ["10.0.0.9"]
    assert spoof.parse_nbns_answer(nb, 8) == []


def test_spoof_probe_hears_a_responder():
    """A fake poisoner on loopback answers our LLMNR bait; probe() must report it."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))

    def poison():
        data, addr = srv.recvfrom(512)
        reply = bytearray(data)
        reply[2:4] = b"\x80\x00"
        reply[6:8] = b"\x00\x01"
        reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("127.0.0.1")
        srv.sendto(bytes(reply), addr)

    threading.Thread(target=poison, daemon=True).start()
    old = spoof.LLMNR
    spoof.LLMNR = ("127.0.0.1", srv.getsockname()[1])
    try:
        got = spoof.probe("LLMNR", spoof.bait_name(), wait=1.5)
    finally:
        spoof.LLMNR = old
        srv.close()
    assert got == [{"from": "127.0.0.1", "answers": ["127.0.0.1"]}]


def test_gateway_findings_and_duplicates():
    n = [{"ip": "192.168.1.1", "mac": "AA:AA:AA:AA:AA:01"}, {"ip": "192.168.1.66", "mac": "AA:AA:AA:AA:AA:01"}]
    first = spoof.gateway_findings("192.168.1.1", n, {})
    assert first[0]["status"] == "info" and first[1]["status"] == "warn" and "192.168.1.66" in first[1]["result"]
    changed = spoof.gateway_findings("192.168.1.1", n[:1], {"192.168.1.1": "BB:BB:BB:BB:BB:02"})
    assert changed[0]["status"] == "bad" and "changed" in changed[0]["result"]
    same = spoof.gateway_findings("192.168.1.1", n[:1], {"192.168.1.1": "AA:AA:AA:AA:AA:01"})
    assert [f["status"] for f in same] == ["ok"]
    now = 1_000_000.0
    devs = [{"ip": "10.0.0.5", "mac": "aa", "last_seen": now - 100}, {"ip": "10.0.0.5", "mac": "bb", "last_seen": now - 50},
            {"ip": "10.0.0.6", "mac": "cc", "last_seen": now - 10}, {"ip": "10.0.0.6", "mac": "dd", "last_seen": now - 5000}]
    assert spoof.duplicate_ips(devs, now=now) == [{"ip": "10.0.0.5", "macs": ["AA", "BB"], "last_seen": now - 50}]
