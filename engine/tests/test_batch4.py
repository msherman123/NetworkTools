"""Review batch 4: tool tweaks."""

import asyncio
import socket
import sqlite3
import sys
import time

import pytest
from fastapi.testclient import TestClient

from networktools import bt_names, domain, fileinfo, firewall, monitor, netinfo, snmp_profiles, vault
from networktools.db import Database
from networktools.main import create_app
from networktools.plugins import port_scan, traceroute, wifi_analyzer
from networktools.plugins.base import ToolError
from networktools.plugins.ping import Series


def wait(c, job_id, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        j = c.get(f"/api/jobs/{job_id}").json()
        if j["status"] != "running":
            return j
        time.sleep(0.05)
    raise AssertionError("job did not finish")


# ---- port scanner ------------------------------------------------------------------------------------------------

def test_port_lists_and_targets():
    assert port_scan.parse_port_list("22, 80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert port_scan.compact_ports([1, 2, 3, 7, 9, 10]) == "1-3,7,9-10"
    for bad in ("", "0", "70000", "a", "5-3"):
        with pytest.raises(ToolError):
            port_scan.parse_port_list(bad)
    with pytest.raises(ToolError, match="more than"):
        port_scan.parse_port_list("1-6000", limit=5000)
    assert port_scan.scan_targets("10.0.0.1") == ["10.0.0.1"]
    assert len(port_scan.scan_targets("10.0.0.0/30")) == 2
    assert port_scan.scan_targets("10.0.0.1-3") == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    with pytest.raises(ToolError, match="256"):
        port_scan.scan_targets("10.0.0.0/22")


def test_builtin_scan_custom_ports_on_a_range(tmp_path, monkeypatch):
    monkeypatch.setattr(port_scan, "find_nmap", lambda: None)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    try:
        with TestClient(create_app(db_path=tmp_path / "p.db", token="t")) as c:
            c.headers["x-nt-token"] = "t"
            job = c.post("/api/jobs", json={"tool": "port_scan", "params": {
                "target": "127.0.0.1-2", "profile": "custom", "ports": f"{port},{port + 1}", "versions": False}}).json()
            j = wait(c, job["id"])
            assert j["status"] == "done", j
            assert "on 1 of 2 hosts" in j["summary"]
            table = next(e["data"] for e in j["events"] if e["kind"] == "table" and e["data"]["title"].startswith("Open ports"))
            assert table["columns"][0]["key"] == "host"
            assert [(r["host"], r["port"]) for r in table["rows"]] == [("127.0.0.1", f"{port}/tcp")]
            assert table.get("hidden")  # the ports view shows these rows; the table is for exports
            view = [e["data"]["value"] for e in j["events"] if e["kind"] == "data" and e["data"]["key"] == "ports"][-1]
            assert view["multi"] and not view["running"] and view["targets"] == 2 and view["scanned"] == "2 listed ports"
            assert [(h["ip"], [p["port"] for p in h["ports"]]) for h in view["hosts"]] == [("127.0.0.1", [port]), ("127.0.0.2", [])]
    finally:
        srv.close()


@pytest.mark.skipif(sys.platform == "win32", reason="uses a shell script as a stand-in for nmap")
def test_nmap_arguments_and_script_findings(tmp_path, monkeypatch):
    xml = ('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>'
           '<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/>'
           '<script id="smb-vuln-ms17-010" output="VULNERABLE:&#xa;  Remote Code Execution (CVE-2017-0143)"/></port>'
           '<port protocol="udp" portid="161"><state state="open"/><service name="snmp"/></port>'
           '</ports></host></nmaprun>')
    args = tmp_path / "args.txt"
    fake = tmp_path / "nmap"
    fake.write_text(f'#!/bin/sh\necho "$@" > "{args}"\nfor a; do last="$prev"; prev="$a"; done\n'
                    f'while [ "$1" != "-oX" ]; do shift; done\ncat > "$2" <<EOF\n{xml}\nEOF\n'
                    'echo "Discovered open port 445/tcp on 10.0.0.5"\n')
    fake.chmod(0o755)
    monkeypatch.setattr(port_scan, "find_nmap", lambda: str(fake))
    monkeypatch.setattr("networktools.config.is_admin", lambda: True)
    with TestClient(create_app(db_path=tmp_path / "n.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        job = c.post("/api/jobs", json={"tool": "port_scan", "params": {
            "target": "10.0.0.5", "profile": "quick", "versions": True, "udp": True, "vuln": True}}).json()
        j = wait(c, job["id"])
        assert j["status"] == "done", j
        a = args.read_text()
        assert "-sS" in a and "-sU" in a and "--script vuln" in a and "U:53," in a and "T:" in a
        scripts = next(e["data"] for e in j["events"] if e["kind"] == "table" and e["data"]["title"] == "Script findings")
        assert scripts["rows"][0]["status"] == "Problem" and scripts["rows"][0]["script"] == "smb-vuln-ms17-010"
        assert "2 open ports" in j["summary"]
        view = [e["data"]["value"] for e in j["events"] if e["kind"] == "data" and e["data"]["key"] == "ports"][-1]
        assert view["nmap"] and view["scanned"] == "Top 100 ports"
        smb = next(p for p in view["hosts"][0]["ports"] if p["port"] == 445)
        assert smb["findings"] == 1 and smb["service"] == "microsoft-ds"


# ---- ping and traceroute --------------------------------------------------------------------------------------------

def test_ping_series_stats():
    s = Series("h")
    for v in (10.0, None, 12.0, 14.0):
        s.add(v)
    o = s.out()
    assert o["sent"] == 4 and o["received"] == 3 and o["loss"] == 25.0
    assert o["min"] == 10.0 and o["max"] == 14.0 and o["avg"] == 12.0 and o["jitter"] == 2.0
    assert [v for _, v, _ in o["samples"]] == [10.0, None, 12.0, 14.0]


def test_ping_series_ttl_and_address():
    s = Series("example.com")
    s.note_addr("Pinging example.com [93.184.216.34] with 32 bytes of data:")
    s.note_addr("PING other (1.2.3.4) 56(84) bytes of data.")  # the first address found sticks
    for v, ttl in ((10.0, 56), (None, None), (11.0, 56), (12.0, 120)):
        s.add(v, ttl)
    o = s.out()
    assert o["ip"] == "93.184.216.34" and o["ttl"] == 56 and o["os"]
    assert o["samples"][0] == [o["samples"][0][0], 10.0, 56] and o["samples"][1][2] is None
    lin = Series("h2")
    lin.note_addr("PING h2.lan (192.168.1.9) 56(84) bytes of data.")
    assert lin.out()["ip"] == "192.168.1.9"
    assert Series("10.0.0.1").out()["ip"] == "10.0.0.1"


def test_compare_routes_and_nmap_trace():
    old = [{"hop": 1, "ip": "192.168.1.1", "avg_ms": 1.0, "loss_pct": 0}, {"hop": 2, "ip": "10.0.0.1", "avg_ms": 10.0, "loss_pct": 0}]
    new = [{"hop": 1, "ip": "192.168.1.1", "avg_ms": 1.2, "loss_pct": 0}, {"hop": 2, "ip": "10.9.9.9", "avg_ms": 9.0, "loss_pct": 0},
           {"hop": 3, "ip": "8.8.8.8", "avg_ms": 60.0, "loss_pct": 20}]
    c = traceroute.compare_routes(old, new)
    assert c["path_changed"] and c["changed"] == 2
    assert [r["change"] for r in c["rows"]] == ["", "different router", "added"]
    same = traceroute.compare_routes(old, [{**old[0]}, {**old[1], "avg_ms": 40.0}])
    assert not same["path_changed"] and same["rows"][1]["change"] == "slower"
    xml = '<nmaprun><host><trace port="443" proto="tcp"><hop ttl="1" ipaddr="192.168.1.1" rtt="0.9"/><hop ttl="3" ipaddr="1.1.1.1" rtt="12.30"/></trace></host></nmaprun>'
    hops = traceroute.parse_nmap_trace(xml)
    assert [(h["hop"], h["address"]) for h in hops] == [(1, "192.168.1.1"), (2, None), (3, "1.1.1.1")]


def test_previous_data_lookup(tmp_path):
    db = Database(tmp_path / "x.db")
    db.create_job("a1", "traceroute", {"host": "Example.com"})
    db.add_event("a1", "data", {"key": "route", "value": {"hops": [1]}})
    db.finish_job("a1", "done", "ok") if hasattr(db, "finish_job") else db.execute("UPDATE jobs SET status='done' WHERE id='a1'")
    db.create_job("b2", "traceroute", {"host": "example.com"})
    job, value = db.previous_data("traceroute", "route", "b2", {"host": "example.com"})
    assert job["id"] == "a1" and value == {"hops": [1]}
    assert db.previous_data("traceroute", "route", "b2", {"host": "other"}) is None


# ---- wireless ---------------------------------------------------------------------------------------------------

def _ap(bssid, ssid, signal=60):
    return {"bssid": bssid, "ssid": ssid, "auth": "WPA2-Personal", "encryption": "CCMP", "channel": 6, "radio": "802.11ax",
            "signal_pct": signal}


def test_evil_twin_flags(monkeypatch):
    vendors = {"a8:bb:cc:00:00:01": "TP-Link", "11:22:33:00:00:02": "Espressif"}
    monkeypatch.setattr(wifi_analyzer.oui, "available", lambda: True)
    monkeypatch.setattr(wifi_analyzer.oui, "lookup", lambda m: vendors.get(m.lower()))
    samples = [{"t": 0, "aps": [_ap("a8:bb:cc:00:00:01", "Home"), _ap("11:22:33:00:00:02", "Home"), _ap("de:ad:be:ef:00:03", "Home"),
                                _ap("a8:bb:cc:00:00:09", "Neighbour")]}]
    connected = [{"state": "connected", "bssid": "a8:bb:cc:00:00:01", "channel": 6, "radio": "802.11ax"}]
    r = wifi_analyzer.analyze(samples, connected, {"Home": ["a8:bb:cc:00:00:01", "11:22:33:00:00:02"]})
    flags = {a["bssid"]: [f["text"] for f in a["flags"]] for a in r["aps"]}
    assert any("made by Espressif" in t for t in flags["11:22:33:00:00:02"])
    assert any("randomized MAC" in t for t in flags["de:ad:be:ef:00:03"])
    assert any("New access point" in t for t in flags["de:ad:be:ef:00:03"])
    assert not any("Evil" in f["short"] for a in r["aps"] if a["ssid"] == "Neighbour" for f in a["flags"])
    assert wifi_analyzer.randomized_mac("de:ad:be:ef:00:03") and not wifi_analyzer.randomized_mac("a8:bb:cc:00:00:01")


def test_ble_names_beyond_apple():
    assert bt_names.describe({}, [], {}, "Galaxy Buds2 Pro (1A2B)")["product"] == "Samsung Galaxy Buds"
    assert bt_names.describe({}, [], {}, "LE_WH-1000XM4")["product"] == "Sony headphones"
    assert bt_names.describe({0x0087: b"\x01"}, [], {})["product"].startswith("Garmin")
    mi = bt_names.describe({}, ["0000fe95-0000-1000-8000-00805f9b34fb"], {})
    assert mi["vendor"] == "Xiaomi" and "Mi Beacon" in mi["product"]
    assert bt_names.describe({}, [], {}, "Kitchen")["product"] is None


def test_ipv6_owner_query_name():
    assert netinfo.cymru_name("8.8.4.4") == "4.4.8.8.origin.asn.cymru.com"
    n = netinfo.cymru_name("2001:4860:4860::8888")
    assert n.endswith(".origin6.asn.cymru.com") and n.startswith("8.8.8.8.0.0.0.0")


# ---- connections: file info and firewall ------------------------------------------------------------------------------

def test_fileinfo_and_vt_parse(tmp_path):
    f = tmp_path / "a.exe"
    f.write_bytes(b"hello")
    assert fileinfo.sha256(str(f)) == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    assert fileinfo.parse_subject("CN=Google LLC, O=Google LLC, C=US") == "Google LLC"
    vt = fileinfo.parse_vt_file({"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "undetected": 60}}}})
    assert vt["malicious"] == 3 and vt["known"]
    d = asyncio.run(fileinfo.describe(str(f)))
    assert d["sha256"].startswith("2cf24") and d["vt_url"].endswith(d["sha256"]) and d["virustotal"] is None
    assert asyncio.run(fileinfo.describe(str(tmp_path / "missing.exe")))["exists"] is False


def test_firewall_rules_are_checked(tmp_path):
    assert firewall.check_target("ip", " 203.0.113.5 ") == "203.0.113.5"
    for kind, bad in (("ip", "127.0.0.1"), ("ip", "nope"), ("program", "relative.exe"), ("program", 'C:\\a"b.exe'),
                      ("program", "C:\\Windows\\System32\\svchost.exe"), ("program", "C:\\Tools\\NetworkTools\\x.exe")):
        with pytest.raises(firewall.FirewallError):
            firewall.check_target(kind, bad)
    p = firewall.plan("ip", "203.0.113.5")
    assert len(p) == 2 and "remoteip=203.0.113.5" in p[0] and "name=NetworkTools block 203.0.113.5" in p[0]
    assert len(firewall.plan("program", "C:\\x\\app.exe")) == 1
    with TestClient(create_app(db_path=tmp_path / "f.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        if sys.platform != "win32":
            r = c.post("/api/firewall/blocks", json={"kind": "ip", "target": "203.0.113.5"})
            assert r.status_code == 400 and "Windows" in r.json()["detail"]
        assert c.get("/api/firewall/blocks").json() == []
        assert c.post("/api/ipinfo", json={"ips": ["192.168.1.1", "10.0.0.1"]}).json() == {}


# ---- monitor ---------------------------------------------------------------------------------------------------------

def test_monitor_migration_and_new_kinds(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript("""CREATE TABLE monitor_targets (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL DEFAULT '',
        host TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('ping', 'tcp')), port INTEGER, interval_s INTEGER NOT NULL DEFAULT 30,
        fail_after INTEGER NOT NULL DEFAULT 3, enabled INTEGER NOT NULL DEFAULT 1, created REAL NOT NULL);
        INSERT INTO monitor_targets (host, kind, created) VALUES ('10.0.0.1', 'ping', 1);""")
    con.commit()
    con.close()
    db = Database(path)
    assert db.list_targets()[0]["host"] == "10.0.0.1"
    t = db.add_target({"host": "https://example.com/", "kind": "http"})
    assert t["kind"] == "http"
    db.close()
    with TestClient(create_app(db_path=tmp_path / "m.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        r = c.post("/api/monitor", json={"host": "example.com/health", "kind": "http"})
        assert r.status_code == 200 and r.json()["host"] == "https://example.com/health"
        r = c.post("/api/monitor", json={"host": "example.com", "kind": "cert"})
        assert r.json()["port"] == 443
        assert c.post("/api/monitor", json={"host": "ftp://x", "kind": "http"}).status_code == 400


def test_http_and_cert_probes(tmp_path):
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(503 if self.path == "/down" else 200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ok, ms, note = asyncio.run(monitor.http_once(f"http://127.0.0.1:{srv.server_port}/"))
        assert ok and ms is not None and note == "HTTP 200 OK"
        ok, _, note = asyncio.run(monitor.http_once(f"http://127.0.0.1:{srv.server_port}/down"))
        assert not ok and "503" in note
    finally:
        srv.shutdown()
    ok, _, note = asyncio.run(monitor.cert_once("127.0.0.1", 9, timeout=2))
    assert not ok and "No TLS answer" in note
    assert monitor.cert_days_left("2030-01-01", now=time.mktime((2029, 12, 22, 0, 0, 0, 0, 0, 0))) in (9, 10)


async def _fake_probe(t):
    return False, 5.0, "Certificate for x expires 2026-12-20 (5 days)"


def test_monitor_cert_alert_wording(tmp_path):
    db = Database(tmp_path / "c.db")
    sent = []

    async def bc(msg):
        sent.append(msg)

    m = monitor.Monitor(db, bc, probe_fn=_fake_probe)
    t = db.add_target({"host": "x", "kind": "cert", "port": 443, "fail_after": 1})
    asyncio.run(m.check(t))
    alert = next(s["alert"] for s in sent if s["type"] == "alert")
    assert alert["title"].endswith("expires 2026-12-20 (5 days)") and alert["level"] == "warn"
    assert m.summary()[0]["note"].startswith("Certificate for x")


# ---- SNMP credentials -------------------------------------------------------------------------------------------------

def test_snmp_profiles_roundtrip(tmp_path):
    db = Database(tmp_path / "s.db")
    snmp_profiles.save(db, "Core switches", {"version": "v3", "user": "ops", "auth": "SHA", "auth_key": "a-secret",
                                             "priv": "AES", "priv_key": "p-secret"})
    pub = snmp_profiles.public(db)
    assert pub == [{"name": "Core switches", "version": "v3", "user": "ops", "created": pub[0]["created"], "encrypted": sys.platform == "win32"}]
    assert "a-secret" not in str(db.get_setting("snmp_profiles"))
    got = snmp_profiles.load(db, "Core switches")
    assert got["auth_key"] == "a-secret" and got["priv_key"] == "p-secret" and got["user"] == "ops"
    with pytest.raises(ValueError):
        snmp_profiles.save(db, "bad/name", {})
    snmp_profiles.delete(db, "Core switches")
    assert snmp_profiles.public(db) == []
    assert vault.unprotect(vault.protect("x y")) == "x y"


def test_snmp_profile_listed_in_tool(tmp_path):
    with TestClient(create_app(db_path=tmp_path / "t.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        from networktools.main import Database as _D  # noqa: F401
        db = c.app.state.nt.db if hasattr(c.app.state, "nt") else None
        if db is None:
            from networktools.plugins import base
            db = base.CONTEXT_DB
        snmp_profiles.save(db, "Lab", {"version": "v2c", "community": "s3cret"})
        tool = next(t for t in c.get("/api/tools").json() if t["id"] == "snmp_walk")
        opts = next(f for f in tool["fields"] if f["name"] == "profile")["options"]
        assert [o["value"] for o in opts] == ["", "Lab"]
        assert c.get("/api/snmp/profiles").json()["profiles"][0]["name"] == "Lab"
        assert c.delete("/api/snmp/profiles/Lab").json() == {"deleted": True}


# ---- dossier for a domain -----------------------------------------------------------------------------------------------

def test_domain_helpers():
    assert domain.is_domain("www.example.co.uk") and not domain.is_domain("10.0.0.1") and not domain.is_domain("nas")
    assert domain.registered_domain("www.shop.example.co.uk") == "example.co.uk"
    assert domain.registered_domain("a.b.example.com") == "example.com"
    text = """Domain Name: EXAMPLE.COM
Registrar: RESERVED-Internet Assigned Numbers Authority
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2026-08-13T04:00:00Z
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET
Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
DNSSEC: signedDelegation
"""
    w = domain.parse_domain_whois(text)
    assert w["registrar"].startswith("RESERVED") and w["created"] == "1995-08-14" and w["expires"] == "2026-08-13"
    assert w["name_servers"] == ["a.iana-servers.net", "b.iana-servers.net"] and w["status"] == ["clientDeleteProhibited"]
    assert w["dnssec"] == "signedDelegation"
