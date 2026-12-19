"""Telnet, SFTP/SCP, FTP/HTTP server and DHCP tester (all on localhost, no real devices)."""

from __future__ import annotations

import ftplib
import io
import os
import socket
import struct
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from networktools import dhcptest, fileserver, sftpxfer, telnetterm
from networktools.main import create_app


def _client(tmp_path):
    c = TestClient(create_app(db_path=tmp_path / "t.db", token="t"))
    c.headers["x-nt-token"] = "t"
    return c


# ---- Telnet ---------------------------------------------------------------------------------------
IAC, DO, DONT, WILL, WONT, SB, SE = 255, 253, 254, 251, 252, 250, 240


def test_telnet_negotiation_and_text():
    a, b = socket.socketpair()
    ch = telnetterm.TelnetChannel(a, cols=100, rows=40)
    assert b.recv(100) == bytes([IAC, WILL, 31, IAC, DO, 3])  # offers window size, asks for suppress go-ahead
    # server: will echo, do NAWS, do TTYPE, do something unknown, then text with an escaped 255 and CR NUL
    text = ch.feed(bytes([IAC, WILL, 1, IAC, DO, 31, IAC, DO, 24, IAC, DO, 99]) + b"Login:\r\x00 x" + bytes([IAC, IAC]))
    assert text == b"Login:\r x\xff"
    got = b.recv(200)
    assert bytes([IAC, DO, 1]) in got
    assert bytes([IAC, SB, 31, 0, 100, 0, 40, IAC, SE]) in got
    assert bytes([IAC, WILL, 24]) in got and bytes([IAC, WONT, 99]) in got
    # terminal type request split across two chunks
    assert ch.feed(bytes([IAC, SB, 24])) == b""
    assert ch.feed(bytes([1, IAC, SE])) == b""
    assert b.recv(100) == bytes([IAC, SB, 24, 0]) + b"XTERM" + bytes([IAC, SE])
    # outgoing: Enter becomes CR LF, IAC is doubled; resize re-sends NAWS; break is IAC BRK
    ch.send(b"admin\r\xff")
    assert b.recv(100) == b"admin\r\n\xff\xff"
    ch.resize_pty(80, 24)
    assert b.recv(100) == bytes([IAC, SB, 31, 0, 80, 0, 24, IAC, SE])
    ch.send_break()
    assert b.recv(10) == bytes([IAC, 243])
    ch.close()
    b.close()


def test_telnet_raw_mode_passes_bytes_through():
    a, b = socket.socketpair()
    ch = telnetterm.TelnetChannel(a, mode="raw")
    assert ch.feed(bytes([IAC, DO, 1]) + b"hi") == bytes([IAC, DO, 1]) + b"hi"
    ch.send(b"x\r")
    assert b.recv(10) == b"x\r"
    with pytest.raises(ValueError):
        ch.send_break()
    ch.close()
    b.close()


def test_telnet_settings_checked():
    with pytest.raises(telnetterm.TelnetError):
        telnetterm.check_settings({"host": "bad host!"})
    with pytest.raises(telnetterm.TelnetError):
        telnetterm.check_settings({"host": "10.0.0.1", "port": 70000})
    s = telnetterm.check_settings({"host": "sw1", "port": 2001, "mode": "raw", "newline": "cr"})
    assert s["port"] == 2001 and s["mode"] == "raw" and "not encrypted" in telnetterm.label(s)


def test_telnet_session_through_api(tmp_path):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    got: list[bytes] = []

    def serve():
        conn, _ = srv.accept()
        conn.recv(100)  # the client's opening offers
        conn.sendall(b"Username: ")
        conn.settimeout(5)
        try:
            got.append(conn.recv(100))
        except OSError:
            pass
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    with _client(tmp_path) as c:
        r = c.post("/api/telnet/sessions", json={"host": "127.0.0.1", "port": port})
        assert r.status_code == 200, r.text
        info = r.json()
        assert info["kind"] == "telnet" and "not encrypted" in info["detail"]
        with c.websocket_connect(f"/api/ssh/sessions/{info['id']}/ws?token=t") as ws:
            seen = b""
            import base64
            while b"Username" not in seen:
                m = ws.receive_json()
                if m["type"] == "data":
                    seen += base64.b64decode(m["data"])
            ws.send_json({"type": "data", "data": "admin\r"})
            end = time.time() + 5
            while not got and time.time() < end:
                time.sleep(0.05)
        assert got and got[0] == b"admin\r\n"
        assert c.post(f"/api/ssh/sessions/{info['id']}/break", json={}).status_code in (200, 400)
        assert c.post("/api/telnet/sessions", json={"host": "127.0.0.1", "port": 1}).status_code == 400
    srv.close()


# ---- DHCP -------------------------------------------------------------------------------------------
def _offer(req: bytes, server: str, yiaddr: str, gw: str, extra: bytes = b"") -> bytes:
    xid = req[4:8]
    chaddr = req[28:44]
    ip = lambda s: socket.inet_aton(s)  # noqa: E731
    head = struct.pack("!BBBB", 2, 1, 6, 0) + xid + b"\0\0\x80\0" + b"\0" * 4 + ip(yiaddr) + b"\0" * 8 + chaddr + b"\0" * 192
    opts = (dhcptest.MAGIC + bytes([53, 1, 2, 54, 4]) + ip(server) + bytes([1, 4]) + ip("255.255.255.0") + bytes([3, 4]) + ip(gw)
            + bytes([6, 8]) + ip("1.1.1.1") + ip("8.8.8.8") + bytes([51, 4]) + struct.pack("!I", 86400)
            + bytes([15, 8]) + b"lan.test" + extra + bytes([255]))
    return head + opts


def test_dhcp_discover_packet_and_parse():
    mac = dhcptest.random_mac()
    assert mac[0] & 0x02 and not mac[0] & 0x01
    pkt = dhcptest.build_discover(mac, 0x12345678, "probe")
    assert len(pkt) >= 300 and pkt[0] == 1 and pkt[10:12] == b"\x80\x00" and pkt[28:34] == mac
    assert pkt[236:240] == dhcptest.MAGIC and bytes([53, 1, 1]) in pkt
    routes = bytes([121, 13, 24, 10, 1, 2, 192, 168, 1, 254, 0, 192, 168, 1, 1])
    search = bytes([119, 9]) + b"\x03lan\x04test\x00"
    rep = dhcptest.parse_reply(_offer(pkt, "192.168.1.1", "192.168.1.77", "192.168.1.1", routes + search))
    o = dhcptest.summarize(rep, "192.168.1.1")
    assert o["offered_ip"] == "192.168.1.77" and o["prefix"] == 24 and o["gateway"] == "192.168.1.1"
    assert o["dns"] == "1.1.1.1, 8.8.8.8" and o["lease"] == "1 d" and o["domain"] == "lan.test"
    vals = {x["code"]: x["value"] for x in o["options"]}
    assert vals[121] == "10.1.2.0/24 via 192.168.1.254, 0.0.0.0/0 via 192.168.1.1" and vals[119] == "lan.test"
    assert dhcptest.parse_reply(b"junk") is None
    assert dhcptest.parse_mac("00-11-22-33-44-55") == bytes.fromhex("001122334455")


def test_dhcp_discover_collects_every_server_and_flags_rogue():
    servers = []
    for gw in ("10.9.0.1", "10.9.0.99"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        servers.append((s, gw))
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.bind(("127.0.0.1", 0))

    def serve(sock, gw, delay):
        data, addr = sock.recvfrom(2048)
        time.sleep(delay)
        sock.sendto(_offer(data, gw, "10.9.0.50", gw), addr)
        sock.sendto(b"\x02" + b"\0" * 300, addr)  # noise is ignored

    # on localhost the discover can only go to one server; the two-server case is judged from the offers below
    threading.Thread(target=serve, args=(servers[0][0], servers[0][1], 0.05), daemon=True).start()
    res = dhcptest.discover("127.0.0.1", sock=client, listen=1.0, send_to=servers[0][0].getsockname())
    assert [o["server"] for o in res["offers"]] == ["10.9.0.1"]
    findings = dhcptest.judge(res["offers"], [])
    assert findings[0]["level"] == "ok"
    # two different servers with different gateways, and one not expected
    offers = res["offers"] + [dict(res["offers"][0], server="10.9.0.99", gateway="10.9.0.99")]
    f = dhcptest.judge(offers, ["10.9.0.1"])
    texts = " ".join(x["text"] for x in f)
    assert "2 DHCP servers answered" in texts and "10.9.0.99 is not an expected" in texts and "different gateways" in texts
    assert dhcptest.judge([], [])[0]["level"] == "warn"
    for s, _ in servers:
        s.close()
    client.close()


def test_dhcp_tool_checks_input(tmp_path):
    with _client(tmp_path) as c:
        tools = {t["id"]: t for t in c.get("/api/tools").json()}
        d = tools["dhcp_tester"]
        assert d["section"] == "utilities" and d["view"] == "dhcp" and d["run_label"]
        job = c.post("/api/jobs", json={"tool": "dhcp_tester", "params": {"interface": "203.0.113.9"}}).json()
        end = time.time() + 10
        while time.time() < end and c.get(f"/api/jobs/{job['id']}").json()["status"] == "running":
            time.sleep(0.05)
        assert "not on an active interface" in c.get(f"/api/jobs/{job['id']}").json()["error"]
        assert isinstance(c.get("/api/net/interfaces").json(), list)


# ---- FTP / HTTP server --------------------------------------------------------------------------------
def test_http_server_read_only_then_uploads(tmp_path):
    root = tmp_path / "share"
    (root / "sub").mkdir(parents=True)
    (root / "fw.bin").write_bytes(b"x" * 5000)
    (tmp_path / "secret.txt").write_text("no")
    log = fileserver.Log()
    srv = fileserver.HttpServer(root, "127.0.0.1", 0, log)
    srv.open()
    base = f"http://127.0.0.1:{srv.port}"
    try:
        assert urllib.request.urlopen(base + "/fw.bin").read() == b"x" * 5000
        assert b"fw.bin" in urllib.request.urlopen(base + "/").read()
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(base + "/../secret.txt")
        assert e.value.code in (403, 404)
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(urllib.request.Request(base + "/new.txt", data=b"hi", method="PUT"))
        assert e.value.code == 403
        time.sleep(0.1)
        assert log.transfers[0].status == "OK" and log.transfers[0].done == 5000 and log.transfers[0].direction == "Download"
    finally:
        srv.close()
    log = fileserver.Log()
    srv = fileserver.HttpServer(root, "127.0.0.1", 0, log, allow_upload=True)
    srv.open()
    base = f"http://127.0.0.1:{srv.port}"
    try:
        assert b"type=file" in urllib.request.urlopen(base + "/").read()
        r = urllib.request.urlopen(urllib.request.Request(base + "/sub/new.txt", data=b"hello", method="PUT"))
        assert r.status == 201 and (root / "sub" / "new.txt").read_bytes() == b"hello"
        with pytest.raises(urllib.error.HTTPError) as e:  # no overwrite
            urllib.request.urlopen(urllib.request.Request(base + "/sub/new.txt", data=b"again", method="PUT"))
        assert e.value.code == 409
        assert log.transfers[-1].direction == "Upload" and log.transfers[-1].status == "OK"
    finally:
        srv.close()


def test_ftp_server_anonymous_and_user(tmp_path):
    root = tmp_path / "share"
    root.mkdir()
    (root / "config.txt").write_bytes(b"hostname sw1\n")  # write_text would add \r on Windows
    log = fileserver.Log()
    srv = fileserver.FtpServer(root, "127.0.0.1", 0, log)
    srv.open()
    try:
        f = ftplib.FTP()
        f.connect("127.0.0.1", srv.port, timeout=5)
        f.login()
        assert f.nlst() == ["config.txt"]
        buf = io.BytesIO()
        f.retrbinary("RETR config.txt", buf.write)
        assert buf.getvalue() == b"hostname sw1\n"
        with pytest.raises(ftplib.error_perm):
            f.storbinary("STOR up.txt", io.BytesIO(b"x"))
        f.quit()
        time.sleep(0.2)
        assert log.transfers[0].status == "OK" and log.transfers[0].file == "FTP: config.txt"
    finally:
        srv.close()
    log = fileserver.Log()
    srv = fileserver.FtpServer(root, "127.0.0.1", 0, log, allow_upload=True, user="tech", password="pw1")
    srv.open()
    try:
        f = ftplib.FTP()
        f.connect("127.0.0.1", srv.port, timeout=5)
        with pytest.raises(ftplib.error_perm):
            f.login()  # anonymous refused when a user is set
        f.close()
        f = ftplib.FTP()
        f.connect("127.0.0.1", srv.port, timeout=5)
        f.login("tech", "pw1")
        f.storbinary("STOR backup.cfg", io.BytesIO(b"running-config"))
        assert (root / "backup.cfg").read_bytes() == b"running-config"
        with pytest.raises(ftplib.error_perm):  # existing file, overwrite off
            f.storbinary("STOR backup.cfg", io.BytesIO(b"other"))
        f.quit()
        time.sleep(0.2)
        assert any(t.direction == "Upload" and t.status == "OK" for t in log.transfers)
        assert srv._password == ""
    finally:
        srv.close()


def test_file_server_job_runs_and_stops(tmp_path, monkeypatch):
    monkeypatch.setenv("NETWORKTOOLS_DATA", str(tmp_path / "data"))
    root = tmp_path / "share"
    root.mkdir()
    (root / "a.txt").write_text("a")
    with _client(tmp_path) as c:
        d = {t["id"]: t for t in c.get("/api/tools").json()}["file_server"]
        defaults = {f["name"]: f["default"] for f in d["fields"]}
        assert defaults["sftp"] and defaults["https"] and not defaults["ftp"] and not defaults["http"]  # encrypted by default
        job = c.post("/api/jobs", json={"tool": "file_server", "params": {
            "folder": str(root), "sftp": True, "https": True, "user": "tech", "password": "pw",
            "sftp_port": 0, "https_port": 0, "address": "0.0.0.0"}}).json()
        time.sleep(2.5)
        j = c.get(f"/api/jobs/{job['id']}").json()
        assert j["status"] == "running", j
        assert "pw" not in str(j["params"])  # the password is never stored
        c.post(f"/api/jobs/{job['id']}/stop")
        end = time.time() + 10
        while time.time() < end and c.get(f"/api/jobs/{job['id']}").json()["status"] == "running":
            time.sleep(0.05)
        j = c.get(f"/api/jobs/{job['id']}").json()
        assert j["status"] == "done" and j["summary"].startswith("Stopped"), j
        tables = {e["data"]["title"]: e["data"] for e in j["events"] if e["kind"] == "table"}
        protos = {r["protocol"] for r in tables["Connect with"]["rows"]}
        assert {"SFTP", "SCP", "HTTPS"} <= protos and all(r["encrypted"] == "Yes" for r in tables["Connect with"]["rows"])
        for params, err in (({"folder": str(root), "sftp": True, "https": False}, "need a user name"),
                            ({"folder": str(root), "sftp": False, "https": False}, "at least one"),
                            ({"folder": str(root), "sftp": False, "https": False, "ftp": True, "user": "x"}, "password")):
            bad = c.post("/api/jobs", json={"tool": "file_server", "params": params}).json()
            end = time.time() + 10
            while time.time() < end and c.get(f"/api/jobs/{bad['id']}").json()["status"] == "running":
                time.sleep(0.05)
            assert err in c.get(f"/api/jobs/{bad['id']}").json()["error"]


def test_https_and_ftps_with_self_signed_certificate(tmp_path, monkeypatch):
    import ssl

    from networktools import securefiles
    monkeypatch.setenv("NETWORKTOOLS_DATA", str(tmp_path / "data"))
    cert, key, fp = securefiles.certificate(["127.0.0.1"])
    assert len(fp.split(":")) == 32
    assert securefiles.certificate(["127.0.0.1"])[2] == fp  # kept, not remade
    root = tmp_path / "share"
    root.mkdir()
    (root / "fw.bin").write_bytes(b"z" * 3000)
    ctx = ssl.create_default_context(cafile=cert)
    ctx.check_hostname = False
    log = fileserver.Log()
    srv = fileserver.HttpServer(root, "127.0.0.1", 0, log, tls=(cert, key), login=("tech", "pw"))
    srv.open()
    base = f"https://127.0.0.1:{srv.port}"
    try:
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(base + "/fw.bin", context=ctx)
        assert e.value.code == 401
        import base64
        req = urllib.request.Request(base + "/fw.bin", headers={"Authorization": "Basic " + base64.b64encode(b"tech:pw").decode()})
        assert urllib.request.urlopen(req, context=ctx).read() == b"z" * 3000
        time.sleep(0.1)
        assert log.transfers[-1].file == "HTTPS: fw.bin" and log.transfers[-1].status == "OK"
    finally:
        srv.close()
    log = fileserver.Log()
    srv = fileserver.FtpServer(root, "127.0.0.1", 0, log, user="tech", password="pw", tls=(cert, key), tls_required=True)
    srv.open()
    try:
        plain = ftplib.FTP()
        plain.connect("127.0.0.1", srv.port, timeout=5)
        with pytest.raises(ftplib.error_perm):
            plain.login("tech", "pw")  # TLS required: plain login refused
        plain.close()
        f = ftplib.FTP_TLS(context=ctx)
        f.connect("127.0.0.1", srv.port, timeout=5)
        f.login("tech", "pw")
        f.prot_p()
        buf = io.BytesIO()
        f.retrbinary("RETR fw.bin", buf.write)
        assert buf.getvalue() == b"z" * 3000
        f.quit()
        time.sleep(0.2)
        assert log.transfers[-1].file == "FTPS: fw.bin" and log.transfers[-1].status == "OK"
    finally:
        srv.close()


def test_sftp_and_scp_server(tmp_path, monkeypatch):
    import paramiko

    from networktools import securefiles
    monkeypatch.setenv("NETWORKTOOLS_DATA", str(tmp_path / "data"))
    root = tmp_path / "share"
    (root / "configs").mkdir(parents=True)
    (root / "fw.bin").write_bytes(b"F" * 70000)
    (tmp_path / "secret.txt").write_text("no")
    log = fileserver.Log()
    srv = securefiles.SftpServer(root, "127.0.0.1", 0, log, allow_upload=True, overwrite=False, user="tech", password="pw")
    srv.open()
    try:
        assert srv.fingerprint.startswith("SHA256:")
        cl = paramiko.SSHClient()
        cl.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        with pytest.raises(paramiko.AuthenticationException):
            cl.connect("127.0.0.1", srv.port, "tech", "wrong", look_for_keys=False, allow_agent=False)
        cl = paramiko.SSHClient()
        cl.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        cl.connect("127.0.0.1", srv.port, "tech", "pw", look_for_keys=False, allow_agent=False)
        assert securefiles.ssh_fingerprint(cl.get_transport().get_remote_server_key()) == srv.fingerprint
        sf = cl.open_sftp()
        assert sorted(sf.listdir("/")) == ["configs", "fw.bin"]
        assert sf.open("/fw.bin").read() == b"F" * 70000
        with pytest.raises(IOError):
            sf.open("/../secret.txt").read()
        with sf.open("/configs/sw1.cfg", "wb") as fh:
            fh.write(b"hostname sw1")
        assert (root / "configs" / "sw1.cfg").read_bytes() == b"hostname sw1"
        with pytest.raises(IOError):
            sf.open("/configs/sw1.cfg", "wb")  # no overwrite
        with pytest.raises(IOError):
            sf.remove("/fw.bin")  # never deletes
        assert (root / "fw.bin").exists()
        # SCP both ways with the app's own SCP client
        got = tmp_path / "got.bin"
        sftpxfer.scp_get(cl, "fw.bin", got, lambda n: None, lambda: False, lambda n: None)
        assert got.read_bytes() == b"F" * 70000
        up = tmp_path / "backup.cfg"
        up.write_text("running-config")
        sftpxfer.scp_put(cl, up, "/configs/", lambda n: None, lambda: False)
        assert (root / "configs" / "backup.cfg").read_text() == "running-config"
        with pytest.raises(sftpxfer.XferError):
            sftpxfer.scp_get(cl, "../secret.txt", tmp_path / "x", lambda n: None, lambda: False, lambda n: None)
        cl.close()
        time.sleep(0.2)
        kinds = {(t.file.split(":")[0], t.direction, t.status) for t in log.transfers}
        assert {("SFTP", "Download", "OK"), ("SFTP", "Upload", "OK"), ("SCP", "Download", "OK"), ("SCP", "Upload", "OK")} <= kinds
    finally:
        srv.close()
    ro = securefiles.SftpServer(root, "127.0.0.1", 0, fileserver.Log(), allow_upload=False, overwrite=False, user="tech", password="pw")
    ro.open()
    try:
        cl = paramiko.SSHClient()
        cl.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        cl.connect("127.0.0.1", ro.port, "tech", "pw", look_for_keys=False, allow_agent=False)
        with pytest.raises(IOError):
            cl.open_sftp().open("/new.txt", "wb")
        up = tmp_path / "n.txt"
        up.write_text("x")
        with pytest.raises(sftpxfer.XferError, match="uploads are turned off"):
            sftpxfer.scp_put(cl, up, "/", lambda n: None, lambda: False)
        cl.close()
    finally:
        ro.close()
    with pytest.raises(fileserver.FileServerError):
        securefiles.SftpServer(root, "127.0.0.1", 0, fileserver.Log(), False, False, "", "").open()


# ---- SFTP / SCP -------------------------------------------------------------------------------------
class FakeChan:
    """Plays the device side of an SCP exchange."""

    def __init__(self, replies: bytes) -> None:
        self.inbox = io.BytesIO(replies)
        self.sent = bytearray()
        self.cmd = ""

    def settimeout(self, t):
        pass

    def exec_command(self, cmd):
        self.cmd = cmd

    def recv(self, n):
        return self.inbox.read(n)

    def sendall(self, b):
        self.sent += b

    def close(self):
        pass


class FakeClient:
    def __init__(self, chan):
        self.chan = chan

    def get_transport(self):
        return self

    def open_session(self):
        return self.chan


def test_scp_put_and_get(tmp_path):
    src = tmp_path / "ios.bin"
    src.write_bytes(b"A" * 1000)
    ch = FakeChan(b"\0\0\0")
    seen = []
    sftpxfer.scp_put(FakeClient(ch), src, "flash:ios.bin", seen.append, lambda: False)
    assert ch.cmd == "scp -t flash:ios.bin" and ch.sent.startswith(b"C0644 1000 ios.bin\n")
    assert ch.sent.endswith(b"\0") and seen[-1] == 1000
    ch = FakeChan(b"C0644 5 running.cfg\n" + b"hello" + b"\0")
    out = tmp_path / "running.cfg"
    sizes = []
    sftpxfer.scp_get(FakeClient(ch), "system:running-config", out, lambda n: None, lambda: False, sizes.append)
    assert out.read_bytes() == b"hello" and sizes == [5] and ch.cmd.startswith("scp -f ")
    ch = FakeChan(b"\x01scp: no such file\n")
    with pytest.raises(sftpxfer.XferError, match="no such file"):
        sftpxfer.scp_get(FakeClient(ch), "nope", tmp_path / "x", lambda n: None, lambda: False, lambda n: None)


def test_safe_names_and_unique_paths(tmp_path):
    assert sftpxfer.safe_name("/etc/../a:b?.txt") == "a_b_.txt"
    assert sftpxfer.safe_name("CON.txt") == "_CON.txt"
    with pytest.raises(sftpxfer.XferError):
        sftpxfer.safe_name("..")
    (tmp_path / "f.txt").write_text("x")
    assert sftpxfer.unique_path(tmp_path, "f.txt").name == "f (2).txt"


def start_sftp_server(root: Path, port: int = 0):
    """A real SSH server with SFTP on localhost (paramiko), serving root, password 'pw'. Returns (port, stop event)."""
    import paramiko
    host_key = paramiko.Ed25519Key.generate() if hasattr(paramiko.Ed25519Key, "generate") else None
    if host_key is None:
        host_key = paramiko.RSAKey.generate(2048)

    class Server(paramiko.ServerInterface):
        def check_auth_password(self, username, password):
            return paramiko.AUTH_SUCCESSFUL if password == "pw" else paramiko.AUTH_FAILED

        def get_allowed_auths(self, username):
            return "password"

        def check_channel_request(self, kind, chanid):
            return paramiko.OPEN_SUCCEEDED

    def real(path):
        p = (root / path.lstrip("/")).resolve()
        return str(p)

    class Handle(paramiko.SFTPHandle):
        def stat(self):
            return paramiko.SFTPAttributes.from_stat(os.fstat(self.readfile.fileno() if hasattr(self, "readfile") else self.writefile.fileno()))

    class SI(paramiko.SFTPServerInterface):
        def canonicalize(self, path):
            if path in (".", ""):
                return "/"
            return "/" + str(Path(real(path)).relative_to(root.resolve())).replace("\\", "/").lstrip(".")

        def list_folder(self, path):
            out = []
            for n in os.listdir(real(path)):
                a = paramiko.SFTPAttributes.from_stat(os.stat(os.path.join(real(path), n)))
                a.filename = n
                out.append(a)
            return out

        def stat(self, path):
            try:
                return paramiko.SFTPAttributes.from_stat(os.stat(real(path)))
            except OSError as e:
                return paramiko.SFTPServer.convert_errno(e.errno)

        lstat = stat

        def open(self, path, flags, attr):
            try:
                mode = "wb" if flags & os.O_WRONLY or flags & os.O_RDWR else "rb"
                fh = open(real(path), mode)
            except OSError as e:
                return paramiko.SFTPServer.convert_errno(e.errno)
            h = Handle(flags)
            if mode == "rb":
                h.readfile = fh
            else:
                h.writefile = fh
            return h

        def remove(self, path):
            os.remove(real(path))
            return paramiko.SFTP_OK

        def rename(self, a, b):
            os.rename(real(a), real(b))
            return paramiko.SFTP_OK

        def mkdir(self, path, attr):
            os.mkdir(real(path))
            return paramiko.SFTP_OK

        def rmdir(self, path):
            os.rmdir(real(path))
            return paramiko.SFTP_OK

    lsock = socket.socket()
    lsock.bind(("127.0.0.1", port))
    lsock.listen(5)
    stop = threading.Event()

    def accept():
        lsock.settimeout(0.3)
        while not stop.is_set():
            try:
                conn, _ = lsock.accept()
            except OSError:
                continue
            t = paramiko.Transport(conn)
            t.add_server_key(host_key)
            t.set_subsystem_handler("sftp", paramiko.SFTPServer, SI)
            t.start_server(server=Server())

    threading.Thread(target=accept, daemon=True).start()
    return lsock.getsockname()[1], stop, lsock


@pytest.fixture()
def sftp_server(tmp_path):
    pytest.importorskip("paramiko")
    root = tmp_path / "remote"
    (root / "logs").mkdir(parents=True)
    (root / "logs" / "a.log").write_text("alpha")
    (root / "readme.txt").write_text("hi")
    port, stop, lsock = start_sftp_server(root)
    yield port, root
    stop.set()
    lsock.close()


def test_sftp_browse_upload_download(tmp_path, sftp_server, monkeypatch):
    port, root = sftp_server
    monkeypatch.setenv("NETWORKTOOLS_DATA", str(tmp_path / "data"))
    from networktools import config, sshterm
    monkeypatch.setattr(sshterm, "_known_hosts_path", lambda: tmp_path / "known_hosts")
    monkeypatch.setattr(config, "data_dir", lambda: tmp_path / "data")
    dl = tmp_path / "dl"
    dl.mkdir()
    with _client(tmp_path) as c:
        body = {"host": "127.0.0.1", "port": port, "username": "tech", "password": "pw"}
        r = c.post("/api/sftp/sessions", json=body).json()
        assert "host_key" in r  # first time: asks to trust the key
        r = c.post("/api/sftp/sessions", json=body | {"trust": "accept", "fingerprint": r["host_key"]["fingerprint"]}).json()
        assert r["mode"] == "sftp", r
        sid = r["id"]
        assert c.post("/api/sftp/sessions", json=body | {"password": "nope"}).status_code == 400
        ls = c.get(f"/api/sftp/{sid}/list", params={"path": "/"}).json()
        assert [e["name"] for e in ls["entries"]] == ["logs", "readme.txt"] and ls["entries"][0]["type"] == "dir"
        assert c.post(f"/api/sftp/{sid}/mkdir", json={"path": "/new"}).json()["ok"] and (root / "new").is_dir()
        up = c.post(f"/api/sftp/{sid}/upload", params={"dir": "/new", "name": "fw.bin"}, content=b"B" * 200_000,
                    headers={"content-type": "application/octet-stream"})
        assert up.status_code == 200, up.text
        end = time.time() + 10
        while time.time() < end and any(t["status"] in ("Waiting", "Sending") for t in c.get(f"/api/sftp/{sid}/transfers").json()):
            time.sleep(0.05)
        assert (root / "new" / "fw.bin").read_bytes() == b"B" * 200_000
        r = c.post(f"/api/sftp/{sid}/download", json={"paths": ["/readme.txt", "/logs"], "folder": str(dl)})
        assert r.status_code == 200, r.text
        end = time.time() + 10
        while time.time() < end and any(t["status"] in ("Waiting", "Sending") for t in c.get(f"/api/sftp/{sid}/transfers").json()):
            time.sleep(0.05)
        rows = c.get(f"/api/sftp/{sid}/transfers").json()
        assert all(t["status"] == "OK" for t in rows), [(t["remote"], t["status"], t["error"]) for t in rows]
        assert (dl / "readme.txt").read_text() == "hi" and (dl / "logs" / "a.log").read_text() == "alpha"
        assert c.post(f"/api/sftp/{sid}/delete", json={"path": "/logs"}).status_code == 400  # not empty
        assert c.post(f"/api/sftp/{sid}/rename", json={"path": "/readme.txt", "new": "/README"}).json()["ok"]
        assert c.post(f"/api/sftp/{sid}/delete", json={"path": "/README"}).json()["ok"] and not (root / "readme.txt").exists()
        assert not list((tmp_path / "data" / "spool").glob("*"))  # spooled upload removed
        c.delete(f"/api/sftp/sessions/{sid}")
        assert c.get(f"/api/sftp/{sid}/list").status_code == 400
