"""Review 4: Certificate store audit, Firewall rules review, Port listener, and the port scanner's own-PC note."""

from __future__ import annotations

import asyncio
import socket
import time

import pytest

from networktools import certaudit, connections, fwaudit
from networktools.plugins import get
from networktools.plugins import port_listener as pl
from networktools.plugins.base import ToolError

NOW = time.time()
OLD = "2015-01-01T00:00:00+00:00"
FUTURE = "2040-01-01T00:00:00+00:00"
RECENT = time.strftime("%Y-%m-%dT00:00:00+00:00", time.gmtime(NOW - 5 * 86400))


def _cert(store, subject, issuer=None, **kw):
    return {"Store": store, "Subject": subject, "Issuer": issuer or subject, "Thumbprint": kw.pop("tp", subject[-8:]),
            "FriendlyName": "", "NotBefore": kw.pop("start", OLD), "NotAfter": kw.pop("end", FUTURE),
            "HasPrivateKey": kw.pop("key", False), "SigAlg": "sha256RSA", "KeyBits": kw.pop("bits", 2048), "EKU": kw.pop("eku", []), **kw}


def test_cert_judge_flags_interception_and_compromised_roots():
    certs = [
        _cert("LocalMachine\\AuthRoot", "CN=DigiCert Global Root G2, O=DigiCert Inc", tp="DIGI"),
        _cert("LocalMachine\\Root", "CN=DigiCert Global Root G2, O=DigiCert Inc", tp="DIGI"),
        _cert("LocalMachine\\Root", "CN=Microsoft Root Certificate Authority 2011, O=Microsoft Corporation"),
        _cert("CurrentUser\\Root", "CN=DO_NOT_TRUST_FiddlerRoot, O=DO_NOT_TRUST", key=True),
        _cert("LocalMachine\\Root", "CN=Superfish, O=Superfish Inc."),
        _cert("LocalMachine\\Root", "CN=Corp Inspection CA", start=RECENT),
        _cert("LocalMachine\\TrustedPublisher", "CN=Kaspersky Lab", issuer="CN=DigiCert Code Signing"),
    ]
    rows = certaudit.judge(certs, recent_days=30, now=NOW)
    by = {(r["name"], r["store_path"]): r for r in rows}
    assert rows[0]["status"] == "Problem" and rows[0]["name"] == "Superfish"
    fid = by[("DO_NOT_TRUST_FiddlerRoot", "CurrentUser\\Root")]
    assert fid["status"] == "Check" and "Fiddler" in fid["why"] and "private key" in fid["why"]
    assert by[("Corp Inspection CA", "LocalMachine\\Root")]["status"] == "Check"
    assert "root program" in by[("Corp Inspection CA", "LocalMachine\\Root")]["why"]
    assert by[("DigiCert Global Root G2", "LocalMachine\\Root")]["status"] == "OK"
    assert by[("DigiCert Global Root G2", "LocalMachine\\Root")]["why"] == "—"
    assert by[("Microsoft Root Certificate Authority 2011", "LocalMachine\\Root")]["why"] == "—"
    # a security vendor's code-signing publisher is not an interception root
    assert by[("Kaspersky Lab", "LocalMachine\\TrustedPublisher")]["status"] == "OK"


def test_cert_cn_falls_back():
    assert certaudit.cn('CN="Acme, Inc. Root", O=Acme') == "Acme, Inc. Root"
    assert certaudit.cn("O=Only Org, C=US") == "Only Org"
    assert certaudit.cn("") == "(no name)"


def _rule(name, **kw):
    base = {"Name": name, "Group": "", "DisplayGroup": "", "Enabled": "True", "Action": "Allow", "Profile": "Private",
            "EdgeTraversal": "Block", "Protocol": "TCP", "LocalPort": "8080", "RemoteAddress": "LocalSubnet",
            "Program": "Any", "Service": "Any"}
    return {**base, **kw}


def test_firewall_rules_flag_exposure():
    rules = [
        _rule("Open everything", Protocol="Any", LocalPort="Any", RemoteAddress="Any", Profile="Any"),
        _rule("RDP public", LocalPort="3389", RemoteAddress="Any", Profile="Public"),
        _rule("SMB private", LocalPort="445", RemoteAddress="Any", Profile="Private"),
        _rule("Dev server", LocalPort="8080"),
        _rule("Disabled", Enabled="False", LocalPort="Any", RemoteAddress="Any"),
        _rule("Builtin", Group="@FirewallAPI.dll,-28502", LocalPort="445", RemoteAddress="Any"),
        _rule("Teredo app", EdgeTraversal="Allow"),
        _rule("Block it", Action="Block", LocalPort="Any", RemoteAddress="Any"),
    ]
    rows = fwaudit.judge_rules(rules)
    by = {r["name"]: r for r in rows}
    assert set(by) == {"Open everything", "RDP public", "SMB private", "Dev server", "Teredo app"}
    assert by["Open everything"]["status"] == "Problem"
    assert by["RDP public"]["status"] == "Problem" and "Remote Desktop" in by["RDP public"]["why"]
    assert by["SMB private"]["status"] == "Check"
    assert by["Dev server"]["status"] == "OK"
    assert by["Teredo app"]["status"] == "Check" and "Edge" in by["Teredo app"]["why"]
    assert [r["status"] for r in rows][:2] == ["Problem", "Problem"]
    every = fwaudit.judge_rules(rules, include_disabled=True, include_builtin=True, include_block=True)
    assert len(every) == len(rules)
    assert {r["name"]: r for r in every}["Block it"]["status"] == "OK"


def test_firewall_profiles():
    rows = fwaudit.judge_profiles([
        {"Name": "Domain", "Enabled": "True", "DefaultInboundAction": "NotConfigured", "DefaultOutboundAction": "NotConfigured"},
        {"Name": "Public", "Enabled": "False", "DefaultInboundAction": "Block", "DefaultOutboundAction": "Allow"},
        {"Name": "Private", "Enabled": "True", "DefaultInboundAction": "Allow", "DefaultOutboundAction": "Allow"},
    ])
    assert [r["status"] for r in rows] == ["OK", "Problem", "Problem"]
    assert rows[0]["inbound"] == "Block" and rows[0]["outbound"] == "Allow"


def test_tools_registered_in_sections():
    for tid, section in (("cert_audit", "thispc"), ("firewall_rules", "thispc"), ("port_listener", "troubleshoot")):
        t = get(tid)
        assert t and t.section == section and t.tagline
    assert get("install_component").nav is False  # lives in Settings > Add-ons, not under Utilities


def test_printable_and_bind():
    assert pl.printable(b"GET / HTTP/1.1\r\n") == "GET / HTTP/1.1··"
    assert pl.printable(b"x" * 100, 10) == "x" * 10 + "…"
    assert pl.parse_bind("") == "0.0.0.0"
    with pytest.raises(ToolError):
        pl.parse_bind("not-an-ip")


class _Ctx:
    def __init__(self):
        self.stop_event = asyncio.Event()
        self.tables: dict[str, list] = {}
        self.logs: list[str] = []

    def stopping(self):
        return self.stop_event.is_set()

    async def sleep_or_stop(self, s):
        try:
            await asyncio.wait_for(self.stop_event.wait(), s)
            return True
        except asyncio.TimeoutError:
            return False

    async def log(self, t):
        self.logs.append(t)

    async def progress(self, *a):
        pass

    async def command(self, argv):
        pass

    async def table(self, title, cols, rows, live=False, hidden=False, group=""):
        self.tables[title] = list(rows)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_port_listener_records_tcp_and_udp():
    tool = get("port_listener")
    port = _free_port()
    ctx = _Ctx()

    async def main():
        task = asyncio.create_task(tool.run(ctx, tool.clean({"port": port, "protocol": "both", "bind": "127.0.0.1", "minutes": 1})))
        await asyncio.sleep(0.3)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        greeting = await reader.readline()
        writer.write(b"hello\n")
        await writer.drain()
        writer.close()
        loop = asyncio.get_running_loop()
        got = loop.create_future()

        class C(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                if not got.done():
                    got.set_result(data)

        tr, _ = await loop.create_datagram_endpoint(C, remote_addr=("127.0.0.1", port))
        tr.sendto(b"ping")
        udp_reply = await asyncio.wait_for(got, 3)
        tr.close()
        await asyncio.sleep(0.3)
        ctx.stop_event.set()
        return greeting, udp_reply, await task

    greeting, udp_reply, summary = asyncio.run(main())
    assert greeting.startswith(b"NetworkTools port listener")
    assert udp_reply.startswith(b"NetworkTools port listener")
    rows = ctx.tables["Connections"]
    assert {r["protocol"] for r in rows} == {"TCP", "UDP"}
    assert any(r["data"].startswith("hello") for r in rows)
    assert summary.startswith("2 connections on TCP and UDP port")


def test_port_listener_port_in_use():
    tool = get("port_listener")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    port = s.getsockname()[1]
    try:
        with pytest.raises(ToolError, match="Could not listen"):
            asyncio.run(tool.run(_Ctx(), tool.clean({"port": port, "protocol": "tcp", "bind": "127.0.0.1", "minutes": 1})))
    finally:
        s.close()


def test_this_pc_listeners():
    assert connections.is_this_pc("127.0.0.1") and not connections.is_this_pc("203.0.113.9")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    port = s.getsockname()[1]
    try:
        assert port in {r["port"] for r in connections.tcp_listeners("127.0.0.1")}
    finally:
        s.close()


def test_port_scan_reports_missed_own_listeners():
    tool = get("port_scan")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    port = s.getsockname()[1]
    ctx = _Ctx()
    try:
        n = asyncio.run(tool._own_listeners(ctx, "127.0.0.1", []))
    finally:
        s.close()
    assert n >= 1
    rows = ctx.tables["Also listening on this PC (not in the scanned list)"]
    assert f"{port}/tcp" in {r["port"] for r in rows}
    assert asyncio.run(tool._own_listeners(_Ctx(), "203.0.113.9", [])) == 0
