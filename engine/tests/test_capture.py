import socket
import sys
import struct

import pytest

from networktools import capture
from networktools.plugins.packet_capture import _pktmon_filters

MAC_A = bytes.fromhex("aabbccddeeff")
MAC_B = bytes.fromhex("112233445566")


def eth(payload: bytes, et: int = 0x0800, src=MAC_A, dst=MAC_B) -> bytes:
    return dst + src + struct.pack("!H", et) + payload


def ipv4(proto: int, src: str, dst: str, payload: bytes) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + payload


def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(sport: int, dport: int, payload: bytes = b"", flags: int = 0x18) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 65535, 0, 0) + payload


def dns_name(n: str) -> bytes:
    return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"


def dns_response(name: str, ip: str) -> bytes:
    q = dns_name(name) + struct.pack("!HH", 1, 1)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(ip)
    return struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + q + ans


def client_hello(sni: str) -> bytes:
    name = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = b"\x03\x03" + b"\0" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def dhcp_offer(server: str, offered: str) -> bytes:
    b = bytearray(240)
    b[0] = 2
    b[16:20] = socket.inet_aton(offered)
    b[28:34] = MAC_A
    b[236:240] = b"\x63\x82\x53\x63"
    opts = bytes([53, 1, 2, 54, 4]) + socket.inet_aton(server) + bytes([3, 4]) + socket.inet_aton(server) + b"\xff"
    return bytes(b) + opts


def arp_reply(ip: str, mac: bytes) -> bytes:
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + mac + socket.inet_aton(ip) + MAC_B + socket.inet_aton("192.168.1.20")


PACKETS = [
    eth(ipv4(17, "192.168.1.20", "1.1.1.1", udp(50000, 53, b"\0" * 20))),
    eth(ipv4(17, "1.1.1.1", "192.168.1.20", udp(53, 50000, dns_response("example.com", "93.184.216.34")))),
    eth(ipv4(6, "192.168.1.20", "93.184.216.34", tcp(51000, 443, client_hello("example.com")))),
    eth(ipv4(6, "93.184.216.34", "192.168.1.20", tcp(443, 51000, b"x" * 100))),
    eth(ipv4(17, "192.168.1.1", "255.255.255.255", udp(67, 68, dhcp_offer("192.168.1.1", "192.168.1.50")))),
    eth(arp_reply("192.168.1.1", MAC_A), et=0x0806),
]


def write_pcap(path, packets):
    capture.write_pcap(path, [capture.RawPacket(1700000000 + i * 0.5, 1, p, len(p)) for i, p in enumerate(packets)])


def write_pcapng(path, packets):
    def block(btype, body):
        pad = (4 - len(body) % 4) % 4
        body += b"\0" * pad
        n = 12 + len(body)
        return struct.pack("<II", btype, n) + body + struct.pack("<I", n)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 1, 0, 65535))
    for i, p in enumerate(packets):
        ts = (1700000000 + i) * 1_000_000
        out += block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(p), len(p)) + p)
    path.write_bytes(out)
    return out


def test_pcap_roundtrip_and_analysis(tmp_path):
    f = tmp_path / "a.pcap"
    write_pcap(f, PACKETS)
    ports = {("TCP", 51000): (4242, "chrome.exe"), ("UDP", 50000): (900, "svchost.exe")}
    r = capture.analyze_file(f, ports=ports, local={"192.168.1.20"})
    assert r["packets"] == 6
    names = {p["name"] for p in r["protocols"]}
    assert {"IPv4", "ARP", "IPv4 / TCP", "IPv4 / UDP / DNS", "IPv4 / TCP / HTTPS", "IPv4 / UDP / DHCP"} <= names
    https = next(c for c in r["conversations"] if c["proto"] == "TCP")
    assert https["names"] == ["example.com"]
    assert https["process"] == "chrome.exe" and https["pid"] == 4242
    assert https["packets"] == 2 and https["a_to_b"] + https["b_to_a"] == https["bytes"]
    assert r["dns"][0]["name"] == "example.com" and r["dns"][0]["answers"] == ["93.184.216.34"]
    assert r["dhcp"][0]["type"] == "Offer" and r["dhcp"][0]["server_id"] == "192.168.1.1"
    chrome = next(p for p in r["processes"] if p["process"] == "chrome.exe")
    assert chrome["remotes"] == ["93.184.216.34"]


def test_pcapng_streamed_in_small_pieces(tmp_path):
    data = write_pcapng(tmp_path / "b.pcapng", PACKETS)
    reader = capture.CaptureReader()
    got = []
    for i in range(0, len(data), 7):  # a pipe hands over arbitrary pieces
        got += reader.feed(data[i:i + 7])
    assert len(got) == len(PACKETS)
    assert got[2].ts == pytest.approx(1700000002)
    assert capture.decode(got[2]).sni == "example.com"


def test_not_a_capture():
    with pytest.raises(ValueError):
        capture.CaptureReader().feed(b"hello world")


def test_decode_arp_and_vlan():
    p = capture.decode(capture.RawPacket(0, 1, PACKETS[5], 60))
    assert p.proto == "ARP" and p.arp["sender_ip"] == "192.168.1.1" and p.arp["op"] == "reply"
    tagged = MAC_B + MAC_A + b"\x81\x00\x00\x0a" + struct.pack("!H", 0x0800) + PACKETS[0][14:]
    assert capture.decode(capture.RawPacket(0, 1, tagged, len(tagged))).app == "DNS"


def test_bpf_builder():
    assert capture.build_bpf("192.168.1.10", 443, "tcp") == "host 192.168.1.10 and port 443 and (tcp)"
    assert capture.build_bpf("10.0.0.0/24") == "net 10.0.0.0/24"
    assert capture.build_bpf(extra="icmp") == "(icmp)"
    with pytest.raises(ValueError):
        capture.build_bpf("bad host; rm")
    with pytest.raises(ValueError):
        capture.build_bpf(extra="tcp`calc`")


def test_dumpcap_interface_list():
    out = "1. \\Device\\NPF_{ABC} (Wi-Fi)\n2. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)\n3. etwdump (Event Tracing for Windows (ETW) reader)\n"
    found = capture.parse_dumpcap_interfaces(out)
    assert found[0] == {"index": "1", "device": "\\Device\\NPF_{ABC}", "name": "Wi-Fi"}
    assert found[2]["name"] == "Event Tracing for Windows (ETW) reader"


def test_pktmon_filters():
    assert _pktmon_filters({"host": "10.0.0.1", "port": 443, "protocol": "tcp"}) == [["NetworkTools", "-i", "10.0.0.1", "-p", "443", "-t", "TCP"]]
    assert _pktmon_filters({}) == []


def test_process_match():
    assert capture.conversation_matches({"pid": 5, "process": "Chrome.exe"}, "chrome")
    assert capture.conversation_matches({"pid": 5, "process": "x"}, "5")
    assert not capture.conversation_matches({"pid": 6, "process": "x"}, "5")


def test_capture_tool_listed(tmp_path):
    from fastapi.testclient import TestClient

    from networktools.main import create_app

    with TestClient(create_app(db_path=tmp_path / "c.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        tool = next(t for t in c.get("/api/tools").json() if t["id"] == "packet_capture")
        assert tool["stoppable"] and tool["view"] == "capture" and tool["category"] == "Forensics"
        assert c.get("/api/captures/abcdef123456/file").status_code == 404
        assert c.post("/api/jobs/nope/stop").json() == {"stopping": False}


@pytest.mark.skipif(sys.platform == "win32", reason="uses a shell script as a stand-in for dumpcap")
def test_capture_job_end_to_end(tmp_path, monkeypatch):
    """A fake dumpcap streams a pcapng to stdout; the job saves it, analyses it and reports per-process data."""
    import time as _t

    from fastapi.testclient import TestClient

    from networktools.main import create_app
    from networktools.plugins import packet_capture as pc

    data = tmp_path / "in.pcapng"
    write_pcapng(data, PACKETS)
    fake = tmp_path / "dumpcap"
    fake.write_text(f'#!/bin/sh\nif [ "$1" = "-D" ]; then echo "1. eth0 (Ethernet)"; exit 0; fi\ncat "{data}"\n')
    fake.chmod(0o755)
    monkeypatch.setattr(capture, "find_dumpcap", lambda: str(fake))
    monkeypatch.setattr(pc, "_iface_cache", (0.0, []))
    monkeypatch.setenv("NETWORKTOOLS_DATA", str(tmp_path / "data"))
    monkeypatch.setattr(capture, "local_ips", lambda: {"192.168.1.20"})
    monkeypatch.setattr(capture, "sample_ports", lambda into: into.update({("TCP", 51000): (4242, "chrome.exe")}))
    with TestClient(create_app(db_path=tmp_path / "e.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        job = c.post("/api/jobs", json={"tool": "packet_capture", "params": {"engine": "dumpcap", "interface": "eth0",
                                                                             "duration": 5, "process": "chrome"}}).json()
        end = _t.time() + 10
        while _t.time() < end and c.get(f"/api/jobs/{job['id']}").json()["status"] == "running":
            _t.sleep(0.05)
        j = c.get(f"/api/jobs/{job['id']}").json()
        assert j["status"] == "done", j
        assert "-i eth0 -w - -q" in j["command"] and "duration:5" in j["command"]
        result = next(e["data"]["value"] for e in j["events"] if e["kind"] == "data" and e["data"]["key"] == "capture")
        assert result["packets"] == 6 and result["process_filter"] == "chrome"
        assert [cv["names"] for cv in result["conversations"]] == [["example.com"]]
        assert result["packets_kept"] == 2
        saved = c.get(f"/api/captures/{job['id']}/file")
        assert saved.status_code == 200
        assert len(list(capture.CaptureReader().feed(saved.content))) == 2
