"""IPv6 checks in the Spoofing detector: rogue router advertisements, neighbor-discovery spoofing, IPv6 DNS and DHCPv6."""

from __future__ import annotations

import socket
import struct
import threading

from networktools import spoof6

GW_MAC = "AA:AA:AA:AA:AA:01"
EVIL = "BC:BC:BC:BC:BC:02"


def state(routes=(), neighbors=(), addresses=(), dns=()):
    return {"interfaces": [{"index": 7, "adapter": "Wi-Fi"}], "routes": list(routes), "neighbors": list(neighbors),
            "addresses": list(addresses), "dns": list(dns)}


def n(ip, mac, state="Reachable"):
    return {"ip": ip, "mac": mac, "adapter": "Wi-Fi", "state": state}


def judge(st, heard=(), dhcp=None, baseline=None, trust=False, listened=False, arp4=None):
    arp4 = arp4 if arp4 is not None else [{"ip": "192.168.1.1", "mac": GW_MAC}]
    return spoof6.judge(st, gw4_macs={GW_MAC}, arp4=arp4, gateways4=["192.168.1.1"], heard=list(heard), dhcp=dhcp,
                        baseline=baseline or {}, trust=trust, listened=listened)


def by_check(rows, check):
    return [r for r in rows if r["check"] == check]


def test_normalize_windows_handles_single_objects_and_enums():
    obj = {"interfaces": {"InterfaceIndex": 7, "InterfaceAlias": "Wi-Fi"},
           "routes": [{"NextHop": "fe80::1", "InterfaceAlias": "Wi-Fi", "InterfaceIndex": 7}, {"NextHop": "::", "InterfaceAlias": "x"}],
           "neighbors": [{"IPAddress": "fe80::1%7", "LinkLayerAddress": "aa-aa-aa-aa-aa-01", "InterfaceAlias": "Wi-Fi", "State": "Reachable"}],
           "addresses": {"IPAddress": "2001:db8::5", "PrefixLength": 64, "InterfaceAlias": "Wi-Fi", "InterfaceIndex": 7,
                         "PrefixOrigin": "RouterAdvertisement", "AddressState": "Preferred"},
           "dns": [{"InterfaceAlias": "Wi-Fi", "ServerAddresses": "fec0:0:0:ffff::1"}]}
    st = spoof6.normalize_windows(obj)
    assert st["routes"] == [{"router": "fe80::1", "adapter": "Wi-Fi", "index": 7}]
    assert st["neighbors"][0]["ip"] == "fe80::1" and st["neighbors"][0]["mac"] == GW_MAC
    assert st["addresses"][0]["origin"] == "RouterAdvertisement"
    assert st["dns"][0]["servers"] == ["fec0:0:0:ffff::1"]


def test_normalize_linux():
    st = spoof6.normalize_linux([{"dst": "default", "gateway": "fe80::1", "dev": "eth0"}],
                                [{"dst": "fe80::1", "dev": "eth0", "lladdr": "aa:aa:aa:aa:aa:01", "router": None, "state": ["REACHABLE"]}],
                                [{"ifname": "eth0", "ifindex": 2, "addr_info": [{"family": "inet6", "local": "2001:db8::5", "prefixlen": 64,
                                                                                 "scope": "global", "dynamic": True}]}],
                                "nameserver 2001:4860:4860::8888\n")
    assert st["routes"][0] == {"router": "fe80::1", "adapter": "eth0", "index": 2}
    assert st["addresses"][0]["origin"] == "RouterAdvertisement"
    assert st["dns"][0]["servers"] == ["2001:4860:4860::8888"]


def test_router_same_as_ipv4_gateway_is_ok_and_remembered():
    rows, details, base = judge(state([{"router": "fe80::1", "adapter": "Wi-Fi", "index": 7}], [n("fe80::1", GW_MAC)]))
    r = by_check(rows, "IPv6 router")
    assert r[0]["status"] == "ok" and base["routers"] == {"fe80::1": GW_MAC}
    assert details[0]["role"] == "IPv6 router"
    assert by_check(rows, "Neighbor discovery")[0]["status"] == "ok"


def test_rogue_router_and_second_router():
    st = state([{"router": "fe80::1", "adapter": "Wi-Fi", "index": 7}, {"router": "fe80::666", "adapter": "Wi-Fi", "index": 7}],
               [n("fe80::1", GW_MAC), n("fe80::666", EVIL)])
    rows, _, base = judge(st, arp4=[{"ip": "192.168.1.1", "mac": GW_MAC}, {"ip": "192.168.1.50", "mac": EVIL}])
    statuses = {r["result"]: r["status"] for r in by_check(rows, "IPv6 router")}
    assert any("2 different devices" in k and v == "warn" for k, v in statuses.items())
    assert any("fe80::666" in k and "not your IPv4 gateway" in k and v == "warn" for k, v in statuses.items())
    assert "fe80::666" not in base["routers"]
    nd = by_check(rows, "Neighbor discovery")
    assert any("192.168.1.50" in r["result"] and r["status"] == "warn" for r in nd)
    # trusting remembers it
    rows, _, base = judge(st, trust=True)
    assert base["routers"]["fe80::666"] == EVIL


def test_router_mac_changed_is_bad():
    rows, _, _ = judge(state([{"router": "fe80::1", "adapter": "Wi-Fi", "index": 7}], [n("fe80::1", EVIL)]),
                       baseline={"routers": {"fe80::1": GW_MAC}})
    assert any(r["status"] == "bad" and "changed MAC" in r["result"] for r in rows)


def test_one_mac_many_link_locals():
    st = state([{"router": "fe80::1", "adapter": "Wi-Fi", "index": 7}],
               [n("fe80::1", GW_MAC), n("fe80::2", GW_MAC), n("fe80::9", "CC:CC:CC:CC:CC:03"), n("ff02::1", "33:33:00:00:00:01", "Permanent"),
                n("fe80::77", "00:00:00:00:00:00", "Unreachable")])
    rows, _, _ = judge(st)
    nd = by_check(rows, "Neighbor discovery")
    assert len(nd) == 1 and nd[0]["status"] == "bad" and "2 link-local" in nd[0]["result"]


def test_heard_rogue_ra_and_spoofed_na():
    st = state([{"router": "fe80::1", "adapter": "Wi-Fi", "index": 7}], [n("fe80::1", GW_MAC)])
    heard = [{"kind": "ra", "from": "fe80::666", "src_mac": EVIL, "ll_mac": EVIL, "managed": True, "other": True, "lifetime": 1800,
              "prefixes": ["2001:db8:bad::/64"], "dns": ["fe80::666"], "hop_limit": 255},
             {"kind": "na", "from": "fe80::666", "src_mac": EVIL, "ll_mac": EVIL, "target": "fe80::1", "router_flag": True,
              "override": True, "hop_limit": 255}]
    rows, details, _ = judge(st, heard=heard, listened=True)
    assert any("fe80::666" in r["result"] and r["status"] == "warn" for r in by_check(rows, "IPv6 router"))
    assert any(r["status"] == "bad" and "claimed the router's address" in r["result"] for r in by_check(rows, "Neighbor discovery"))
    assert any(r["status"] == "warn" and "fe80::666" in r["result"] for r in by_check(rows, "IPv6 DNS"))
    assert any(d["address"] == "fe80::666" and "2001:db8:bad::/64" in d["notes"] for d in details)


def test_dns_placeholders_and_public_dns_are_ignored():
    st = state(dns=[{"adapter": "Wi-Fi", "servers": ["fec0:0:0:ffff::1", "2001:4860:4860::8888"]}])
    rows, _, _ = judge(st)
    assert by_check(rows, "IPv6 DNS")[0]["status"] == "ok"


def test_dhcp6_server_judging():
    st = state([{"router": "fe80::1", "adapter": "Wi-Fi", "index": 7}], [n("fe80::1", GW_MAC), n("fe80::666", EVIL)])
    good = {"server_id": "0003000aaaa", "from": "fe80::1", "dns": ["2001:db8::53"], "domains": [], "address": "", "server_mac": ""}
    evil = {"server_id": "00030001bbbb", "from": "fe80::666", "dns": ["fe80::666"], "domains": ["corp.local"], "address": "", "server_mac": ""}
    rows, details, base = judge(st, dhcp={"replies": [good, evil], "own_port": True, "error": "", "sent": 2})
    d = by_check(rows, "DHCPv6")
    assert any(r["status"] == "warn" and "2 DHCPv6 servers" in r["result"] for r in d)
    assert any(r["status"] == "ok" and r["result"].startswith("fe80::1 ") for r in d)
    assert any(r["status"] == "bad" and "offers itself as DNS" in r["result"] for r in d)
    assert "0003000aaaa" in base["dhcp6"] and "00030001bbbb" not in base["dhcp6"]
    assert sum(1 for x in details if x["role"] == "DHCPv6 server") == 2


def test_dhcp6_none_and_cannot_listen():
    rows, _, _ = judge(state(), dhcp={"replies": [], "own_port": True, "error": "", "sent": 2})
    assert by_check(rows, "DHCPv6")[0]["status"] == "ok"
    rows, _, _ = judge(state(), dhcp={"replies": [], "own_port": False, "error": "", "sent": 2})
    assert "Could not listen" in by_check(rows, "DHCPv6")[0]["result"]


def _advertise(txid: int, server_mac: bytes, dns: str) -> bytes:
    out = bytes([spoof6.ADVERTISE]) + txid.to_bytes(3, "big")
    out += spoof6._opt(2, b"\x00\x03\x00\x01" + server_mac)
    out += spoof6._opt(23, socket.inet_pton(socket.AF_INET6, dns))
    out += spoof6._opt(24, b"\x04corp\x05local\x00")
    ia = struct.pack("!III", 1, 0, 0) + spoof6._opt(5, socket.inet_pton(socket.AF_INET6, "2001:db8::99") + b"\0" * 8)
    out += spoof6._opt(3, ia)
    return out


def test_dhcp6_build_and_parse():
    mac = spoof6.random_mac()
    sol = spoof6.build_dhcp6(spoof6.SOLICIT, 0x123456, mac)
    assert sol[0] == 1 and sol[1:4] == b"\x12\x34\x56" and mac in sol
    assert spoof6.build_dhcp6(spoof6.INFO_REQUEST, 1, mac)[0] == 11
    r = spoof6.parse_dhcp6(_advertise(0x123456, bytes.fromhex("bcbcbcbcbc02"), "fe80::666"))
    assert r["txid"] == 0x123456 and r["server_mac"] == EVIL and r["dns"] == ["fe80::666"]
    assert r["domains"] == ["corp.local"] and r["address"] == "2001:db8::99"
    assert spoof6.parse_dhcp6(sol) is None and spoof6.parse_dhcp6(b"\x02") is None


def _frame(src_mac: bytes, src: str, nh: int, body: bytes) -> bytes:
    eth = b"\x33\x33\x00\x00\x00\x01" + src_mac + b"\x86\xdd"
    ip6 = struct.pack("!IHBB", 0x60000000, len(body), nh, 255) + socket.inet_pton(socket.AF_INET6, src) \
        + socket.inet_pton(socket.AF_INET6, "ff02::1")
    return eth + ip6 + body


def test_decode_router_and_neighbor_advertisements():
    mac = bytes.fromhex("bcbcbcbcbc02")
    prefix = bytes([3, 4, 64, 0xC0]) + b"\0" * 12 + socket.inet_pton(socket.AF_INET6, "2001:db8:bad::")
    rdnss = bytes([25, 3, 0, 0]) + struct.pack("!I", 600) + socket.inet_pton(socket.AF_INET6, "fe80::666")
    ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0xC0, 1800, 0, 0) + bytes([1, 1]) + mac + prefix + rdnss
    h = spoof6.decode_frame(1, _frame(mac, "fe80::666", 58, ra))
    assert h["kind"] == "ra" and h["managed"] and h["other"] and h["lifetime"] == 1800
    assert h["ll_mac"] == EVIL and h["prefixes"] == ["2001:db8:bad::/64"] and h["dns"] == ["fe80::666"]
    na = struct.pack("!BBHI", 136, 0, 0, 0xA0000000) + socket.inet_pton(socket.AF_INET6, "fe80::1") + bytes([2, 1]) + mac
    h = spoof6.decode_frame(1, _frame(mac, "fe80::666", 58, na))
    assert h["kind"] == "na" and h["target"] == "fe80::1" and h["override"] and h["ll_mac"] == EVIL
    adv = _advertise(5, mac, "fe80::666")
    udp = struct.pack("!HHHH", 547, 546, 8 + len(adv), 0) + adv
    h = spoof6.decode_frame(1, _frame(mac, "fe80::666", 17, udp))
    assert h["kind"] == "dhcp6" and h["src_mac"] == EVIL and h["dns"] == ["fe80::666"]
    assert spoof6.decode_frame(1, b"\x00" * 60) is None


def test_dhcp6_probe_against_a_local_server(monkeypatch):
    """The probe sends to the all-DHCP-servers group; point it at a loopback server that answers the source port."""
    try:
        srv = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        srv.bind(("::1", 0))
    except OSError:
        import pytest
        pytest.skip("no IPv6 loopback")
    port = srv.getsockname()[1]
    real = socket.socket

    class Redirect(real):  # sendto(ff02::1:2, 547) -> our server
        def sendto(self, data, addr):
            return super().sendto(data, ("::1", port))

        def setsockopt(self, *a):
            try:
                return super().setsockopt(*a)
            except OSError:
                return None

    def serve():
        srv.settimeout(3)
        try:
            data, src = srv.recvfrom(2048)
            srv.sendto(_advertise(int.from_bytes(data[1:4], "big"), bytes.fromhex("aaaaaaaaaa01"), "2001:db8::53"), src)
        except OSError:
            pass

    t = threading.Thread(target=serve)
    t.start()
    monkeypatch.setattr(spoof6.socket, "socket", Redirect)
    res = spoof6.dhcp6_probe([{"index": 1, "adapter": "lo"}], wait=1.5)
    t.join()
    srv.close()
    assert res["sent"] == 2 and len(res["replies"]) == 1
    assert res["replies"][0]["server_mac"] == GW_MAC and res["replies"][0]["from"] == "::1"
