import asyncio
import socket
import threading
import time

import dns.message
import dns.rrset
import pytest
from fastapi.testclient import TestClient

from networktools.main import create_app
from networktools.plugins.base import parse_ps_json
from networktools.plugins.dns_lookup import agreement, direct, query


def stub_server(answer_ip: str):
    """A one-thread DNS server on 127.0.0.x answering every A query with answer_ip."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(0.2)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                data, addr = s.recvfrom(4096)
            except OSError:
                continue
            q = dns.message.from_wire(data)
            r = dns.message.make_response(q)
            name = q.question[0].name
            if str(name).startswith("missing"):
                r.set_rcode(3)
            else:
                r.answer.append(dns.rrset.from_text(name, 300, "IN", "A", answer_ip))
            s.sendto(r.to_wire(), addr)

    threading.Thread(target=loop, daemon=True).start()
    return s, stop


@pytest.fixture
def servers():
    a = stub_server("10.0.0.1")
    b = stub_server("10.0.0.2")
    yield a[0].getsockname()[1], b[0].getsockname()[1]
    for sock, stop in (a, b):
        stop.set()
        sock.close()


def test_query(servers):
    port_a, _ = servers
    r = asyncio.run(query(f"127.0.0.1#{port_a}", "example.test", "A"))
    assert r["status"] == "ok" and r["values"] == ["10.0.0.1"] and r["ttl"] == 300
    assert asyncio.run(query(f"127.0.0.1#{port_a}", "missing.test", "A"))["status"] == "does not exist"


def test_direct_query(servers, monkeypatch):
    import dns.query

    port_a, _ = servers
    orig = dns.query.udp
    monkeypatch.setattr(dns.query, "udp", lambda q, where, timeout=None: orig(q, where, timeout=timeout, port=port_a))
    r = asyncio.run(direct("127.0.0.1", "example.test", "A"))
    assert r["status"] == "ok" and r["values"] == ["10.0.0.1"]


def test_agreement():
    rows = [{"status": "ok", "values": ["1.1.1.1"]}, {"status": "ok", "values": ["1.1.1.1"]},
            {"status": "ok", "values": ["2.2.2.2"]}, {"status": "timed out", "values": []}]
    assert agreement(rows) == (["1.1.1.1"], 2)
    assert agreement([{"status": "timed out", "values": []}]) == (None, 0)
    assert agreement([{"status": "does not exist", "values": []}] * 3 + [{"status": "ok", "values": ["1.1.1.1"]}]) == (["does not exist"], 3)


def test_parse_ps_json():
    assert parse_ps_json("") == []
    assert parse_ps_json('{"a": 1}') == [{"a": 1}]
    assert parse_ps_json('noise\r\n[{"a": 1}, {"a": 2}]') == [{"a": 1}, {"a": 2}]


def test_lookup_job_compare_custom_servers(tmp_path, servers):
    port_a, port_b = servers
    with TestClient(create_app(db_path=tmp_path / "d.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        servers_text = f"127.0.0.1#{port_a}, 127.0.0.1#{port_b}, 127.0.0.1#{port_a}"
        job = c.post("/api/jobs", json={"tool": "dns_lookup", "params": {"name": "example.test", "rtype": "A", "resolver": "custom",
                                                                         "server": servers_text}}).json()
        end = time.time() + 10
        while time.time() < end and c.get(f"/api/jobs/{job['id']}").json()["status"] == "running":
            time.sleep(0.05)
        j = c.get(f"/api/jobs/{job['id']}").json()
        assert j["status"] == "done", j
        d = next(e["data"]["value"] for e in j["events"] if e["kind"] == "data")
        assert d["common"] == ["10.0.0.1"] and d["agree"] == 2
        assert [r["differs"] for r in d["rows"]] == [False, True, False]
        assert "2 of 3 resolvers agree, 1 differ" in j["summary"]
        bad = c.post("/api/jobs", json={"tool": "dns_lookup", "params": {"name": "x.test", "resolver": "custom", "server": "nope"}})
        time.sleep(0.3)
        assert "not a DNS server" in c.get(f"/api/jobs/{bad.json()['id']}").json()["error"]


def test_dns_tools_listed(tmp_path):
    with TestClient(create_app(db_path=tmp_path / "e.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        tools = {t["id"]: t for t in c.get("/api/tools").json()}
        for tid in ("dns_lookup", "dns_propagation", "dns_leak"):
            assert tools[tid]["category"] == "DNS"
        assert "dns_history" not in tools  # removed in v0.5
