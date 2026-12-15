import sys
import time

import pytest
from fastapi.testclient import TestClient

from networktools.main import create_app
from networktools.plugins.traceroute import build_route

HOPS = [
    {"hop": 1, "address": "192.168.1.1", "avg_ms": 1.0},
    {"hop": 2, "address": None, "avg_ms": None},
    {"hop": 3, "address": "68.85.1.1", "avg_ms": 9.0},
    {"hop": 4, "address": "68.86.2.2", "avg_ms": 12.0},
    {"hop": 5, "address": "8.8.8.8", "avg_ms": 14.0},
]


def ping(loss, times):
    return {"sent": 10, "received": 10 - loss // 10, "loss_pct": loss, "min_ms": min(times), "avg_ms": sum(times) / len(times),
            "max_ms": max(times), "times_ms": times}


def test_build_route_explains_loss_and_owners():
    pings = {"192.168.1.1": ping(0, [1, 1]), "68.85.1.1": ping(60, [9, 11]), "68.86.2.2": ping(0, [12, 12]),
             "8.8.8.8": ping(20, [14, 18])}
    owners = {"68.85.1.1": {"asn": "7922", "as_name": "COMCAST", "country": "US"},
              "68.86.2.2": {"asn": "7922", "as_name": "COMCAST", "country": "US"},
              "8.8.8.8": {"asn": "15169", "as_name": "GOOGLE", "country": "US"}}
    r = build_route(HOPS, pings, owners, {"8.8.8.8": "dns.google"}, "8.8.8.8")
    assert r["reached"] and r["final_ms"] == 16
    assert [n["label"] for n in r["networks"]] == ["Private network", "COMCAST", "GOOGLE"]
    assert r["networks"][1]["hops"] == [3, 4]
    h = {x["hop"]: x for x in r["hops"]}
    assert "rate limiting" in h[3]["note"]
    assert h[5]["note"] == "Loss at the destination"
    assert "No reply" in h[2]["note"]
    assert h[5]["name"] == "dns.google" and h[3]["jitter_ms"] == 2
    assert r["countries"] == ["US"]


def test_real_loss_carries_on():
    pings = {"192.168.1.1": ping(0, [1]), "68.85.1.1": ping(30, [9]), "68.86.2.2": ping(30, [12]), "8.8.8.8": ping(40, [14])}
    r = build_route(HOPS, pings, {}, {}, "8.8.8.8")
    assert "Loss starts here" in r["hops"][2]["note"] and r["hops"][3]["note"] == ""


@pytest.mark.skipif(sys.platform == "win32", reason="uses shell scripts as stand-ins for traceroute and ping")
def test_traceroute_job(tmp_path, monkeypatch):
    (tmp_path / "traceroute").write_text("#!/bin/sh\necho 'traceroute to 8.8.8.8, 30 hops max'\n"
                                         "echo ' 1  192.168.1.1  0.5 ms  0.4 ms  0.6 ms'\necho ' 2  * * *'\n"
                                         "echo ' 3  8.8.8.8  12.1 ms  12.3 ms  12.0 ms'\n")
    (tmp_path / "ping").write_text("#!/bin/sh\nfor a; do ip=$a; done\n"
                                   "echo \"64 bytes from $ip: icmp_seq=1 ttl=60 time=10.0 ms\"\n"
                                   "echo \"64 bytes from $ip: icmp_seq=2 ttl=60 time=14.0 ms\"\n"
                                   "echo '2 packets transmitted, 2 received, 0% packet loss'\n")
    for f in ("traceroute", "ping"):
        (tmp_path / f).chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    with TestClient(create_app(db_path=tmp_path / "r.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        job = c.post("/api/jobs", json={"tool": "traceroute", "params": {"host": "8.8.8.8", "probes": 2, "owners": False, "names": False}}).json()
        end = time.time() + 10
        while time.time() < end and c.get(f"/api/jobs/{job['id']}").json()["status"] == "running":
            time.sleep(0.05)
        j = c.get(f"/api/jobs/{job['id']}").json()
        assert j["status"] == "done", j
        routes = [e["data"]["value"] for e in j["events"] if e["kind"] == "data" and e["data"]["key"] == "route"]
        # the table fills in hop by hop while traceroute runs, then a final complete route
        assert len(routes) >= 3 and len(routes[0]["hops"]) == 1 and routes[0]["running"]
        route = routes[-1]
        assert route["reached"] and route["final_ms"] == 12.0 and len(route["hops"]) == 3 and not route["running"]
        assert not any(h["measuring"] for h in route["hops"])
        assert "<each hop, as soon as it is found>" in j["command"]
