"""Fixes from UI review 3: SNMP key rename, honest port-scan profiles, restart-as-admin guard."""
import pytest
from fastapi.testclient import TestClient

from networktools import config, risk
from networktools.main import create_app
from networktools.plugins import port_scan


def test_risk_reads_new_and_old_snmp_keys():
    for key in ("snmp_info", "snmp"):
        titles = [f["title"] for f in risk.assess({key: {"name": "sw1"}})]
        assert "SNMP answers the configured community" in titles


def test_port_scan_profiles_without_nmap(monkeypatch):
    monkeypatch.setattr(port_scan, "find_nmap", lambda: None)
    d = port_scan.PortScan().describe()
    opts = {o["value"]: o["label"] for f in d["fields"] if f["name"] == "profile" for o in f["options"]}
    assert opts["standard"] == f"Built-in: {len(port_scan.COMMON_PORTS)} common ports"
    assert all("needs Nmap" in v for k, v in opts.items() if k not in ("standard", "custom"))
    # the class's own field options are left untouched
    assert port_scan.PortScan.fields[1].options[1]["label"] == "Standard: top 1,000 ports"


def test_port_scan_profiles_with_nmap(monkeypatch):
    monkeypatch.setattr(port_scan, "find_nmap", lambda: "nmap")
    d = port_scan.PortScan().describe()
    labels = [o["label"] for f in d["fields"] if f["name"] == "profile" for o in f["options"]]
    assert "Standard: top 1,000 ports" in labels


@pytest.mark.skipif(config.IS_WINDOWS, reason="elevation prompt is real on Windows")
def test_restart_admin_refused_off_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "is_admin", lambda: False)
    app = create_app(tmp_path / "t.db", token="t")
    with TestClient(app) as c:
        r = c.post("/api/restart-admin", headers={"x-nt-token": "t"})
        assert r.status_code == 400


def test_top_risks_from_snapshots(tmp_path):
    app = create_app(tmp_path / "r.db", token="t")
    with TestClient(app) as c:
        c.headers["x-nt-token"] = "t"
        assert c.get("/api/risks").json()["hosts"] == 0
    from networktools.db import Database

    db = Database(tmp_path / "r2.db")
    db.save_snapshot("10.0.0.5", {"name": "nas", "risk_titles": {"a": "SMBv1 enabled [high]", "b": "Telnet open [medium]"}})
    db.save_snapshot("10.0.0.6", {"name": "", "risk_titles": {"c": "Weak TLS [low]"}})
    out = risk.top_from_snapshots(db.latest_snapshots(0), limit=2)
    assert out["hosts"] == 2 and out["total"] == 3
    assert [f["title"] for f in out["findings"]] == ["SMBv1 enabled", "Telnet open"]
    assert out["counts"]["high"] == 1 and out["findings"][0]["name"] == "nas"


def test_key_test_needs_a_saved_key(tmp_path):
    app = create_app(tmp_path / "k.db", token="t")
    with TestClient(app) as c:
        c.headers["x-nt-token"] = "t"
        assert c.post("/api/settings/keys/nope/test").status_code == 400
        r = c.post("/api/settings/keys/abuseipdb/test").json()
        assert r == {"ok": False, "message": "No key saved."}
        assert c.post("/api/settings/keys/censys_id/test").json()["ok"] is False


def test_tool_placement_after_regroup():
    from networktools.plugins import all_tools, sections

    by = {s["id"]: s["tools"] for s in sections.describe(all_tools())}
    assert by["discover"][:3] == ["lan_discovery", "service_discovery", "port_scan"]
    assert by["utilities"][:2] == ["subnet", "mac_vendor"]
    assert "capture" in by and by["capture"][0] == "packet_capture"
