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
    assert all("needs Nmap" in v for k, v in opts.items() if k != "standard")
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
