"""Saved findings: what a Host dossier found, kept with its details for the Overview's Needs a look panel."""

from fastapi.testclient import TestClient

from networktools import risk
from networktools.db import Database
from networktools.main import create_app


def _f(title, sev="high", area="SMB", port=445, detail=""):
    why, fix = risk.advice(area, title)
    return {"id": f"{area}:{title}:{port}", "title": title, "severity": sev, "area": area, "port": port, "detail": detail,
            "why": why, "fix": fix, "evidence": {"seen": detail, "port": port}}


def test_advice_covers_common_findings():
    assert "SMB1" in risk.advice("SMB", "SMBv1 enabled")[1]
    assert risk.advice("Remote access", "Telnet is open (cleartext)")[1].startswith("Turn off Telnet")
    assert risk.advice("x", "something nobody wrote a rule for") == ("", "")
    # every finding assess() makes carries the advice fields
    out = risk.assess({"ports": [{"port": 23}], "fingerprint": {"smb": {"smbv1": True}}})
    assert out and all(f["fix"] for f in out)


def test_record_refresh_resolve_and_review(tmp_path):
    db = Database(tmp_path / "f.db")
    r = db.record_findings("10.0.0.5", "nas", [_f("SMBv1 enabled", detail="dialect NT LM 0.12"), _f("Telnet is open (cleartext)", area="Remote access", port=23)], "job1", now=100)
    assert r == {"added": 2, "resolved": 0}
    rows = db.list_findings(["critical", "high"])
    assert [x["title"] for x in rows] == ["SMBv1 enabled", "Telnet is open (cleartext)"] or len(rows) == 2
    smb = next(x for x in rows if x["area"] == "SMB")
    assert smb["host"] == "nas" and smb["job_id"] == "job1" and smb["evidence"]["seen"] == "dialect NT LM 0.12" and smb["fix"]
    # next run: SMBv1 still there, Telnet gone
    r = db.record_findings("10.0.0.5", "nas", [_f("SMBv1 enabled")], "job2", now=200)
    assert r == {"added": 0, "resolved": 1}
    open_ = db.list_findings()
    assert len(open_) == 1 and open_[0]["first_seen"] == 100 and open_[0]["last_seen"] == 200 and open_[0]["job_id"] == "job2"
    assert len(db.list_findings(include_resolved=True)) == 2
    # reviewed findings leave the default list but stay reviewed when seen again
    assert db.set_finding_reviewed(open_[0]["id"], True)
    assert db.list_findings() == []
    db.record_findings("10.0.0.5", "nas", [_f("SMBv1 enabled")], "job3", now=300)
    assert db.list_findings() == [] and len(db.list_findings(include_reviewed=True)) == 1
    db.set_finding_reviewed(open_[0]["id"], False)
    assert len(db.list_findings()) == 1


def test_backfill_from_old_snapshots(tmp_path):
    db = Database(tmp_path / "b.db")
    db.save_snapshot("10.0.0.7", {"name": "cam", "risk_titles": {"SMB:SMBv1 enabled:445": "SMBv1 enabled [high]", "TLS:Self-signed certificate:443": "Self-signed certificate [low]"}})
    assert db.backfill_findings(risk.advice) == 2
    assert db.backfill_findings(risk.advice) == 0  # only once
    rows = db.list_findings()
    smb = next(x for x in rows if x["area"] == "SMB")
    assert smb["port"] == 445 and smb["severity"] == "high" and smb["host"] == "cam" and smb["fix"] and smb["evidence"]["note"]


def test_api_risks_counts_match_list_and_review(tmp_path):
    app = create_app(tmp_path / "a.db", token="t")
    with TestClient(app) as c:
        c.headers["x-nt-token"] = "t"
        from networktools.main import state
        state.db.record_findings("10.0.0.5", "nas", [_f("SMBv1 enabled"), _f("Telnet is open (cleartext)", area="Remote access", port=23),
                                                     _f("Self-signed certificate", sev="low", area="TLS", port=443)], "j")
        r = c.get("/api/risks?days=30&limit=6").json()
        assert r["total"] == 3 and r["counts"]["high"] == 2 and len(r["findings"]) == 3
        serious = c.get("/api/findings?severity=critical,high").json()
        assert len(serious) == r["counts"]["critical"] + r["counts"]["high"]
        fid = serious[0]["id"]
        assert c.get(f"/api/findings/{fid}").json()["ip"] == "10.0.0.5"
        assert c.post(f"/api/findings/{fid}/reviewed", json={"reviewed": True}).json()["reviewed"]
        assert c.get("/api/risks").json()["counts"]["high"] == 1
        assert c.get("/api/findings/99999").status_code == 404
