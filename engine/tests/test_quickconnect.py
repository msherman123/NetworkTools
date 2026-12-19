from networktools import quickconnect
from networktools.db import Database


def test_record_pin_and_slots(tmp_path):
    db = Database(tmp_path / "t.db")
    for h in ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.1"]:
        quickconnect.record(db, h, "ssh", 22)
    recent = [r["host"] for r in db.get_setting(quickconnect.RECENT_KEY)]
    assert recent == ["10.0.0.1", "10.0.0.3", "10.0.0.2"]  # one entry per host, newest first
    quickconnect.pin(db, "10.0.0.2")
    quickconnect.pin(db, "NAS.local")
    st = quickconnect.state(db)
    hosts = [s["host"] for s in quickconnect.slots(st["pins"], st["recent"])]
    assert hosts == ["10.0.0.2", "nas.local", "10.0.0.1", "10.0.0.3"]  # pins first, no duplicates
    quickconnect.unpin(db, "10.0.0.2")
    quickconnect.forget(db, "10.0.0.3")
    st = quickconnect.state(db)
    assert [s["host"] for s in quickconnect.slots(st["pins"], st["recent"])] == ["nas.local", "10.0.0.1", "10.0.0.2"]


def test_slots_cap_and_pin_limit(tmp_path):
    db = Database(tmp_path / "t.db")
    for i in range(10):
        quickconnect.record(db, f"10.0.0.{i}", "web", 443)
    st = quickconnect.state(db)
    assert len(quickconnect.slots(st["pins"], st["recent"])) == 6
    for i in range(6):
        quickconnect.pin(db, f"h{i}")
    try:
        quickconnect.pin(db, "h7")
        raise AssertionError("seventh pin accepted")
    except ValueError:
        pass
