"""Fix actions for the Firewall rules review and the Certificate store audit (auditfix.py).

PowerShell is replaced by a fake runner, so these check the rules around a change (flagged only, admin, backup
first, undo, log) and the exact commands, not Windows itself."""

from __future__ import annotations

import json
import time

import pytest

from networktools import auditfix, certaudit, config, fwaudit, hardening, manage

THUMB_FID = "A" * 40
THUMB_OK = "B" * 40


def _rule(rid, name, **kw):
    base = {"Id": rid, "Name": name, "Group": "", "DisplayGroup": "", "Enabled": "True", "Action": "Allow", "Profile": "Any",
            "EdgeTraversal": "Block", "Source": "Local", "Protocol": "TCP", "LocalPort": "3389", "RemoteAddress": "Any",
            "Program": "Any", "Service": "Any"}
    return {**base, **kw}


RULES = [
    _rule("{rdp-1}", "RDP from anywhere"),
    _rule("dev-8080", "Dev server", LocalPort="8080", RemoteAddress="LocalSubnet", Profile="Private"),
    _rule("gpo-rdp", "GPO RDP", Source="GroupPolicy"),
    _rule("RemoteDesktop-UserMode-In-TCP", "Remote Desktop - User Mode (TCP-In)", Group="@FirewallAPI.dll,-28752"),
    _rule("it's-quoted", "Quote's rule", LocalPort="445"),
]


def _detail(rule):
    return {"Name": rule["Id"], "DisplayName": rule["Name"], "Description": "", "Group": rule["Group"], "Enabled": rule["Enabled"],
            "Direction": "Inbound", "Action": "Allow", "Profile": rule["Profile"], "EdgeTraversalPolicy": "Block", "Owner": "",
            "Source": rule["Source"], "Protocol": rule["Protocol"], "LocalPort": rule["LocalPort"].split(","), "RemotePort": ["Any"],
            "IcmpType": ["Any"], "LocalAddress": ["Any"], "RemoteAddress": rule["RemoteAddress"].split(","),
            "Program": "C:\\Tools\\srv.exe", "Package": "", "Service": "Any", "InterfaceType": "Any"}


class FakeFirewall:
    def __init__(self):
        self.rules = {r["Id"]: dict(r) for r in RULES}
        self.ran: list[str] = []

    def collect(self):
        return {"Profiles": [], "Rules": [dict(r) for r in self.rules.values()]}

    def __call__(self, script):
        self.ran.append(script)
        if "Get-NetFirewallRule -Name" in script:
            rid = next(k for k in self.rules if auditfix.q(k) in script)
            return 0, json.dumps(_detail(self.rules[rid]))
        if "netsh advfirewall export" in script:
            path = script.split("export ", 1)[1].split(" | ")[0].strip("'")
            open(path, "w").write("policy")
            return 0, ""
        for rid, r in list(self.rules.items()):
            if auditfix.q(rid) not in script:
                continue
            if "Disable-NetFirewallRule" in script:
                r["Enabled"] = "False"
            elif "Enable-NetFirewallRule" in script:
                r["Enabled"] = "True"
            elif "-RemoteAddress LocalSubnet" in script:
                r["RemoteAddress"] = "LocalSubnet"
            elif "Set-NetFirewallRule" in script and "-RemoteAddress Any" in script:
                r["RemoteAddress"] = "Any"
            elif "Remove-NetFirewallRule" in script:
                del self.rules[rid]
        if "New-NetFirewallRule" in script:
            rid = next(r["Id"] for r in RULES if f"-Name {auditfix.q(r['Id'])}" in script)
            self.rules[rid] = dict(next(r for r in RULES if r["Id"] == rid))
        return 0, ""


@pytest.fixture
def win(tmp_path, monkeypatch):
    monkeypatch.setenv("NETWORKTOOLS_DATA", str(tmp_path))
    monkeypatch.setattr(config, "IS_WINDOWS", True)
    monkeypatch.setattr(config, "is_admin", lambda: True)
    return tmp_path


def test_actions_only_on_flagged_local_rules():
    rows = auditfix.annotate_rules(fwaudit.judge_rules(RULES, include_builtin=True), RULES)
    by = {r["id"]: r for r in rows}
    assert [a["id"] for a in by["{rdp-1}"]["actions"]] == ["restrict", "disable", "delete"]
    assert by["dev-8080"]["status"] == "OK" and by["dev-8080"]["actions"] == []
    assert by["gpo-rdp"]["actions"] == [] and "Group Policy" in by["gpo-rdp"]["locked"]
    # Windows' own rules can be disabled or restricted, never deleted
    assert [a["id"] for a in by["RemoteDesktop-UserMode-In-TCP"]["actions"]] == ["restrict", "disable"]
    # the rule id is quoted for PowerShell
    assert "-Name 'it''s-quoted'" in by["it's-quoted"]["actions"][1]["command"]


@pytest.mark.parametrize("action,check", [
    ("disable", lambda r: r["Enabled"] == "False"),
    ("restrict", lambda r: r["RemoteAddress"] == "LocalSubnet"),
    ("delete", lambda r: r is None),
])
def test_fw_fix_backs_up_changes_logs_and_undoes(win, monkeypatch, action, check):
    fw = FakeFirewall()
    monkeypatch.setattr(hardening, "run_ps", fw)
    r = auditfix.fw_fix("{rdp-1}", action, runner=fw, collector=fw.collect)
    assert r["ok"] and r["backup"] and r["policy_saved"]
    assert check(fw.rules.get("{rdp-1}"))
    # the backup was written before the change ran
    export_at = next(i for i, s in enumerate(fw.ran) if "netsh advfirewall export" in s)
    change_at = next(i for i, s in enumerate(fw.ran) if r["commands"][0] in s)
    assert export_at < change_at
    b = manage.list_backups()[0]
    assert b["kind"] == "firewall_rule" and b["item"]["rule_id"] == "{rdp-1}"
    log = auditfix.recent_changes()
    assert log[0]["ok"] and log[0]["action"] == action and log[0]["target"] == "RDP from anywhere"
    out = manage.restore(r["backup"])
    assert out["ok"]
    back = fw.rules["{rdp-1}"]
    assert back["Enabled"] == "True" and back["RemoteAddress"] == "Any"
    assert auditfix.recent_changes()[0]["action"] == "undo"


def test_recreate_script_keeps_the_rule_settings():
    d = _detail(_rule("x{1}", "Thing", LocalPort="80,443", RemoteAddress="10.0.0.0/8,LocalSubnet", Profile="Private, Public"))
    s = auditfix.recreate_script(d)
    assert s.startswith("New-NetFirewallRule -Name 'x{1}' -DisplayName 'Thing'")
    for part in ("-Direction Inbound", "-Action Allow", "-Protocol 'TCP'", "-LocalPort @('80','443')",
                 "-RemoteAddress @('10.0.0.0/8','LocalSubnet')", "-Program 'C:\\Tools\\srv.exe'", "-Profile 'Private, Public'"):
        assert part in s
    assert "-RemotePort" not in s and "-Service" not in s and "-LocalAddress" not in s


def test_fw_fix_refusals(win, monkeypatch):
    fw = FakeFirewall()
    with pytest.raises(auditfix.FixError, match="doesn't flag"):
        auditfix.fw_fix("dev-8080", "disable", runner=fw, collector=fw.collect)
    with pytest.raises(auditfix.FixError, match="Group Policy"):
        auditfix.fw_fix("gpo-rdp", "disable", runner=fw, collector=fw.collect)
    with pytest.raises(auditfix.FixError, match="isn't offered"):
        auditfix.fw_fix("RemoteDesktop-UserMode-In-TCP", "delete", runner=fw, collector=fw.collect)
    with pytest.raises(auditfix.FixError, match="no longer"):
        auditfix.fw_fix("gone", "disable", runner=fw, collector=fw.collect)
    assert not any("Disable-NetFirewallRule" in s or "Remove-NetFirewallRule" in s for s in fw.ran)
    monkeypatch.setattr(config, "is_admin", lambda: False)
    with pytest.raises(auditfix.FixError, match="administrator"):
        auditfix.fw_fix("{rdp-1}", "disable", runner=fw, collector=fw.collect)
    monkeypatch.setattr(config, "IS_WINDOWS", False)
    with pytest.raises(auditfix.FixError, match="Windows"):
        auditfix.fw_fix("{rdp-1}", "disable", runner=fw, collector=fw.collect)


def test_fw_fix_stops_when_the_backup_fails(win):
    fw = FakeFirewall()

    def broken(script):
        fw.ran.append(script)
        return (1, "Get-NetFirewallRule : No MSFT_NetFirewallRule objects found") if "Get-NetFirewallRule -Name" in script else fw(script)

    with pytest.raises(auditfix.FixError, match="nothing was changed"):
        auditfix.fw_fix("{rdp-1}", "delete", runner=broken, collector=fw.collect)
    assert "{rdp-1}" in fw.rules and manage.list_backups() == []


def test_fw_fix_failed_change_leaves_no_backup_and_is_logged(win):
    fw = FakeFirewall()

    def refuse(script):
        if "Disable-NetFirewallRule" in script:
            return 1, "Disable-NetFirewallRule : Access is denied."
        return fw(script)

    with pytest.raises(auditfix.FixError, match="refused"):
        auditfix.fw_fix("{rdp-1}", "disable", runner=refuse, collector=fw.collect)
    assert manage.list_backups() == []
    assert auditfix.recent_changes()[0]["ok"] is False


# ---- certificates -----------------------------------------------------------------------------------------------
OLD = "2015-01-01T00:00:00+00:00"
FUTURE = "2040-01-01T00:00:00+00:00"


def _cert(store, subject, tp, **kw):
    return {"Store": store, "Subject": subject, "Issuer": subject, "Thumbprint": tp, "FriendlyName": "", "NotBefore": OLD,
            "NotAfter": FUTURE, "HasPrivateKey": kw.pop("key", False), "SigAlg": "sha256RSA", "KeyBits": 2048, "EKU": [], **kw}


class FakeCerts:
    def __init__(self, exportable=True):
        self.stores = {"LocalMachine\\Root": {THUMB_OK: "CN=DigiCert Global Root G2"},
                       "CurrentUser\\Root": {THUMB_FID: "CN=DO_NOT_TRUST_FiddlerRoot"},
                       "LocalMachine\\Root#": {}, "CurrentUser\\Disallowed": {}, "LocalMachine\\Disallowed": {}}
        self.exportable = exportable
        self.ran: list[str] = []

    def collect(self):
        out = []
        for store, certs in self.stores.items():
            if store in certaudit.STORES:
                out += [_cert(store, subj, tp, key="Fiddler" in subj) for tp, subj in certs.items()]
        return out

    def __call__(self, script):
        self.ran.append(script)
        if "X509ContentType]::Cert" in script:
            cer = script.split("WriteAllBytes(", 1)[1].split(",", 1)[0].strip("'")
            open(cer, "wb").write(b"cer")
            pfx = False
            if self.exportable:
                p = script.split("WriteAllBytes(")[2].split(",", 1)[0].strip("'")
                open(p, "wb").write(b"pfx")
                pfx = True
            return 0, json.dumps({"Thumbprint": THUMB_FID, "Subject": "CN=DO_NOT_TRUST_FiddlerRoot", "HasPrivateKey": True, "Pfx": pfx})
        loc = "CurrentUser" if "StoreLocation]::CurrentUser" in script else "LocalMachine"
        if "$s.Remove($c)" in script:
            tp = script.split("Cert:\\")[1].split("'")[0].split("\\")[-1]
            store = f"{loc}\\Root"
            subj = self.stores[store].pop(tp)
            if "if ($true)" in script:
                self.stores[f"{loc}\\Disallowed"][tp] = subj
            return 0, "ok"
        if "$s.Add($c)" in script:
            self.stores[f"{loc}\\Root"][THUMB_FID] = "CN=DO_NOT_TRUST_FiddlerRoot"
            if "if ($true)" in script:
                self.stores[f"{loc}\\Disallowed"].pop(THUMB_FID, None)
            self.restored_from = "pfx" if "cert.pfx" in script else "cer"
            return 0, "ok"
        return 1, "unexpected"


def test_cert_actions_only_on_flagged():
    fc = FakeCerts()
    rows = {r["thumbprint"]: r for r in auditfix.annotate_certs(certaudit.judge(fc.collect()))}
    assert [a["id"] for a in rows[THUMB_FID]["actions"]] == ["move", "remove"]
    assert rows[THUMB_FID]["needs_admin"] is False
    assert rows[THUMB_OK]["actions"] == [] and rows[THUMB_OK]["needs_admin"] is True


@pytest.mark.parametrize("action", ["move", "remove"])
def test_cert_fix_exports_first_changes_and_undoes(win, monkeypatch, action):
    monkeypatch.setattr(config, "is_admin", lambda: False)  # your own account's store needs no admin
    fc = FakeCerts()
    monkeypatch.setattr(hardening, "run_ps", fc)
    r = auditfix.cert_fix("CurrentUser\\Root", THUMB_FID.lower(), action, runner=fc, collector=fc.collect)
    assert r["ok"] and "private key was saved" in r["message"]
    assert THUMB_FID not in fc.stores["CurrentUser\\Root"]
    assert (THUMB_FID in fc.stores["CurrentUser\\Disallowed"]) == (action == "move")
    assert "X509ContentType]::Cert" in fc.ran[0]  # export ran before the change
    b = manage.list_backups()[0]
    assert b["kind"] == "certificate" and b["item"]["thumbprint"] == THUMB_FID
    assert auditfix.recent_changes()[0]["action"] == action
    out = manage.restore(r["backup"])
    assert out["ok"] and THUMB_FID in fc.stores["CurrentUser\\Root"] and fc.restored_from == "pfx"
    assert THUMB_FID not in fc.stores["CurrentUser\\Disallowed"]


def test_cert_fix_without_exportable_key_says_so(win):
    fc = FakeCerts(exportable=False)
    r = auditfix.cert_fix("CurrentUser\\Root", THUMB_FID, "remove", runner=fc, collector=fc.collect)
    assert "can't be exported" in r["message"]


def test_cert_fix_refusals(win, monkeypatch):
    fc = FakeCerts()
    with pytest.raises(auditfix.FixError, match="doesn't flag"):
        auditfix.cert_fix("LocalMachine\\Root", THUMB_OK, "remove", runner=fc, collector=fc.collect)
    with pytest.raises(auditfix.FixError, match="only changes"):
        auditfix.cert_fix("LocalMachine\\My", THUMB_OK, "remove", runner=fc, collector=fc.collect)
    with pytest.raises(auditfix.FixError, match="thumbprint"):
        auditfix.cert_fix("CurrentUser\\Root", "'; rm -rf", "remove", runner=fc, collector=fc.collect)
    with pytest.raises(auditfix.FixError, match="no longer"):
        auditfix.cert_fix("CurrentUser\\Root", "C" * 40, "remove", runner=fc, collector=fc.collect)
    monkeypatch.setattr(config, "is_admin", lambda: False)
    with pytest.raises(auditfix.FixError, match="administrator"):
        auditfix.cert_fix("LocalMachine\\Root", THUMB_OK, "remove", runner=fc, collector=fc.collect)
    assert fc.ran == [] and manage.list_backups() == []


def test_api_fix_routes(win, monkeypatch):
    from fastapi.testclient import TestClient

    from networktools.main import create_app

    app = create_app(db_path=win / "api.db", token="t")
    with TestClient(app) as c:
        c.headers["x-nt-token"] = "t"
        assert c.post("/api/audit/firewall/fix", json={"id": "x", "action": "nuke"}).status_code == 422
        assert c.post("/api/audit/cert/fix", json={"store": "CurrentUser\\Root", "thumbprint": "zz", "action": "remove"}).status_code == 422
        monkeypatch.setattr(config, "is_admin", lambda: False)
        r = c.post("/api/audit/firewall/fix", json={"id": "{rdp-1}", "action": "disable"})
        assert r.status_code == 400 and "administrator" in r.json()["detail"]
        auditfix.log_change({"tool": "cert_audit", "action": "remove", "target": "X", "ok": True})
        assert c.get("/api/audit/changes?tool=cert_audit").json()[0]["target"] == "X"
        assert c.get("/api/audit/changes?tool=firewall_rules").json() == []
