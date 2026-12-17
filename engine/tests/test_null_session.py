"""Anonymous (null-session) SMB enumeration always says what happened, so the Host dossier card is never blank."""
from networktools import config, programs, winactions as w

NET_VIEW = """Shared resources at \\\\nas

Share name  Type  Used as  Comment

-------------------------------------------------------------------------------
public      Disk           Public files
IPC$        IPC            Remote IPC
The command completed successfully.
"""


def _fake(monkeypatch, net_use_ok=True, net_view_ok=True, rpc=None, rpc_out=None):
    monkeypatch.setattr(config, "IS_WINDOWS", True)
    monkeypatch.setattr(w, "_host", lambda h: h)

    def run(argv, timeout=30):
        if argv[:2] == ["net", "use"] and "/delete" not in argv:
            return (0, "The command completed successfully.") if net_use_ok else \
                (2, "System error 5 has occurred.\r\n\r\nAccess is denied.\r\n")
        if argv[:2] == ["net", "view"]:
            return (0, NET_VIEW) if net_view_ok else (2, "System error 5 has occurred.\r\n\r\nAccess is denied.\r\n")
        return 0, ""
    monkeypatch.setattr(w, "_run", run)
    monkeypatch.setattr(programs, "rpcclient_argv", lambda fresh=False: rpc)
    calls = []

    def rpc_run(argv, timeout=30):
        calls.append(argv[-1])
        return (rpc_out or {}).get(argv[-1], (0, ""))
    monkeypatch.setattr(w, "_rpc_run", rpc_run)
    return calls


def test_missing_rpcclient_still_reports_shares_and_reason(monkeypatch):
    _fake(monkeypatch, rpc=None)
    r = w.null_session_enum("192.168.1.5")
    assert r["anonymous"] and r["needs"] == "rpcclient" and [s["name"] for s in r["shares"]] == ["public", "IPC$"]
    assert r["summary"] == "Without signing in, the host revealed 2 shares."


def test_refused_everywhere_gives_reasons(monkeypatch):
    denied = (1, "Cannot connect to server.  Error was NT_STATUS_ACCESS_DENIED\n")
    calls = _fake(monkeypatch, net_use_ok=False, net_view_ok=False, rpc=["wsl.exe", "-e", "/usr/bin/rpcclient"],
                  rpc_out={"enumdomusers": denied})
    r = w.null_session_enum("192.168.1.5")
    assert r["anonymous"] is False
    assert r["anonymous_error"] == "Access is denied." and r["shares_error"] == "Access is denied."
    assert r["rpc_error"] == "the host refused anonymous RPC (access denied)"
    assert calls == ["enumdomusers"]  # no point waiting for the other three
    assert r["summary"] == "The host refused anonymous access, so nothing was revealed."


def test_rpcclient_results_are_parsed(monkeypatch):
    _fake(monkeypatch, net_use_ok=False, net_view_ok=False, rpc=["rpcclient"], rpc_out={
        "enumdomusers": (0, "user:[Administrator] rid:[0x1f4]\nuser:[mike] rid:[0x3e8]\n"),
        "enumdomgroups": (0, "group:[None] rid:[0x201]\n"),
        "getdompwinfo": (0, "min_password_length: 7\npassword_properties: 0x00000001\n"),
        "querydominfo": (1, "result was NT_STATUS_ACCESS_DENIED\n")})
    r = w.null_session_enum("192.168.1.5")
    assert r["users"] == ["Administrator", "mike"] and r["groups"] == ["None"]
    assert r["password_policy"]["min_password_length"] == 7
    assert r["anonymous"] is True  # rpcclient got answers without signing in
    assert "rpc_error" not in r and r["rpc_errors"] == {"querydominfo": "the host refused anonymous RPC (access denied)"}
    assert r["summary"] == "Without signing in, the host revealed 2 users, 1 group and the password policy."


def test_rpc_error_wording():
    assert w.rpc_error(0, "user:[a] rid:[0x1]") == ""
    assert w.rpc_error(1, "Cannot connect to server.  Error was NT_STATUS_IO_TIMEOUT") == "the host did not answer in time"
    assert w.rpc_error(1, "result was NT_STATUS_WEIRD_THING") == "NT_STATUS_WEIRD_THING"
    assert w.rpc_error(127, "sh: 1: rpcclient: not found").startswith("rpcclient could not be started")
    assert w.rpc_error(124, "rpcclient did not finish in 30 seconds") == "rpcclient did not finish in 30 seconds"
