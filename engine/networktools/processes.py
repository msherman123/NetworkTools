"""Details about one Windows process, and ending or restarting it.

Plain processes are ended with psutil (the same as `taskkill /PID n /F`) and relaunched with the same
program, command line and working folder. Processes that host Windows services are stopped and started
through the service controller (sc.exe), so Windows knows what happened and dependencies are respected.
"""

from __future__ import annotations

import os
import subprocess
import time
from typing import Any

import psutil

from . import config


class ProcessError(Exception):
    """A failure with a message meant for the person using the app."""


# Ending any of these crashes or locks Windows (blue screen or immediate sign-out), so the app refuses.
CRITICAL = {"system", "system idle process", "registry", "memory compression", "smss.exe", "csrss.exe",
            "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "lsaiso.exe", "secure system"}
SERVICE_ACCOUNTS = {"nt authority\\system", "nt authority\\local service", "nt authority\\network service"}

ACCESS_HELP = ("Windows refused access. This process belongs to another user, a service or an elevated program. "
               "Close NetworkTools and start it again as administrator (right-click start.ps1 or the shortcut, "
               "Run as administrator), then try again.")


def _current_user() -> str:
    try:
        return psutil.Process().username() or ""
    except Exception:
        return ""


def _services_for(pid: int) -> list[dict[str, Any]]:
    if not config.IS_WINDOWS:
        return []
    out = []
    try:
        for svc in psutil.win_service_iter():  # type: ignore[attr-defined]
            try:
                info = svc.as_dict()
            except Exception:
                continue
            if info.get("pid") == pid:
                out.append({"name": info.get("name"), "display_name": info.get("display_name"),
                            "status": info.get("status"), "start_type": info.get("start_type")})
    except Exception:
        pass
    return out


def _get(pid: int) -> psutil.Process:
    if pid in (0, 4) or pid <= 0:
        raise ProcessError("That is a core part of Windows and cannot be ended or restarted.")
    try:
        return psutil.Process(pid)
    except psutil.NoSuchProcess:
        raise ProcessError(f"Process {pid} is no longer running.") from None


def _safe(fn, default=None):
    try:
        return fn()
    except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return default


def details(pid: int) -> dict[str, Any]:
    """Everything the confirmation dialog shows: who, what, which services, and whether admin is needed."""
    p = _get(pid)
    try:
        name = p.name()
    except psutil.NoSuchProcess:
        raise ProcessError(f"Process {pid} is no longer running.") from None
    except psutil.AccessDenied:
        name = f"PID {pid}"
    user = _safe(p.username, "") or ""
    cmd = _safe(p.cmdline, []) or []
    exe = _safe(p.exe, "") or ""
    services = _services_for(pid)
    me = _current_user()
    admin = config.is_admin()
    parent = _safe(p.parent)
    children = _safe(lambda: p.children(recursive=True), []) or []
    try:
        conns = len(p.net_connections(kind="inet")) if hasattr(p, "net_connections") else len(p.connections(kind="inet"))
    except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
        conns = None
    other_user = bool(user) and bool(me) and user.lower() != me.lower()
    needs_admin = (not admin) and (bool(services) or not user or other_user or user.lower() in SERVICE_ACCOUNTS)
    critical = name.lower() in CRITICAL
    is_self = pid == os.getpid()
    warnings: list[str] = []
    if critical:
        warnings.append(f"{name} is a core Windows process. Ending it crashes Windows, so NetworkTools will not do it.")
    if is_self:
        warnings.append("This is the NetworkTools engine itself. Use Ctrl+C in its window to stop it.")
    if len(services) > 1:
        warnings.append(f"This process hosts {len(services)} Windows services. All of them will be stopped: "
                        + ", ".join(s["name"] for s in services) + ".")
    if exe and "\\windowsapps\\" in exe.lower():
        warnings.append("This is a Microsoft Store app. Restart may not work because Store apps cannot be "
                        "launched from their program file; start it again from the Start menu if so.")
    if other_user and not services:
        warnings.append(f"It runs as {user}. A restart relaunches it as you ({me}), not as {user}.")
    if needs_admin:
        warnings.append("This needs administrator rights, and NetworkTools is running as a standard user, so "
                        "Windows will probably refuse.")
    if children:
        warnings.append(f"It has {len(children)} child process(es). Choose 'End child processes too' to end them as well.")
    return {
        "pid": pid,
        "name": name,
        "exe": exe,
        "cmdline": cmd,
        "cmdline_text": subprocess.list2cmdline(cmd) if cmd else "",
        "cwd": _safe(p.cwd, "") or "",
        "user": user,
        "started": _safe(p.create_time),
        "parent": f"{parent.name()} ({parent.pid})" if parent else None,
        "children": [{"pid": c.pid, "name": _safe(c.name, "?")} for c in children[:50]],
        "status": _safe(p.status, ""),
        "memory_mb": round((_safe(lambda: p.memory_info().rss, 0) or 0) / 1048576, 1),
        "threads": _safe(p.num_threads),
        "connections": conns,
        "services": services,
        "is_service": bool(services),
        "admin": admin,
        "needs_admin": needs_admin,
        "critical": critical,
        "is_self": is_self,
        "can_act": not critical and not is_self,
        "can_restart": not critical and not is_self and (bool(services) or bool(cmd or exe)),
        "warnings": warnings,
        "plans": {"terminate": plan(pid, "terminate", _info={"services": services, "cmd": cmd, "exe": exe, "name": name}),
                  "restart": plan(pid, "restart", _info={"services": services, "cmd": cmd, "exe": exe, "name": name})},
    }


def _sc(*args: str) -> list[str]:
    return ["sc.exe", *args]


def plan(pid: int, action: str, tree: bool = False, _info: dict[str, Any] | None = None) -> list[str]:
    """The steps, as exact commands where the app shells out, in the order they will happen."""
    info = _info
    if info is None:
        p = _get(pid)
        info = {"services": _services_for(pid), "cmd": _safe(p.cmdline, []) or [], "exe": _safe(p.exe, "") or "",
                "name": _safe(p.name, f"PID {pid}")}
    services = info["services"]
    steps: list[str] = []
    if services:
        for s in services:
            steps.append(subprocess.list2cmdline(_sc("stop", s["name"])))
        if action == "restart":
            steps.append("Wait until Windows reports the service(s) as Stopped (up to 30 seconds)")
            for s in services:
                steps.append(subprocess.list2cmdline(_sc("start", s["name"])))
        return steps
    steps.append(f"taskkill /PID {pid} /F{' /T' if tree else ''}   (done through the Windows API; same effect)")
    if action == "restart":
        cmd = info["cmd"] or ([info["exe"]] if info["exe"] else [])
        steps.append("Start again: " + (subprocess.list2cmdline(cmd) if cmd else "(the program path is unknown)"))
    return steps


def _check_same(p: psutil.Process, started: float | None) -> None:
    """Refuse when the PID now belongs to a different process than the one the person looked at."""
    if started is None:
        return
    created = _safe(p.create_time)
    if created is not None and abs(created - started) > 1.0:
        raise ProcessError(f"Process {p.pid} has ended and its number now belongs to a different program. "
                           "Refresh and try again.")


def _run_sc(argv: list[str]) -> tuple[int, str]:
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=40, encoding="oem" if config.IS_WINDOWS else None,
                           errors="replace", **kwargs)
    except FileNotFoundError:
        raise ProcessError("sc.exe was not found. Service control needs Windows.") from None
    except subprocess.TimeoutExpired:
        raise ProcessError(f"{argv[0]} did not answer within 40 seconds.") from None
    return r.returncode, (r.stdout + r.stderr).strip()


def sc_error(code: int, output: str, service: str) -> str:
    """A readable message for the sc.exe errors people actually hit."""
    text = output.upper()
    if code == 5 or "FAILED 5" in text or "ACCESS IS DENIED" in text:
        return f"Windows refused to control the service '{service}'. " + ACCESS_HELP
    if code == 1051 or "FAILED 1051" in text:
        return (f"'{service}' cannot be stopped while other running services depend on it. Stop those first, "
                "or restart it from the Services app.")
    if code == 1052 or "FAILED 1052" in text:
        return f"The service '{service}' does not accept a stop request (Windows does not allow stopping it)."
    if code == 1062 or "FAILED 1062" in text:
        return f"The service '{service}' was not running."
    if code == 1056 or "FAILED 1056" in text:
        return f"The service '{service}' is already running."
    if code == 1058 or "FAILED 1058" in text:
        return f"The service '{service}' is disabled, so it cannot be started."
    return f"sc.exe failed for '{service}' (code {code}): {output[-300:]}"


def _wait_service(name: str, want: str, timeout: float = 30) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if psutil.win_service_get(name).status() == want:  # type: ignore[attr-defined]
                return True
        except Exception:
            return False
        time.sleep(0.5)
    return False


def _end(p: psutil.Process, tree: bool) -> list[int]:
    targets = (_safe(lambda: p.children(recursive=True), []) or []) if tree else []
    targets = [*targets, p]
    ended = []
    for t in targets:
        try:
            t.kill()
            ended.append(t.pid)
        except psutil.NoSuchProcess:
            pass
        except psutil.AccessDenied:
            raise ProcessError(ACCESS_HELP) from None
    gone, alive = psutil.wait_procs(targets, timeout=5)
    if any(a.pid == p.pid for a in alive):
        raise ProcessError(f"Process {p.pid} did not end within 5 seconds.")
    return ended


def _check_allowed(p: psutil.Process) -> None:
    name = (_safe(p.name, "") or "").lower()
    if name in CRITICAL:
        raise ProcessError(f"{name} is a core Windows process. Ending it crashes Windows, so NetworkTools will not do it.")
    if p.pid == os.getpid():
        raise ProcessError("That is the NetworkTools engine itself. Use Ctrl+C in its window to stop it.")


def terminate(pid: int, tree: bool = False, started: float | None = None) -> dict[str, Any]:
    p = _get(pid)
    _check_same(p, started)
    _check_allowed(p)
    services = _services_for(pid)
    commands: list[str] = []
    if services:
        for s in services:
            argv = _sc("stop", s["name"])
            commands.append(subprocess.list2cmdline(argv))
            code, out = _run_sc(argv)
            if code != 0 and code != 1062:
                raise ProcessError(sc_error(code, out, s["name"]))
        for s in services:
            _wait_service(s["name"], "stopped")
        return {"ok": True, "message": "Stopped service(s): " + ", ".join(s["name"] for s in services),
                "commands": commands}
    commands.append(f"taskkill /PID {pid} /F{' /T' if tree else ''}")
    ended = _end(p, tree)
    return {"ok": True, "message": f"Ended {len(ended)} process(es)", "ended": ended, "commands": commands}


def relaunch_argv(cmdline: list[str], exe: str) -> list[str]:
    if cmdline:
        argv = list(cmdline)
        if exe and not os.path.isabs(argv[0]):  # use the full path so the right program starts again
            argv[0] = exe
        return argv
    if exe:
        return [exe]
    raise ProcessError("Windows would not say which program this process runs, so it cannot be restarted. " + ACCESS_HELP)


def restart(pid: int, tree: bool = False, started: float | None = None) -> dict[str, Any]:
    p = _get(pid)
    _check_same(p, started)
    _check_allowed(p)
    services = _services_for(pid)
    commands: list[str] = []
    if services:
        for s in services:
            argv = _sc("stop", s["name"])
            commands.append(subprocess.list2cmdline(argv))
            code, out = _run_sc(argv)
            if code not in (0, 1062):
                raise ProcessError(sc_error(code, out, s["name"]))
        for s in services:
            if not _wait_service(s["name"], "stopped"):
                raise ProcessError(f"The service '{s['name']}' did not stop within 30 seconds, so it was not restarted.")
        for s in services:
            argv = _sc("start", s["name"])
            commands.append(subprocess.list2cmdline(argv))
            code, out = _run_sc(argv)
            if code not in (0, 1056):
                raise ProcessError(sc_error(code, out, s["name"]))
        new_pid = None
        try:
            new_pid = psutil.win_service_get(services[0]["name"]).pid()  # type: ignore[attr-defined]
        except Exception:
            pass
        return {"ok": True, "message": "Restarted service(s): " + ", ".join(s["name"] for s in services),
                "commands": commands, "new_pid": new_pid}

    cmd = _safe(p.cmdline, []) or []
    exe = _safe(p.exe, "") or ""
    argv = relaunch_argv(cmd, exe)
    cwd = _safe(p.cwd, "") or (os.path.dirname(exe) if exe else None)
    commands.append(f"taskkill /PID {pid} /F{' /T' if tree else ''}")
    _end(p, tree)
    commands.append(subprocess.list2cmdline(argv))
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        # its own console (console programs get a window like before; GUI programs ignore it) and its own
        # standard handles, so it does not write into the engine's window or end when the engine ends
        kwargs["creationflags"] = subprocess.CREATE_NEW_CONSOLE | subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
    else:
        kwargs.update(start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        child = subprocess.Popen(argv, cwd=cwd or None, close_fds=True, **kwargs)
    except OSError as e:
        raise ProcessError(f"The process was ended, but starting it again failed: {e}") from None
    return {"ok": True, "message": f"Restarted as PID {child.pid}", "commands": commands, "new_pid": child.pid}
