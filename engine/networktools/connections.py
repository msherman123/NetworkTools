"""Live snapshot of this PC's network connections and the processes behind them."""

from __future__ import annotations

import ipaddress
import socket
import time
from typing import Any

import psutil

from . import config

_proc_cache: dict[int, tuple[float, dict[str, Any]]] = {}
_services_cache: tuple[float, dict[int, list[str]]] = (0.0, {})


def _services_by_pid() -> dict[int, list[str]]:
    """Windows service names per PID (which services are inside each svchost.exe)."""
    global _services_cache
    if not config.IS_WINDOWS:
        return {}
    ts, cached = _services_cache
    if time.time() - ts < 30:
        return cached
    out: dict[int, list[str]] = {}
    try:
        for svc in psutil.win_service_iter():  # type: ignore[attr-defined]
            try:
                info = svc.as_dict()
                if info.get("pid"):
                    out.setdefault(info["pid"], []).append(info["name"])
            except Exception:
                continue
    except Exception:
        pass
    _services_cache = (time.time(), out)
    return out


def _process(pid: int | None) -> dict[str, Any]:
    if not pid:
        return {"name": "System Idle" if pid == 0 else "Unknown", "exe": "", "user": "", "cmdline": ""}
    hit = _proc_cache.get(pid)
    if hit and time.time() - hit[0] < 60:
        return hit[1]
    info: dict[str, Any] = {"name": f"PID {pid}", "exe": "", "user": "", "cmdline": "", "started": None, "parent": None}
    try:
        p = psutil.Process(pid)
        info["name"] = p.name()
        for key, fn in (("exe", p.exe), ("user", p.username), ("started", p.create_time)):
            try:
                info[key] = fn()
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                info[key] = "" if key != "started" else None
        try:
            info["cmdline"] = " ".join(p.cmdline())[:500]
        except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
            pass
        try:
            parent = p.parent()
            info["parent"] = f"{parent.name()} ({parent.pid})" if parent else None
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            pass
    except psutil.NoSuchProcess:
        info["name"] = f"PID {pid} (ended)"
    except psutil.AccessDenied:
        pass
    _proc_cache[pid] = (time.time(), info)
    return info


def _scope(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if a.is_loopback:
        return "loopback"
    if a.is_private or a.is_link_local:
        return "private"
    if a.is_multicast or a.is_unspecified:
        return "other"
    return "public"


def snapshot() -> dict[str, Any]:
    services = _services_by_pid()
    rows = []
    for c in psutil.net_connections(kind="inet"):
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        local = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
        remote_ip = c.raddr.ip if c.raddr else None
        proc = _process(c.pid)
        state = c.status if c.status and c.status != "NONE" else ""
        rows.append({
            "pid": c.pid,
            "process": proc["name"],
            "exe": proc["exe"],
            "user": proc["user"],
            "cmdline": proc["cmdline"],
            "parent": proc.get("parent"),
            "started": proc.get("started"),
            "services": services.get(c.pid or -1, []),
            "protocol": proto,
            "family": "IPv6" if c.family == socket.AF_INET6 else "IPv4",
            "local": local,
            "local_port": c.laddr.port if c.laddr else None,
            "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
            "remote_ip": remote_ip,
            "remote_scope": _scope(remote_ip) if remote_ip else "",
            "state": state.replace("_", " ").title() if state else "",
        })
    rows.sort(key=lambda r: (r["state"] != "Established", r["state"] != "Listen", r["process"].lower()))
    listening = {r["local"] for r in rows if r["state"] == "Listen"}
    return {
        "time": time.time(),
        "admin": config.is_admin(),
        "rows": rows,
        "stats": {
            "established": sum(1 for r in rows if r["state"] == "Established"),
            "processes": len({r["pid"] for r in rows if r["remote"]}),
            "listening": len(listening),
            "external": sum(1 for r in rows if r["remote_scope"] == "public"),
        },
    }


def is_this_pc(ip: str) -> bool:
    """True for a loopback address or one of this PC's own addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    own = {a.address.split("%")[0] for addrs in psutil.net_if_addrs().values() for a in addrs
           if a.family in (socket.AF_INET, socket.AF_INET6)}
    return str(addr) in own


def tcp_listeners(ip: str) -> list[dict[str, Any]]:
    """TCP ports this PC listens on that a scan of `ip` (one of its own addresses) can reach."""
    addr = ipaddress.ip_address(ip)
    out: dict[int, dict[str, Any]] = {}
    for c in psutil.net_connections(kind="tcp"):
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        bound = c.laddr.ip.split("%")[0]
        try:
            b = ipaddress.ip_address(bound)
        except ValueError:
            continue
        if b.version != addr.version and not (b.version == 6 and b.is_unspecified):
            continue
        if not (b.is_unspecified or b == addr or (b.is_loopback and addr.is_loopback)):
            continue
        if c.laddr.port not in out:
            out[c.laddr.port] = {"port": c.laddr.port, "pid": c.pid, "process": _process(c.pid)["name"], "bound": bound}
    return [out[k] for k in sorted(out)]


def interfaces() -> list[dict[str, Any]]:
    """This PC's IPv4 interfaces with their subnet, for suggesting networks to save."""
    out = []
    stats = psutil.net_if_stats()
    for name, addrs in psutil.net_if_addrs().items():
        if name in stats and not stats[name].isup:
            continue
        for a in addrs:
            if a.family == socket.AF_INET and a.netmask and not a.address.startswith(("127.", "169.254.")):
                net = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
                out.append({"name": name, "ip": a.address, "subnet": str(net)})
    return out
