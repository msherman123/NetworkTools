"""Bytes per program on this PC, live: which apps move the most data right now, LAN and internet, TCP and UDP.

Windows only counts network bytes per program in its kernel network trace (ETW provider Microsoft-Windows-Kernel-Network,
the same source Resource Monitor uses). Reading it needs administrator rights. The trace session starts the first time
the Overview asks, and stops after two minutes without a request, or when NetworkTools exits. Without admin rights there
is nothing to measure, and the Overview ranks programs by open connections instead, and says so.

Only this PC's own traffic is seen: a normal PC on a switch or Wi-Fi cannot see what other devices send each other."""
from __future__ import annotations

import atexit
import ipaddress
import socket
import struct
import threading
import time
from typing import Any

from . import config

SESSION = "NetworkTools-NetUsage"
PROVIDER = "7DD42A49-5329-4832-8DFD-43D979153A88"  # Microsoft-Windows-Kernel-Network
# event id -> (protocol, direction, IP version)
EVENTS = {10: ("TCP", "tx", 4), 11: ("TCP", "rx", 4), 26: ("TCP", "tx", 6), 27: ("TCP", "rx", 6),
          42: ("UDP", "tx", 4), 43: ("UDP", "rx", 4), 58: ("UDP", "tx", 6), 59: ("UDP", "rx", 6)}
WINDOW = 10      # seconds averaged for "now"
KEEP = 30        # seconds of buckets kept
IDLE_STOP = 120  # stop the trace when nobody asked for this long


def parse_event(event_id: int, data: bytes) -> tuple[int, int, str, str, str, str] | None:
    """(pid, bytes, protocol, direction, daddr, saddr) from one Kernel-Network send/receive event's payload.
    Layout: PID u32, size u32, daddr, saddr (4 or 16 bytes each), then ports (ignored)."""
    kind = EVENTS.get(event_id)
    if not kind:
        return None
    proto, direction, ver = kind
    n = 4 if ver == 4 else 16
    if len(data) < 8 + 2 * n:
        return None
    pid, size = struct.unpack_from("<II", data, 0)
    fam = socket.AF_INET if ver == 4 else socket.AF_INET6
    d = socket.inet_ntop(fam, data[8:8 + n])
    s = socket.inet_ntop(fam, data[8 + n:8 + 2 * n])
    return pid, size, proto, direction, d, s


def scope_of(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "other"
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.is_loopback:
        return "loopback"
    if a.is_multicast or a.is_unspecified or (isinstance(a, ipaddress.IPv4Address) and str(a).endswith(".255")):
        return "other"
    if a.is_private or a.is_link_local:
        return "lan"
    return "internet"


class Meter:
    """One-second buckets of bytes per (pid, remote address, direction). Fed by the trace thread, read by the API."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.buckets: dict[int, dict[tuple[int, str], list[int]]] = {}
        self.own: set[str] = set()
        self.started = 0.0

    def add(self, now: float, pid: int, size: int, direction: str, daddr: str, saddr: str) -> None:
        remote = saddr if daddr in self.own and saddr not in self.own else daddr
        if remote.startswith("::ffff:"):
            remote = remote[7:]
        sec = int(now)
        with self.lock:
            b = self.buckets.get(sec)
            if b is None:
                b = self.buckets[sec] = {}
                for old in [k for k in self.buckets if k < sec - KEEP]:
                    del self.buckets[old]
            c = b.get((pid, remote))
            if c is None:
                c = b[(pid, remote)] = [0, 0]
            c[0 if direction == "tx" else 1] += size

    def window(self, now: float, seconds: int = WINDOW) -> dict[tuple[int, str], list[int]]:
        """Bytes per (pid, remote) over the last whole `seconds` (the current, partial second left out)."""
        end = int(now)
        out: dict[tuple[int, str], list[int]] = {}
        with self.lock:
            for sec, b in self.buckets.items():
                if end - seconds <= sec < end:
                    for k, (tx, rx) in b.items():
                        c = out.setdefault(k, [0, 0])
                        c[0] += tx
                        c[1] += rx
        return out


def rank(per: dict[tuple[int, str], list[int]], seconds: float, names: dict[int, dict[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    """Programs by bytes per second (sent + received) over the window, each with its busiest remote addresses.
    Several processes of one program (chrome.exe) are one row. Loopback and broadcast are left out."""
    apps: dict[str, dict[str, Any]] = {}
    for (pid, remote), (tx, rx) in per.items():
        sc = scope_of(remote)
        if sc in ("loopback", "other"):
            continue
        info = names.get(pid) or {"name": "System" if pid == 4 else ("Unknown" if pid else "Idle"), "exe": ""}
        a = apps.setdefault(info["name"], {"process": info["name"], "exe": info.get("exe") or "", "pids": set(), "tx": 0, "rx": 0,
                                           "lan": 0, "internet": 0, "remotes": {}})
        a["pids"].add(pid)
        a["tx"] += tx
        a["rx"] += rx
        a[sc] += tx + rx
        r = a["remotes"].setdefault(remote, [0, sc])
        r[0] += tx + rx
    out = sorted(apps.values(), key=lambda a: -(a["tx"] + a["rx"]))[:limit]
    secs = max(1.0, seconds)
    return [{"process": a["process"], "exe": a["exe"], "pids": sorted(p for p in a["pids"] if p),
             "tx_bps": round(a["tx"] / secs), "rx_bps": round(a["rx"] / secs),
             "lan_bps": round(a["lan"] / secs), "internet_bps": round(a["internet"] / secs),
             "top": [{"ip": ip, "scope": sc, "bps": round(b / secs)} for ip, (b, sc) in sorted(a["remotes"].items(), key=lambda x: -x[1][0])[:3]]}
            for a in out if a["tx"] + a["rx"] > 0]


# ---- the ETW session (Windows) ---------------------------------------------------------------------------------------
_meter = Meter()
_state: dict[str, Any] = {"thread": None, "session": None, "props": None, "trace": None, "error": "", "last_read": 0.0}
_lock = threading.Lock()


def _etw():
    """ctypes declarations for the trace APIs, built on first use (Windows only)."""
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    def guid(text: str) -> GUID:
        import uuid
        u = uuid.UUID(text)
        g = GUID(u.time_low, u.time_mid, u.time_hi_version)
        g.Data4[:] = list(u.bytes[8:])
        return g

    class WNODE_HEADER(ctypes.Structure):
        _fields_ = [("BufferSize", wintypes.ULONG), ("ProviderId", wintypes.ULONG), ("HistoricalContext", ctypes.c_uint64),
                    ("TimeStamp", ctypes.c_int64), ("Guid", GUID), ("ClientContext", wintypes.ULONG), ("Flags", wintypes.ULONG)]

    class EVENT_TRACE_PROPERTIES(ctypes.Structure):
        _fields_ = [("Wnode", WNODE_HEADER), ("BufferSize", wintypes.ULONG), ("MinimumBuffers", wintypes.ULONG),
                    ("MaximumBuffers", wintypes.ULONG), ("MaximumFileSize", wintypes.ULONG), ("LogFileMode", wintypes.ULONG),
                    ("FlushTimer", wintypes.ULONG), ("EnableFlags", wintypes.ULONG), ("AgeLimit", wintypes.LONG),
                    ("NumberOfBuffers", wintypes.ULONG), ("FreeBuffers", wintypes.ULONG), ("EventsLost", wintypes.ULONG),
                    ("BuffersWritten", wintypes.ULONG), ("LogBuffersLost", wintypes.ULONG), ("RealTimeBuffersLost", wintypes.ULONG),
                    ("LoggerThreadId", wintypes.HANDLE), ("LogFileNameOffset", wintypes.ULONG), ("LoggerNameOffset", wintypes.ULONG)]

    class PROPS(ctypes.Structure):
        _fields_ = [("p", EVENT_TRACE_PROPERTIES), ("name", ctypes.c_wchar * 128), ("file", ctypes.c_wchar * 4)]

    class EVENT_DESCRIPTOR(ctypes.Structure):
        _fields_ = [("Id", wintypes.USHORT), ("Version", ctypes.c_ubyte), ("Channel", ctypes.c_ubyte), ("Level", ctypes.c_ubyte),
                    ("Opcode", ctypes.c_ubyte), ("Task", wintypes.USHORT), ("Keyword", ctypes.c_uint64)]

    class EVENT_HEADER(ctypes.Structure):
        _fields_ = [("Size", wintypes.USHORT), ("HeaderType", wintypes.USHORT), ("Flags", wintypes.USHORT),
                    ("EventProperty", wintypes.USHORT), ("ThreadId", wintypes.ULONG), ("ProcessId", wintypes.ULONG),
                    ("TimeStamp", ctypes.c_int64), ("ProviderId", GUID), ("EventDescriptor", EVENT_DESCRIPTOR),
                    ("ProcessorTime", ctypes.c_uint64), ("ActivityId", GUID)]

    class EVENT_RECORD(ctypes.Structure):
        _fields_ = [("EventHeader", EVENT_HEADER), ("ProcessorNumber", ctypes.c_ubyte), ("Alignment", ctypes.c_ubyte),
                    ("LoggerId", wintypes.USHORT), ("ExtendedDataCount", wintypes.USHORT), ("UserDataLength", wintypes.USHORT),
                    ("ExtendedData", ctypes.c_void_p), ("UserData", ctypes.c_void_p), ("UserContext", ctypes.c_void_p)]

    class EVENT_TRACE_HEADER(ctypes.Structure):
        _fields_ = [("Size", wintypes.USHORT), ("FieldTypeFlags", wintypes.USHORT), ("Version", wintypes.ULONG),
                    ("ThreadId", wintypes.ULONG), ("ProcessId", wintypes.ULONG), ("TimeStamp", ctypes.c_int64),
                    ("Guid", GUID), ("ProcessorTime", ctypes.c_uint64)]

    class EVENT_TRACE(ctypes.Structure):
        _fields_ = [("Header", EVENT_TRACE_HEADER), ("InstanceId", wintypes.ULONG), ("ParentInstanceId", wintypes.ULONG),
                    ("ParentGuid", GUID), ("MofData", ctypes.c_void_p), ("MofLength", wintypes.ULONG), ("ClientContext", wintypes.ULONG)]

    class SYSTEMTIME(ctypes.Structure):
        _fields_ = [(n, wintypes.WORD) for n in ("y", "mo", "dow", "d", "h", "mi", "s", "ms")]

    class TIME_ZONE_INFORMATION(ctypes.Structure):
        _fields_ = [("Bias", wintypes.LONG), ("StandardName", ctypes.c_wchar * 32), ("StandardDate", SYSTEMTIME),
                    ("StandardBias", wintypes.LONG), ("DaylightName", ctypes.c_wchar * 32), ("DaylightDate", SYSTEMTIME),
                    ("DaylightBias", wintypes.LONG)]

    class TRACE_LOGFILE_HEADER(ctypes.Structure):
        _fields_ = [("BufferSize", wintypes.ULONG), ("Version", wintypes.ULONG), ("ProviderVersion", wintypes.ULONG),
                    ("NumberOfProcessors", wintypes.ULONG), ("EndTime", ctypes.c_int64), ("TimerResolution", wintypes.ULONG),
                    ("MaximumFileSize", wintypes.ULONG), ("LogFileMode", wintypes.ULONG), ("BuffersWritten", wintypes.ULONG),
                    ("LogInstanceGuid", GUID), ("LoggerName", ctypes.c_wchar_p), ("LogFileName", ctypes.c_wchar_p),
                    ("TimeZone", TIME_ZONE_INFORMATION), ("BootTime", ctypes.c_int64), ("PerfFreq", ctypes.c_int64),
                    ("StartTime", ctypes.c_int64), ("ReservedFlags", wintypes.ULONG), ("BuffersLost", wintypes.ULONG)]

    CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))

    class EVENT_TRACE_LOGFILEW(ctypes.Structure):
        _fields_ = [("LogFileName", ctypes.c_wchar_p), ("LoggerName", ctypes.c_wchar_p), ("CurrentTime", ctypes.c_int64),
                    ("BuffersRead", wintypes.ULONG), ("ProcessTraceMode", wintypes.ULONG), ("CurrentEvent", EVENT_TRACE),
                    ("LogfileHeader", TRACE_LOGFILE_HEADER), ("BufferCallback", ctypes.c_void_p), ("BufferSize", wintypes.ULONG),
                    ("Filled", wintypes.ULONG), ("EventsLost", wintypes.ULONG), ("EventRecordCallback", CALLBACK),
                    ("IsKernelTrace", wintypes.ULONG), ("Context", ctypes.c_void_p)]

    adv = ctypes.windll.advapi32  # type: ignore[attr-defined]
    adv.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_wchar_p, ctypes.c_void_p]
    adv.ControlTraceW.argtypes = [ctypes.c_uint64, ctypes.c_wchar_p, ctypes.c_void_p, wintypes.ULONG]
    adv.EnableTraceEx2.argtypes = [ctypes.c_uint64, ctypes.POINTER(GUID), wintypes.ULONG, ctypes.c_ubyte, ctypes.c_uint64,
                                   ctypes.c_uint64, wintypes.ULONG, ctypes.c_void_p]
    adv.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
    adv.OpenTraceW.restype = ctypes.c_uint64
    adv.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p]
    adv.CloseTrace.argtypes = [ctypes.c_uint64]
    return ctypes, adv, guid, PROPS, EVENT_TRACE_LOGFILEW, CALLBACK


def _props(ctypes, PROPS):
    p = PROPS()
    p.p.Wnode.BufferSize = ctypes.sizeof(PROPS)
    p.p.Wnode.Flags = 0x00020000      # WNODE_FLAG_TRACED_GUID
    p.p.Wnode.ClientContext = 1       # QPC timestamps
    p.p.LogFileMode = 0x00000100      # EVENT_TRACE_REAL_TIME_MODE
    p.p.FlushTimer = 1
    p.p.BufferSize = 64
    p.p.LoggerNameOffset = PROPS.name.offset
    p.p.LogFileNameOffset = 0
    return p


def _own_addresses() -> set[str]:
    import psutil
    return {a.address.split("%")[0] for addrs in psutil.net_if_addrs().values() for a in addrs
            if a.family in (socket.AF_INET, socket.AF_INET6)}


def _run_trace() -> None:
    """Start the session, enable the provider and process events until the session stops (runs in its own thread)."""
    try:
        ctypes, adv, guid, PROPS, LOGFILE, CALLBACK = _etw()
        handle = ctypes.c_uint64(0)
        props = _props(ctypes, PROPS)
        rc = adv.StartTraceW(ctypes.byref(handle), SESSION, ctypes.byref(props))
        if rc == 183:  # left over from a crash: stop it and start again
            adv.ControlTraceW(0, SESSION, ctypes.byref(_props(ctypes, PROPS)), 1)
            props = _props(ctypes, PROPS)
            rc = adv.StartTraceW(ctypes.byref(handle), SESSION, ctypes.byref(props))
        if rc != 0:
            _state["error"] = "Windows refused the network trace (error %d)." % rc + (" Run NetworkTools as administrator." if rc == 5 else "")
            return
        _state.update(session=handle.value, props=props)
        prov = guid(PROVIDER)
        rc = adv.EnableTraceEx2(handle.value, ctypes.byref(prov), 1, 5, 0xFFFFFFFFFFFFFFFF, 0, 0, None)
        if rc != 0:
            _state["error"] = "Windows refused the network trace provider (error %d)." % rc
            _stop_session()
            return

        def on_event(rec):
            try:
                r = rec.contents
                eid = r.EventHeader.EventDescriptor.Id
                if eid not in EVENTS or not r.UserData:
                    return
                data = ctypes.string_at(r.UserData, r.UserDataLength)
                ev = parse_event(eid, data)
                if ev:
                    _meter.add(time.time(), ev[0], ev[1], ev[3], ev[4], ev[5])
            except Exception:  # noqa: BLE001 - never let an exception cross into Windows
                pass

        cb = CALLBACK(on_event)
        log = LOGFILE()
        log.LoggerName = SESSION
        log.ProcessTraceMode = 0x00000100 | 0x10000000  # REAL_TIME | EVENT_RECORD
        log.EventRecordCallback = cb
        trace = adv.OpenTraceW(ctypes.byref(log))
        if trace in (0xFFFFFFFFFFFFFFFF, 0x00000000FFFFFFFF):
            _state["error"] = "Could not open the network trace."
            _stop_session()
            return
        _state["trace"] = trace
        _state["cb"] = cb  # keep the callback alive
        _state["error"] = ""
        _meter.started = time.time()
        h = ctypes.c_uint64(trace)
        adv.ProcessTrace(ctypes.byref(h), 1, None, None)  # returns when the session stops
        adv.CloseTrace(trace)
    except Exception as e:  # noqa: BLE001
        _state["error"] = f"Network trace failed: {e}"
    finally:
        _state.update(thread=None, trace=None)


def _stop_session() -> None:
    if not config.IS_WINDOWS or not _state.get("session"):
        return
    try:
        ctypes, adv, _, PROPS, _, _ = _etw()
        adv.ControlTraceW(0, SESSION, ctypes.byref(_props(ctypes, PROPS)), 1)  # EVENT_TRACE_CONTROL_STOP
    except Exception:  # noqa: BLE001
        pass
    _state["session"] = None


def _watchdog() -> None:
    while _state.get("thread"):
        time.sleep(15)
        if time.time() - _state["last_read"] > IDLE_STOP:
            _stop_session()
            return


def ensure_running() -> str:
    """Start the trace if it is not running. Returns '' or a reason it cannot run."""
    _state["last_read"] = time.time()
    if not config.IS_WINDOWS:
        return "Per-app traffic is measured through Windows."
    if not config.is_admin():
        return "admin"
    with _lock:
        if _state.get("thread") is None:
            _meter.own = _own_addresses()
            t = threading.Thread(target=_run_trace, name="netusage", daemon=True)
            _state["thread"] = t
            _state["error"] = ""
            t.start()
            threading.Thread(target=_watchdog, name="netusage-watch", daemon=True).start()
    return _state.get("error") or ""


atexit.register(_stop_session)


def _names(pids: set[int]) -> dict[int, dict[str, Any]]:
    import psutil
    out: dict[int, dict[str, Any]] = {}
    for pid in pids:
        if pid in (0, 4):
            continue
        try:
            p = psutil.Process(pid)
            out[pid] = {"name": p.name(), "exe": ""}
            try:
                out[pid]["exe"] = p.exe()
            except Exception:  # noqa: BLE001
                pass
        except Exception:  # noqa: BLE001
            pass
    return out


def snapshot(limit: int = 5) -> dict[str, Any]:
    """Busiest programs over the last WINDOW seconds, or why there is no measurement."""
    why = ensure_running()
    if why:
        return {"mode": "unavailable", "reason": why}
    now = time.time()
    warm = now - _meter.started if _meter.started else 0
    seconds = min(WINDOW, max(1, int(warm)))
    per = _meter.window(now, seconds)
    names = _names({pid for pid, _ in per})
    apps = rank(per, seconds, names, limit)
    tx = sum(v[0] for k, v in per.items() if scope_of(k[1]) in ("lan", "internet"))
    rx = sum(v[1] for k, v in per.items() if scope_of(k[1]) in ("lan", "internet"))
    return {"mode": "bytes", "window": seconds, "warming": warm < 3, "tx_bps": round(tx / seconds), "rx_bps": round(rx / seconds), "apps": apps}
