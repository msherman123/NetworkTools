"""Continuous monitor: pings or TCP-port checks on chosen devices, kept as history, with an alert when one
goes down and when it comes back. Runs inside the engine for as long as NetworkTools is open."""

from __future__ import annotations

import asyncio
import logging
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from . import config
from .db import Database
from .parsers import parse_ping

log = logging.getLogger("networktools.monitor")
KEEP_DAYS = 7


async def ping_once(host: str, timeout_ms: int = 1000) -> tuple[bool, float | None]:
    argv = (["ping", "-n", "1", "-w", str(timeout_ms), host] if config.IS_WINDOWS
            else ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), host])
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    try:
        proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, **kwargs)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout_ms / 1000 + 5)
    except (OSError, asyncio.TimeoutError):
        return False, None
    r = parse_ping(out.decode("oem" if config.IS_WINDOWS else "utf-8", "replace"))
    return (r["received"] > 0, r["avg_ms"]) if r["received"] else (False, None)


async def tcp_once(host: str, port: int, timeout: float = 3.0) -> tuple[bool, float | None]:
    start = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return False, None
    ms = round((time.perf_counter() - start) * 1000, 1)
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return True, ms


CERT_WARN_DAYS = 14


async def http_once(url: str, timeout: float = 10.0) -> tuple[bool, float | None, str]:
    """A web page answers with a status below 400."""
    try:
        import httpx
    except ImportError:
        return False, None, "httpx is missing"
    start = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False) as client:
            r = await client.get(url, headers={"User-Agent": "NetworkTools monitor"})
    except httpx.TimeoutException:
        return False, None, f"No answer within {timeout:.0f} s"
    except httpx.HTTPError as e:
        return False, None, f"Could not connect: {str(e)[:120] or type(e).__name__}"
    ms = round((time.perf_counter() - start) * 1000, 1)
    return r.status_code < 400, ms, f"HTTP {r.status_code} {r.reason_phrase}"


def cert_days_left(expires: str, now: float | None = None) -> int:
    import datetime

    end = datetime.datetime.strptime(expires, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
    return int((end.timestamp() - (now or time.time())) // 86400)


async def cert_once(host: str, port: int, timeout: float = 8.0) -> tuple[bool, float | None, str]:
    """The TLS certificate has more than CERT_WARN_DAYS days left."""
    import ssl

    from .probes import parse_cert

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    start = time.perf_counter()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as e:
        return False, None, f"No TLS answer on port {port}: {str(e)[:100] or type(e).__name__}"
    ms = round((time.perf_counter() - start) * 1000, 1)
    sslobj = w.get_extra_info("ssl_object")
    der = sslobj.getpeercert(binary_form=True) if sslobj else None
    w.close()
    try:
        await w.wait_closed()
    except (OSError, ssl.SSLError):
        pass
    info = parse_cert(der) if der else None
    if not info:
        return False, ms, "Could not read the certificate"
    days = cert_days_left(info["expires"])
    if days < 0:
        return False, ms, f"Certificate expired on {info['expires']}"
    text = f"Certificate for {info['subject']} expires {info['expires']} ({days} days)"
    return days > CERT_WARN_DAYS, ms, text


async def probe(target: dict[str, Any]) -> tuple[bool, float | None] | tuple[bool, float | None, str]:
    if target["kind"] == "tcp":
        return await tcp_once(target["host"], int(target["port"] or 0))
    if target["kind"] == "http":
        return await http_once(target["host"])
    if target["kind"] == "cert":
        return await cert_once(target["host"], int(target["port"] or 443))
    return await ping_once(target["host"])


KIND_WORDS = {"tcp": "port check", "ping": "ping", "http": "page check", "cert": "certificate check"}


def describe_target(t: dict[str, Any]) -> str:
    what = f"{t['host']}:{t['port']}" if t["kind"] in ("tcp", "cert") and t.get("port") else t["host"]
    return f"{t['name']} ({what})" if t.get("name") else what


def duration_text(seconds: float) -> str:
    s = int(seconds)
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{round(s / 60)} min"
    if s < 172800:
        return f"{s / 3600:.1f} h"
    return f"{s / 86400:.1f} days"


@dataclass
class TargetState:
    status: str = "pending"  # pending | up | down | paused
    fails: int = 0
    since: float = 0.0
    last_check: float = 0.0
    last_latency: float | None = None
    note: str = ""
    next_due: float = 0.0
    busy: bool = False


class Monitor:
    def __init__(self, db: Database, broadcast: Callable[[dict[str, Any]], Awaitable[None]],
                 probe_fn: Callable[[dict[str, Any]], Awaitable[tuple[bool, float | None]]] = probe):
        self.db = db
        self.broadcast = broadcast
        self.probe = probe_fn
        self.states: dict[int, TargetState] = {}
        self.task: asyncio.Task[None] | None = None
        self._last_prune = 0.0

    def start(self) -> None:
        self.task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)

    def state(self, target_id: int) -> TargetState:
        return self.states.setdefault(target_id, TargetState())

    async def _loop(self) -> None:
        while True:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:  # never let one bad check stop monitoring
                log.exception("monitor tick failed")
            await asyncio.sleep(1)

    async def tick(self, now: float | None = None) -> list[asyncio.Task[None]]:
        now = now or time.time()
        started = []
        targets = self.db.list_targets()
        ids = {t["id"] for t in targets}
        for gone in set(self.states) - ids:
            self.states.pop(gone, None)
        for t in targets:
            st = self.state(t["id"])
            if not t["enabled"]:
                st.status = "paused"
                continue
            if st.status == "paused":
                st.status, st.fails = "pending", 0
            if st.busy or now < st.next_due:
                continue
            st.busy = True
            st.next_due = now + max(5, int(t["interval_s"]))
            started.append(asyncio.create_task(self.check(t)))
        if now - self._last_prune > 3600:
            self._last_prune = now
            self.db.prune_samples(now - KEEP_DAYS * 86400)
        return started

    async def check(self, t: dict[str, Any]) -> None:
        st = self.state(t["id"])
        note = ""
        try:
            res = await self.probe(t)
            ok, latency = res[0], res[1]
            note = res[2] if len(res) > 2 else ""  # type: ignore[misc]
        except Exception:
            ok, latency = False, None
        finally:
            st.busy = False
        st.note = note
        now = time.time()
        self.db.add_sample(t["id"], ok, latency, now)
        st.last_check, st.last_latency = now, latency
        previous = st.status
        if ok:
            st.fails = 0
            if previous != "up":
                if previous == "down":
                    back = "is fine again" if t["kind"] == "cert" else "is back up"
                    alert = self.db.add_alert("monitor", f"{describe_target(t)} {back}",
                                              (note + ". " if note else "") + f"It was down for {duration_text(now - st.since)}.",
                                              "ok", f"target:{t['id']}",
                                              {"target_id": t["id"]})
                    await self.broadcast({"type": "alert", "alert": alert})
                st.status, st.since = "up", now
        else:
            st.fails += 1
            if st.fails >= max(1, int(t["fail_after"])) and previous != "down":
                what = KIND_WORDS.get(t["kind"], "check")
                detail = (note + ". " if note else "") + f"{st.fails} {what}s in a row failed."
                if previous == "up":
                    detail += f" It had been up for {duration_text(now - st.since)}."
                title = f"{describe_target(t)}: {note}" if t["kind"] == "cert" and note else f"{describe_target(t)} is down"
                level = "warn" if t["kind"] == "cert" and latency is not None and "expired" not in note else "bad"
                alert = self.db.add_alert("monitor", title, detail, level, f"target:{t['id']}",
                                          {"target_id": t["id"]})
                await self.broadcast({"type": "alert", "alert": alert})
                st.status, st.since = "down", now
        await self.broadcast({"type": "monitor", "target_id": t["id"], "ok": ok, "latency_ms": latency,
                              "status": st.status, "ts": now})

    def summary(self) -> list[dict[str, Any]]:
        now = time.time()
        out = []
        for t in self.db.list_targets():
            st = self.state(t["id"])
            day = self.db.samples(t["id"], now - 86400)
            hour = [s for s in day if s["ts"] >= now - 3600]
            lat = [s["latency_ms"] for s in hour if s["ok"] and s["latency_ms"] is not None]
            out.append({**t, "status": "paused" if not t["enabled"] else st.status, "since": st.since or None,
                        "last_check": st.last_check or None, "last_latency": st.last_latency, "note": st.note,
                        "uptime_24h": round(100 * sum(s["ok"] for s in day) / len(day), 2) if day else None,
                        "loss_1h": round(100 * (1 - sum(s["ok"] for s in hour) / len(hour)), 1) if hour else None,
                        "avg_1h": round(sum(lat) / len(lat), 1) if lat else None,
                        "spark": [s["latency_ms"] if s["ok"] else -1 for s in hour[-60:]]})
        return out

    def history(self, target_id: int, seconds: int, buckets: int = 240) -> dict[str, Any]:
        now = time.time()
        start = now - seconds
        rows = self.db.samples(target_id, start)
        width = seconds / buckets
        out: list[dict[str, Any]] = []
        for i in range(buckets):
            out.append({"t": start + i * width, "n": 0, "ok": 0, "sum": 0.0, "max": None, "min": None})
        for r in rows:
            b = out[min(buckets - 1, int((r["ts"] - start) / width))]
            b["n"] += 1
            if r["ok"]:
                b["ok"] += 1
                if r["latency_ms"] is not None:
                    v = r["latency_ms"]
                    b["sum"] += v
                    b["max"] = v if b["max"] is None else max(b["max"], v)
                    b["min"] = v if b["min"] is None else min(b["min"], v)
        points = [{"t": b["t"], "checks": b["n"], "avg": round(b["sum"] / b["ok"], 1) if b["ok"] and b["sum"] else None,
                   "min": b["min"], "max": b["max"], "loss": round(100 * (1 - b["ok"] / b["n"]), 1) if b["n"] else None}
                  for b in out]
        ok = sum(r["ok"] for r in rows)
        lat = [r["latency_ms"] for r in rows if r["ok"] and r["latency_ms"] is not None]
        return {"start": start, "end": now, "bucket_s": width, "points": points, "checks": len(rows),
                "uptime": round(100 * ok / len(rows), 2) if rows else None,
                "avg": round(sum(lat) / len(lat), 1) if lat else None, "max": max(lat) if lat else None,
                "min": min(lat) if lat else None}
