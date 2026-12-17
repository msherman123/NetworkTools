"""Scheduled re-checks: re-run Investigate on chosen hosts at an interval and raise an alert when something
changed since the previous run (new open port, new finding, changed certificate or SSH key, new MAC...).

Runs inside the engine for as long as NetworkTools is open, one host at a time, like the monitor. The first
run of a new host is its baseline and raises no alert. The runs appear in Run history like any other.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from typing import Any, Awaitable, Callable

from . import changes
from .db import Database
from .plugins._util import check_host, resolve
from .plugins.base import ToolError

log = logging.getLogger("networktools.recheck")
KEY = "rechecks"
MIN_HOURS, MAX_HOURS = 1, 24 * 30


class Rechecker:
    def __init__(self, db: Database, jobs, broadcast: Callable[[dict[str, Any]], Awaitable[None]]):
        self.db, self.jobs, self.broadcast = db, jobs, broadcast
        self.task: asyncio.Task | None = None
        self.running: set[str] = set()

    # ---- storage (a JSON list in the settings table) --------------------------------
    def list(self) -> list[dict[str, Any]]:
        return self.db.get_setting(KEY, []) or []

    def _save(self, items: list[dict[str, Any]]) -> None:
        self.db.set_setting(KEY, items)

    def add(self, target: str, interval_hours: float) -> dict[str, Any]:
        host = check_host(target)
        hours = max(MIN_HOURS, min(float(interval_hours), MAX_HOURS))
        items = self.list()
        if any(i["target"].lower() == host.lower() for i in items):
            raise ToolError(f"{host} is already scheduled")
        item = {"id": uuid.uuid4().hex[:8], "target": host, "interval_hours": hours, "enabled": True,
                "last_run": None, "last_result": "waiting for the first run", "last_changes": 0, "last_job": None}
        self._save(items + [item])
        return item

    def remove(self, rid: str) -> None:
        self._save([i for i in self.list() if i["id"] != rid])

    def update(self, rid: str, **fields: Any) -> dict[str, Any] | None:
        items, found = self.list(), None
        for i in items:
            if i["id"] == rid:
                if "interval_hours" in fields and fields["interval_hours"] is not None:
                    i["interval_hours"] = max(MIN_HOURS, min(float(fields["interval_hours"]), MAX_HOURS))
                if "enabled" in fields and fields["enabled"] is not None:
                    i["enabled"] = bool(fields["enabled"])
                found = i
        self._save(items)
        return found

    def _patch(self, rid: str, **fields: Any) -> None:
        items = self.list()
        for i in items:
            if i["id"] == rid:
                i.update(fields)
        self._save(items)

    # ---- running ------------------------------------------------------------------
    def start(self) -> None:
        self.task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)

    async def _loop(self) -> None:
        await asyncio.sleep(20)  # let the app settle after start-up
        while True:
            try:
                now = time.time()
                for item in self.list():
                    due = item["last_run"] is None or now - item["last_run"] >= item["interval_hours"] * 3600
                    if item["enabled"] and due and item["id"] not in self.running:
                        await self.run_item(item["id"])
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("re-check loop")
            await asyncio.sleep(30)

    async def run_item(self, rid: str) -> dict[str, Any] | None:
        item = next((i for i in self.list() if i["id"] == rid), None)
        if item is None or rid in self.running:
            return item
        self.running.add(rid)
        try:
            self._patch(rid, last_result="running…")
            await self.broadcast({"type": "rechecks_changed"})
            try:
                ip = await resolve(item["target"])
                job = self.jobs.start("investigate", {"target": item["target"]})
                await self.jobs.wait(job["id"])
                snaps = self.db.list_snapshots(ip, 2)
            except ToolError as e:
                self._patch(rid, last_run=time.time(), last_result=f"failed: {e}")
                return None
            if len(snaps) < 2:
                result, n = "baseline saved", 0
            else:
                diff = changes.diff_snapshots(snaps[1]["data"], snaps[0]["data"])
                n = len(diff)
                result = "no changes" if not n else f"{n} change{'s' if n != 1 else ''}"
                if n:
                    level = "bad" if any(c["tone"] == "bad" for c in diff) else "warn"
                    detail = "\n".join(f"{c['tag']}: {c['text']}" for c in diff[:10])
                    alert = self.db.add_alert("recheck", f"{item['target']} changed: {n} change{'s' if n != 1 else ''}",
                                              detail, level, f"recheck:{rid}", {"target": item["target"], "ip": ip, "changes": diff})
                    await self.broadcast({"type": "alert", "alert": alert})
            self._patch(rid, last_run=time.time(), last_result=result, last_changes=n, last_job=job["id"])
            return next((i for i in self.list() if i["id"] == rid), None)
        finally:
            self.running.discard(rid)
            await self.broadcast({"type": "rechecks_changed"})
