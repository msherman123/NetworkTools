"""Runs tools as background jobs and broadcasts their events."""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any

from .db import Database
from . import plugins as registry
from .plugins.base import JobContext, ToolError

log = logging.getLogger("networktools.jobs")


class JobManager:
    def __init__(self, db: Database):
        self.db = db
        self.tasks: dict[str, asyncio.Task[None]] = {}
        self.subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self.stops: dict[str, asyncio.Event] = {}  # "finish normally" requests for capture and monitor jobs

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1000)
        self.subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self.subscribers.discard(q)

    async def broadcast(self, message: dict[str, Any]) -> None:
        for q in list(self.subscribers):
            try:
                q.put_nowait(message)
            except asyncio.QueueFull:
                pass  # a stalled client misses events; it can reload the job

    def start(self, tool_id: str, params: dict[str, Any]) -> dict[str, Any]:
        tool = registry.get(tool_id)
        if tool is None:
            raise ToolError(f"Unknown tool: {tool_id}")
        ready, message = tool.status()
        if not ready:
            raise ToolError(f"{tool.name} is not ready: {message}")
        cleaned = tool.clean(params)
        public = tool.public_params(cleaned)
        job_id = uuid.uuid4().hex[:12]
        self.db.create_job(job_id, tool_id, public)

        async def emit(kind: str, data: Any) -> None:
            event = self.db.add_event(job_id, kind, data)
            await self.broadcast({"type": "event", "event": event})

        stop = asyncio.Event()
        self.stops[job_id] = stop

        async def runner() -> None:
            ctx = JobContext(job_id, self.db, emit, stop)
            await self.broadcast({"type": "job", "job": self.db.get_job(job_id) | {"events": []}})
            try:
                summary = await tool.run(ctx, cleaned)
                self.db.finish_job(job_id, "done", summary or "")
            except asyncio.CancelledError:
                self.db.finish_job(job_id, "cancelled", "Cancelled")
            except ToolError as e:
                await emit("error", str(e))
                self.db.finish_job(job_id, "failed", error=str(e))
            except Exception as e:  # a bug in a tool must not take the engine down
                log.exception("tool %s failed", tool_id)
                await emit("error", f"Unexpected error: {e}")
                self.db.finish_job(job_id, "failed", error=str(e))
            finally:
                self.tasks.pop(job_id, None)
                self.stops.pop(job_id, None)
                self.db.dedupe_jobs(job_id, tool_id, public)  # keep only the newest run of identical inputs
                job = self.db.get_job(job_id)
                if job:
                    job.pop("events", None)
                    await self.broadcast({"type": "job", "job": job})
                await self.broadcast({"type": "devices_changed"})

        self.tasks[job_id] = asyncio.create_task(runner())
        job = self.db.get_job(job_id)
        assert job is not None
        return job

    def cancel(self, job_id: str) -> bool:
        task = self.tasks.get(job_id)
        if task is None:
            return False
        task.cancel()
        return True

    def stop(self, job_id: str) -> bool:
        ev = self.stops.get(job_id)
        if ev is None:
            return False
        ev.set()
        return True

    async def wait(self, job_id: str) -> None:
        task = self.tasks.get(job_id)
        if task is not None:
            await asyncio.gather(task, return_exceptions=True)
