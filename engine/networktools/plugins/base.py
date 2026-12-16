"""What every tool plugin provides, and the context a running tool gets."""

from __future__ import annotations

import asyncio
import shlex
import subprocess
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from .. import config
from .sections import section_for

if TYPE_CHECKING:
    from ..db import Database


@dataclass
class Field:
    name: str
    label: str
    type: str = "text"  # text | multiline | int | select | bool | password | folder (with a Browse button)
    default: Any = None
    options: list[dict[str, str]] = field(default_factory=list)
    help: str = ""
    required: bool = False
    placeholder: str = ""
    show_if: dict[str, list[Any]] | None = None  # only show when another field has one of these values
    options_from: str = ""  # select fields: an API path that returns the current [{value, label}] choices (for example drives)

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items()}


class ToolError(Exception):
    """A failure with a message meant for the person using the app."""


# The database of the running app, for tools whose settings list saved items (set by main.create_app)
CONTEXT_DB: "Database | None" = None


class Tool:
    id: str = ""
    name: str = ""
    category: str = ""
    description: str = ""
    tagline: str = ""  # one short line under the tool's title saying what it is for
    icon: str = "tools"
    fields: list[Field] = []
    admin_note: str = ""  # shown when some features need admin rights
    windows_only: bool = False
    # Where the tool appears in the UI. The UI builds the sidebar, tabs and Ctrl+K entries from these,
    # so a new tool needs no UI change. See sections.py for the sections.
    section: str = ""  # a section id from sections.SECTIONS; empty = chosen from the category
    tab: str = ""  # short tab label inside the section; defaults to the name
    order: int = 100  # position among the section's tabs
    subgroup: str = ""  # heading in the section's side menu, used once a section has 7 or more tools
    basic: list[str] | None = None  # settings shown up front; the rest fold under Advanced options
    nav: bool = True  # False for tools that have their own page
    raw_open: bool = False  # show the raw output open by default (tools whose output is the result)
    stoppable: bool = False  # shows a Stop button that ends the run normally and keeps its results
    view: str = ""  # a custom results view in the UI (for example "capture"), shown above the tables
    panel: str = ""  # a live panel the UI shows above the settings without a run (for example paired Bluetooth devices)
    note: str = ""  # a short explanation shown at the top of the settings: what this is and what it is useful for
    run_label: str = ""  # text of the Run button, when "Run" says too little (for example "Scan nearby")
    panel_only: bool = False  # the panel is the whole tool (no settings form, Run button or results), e.g. SFTP browsing
    # External programs (ids from programs.PROGRAMS). needs_programs: the tool can't run without one of them;
    # extra_programs: the tool runs, but these unlock more. Missing ones get a "needs X" panel on the tool page.
    needs_programs: list[str] = []
    extra_programs: list[str] = []
    needs_any_one: bool = False  # one of needs_programs is enough (Deleted files: PhotoRec or Windows File Recovery)

    def status(self) -> tuple[bool, str]:
        """(ready, message). Override to report missing requirements."""
        if self.windows_only and not config.IS_WINDOWS:
            return False, "Windows only"
        return True, "Ready"

    def clean(self, params: dict[str, Any]) -> dict[str, Any]:
        """Fill defaults and convert types. Raise ToolError for bad input."""
        out: dict[str, Any] = {}
        for f in self.fields:
            v = params.get(f.name, f.default)
            if v in (None, "") and f.required:
                raise ToolError(f"{f.label} is required")
            if f.type == "int" and v not in (None, ""):
                try:
                    v = int(v)
                except (TypeError, ValueError):
                    raise ToolError(f"{f.label} must be a whole number") from None
            if f.type == "bool":
                v = bool(v) and v not in ("false", "0")
            if f.type == "select" and f.options and v not in [o["value"] for o in f.options]:
                raise ToolError(f"{f.label} must be one of: " + ", ".join(o["label"] for o in f.options))
            if isinstance(v, str) and f.type != "password":
                v = v.strip()
            out[f.name] = v
        return out

    def public_params(self, params: dict[str, Any]) -> dict[str, Any]:
        """Params as stored in the job history: passwords are never saved."""
        return {k: ("••••" if v and any(f.name == k and f.type == "password" for f in self.fields) else v)
                for k, v in params.items()}

    async def run(self, ctx: "JobContext", params: dict[str, Any]) -> str:  # returns a one-line summary
        raise NotImplementedError

    def setup_addon(self) -> str | None:
        """The add-on (an Install add-ons item: nmap, npcap, wireshark) that would make this tool ready, if any."""
        return None

    def describe(self) -> dict[str, Any]:
        ready, message = self.status()
        return {
            "id": self.id, "name": self.name, "category": self.category, "description": self.description,
            "tagline": self.tagline or self.description.split(". ")[0].rstrip(".") + ".",
            "icon": self.icon, "fields": [f.to_dict() for f in self.fields], "admin_note": self.admin_note,
            "stoppable": self.stoppable, "view": self.view, "panel": self.panel, "note": self.note, "run_label": self.run_label, "panel_only": self.panel_only, "raw_open": self.raw_open, "ready": ready, "status": message,
            "section": section_for(self), "tab": self.tab or self.name, "order": self.order, "subgroup": self.subgroup,
            "basic": self.basic, "nav": self.nav, "addon": None if ready else self.setup_addon(),
            "needs": self.missing_programs(ready), "needs_any_one": self.needs_any_one,
        }

    def missing_programs(self, ready: bool) -> list[dict[str, Any]]:
        """The tool's external programs that aren't found: required ones only count while the tool isn't ready."""
        from .. import programs

        out = []
        for pid in list(dict.fromkeys(self.needs_programs + self.extra_programs)):
            if not programs.find(pid, quick=True):
                out.append({"id": pid, "required": (not ready) and pid in self.needs_programs})
        return out


PS_PREFIX = "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "


def ps_argv(script: str) -> list[str]:
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", PS_PREFIX + script]


def parse_ps_json(out: str) -> list[dict[str, Any]]:
    """ConvertTo-Json gives an object for one result and a list for several; always return a list."""
    import json

    text = out.strip()
    if not text:
        return []
    start = min([i for i in (text.find("["), text.find("{")) if i >= 0] or [0])
    data = json.loads(text[start:])
    return data if isinstance(data, list) else [data]


class JobContext:
    """Handed to a tool while it runs: logging, results, process helpers and the database."""

    def __init__(self, job_id: str, db: "Database", emit: Callable[[str, Any], Awaitable[None]],
                 stop: asyncio.Event | None = None):
        self.job_id = job_id
        self.stop_event = stop or asyncio.Event()
        self.db = db
        self._emit = emit
        self.commands: list[str] = []
        self._last_live: dict[str, float] = {}
        self._pending_live: dict[str, tuple[str, Any]] = {}
        self._flush_tasks: dict[str, asyncio.Task] = {}

    async def _send(self, key: str, kind: str, payload: Any, live: bool, interval: float = 0.4) -> None:
        """Live updates go out at most once per interval for each key; the newest one held back is sent when
        the interval ends, so the screen never stays behind. A final (not live) update replaces anything held."""
        import time

        if not live:
            task = self._flush_tasks.pop(key, None)
            if task:
                task.cancel()
            self._pending_live.pop(key, None)
            await self._emit(kind, payload)
            return
        now = time.monotonic()
        wait = interval - (now - self._last_live.get(key, 0.0))
        if wait <= 0 and key not in self._flush_tasks:
            self._last_live[key] = now
            await self._emit(kind, payload)
            return
        self._pending_live[key] = (kind, payload)
        if key not in self._flush_tasks:
            async def flush() -> None:
                await asyncio.sleep(max(wait, 0))
                self._flush_tasks.pop(key, None)
                item = self._pending_live.pop(key, None)
                if item:
                    self._last_live[key] = time.monotonic()
                    await self._emit(*item)

            self._flush_tasks[key] = asyncio.create_task(flush())

    @property
    def stopping(self) -> bool:
        """True once the person pressed Stop: finish up and keep the results."""
        return self.stop_event.is_set()

    async def sleep_or_stop(self, seconds: float) -> bool:
        """Sleep, waking early on Stop. Returns True when Stop was pressed."""
        try:
            await asyncio.wait_for(self.stop_event.wait(), seconds)
            return True
        except asyncio.TimeoutError:
            return False

    async def log(self, text: str) -> None:
        await self._emit("log", text)

    async def progress(self, done: int, total: int, text: str = "") -> None:
        await self._emit("progress", {"done": done, "total": total, "text": text})

    async def table(self, title: str, columns: list[dict[str, str]], rows: list[dict[str, Any]], *,
                    live: bool = False, hidden: bool = False, group: str = "") -> None:
        """columns: [{"key": "ip", "label": "IP address"}]. A table with the same title replaces the earlier one
        in the UI, so a tool can send it again as rows arrive (live=True throttles those partial updates;
        always finish with one call without live). hidden=True keeps a table for exports only, for tools whose
        custom view already shows the same rows. group="Routing" folds the table into a collapsible
        section of that name, closed at first, for detail that sits under a summary. A column with kind "signal" ("72%" or "-60 dBm") gets a strength colour."""
        payload = {"title": title, "columns": columns, "rows": rows, "live": live}
        if hidden:
            payload["hidden"] = True
        if group:
            payload["group"] = group
        await self._send("t:" + title, "table", payload, live)

    async def data(self, key: str, value: Any, *, live: bool = False) -> None:
        """A structured result for a page that draws its own view (for example Investigate).
        live=True marks a throttled partial update; finish with one call without it."""
        await self._send("d:" + key, "data", {"key": key, "value": value}, live)

    async def command(self, argv: list[str]) -> None:
        text = subprocess.list2cmdline(argv) if config.IS_WINDOWS else shlex.join(argv)
        self.commands.append(text)
        self.db.set_job_command(self.job_id, "\n".join(self.commands))
        await self._emit("command", text)

    async def powershell(self, script: str, *, timeout: float = 120, show: bool = True) -> list[dict[str, Any]]:
        """Run a PowerShell script that ends in ConvertTo-Json; returns the objects. Shows the exact command."""
        if "\n" not in script:
            code, out = await self.run_process(ps_argv(script), stream=False, timeout=timeout, show=show, encoding="utf-8")
        else:
            # Long multi-line scripts go through a .ps1 file: no command-line quoting rules, no length limit.
            # The script itself is written to the job log so it can be read and re-run by hand.
            import os
            import tempfile

            folder = config.data_dir() / "scripts"
            folder.mkdir(parents=True, exist_ok=True)
            fd, path = tempfile.mkstemp(prefix=f"job-{self.job_id}-", suffix=".ps1", dir=str(folder))
            with os.fdopen(fd, "w", encoding="utf-8-sig") as fh:
                fh.write(PS_PREFIX + "\n" + script)
            argv = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path]
            if show:
                await self.log("PowerShell script:\n" + script.strip())
            try:
                code, out = await self.run_process(argv, stream=False, timeout=timeout, show=show, encoding="utf-8")
            finally:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        try:
            return parse_ps_json(out)
        except ValueError:
            raise ToolError(f"PowerShell returned something unexpected (code {code}): {out[-400:]}") from None

    async def run_process(self, argv: list[str], *, stream: bool = True, timeout: float | None = None,
                          show: bool = True, encoding: str | None = None,
                          on_line: Callable[[str], Awaitable[None]] | None = None) -> tuple[int, str]:
        """Run a program (never through a shell). Streams its lines to the job log. Returns (exit code, output).
        on_line is awaited with each line as it arrives, so a tool can fill its results while the program runs."""
        if show:
            await self.command(argv)
        kwargs: dict[str, Any] = {}
        if config.IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, **kwargs)
        except FileNotFoundError:
            raise ToolError(f"Could not find the program '{argv[0]}'") from None
        encoding = encoding or ("oem" if config.IS_WINDOWS else "utf-8")
        lines: list[str] = []

        async def pump() -> None:
            assert proc.stdout is not None
            async for raw in proc.stdout:
                line = raw.decode(encoding, errors="replace").rstrip("\r\n")
                lines.append(line)
                if stream and line.strip():
                    await self.log(line)
                if on_line is not None:
                    await on_line(line)

        try:
            await asyncio.wait_for(pump(), timeout)
            code = await proc.wait()
        except (asyncio.CancelledError, asyncio.TimeoutError):
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
            raise
        return code, "\n".join(lines)
