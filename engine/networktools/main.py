"""Local API for the NetworkTools UI. Listens on 127.0.0.1 only."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import platform
import re
import secrets
import subprocess
import time
import webbrowser
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, bt_names, risk, capture, changes, config, connections, credstore, fileinfo, firewall, hardening, manage, netinfo, snmp_profiles, vault, keys as apikeys, recheck, monitor, oui, watch, processes, progicons, quickconnect, recovery, savedsessions, scope, serialterm, sftpxfer, telnetterm, wifictl, btctl, sshterm, winactions
from . import addons, desktop, programs, progpaths, pulse
from .db import Database
from .plugins import base as plugin_base
from .jobs import JobManager
from . import plugins as registry
from .plugins.base import ToolError
from .plugins.port_scan import find_nmap

DEV = os.environ.get("NETWORKTOOLS_DEV") == "1"  # the Vite dev server proxies the API; no token check


class State:
    db: Database
    jobs: JobManager
    ssh: sshterm.SessionManager
    xfer: sftpxfer.XferManager
    monitor: monitor.Monitor
    watch: watch.NetworkWatch
    recheck: recheck.Rechecker
    token: str


state = State()


class JobIn(BaseModel):
    tool: str
    params: dict[str, Any] = Field(default_factory=dict)


class DevicePatch(BaseModel):
    owned: bool | None = None
    name: str | None = Field(default=None, max_length=200)
    notes: str | None = Field(default=None, max_length=5000)


class LaunchIn(BaseModel):
    kind: Literal["ssh", "web"]
    port: int = Field(ge=1, le=65535)
    user: str = ""
    scheme: Literal["http", "https"] = "https"


class ConnectIn(BaseModel):
    kind: Literal["ssh_window", "web", "rdp", "smb"]
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=0, ge=0, le=65535)
    user: str = Field(default="", max_length=104)
    password: str = Field(default="", max_length=512)
    scheme: Literal["http", "https"] = "https"
    key_id: str = ""
    ciphers: list[str] = Field(default_factory=list)
    kex: list[str] = Field(default_factory=list)
    fullscreen: bool = False
    admin: bool = False
    remember: bool = False


class SshIn(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=22, ge=1, le=65535)
    username: str = Field(default="", max_length=104)
    auth: Literal["password", "key", "agent"] = "password"
    password: str = Field(default="", max_length=512)
    key_id: str = ""
    passphrase: str = Field(default="", max_length=512)
    encryption: Literal["modern", "strict", "legacy", "custom"] = "modern"
    ciphers: list[str] = Field(default_factory=list)
    macs: list[str] = Field(default_factory=list)
    kex: list[str] = Field(default_factory=list)
    trust: Literal["ask", "accept"] = "ask"
    fingerprint: str = ""
    save_password: bool = False  # store it in Windows Credential Manager once the sign-in works
    use_saved: bool = False  # no password typed: use the saved one, if there is one
    cols: int = 120
    rows: int = 32


class RecheckIn(BaseModel):
    target: str = Field(min_length=1, max_length=253)
    interval_hours: float = Field(default=24, ge=1, le=720)


class RecheckPatch(BaseModel):
    interval_hours: float | None = Field(default=None, ge=1, le=720)
    enabled: bool | None = None


class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    type: str = "ed25519"
    passphrase: str = Field(default="", max_length=512)
    comment: str = Field(default="", max_length=200)


class SharesIn(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    user: str = Field(default="", max_length=104)
    password: str = Field(default="", max_length=512)
    save_password: bool = False
    use_saved: bool = False


class MountIn(SharesIn):
    share: str = Field(min_length=1, max_length=80)
    letter: str = Field(default="", max_length=2)
    open: bool = True


class SerialIn(BaseModel):
    port: str
    baud: int = 9600
    data_bits: int = 8
    parity: str = "none"
    stop_bits: str = "1"
    flow: str = "none"
    newline: str = "cr"
    break_on_open: bool = False


class TelnetIn(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=23, ge=1, le=65535)
    mode: Literal["telnet", "raw"] = "telnet"
    newline: Literal["crlf", "cr"] = "crlf"
    cols: int = 120
    rows: int = 32


class SftpIn(SshIn):
    protocol: Literal["auto", "sftp", "scp"] = "auto"


class SftpPathIn(BaseModel):
    path: str = Field(min_length=1, max_length=4096)
    new: str = Field(default="", max_length=4096)


class SftpDownloadIn(BaseModel):
    paths: list[str] = Field(min_length=1, max_length=500)
    folder: str = Field(default="", max_length=1024)


class FwFixIn(BaseModel):
    id: str = Field(min_length=1, max_length=600)
    action: str = Field(pattern="^(disable|restrict|delete)$")


class CertFixIn(BaseModel):
    store: str = Field(min_length=1, max_length=64)
    thumbprint: str = Field(pattern="^[0-9A-Fa-f]{40}$")
    action: str = Field(pattern="^(move|remove)$")
    recent_days: int = Field(90, ge=1, le=3650)


class HardeningIn(BaseModel):
    id: str


class RestoreIn(BaseModel):
    ids: list[str]
    to: str = "folder"  # folder | original
    folder: str = ""
    originals: dict[str, str] = {}


class PickFolderIn(BaseModel):
    title: str = ""
    initial: str = ""


class ProgramPathIn(BaseModel):
    path: str = Field(default="", max_length=600)


class OpenRecoveryIn(BaseModel):
    program: str  # testdisk | photorec
    disk: int | None = None


class WifiConnectIn(BaseModel):
    ssid: str
    password: str | None = None
    auth: str = ""
    encryption: str = ""
    interface: str | None = None


class WifiDisconnectIn(BaseModel):
    interface: str | None = None


class BtLinkIn(BaseModel):
    le: bool = False


class BtPairIn(BaseModel):
    id: str


class ManageIn(BaseModel):
    item: dict[str, Any]
    action: str


class ProcessActionIn(BaseModel):
    tree: bool = False
    started: float | None = None  # the process start time the person saw, so a reused PID is never hit


class TargetIn(BaseModel):
    name: str = Field(default="", max_length=100)
    host: str = Field(min_length=1, max_length=2000)
    kind: Literal["ping", "tcp", "http", "cert"] = "ping"
    port: int | None = Field(default=None, ge=1, le=65535)
    interval_s: int = Field(default=30, ge=5, le=3600)
    fail_after: int = Field(default=3, ge=1, le=20)


class BlockIn(BaseModel):
    kind: Literal["ip", "program"]
    target: str = Field(min_length=1, max_length=1000)
    label: str = Field(default="", max_length=200)


class TargetPatch(BaseModel):
    name: str | None = Field(default=None, max_length=100)
    host: str | None = Field(default=None, min_length=1, max_length=2000)
    kind: Literal["ping", "tcp", "http", "cert"] | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    interval_s: int | None = Field(default=None, ge=5, le=3600)
    fail_after: int | None = Field(default=None, ge=1, le=20)
    enabled: bool | None = None


class WatchIn(BaseModel):
    enabled: bool | None = None
    interface: str | None = Field(default=None, max_length=200)
    known_dhcp: list[str] | None = None
    alert_new_devices: bool | None = None
    alert_dhcp: bool | None = None


class NetworkIn(BaseModel):
    kind: Literal["subnet", "ssid"]
    value: str = Field(min_length=1, max_length=64)
    label: str = Field(default="", max_length=100)


class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    value: str = Field(default="", max_length=400)


def create_app(db_path: Path | str | None = None, token: str | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        state.db = Database(db_path or config.data_dir() / "networktools.db")
        state.db.close_orphan_jobs()  # runs left "running" by an engine that stopped mid-run
        plugin_base.CONTEXT_DB = state.db
        progpaths.load(state.db.get_setting("program_paths", {}))
        state.jobs = JobManager(state.db)
        state.ssh = sshterm.SessionManager()
        state.xfer = sftpxfer.XferManager()
        state.db.merge_duplicates()
        state.db.backfill_findings(risk.advice)
        if oui.available():
            state.db.backfill_vendors(oui.lookup)
        state.token = token or secrets.token_urlsafe(24)
        state.monitor = monitor.Monitor(state.db, state.jobs.broadcast)
        state.monitor.start()
        state.recheck = recheck.Rechecker(state.db, state.jobs, state.jobs.broadcast)
        state.recheck.start()
        state.watch = watch.NetworkWatch(state.db, state.jobs.broadcast)
        if state.watch.settings()["enabled"]:
            state.watch.start()
        yield
        await state.monitor.stop()
        await state.recheck.stop()
        await state.watch.stop()
        for task in list(state.jobs.tasks.values()):
            task.cancel()
        state.ssh.close_all()
        state.xfer.close_all()
        state.db.close()

    app = FastAPI(title="NetworkTools engine", version=__version__, lifespan=lifespan)

    def allowed_hosts() -> set[str]:
        return {f"127.0.0.1:{config.PORT}", f"localhost:{config.PORT}", "127.0.0.1", "localhost", "testserver"}

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Refuse requests whose Host is not this machine (protects against DNS rebinding)
        if request.headers.get("host", "") not in allowed_hosts() and not DEV:
            return JSONResponse({"detail": "Forbidden host"}, status_code=403)
        if request.url.path.startswith("/api/") and not DEV:
            if not secrets.compare_digest(request.headers.get("x-nt-token", ""), state.token):
                return JSONResponse({"detail": "Missing or wrong session token"}, status_code=401)
        return await call_next(request)

    @app.exception_handler(ToolError)
    async def tool_error(_: Request, exc: ToolError):
        return JSONResponse({"detail": str(exc)}, status_code=400)

    # ---- status ----------------------------------------------------------
    @app.get("/api/status")
    def status() -> dict[str, Any]:
        npcap = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap"
        return {
            "version": __version__,
            "platform": f"{platform.system()} {platform.release()}",
            "admin": config.is_admin(),
            "nmap": find_nmap(),
            "npcap": npcap.exists() if config.IS_WINDOWS else None,
            "oui": oui.available(),
            "bt_names": bt_names.available(),
            "winget": bool(__import__("shutil").which("winget")),
            "wsl": bool(programs.wsl_exe()),
            "interfaces": connections.interfaces(),
            "data_dir": str(config.data_dir()),
            "desktop": desktop.in_shell(),  # running inside the desktop app (window, tray), not a browser tab
        }

    # ---- optional API keys for online reputation sources ----------------
    @app.get("/api/settings/keys")
    def get_keys() -> dict[str, Any]:
        return {"keys": [{"name": name, "label": label, "help": help_text, "set": bool(apikeys.get(state.db, name))}
                         for name, (label, help_text) in apikeys.KEYS.items()]}

    @app.post("/api/settings/keys/{name}/test")
    async def test_key(name: str) -> dict[str, Any]:
        if name not in apikeys.KEYS:
            raise HTTPException(400, "Unknown setting")
        ok, message = await apikeys.test(state.db, name)
        return {"ok": ok, "message": message}

    @app.put("/api/settings/keys")
    def put_key(body: KeyIn) -> dict[str, bool]:
        if body.name not in apikeys.KEYS:
            raise HTTPException(400, "Unknown setting")
        apikeys.set_key(state.db, body.name, body.value)
        return {"set": bool(body.value.strip())}

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        devices = state.db.list_devices()
        by_medium: dict[str, int] = {}
        for d in devices:
            for m in d["mediums"]:
                by_medium[m] = by_medium.get(m, 0) + 1
        snap = connections.snapshot()
        return {
            "devices": len(devices),
            "owned": sum(1 for d in devices if d["owned"]),
            "new": sum(1 for d in devices if d.get("is_new")),
            "by_medium": by_medium,
            "connections": snap["stats"],
            "jobs": [j for j in state.db.list_jobs(8)],
            "running": len(state.jobs.tasks),
            "networks": state.db.list_networks(),
            "alerts": state.db.unseen_alerts(),
        }

    @app.get("/api/shell/state")
    def shell_state() -> dict[str, Any]:
        """What the desktop app's tray needs: keep running in the tray? unread alerts? runs in progress?"""
        monitoring = any(t["enabled"] for t in state.db.list_targets())
        watching = bool(state.watch.settings()["enabled"])
        return {"background": monitoring or watching, "monitoring": monitoring, "watching": watching,
                "alerts": state.db.unseen_alerts(), "running": len(state.jobs.tasks), "admin": config.is_admin()}

    # ---- tools and jobs ---------------------------------------------------
    @app.get("/api/tools")
    def tools() -> list[dict[str, Any]]:
        return [t.describe() for t in registry.all_tools()]

    # ---- external programs: what each unlocks, whether it's found, and how to get it ----------------
    def _tool_names() -> dict[str, str]:
        return {t.id: t.name for t in registry.all_tools()}

    @app.get("/api/programs")
    async def list_programs(fresh: bool = False) -> dict[str, Any]:
        """Every external program with its status. fresh=1 checks WSL again (Check again)."""
        if fresh:
            programs.forget_wsl()
        names = _tool_names()
        items = await asyncio.get_running_loop().run_in_executor(None, programs.describe_all, names)
        import shutil as _sh
        return {"programs": items, "winget": bool(_sh.which("winget")), "wsl": programs.wsl_has_distro(),
                "winget_help": programs.WINGET_HELP, "windows": config.IS_WINDOWS}

    def _save_paths() -> None:
        state.db.set_setting("program_paths", progpaths.all_paths())

    @app.put("/api/programs/{program_id}/path")
    def set_program_path(program_id: str, body: ProgramPathIn) -> dict[str, Any]:
        try:
            path = programs.check_path(program_id, body.path)
        except ValueError as e:
            raise HTTPException(400, str(e)) from None
        progpaths.put(program_id, path)
        _save_paths()
        return programs.describe(program_id, _tool_names())

    @app.post("/api/programs/{program_id}/browse")
    async def browse_program(program_id: str) -> dict[str, Any]:
        """Windows' Open dialog, limited to the program's file names. Cancel returns {"cancelled": true}."""
        p = programs.BY_ID.get(program_id)
        if not p:
            raise HTTPException(404, "Unknown program")
        if not p.browse:
            raise HTTPException(400, f"{p.name} is a driver, so it can't be chosen with Browse. Install it instead.")
        chosen = await _blocking(winactions.pick_file, f"Find {p.name}", p.browse, progpaths.get(program_id) or "")
        if not chosen:
            return {"cancelled": True}
        try:
            path = programs.check_path(program_id, chosen)
        except ValueError as e:
            raise HTTPException(400, str(e)) from None
        progpaths.put(program_id, path)
        _save_paths()
        return programs.describe(program_id, _tool_names())

    @app.delete("/api/programs/{program_id}/path")
    def clear_program_path(program_id: str) -> dict[str, Any]:
        if program_id not in programs.BY_ID:
            raise HTTPException(404, "Unknown program")
        progpaths.clear(program_id)
        _save_paths()
        return programs.describe(program_id, _tool_names())

    # ---- add-ons NetworkTools installed itself (Settings > Add-ons > Installed) ---------------------------
    @app.get("/api/addons/installed")
    async def installed_addons() -> dict[str, Any]:
        """Only add-ons that Install add-ons recorded as its own; Uninstall runs as the uninstall_addon tool."""
        return await asyncio.get_running_loop().run_in_executor(None, addons.describe, state.db)

    @app.delete("/api/addons/installed/{item}")
    def forget_installed_addon(item: str) -> dict[str, Any]:
        """Stop listing an add-on (for example one removed outside NetworkTools). Nothing is uninstalled."""
        if not addons.forget(state.db, item):
            raise HTTPException(404, "NetworkTools has no record of installing that add-on")
        return {"ok": True}

    @app.get("/api/sections")
    def sections() -> list[dict[str, Any]]:
        """Where tools appear in the UI: one sidebar line per section, one tab per tool."""
        from .plugins import sections as sec
        return sec.describe(registry.all_tools())


    @app.post("/api/jobs")
    async def start_job(body: JobIn) -> dict[str, Any]:
        return state.jobs.start(body.tool, body.params)

    @app.get("/api/jobs")
    def list_jobs() -> list[dict[str, Any]]:
        jobs = state.db.list_jobs(200)
        for j in jobs:
            j["running"] = j["id"] in state.jobs.tasks
        return jobs

    @app.get("/api/jobs/{job_id}")
    def get_job(job_id: str) -> dict[str, Any]:
        job = state.db.get_job(job_id)
        if job is None:
            raise HTTPException(404, "No such job")
        return job

    @app.post("/api/jobs/{job_id}/cancel")
    async def cancel_job(job_id: str) -> dict[str, bool]:
        return {"cancelled": state.jobs.cancel(job_id)}

    @app.delete("/api/jobs")
    async def clear_jobs(tool: str | None = None) -> dict[str, int]:
        removed = state.db.clear_jobs(tool)
        await state.jobs.broadcast({"type": "jobs_cleared", "tool": tool})
        return {"removed": removed}

    @app.get("/api/risks")
    def top_risks(days: int = 30, limit: int = 8) -> dict[str, Any]:
        """The worst open findings across hosts, for the Overview (saved findings; reviewed and fixed ones left out).
        `counts` covers every open finding, `findings` the worst `limit` of them."""
        since = time.time() - days * 86400
        items = state.db.list_findings(since=since)
        counts = {k: sum(1 for i in items if i["severity"] == k) for k in risk.ORDER}
        hosts = len({s["ip"] for s in state.db.latest_snapshots(since)})
        return {"hosts": hosts, "total": len(items), "counts": counts, "findings": items[:limit]}

    @app.get("/api/findings")
    def findings_list(severity: str = "", days: int = 30, resolved: bool = False, reviewed: bool = False,
                      ip: str | None = None) -> list[dict[str, Any]]:
        """Saved findings, worst first. severity: comma-separated (critical,high); empty means all."""
        sev = [x for x in severity.split(",") if x in risk.ORDER]
        return state.db.list_findings(sev, time.time() - days * 86400, resolved, reviewed, ip)

    @app.get("/api/findings/{finding_id}")
    def finding_get(finding_id: int) -> dict[str, Any]:
        f = state.db.get_finding(finding_id)
        if not f:
            raise HTTPException(404, "No such finding")
        return f

    @app.post("/api/findings/{finding_id}/reviewed")
    async def finding_reviewed(finding_id: int, body: dict[str, Any]) -> dict[str, Any]:
        """Mark a finding as reviewed (it leaves Needs a look), or back to open."""
        if not state.db.set_finding_reviewed(finding_id, bool(body.get("reviewed", True))):
            raise HTTPException(404, "No such finding")
        await state.jobs.broadcast({"type": "findings_changed"})
        return state.db.get_finding(finding_id) or {}

    @app.get("/api/snapshots/{ip}")
    def snapshots(ip: str) -> list[dict[str, Any]]:
        return state.db.list_snapshots(ip)

    @app.get("/api/snapshots/{ip}/diff")
    def snapshot_diff(ip: str) -> dict[str, Any]:
        snaps = state.db.list_snapshots(ip, 2)
        if len(snaps) < 2:
            return {"available": False, "changes": []}
        return {"available": True, "since": snaps[1]["created"],
                "changes": changes.diff_snapshots(snaps[1]["data"], snaps[0]["data"])}

    @app.get("/api/rechecks")
    async def rechecks_list() -> list[dict[str, Any]]:
        return [i | {"running": i["id"] in state.recheck.running} for i in state.recheck.list()]

    @app.post("/api/rechecks")
    async def rechecks_add(body: RecheckIn) -> dict[str, Any]:
        item = state.recheck.add(body.target, body.interval_hours)
        await state.jobs.broadcast({"type": "rechecks_changed"})
        return item

    @app.patch("/api/rechecks/{rid}")
    async def rechecks_patch(rid: str, body: RecheckPatch) -> dict[str, Any]:
        item = state.recheck.update(rid, **body.model_dump())
        if item is None:
            raise HTTPException(404, "No such re-check")
        return item

    @app.delete("/api/rechecks/{rid}")
    async def rechecks_delete(rid: str) -> dict[str, bool]:
        state.recheck.remove(rid)
        await state.jobs.broadcast({"type": "rechecks_changed"})
        return {"deleted": True}

    @app.post("/api/rechecks/{rid}/run")
    async def rechecks_run(rid: str) -> dict[str, bool]:
        if not any(i["id"] == rid for i in state.recheck.list()):
            raise HTTPException(404, "No such re-check")
        asyncio.create_task(state.recheck.run_item(rid))
        return {"started": True}

    @app.delete("/api/jobs/{job_id}")
    async def delete_job(job_id: str) -> dict[str, bool]:
        if job_id in state.jobs.tasks:
            raise HTTPException(409, "That job is still running")
        state.db.delete_job(job_id)
        await state.jobs.broadcast({"type": "jobs_cleared", "tool": None})
        return {"deleted": True}

    # ---- devices ------------------------------------------------------------
    @app.get("/api/devices")
    def devices() -> list[dict[str, Any]]:
        return state.db.list_devices()


    @app.patch("/api/devices/{device_id}")
    async def patch_device(device_id: int, body: DevicePatch) -> dict[str, Any]:
        dev = state.db.update_device(device_id, body.owned, body.name, body.notes)
        if dev is None:
            raise HTTPException(404, "No such device")
        await state.jobs.broadcast({"type": "devices_changed"})
        return dev

    @app.delete("/api/devices/{device_id}")
    async def delete_device(device_id: int) -> dict[str, bool]:
        state.db.delete_device(device_id)
        await state.jobs.broadcast({"type": "devices_changed"})
        return {"deleted": True}


    @app.post("/api/devices/{device_id}/launch")
    async def launch(device_id: int, body: LaunchIn) -> dict[str, str]:
        dev = state.db.get_device(device_id)
        if dev is None or not dev.get("ip"):
            raise HTTPException(404, "No such device, or it has no IP address")
        kind = "ssh_window" if body.kind == "ssh" else "web"
        return await connect(ConnectIn(kind=kind, host=dev["ip"], port=body.port, user=body.user, scheme=body.scheme))

    # ---- connect: any device ------------------------------------------------------
    async def _blocking(fn, *args):
        try:
            return await asyncio.get_running_loop().run_in_executor(None, fn, *args)
        except (winactions.ActionError, ValueError) as e:
            raise HTTPException(400, str(e)) from None

    @app.post("/api/connect")
    async def connect(body: ConnectIn) -> dict[str, str]:
        out = await _connect(body)
        quickconnect.record(state.db, body.host, "ssh" if body.kind == "ssh_window" else body.kind, body.port, body.user or "")
        return out

    async def _connect(body: ConnectIn) -> dict[str, str]:
        if body.kind == "web":
            url = await _blocking(winactions.open_web, body.host, body.port or (443 if body.scheme == "https" else 80), body.scheme)
            return {"opened": url}
        if body.kind == "ssh_window":
            key = str(sshterm.key_path(body.key_id)) if body.key_id else None
            cmd = await _blocking(winactions.open_ssh_window, body.host, body.port or 22, body.user, key,
                                  body.ciphers or None, body.kex or None)
            return {"opened": cmd}
        if body.kind == "rdp":
            cmd = await _blocking(winactions.open_rdp, body.host, body.port or 3389, body.user, body.password,
                                  body.fullscreen, body.admin, body.remember)
            return {"opened": cmd}
        if not winactions.HOST_RE.match(body.host):
            raise HTTPException(400, "That is not a valid host name or IP address")
        unc = "\\\\" + body.host
        await _blocking(winactions.open_explorer, unc)
        return {"opened": unc}

    @app.get("/api/ssh/algorithms")
    def ssh_algorithms() -> dict[str, Any]:
        return sshterm.algorithms() | {"key_types": sshterm.KEY_TYPES}

    @app.get("/api/ssh/sessions")
    def ssh_sessions() -> list[dict[str, Any]]:
        return [s.info() for s in state.ssh.sessions.values()]

    # ---- saved passwords (only when the user ticks "Save password") ------------------------------
    def _password(proto: str, host: str, port: int, user: str, typed: str, use_saved: bool) -> str:
        """The typed password, or the saved one when nothing was typed and the UI asked for it."""
        if typed or not use_saved:
            return typed
        try:
            saved = credstore.get(proto, host, port, user)
        except credstore.CredError as e:
            raise HTTPException(400, str(e)) from None
        if saved is None:
            raise HTTPException(400, "There is no saved password for this connection any more. Type it in.")
        return saved

    def _save_password(proto: str, host: str, port: int, user: str, password: str) -> str:
        """Returns a note for the UI. A failed save doesn't fail the connection that already worked."""
        try:
            credstore.save(proto, host, port, user, password)
            return f"Password saved in {credstore.store_name()}"
        except credstore.CredError as e:
            return f"Connected, but the password was not saved: {e}"

    @app.get("/api/credentials")
    def credentials() -> dict[str, Any]:
        return {"store": credstore.store_name(), "secure": config.IS_WINDOWS, "saved": credstore.list_saved()}

    @app.delete("/api/credentials")
    def forget_credential(id: str) -> dict[str, bool]:
        try:
            return {"deleted": credstore.delete(id)}
        except credstore.CredError as e:
            raise HTTPException(400, str(e)) from None

    @app.post("/api/ssh/sessions")
    async def ssh_open(body: SshIn) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        p = body.model_dump()
        password = ""
        if body.auth == "password":
            password = p["password"] = _password("ssh", body.host, body.port, body.username, body.password, body.use_saved)
        try:
            sess = await loop.run_in_executor(None, state.ssh.open, p, loop)
        except sshterm.HostKeyUnknown as e:
            return {"host_key": e.info}
        except (ValueError, OSError) as e:
            raise HTTPException(400, str(e)) from None
        finally:
            p["password"] = p["passphrase"] = ""  # don't keep the secrets around once the sign-in is done
        out = sess.info()
        quickconnect.record(state.db, body.host, "ssh", body.port, body.username)
        if body.save_password and body.auth == "password" and password:
            out["saved_note"] = _save_password("ssh", body.host, body.port, body.username, password)
        return out

    @app.delete("/api/ssh/sessions/{sid}")
    async def ssh_close(sid: str) -> dict[str, bool]:
        await asyncio.get_running_loop().run_in_executor(None, state.ssh.close, sid)
        return {"closed": True}

    # ---- Wi-Fi and Bluetooth connections ---------------------------------------------------------
    async def _link(fn, *args, **kw):
        try:
            return await asyncio.get_running_loop().run_in_executor(None, lambda: fn(*args, **kw))
        except (wifictl.WifiError, btctl.BtError) as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/api/wifi/status")
    async def wifi_status() -> dict[str, Any]:
        return await _link(wifictl.status)

    @app.post("/api/wifi/connect")
    async def wifi_connect(body: WifiConnectIn) -> dict[str, Any]:
        # the password goes to Windows' profile store only: it is not logged or kept by this app
        return await _link(wifictl.connect, body.ssid, password=body.password or None, auth=body.auth,
                           encryption=body.encryption, interface=body.interface)

    @app.post("/api/wifi/disconnect")
    async def wifi_disconnect(body: WifiDisconnectIn) -> dict[str, Any]:
        return await _link(wifictl.disconnect, body.interface)

    @app.get("/api/bluetooth/paired")
    async def bt_paired() -> dict[str, Any]:
        return await _link(btctl.paired)

    @app.get("/api/tftp/interfaces")
    async def tftp_interfaces(fresh: bool = False) -> list[dict[str, str]]:
        from .plugins import tftp_server

        return tftp_server.listen_choices()

    @app.get("/api/bluetooth/discover")
    async def bt_discover(seconds: int = 12) -> dict[str, Any]:
        return await _link(btctl.discover, seconds)

    @app.post("/api/bluetooth/pair")
    async def bt_pair(body: BtPairIn) -> dict[str, Any]:
        return await _link(btctl.pair, body.id)

    @app.post("/api/bluetooth/settings")
    async def bt_settings() -> dict[str, bool]:
        await _link(btctl.open_settings)
        return {"opened": True}

    @app.post("/api/bluetooth/{address}/connect")
    async def bt_connect(address: str, body: BtLinkIn) -> dict[str, Any]:
        return await _link(btctl.connect, address, body.le)

    @app.post("/api/bluetooth/{address}/disconnect")
    async def bt_disconnect(address: str, body: BtLinkIn) -> dict[str, Any]:
        return await _link(btctl.disconnect, address, body.le)

    @app.get("/api/serial/ports")
    async def serial_ports() -> list[dict[str, Any]]:
        try:
            return await asyncio.get_running_loop().run_in_executor(None, serialterm.list_ports)
        except serialterm.SerialError as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/api/serial/port_options")
    async def serial_port_options(fresh: bool = False) -> list[dict[str, str]]:
        """Choices for the Serial ports tool's Port field (always fresh: enumerating COM ports is quick)."""
        try:
            ports = await asyncio.get_running_loop().run_in_executor(None, serialterm.list_ports)
        except serialterm.SerialError:
            ports = []
        return serialterm.port_options(ports)

    @app.post("/api/serial/sessions")
    async def serial_open(body: SerialIn) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        try:
            sess = await loop.run_in_executor(None, state.ssh.open_serial, body.model_dump(), loop)
        except serialterm.SerialError as e:
            raise HTTPException(400, str(e)) from None
        return sess.info()

    @app.post("/api/serial/detect")
    async def serial_detect(body: SerialIn) -> list[dict[str, Any]]:
        if any(x.serial == body.port and not x.closed for x in state.ssh.sessions.values()):
            raise HTTPException(409, f"{body.port} is open in a terminal tab. Close it first.")
        try:
            cfg = serialterm.check_settings(body.model_dump())
            return await asyncio.get_running_loop().run_in_executor(None, serialterm.detect_baud, cfg)
        except serialterm.SerialError as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/api/net/interfaces")
    async def net_interfaces(fresh: bool = False) -> list[dict[str, str]]:
        """Active IPv4 interfaces as select choices (no 'all interfaces' entry)."""
        from .plugins import tftp_server

        return tftp_server.active_interfaces()

    # ---- Telnet (Connect > Telnet): same terminal, WebSocket and session list as SSH ---------------
    @app.post("/api/telnet/sessions")
    async def telnet_open(body: TelnetIn) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        try:
            sess = await loop.run_in_executor(None, state.ssh.open_telnet, body.model_dump(), loop)
        except telnetterm.TelnetError as e:
            raise HTTPException(400, str(e)) from None
        quickconnect.record(state.db, body.host, "telnet", body.port)
        return sess.info()

    # ---- Quick connect on the Overview: pins and recent connections ---------------------------------
    @app.get("/api/quick")
    def quick_get() -> dict[str, Any]:
        st = quickconnect.state(state.db)
        return st | {"slots": quickconnect.slots(st["pins"], st["recent"])}

    @app.put("/api/quick/pins/{host}")
    def quick_pin(host: str) -> dict[str, Any]:
        try:
            return {"pins": quickconnect.pin(state.db, host)}
        except ValueError as e:
            raise HTTPException(400, str(e)) from None

    @app.delete("/api/quick/pins/{host}")
    def quick_unpin(host: str) -> dict[str, Any]:
        return {"pins": quickconnect.unpin(state.db, host)}

    @app.delete("/api/quick/recent/{host}")
    def quick_forget(host: str) -> dict[str, bool]:
        quickconnect.forget(state.db, host)
        return {"removed": True}

    # ---- Connect: saved sessions in folders (never holds passwords) ---------------------------------
    def _saved(fn, *args):
        try:
            return fn(state.db, *args)
        except KeyError:
            raise HTTPException(404, "No such saved session") from None
        except ValueError as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/api/saved-sessions")
    def saved_list() -> dict[str, Any]:
        return savedsessions.state(state.db)

    @app.post("/api/saved-sessions")
    def saved_create(body: dict[str, Any]) -> dict[str, Any]:
        return _saved(savedsessions.save, {k: v for k, v in body.items() if k != "id"})

    @app.put("/api/saved-sessions/{sid}")
    def saved_update(sid: str, body: dict[str, Any]) -> dict[str, Any]:
        return _saved(savedsessions.save, body | {"id": sid})

    @app.delete("/api/saved-sessions/{sid}")
    def saved_delete(sid: str) -> dict[str, bool]:
        savedsessions.delete(state.db, sid)
        return {"removed": True}

    @app.post("/api/saved-sessions/{sid}/used")
    def saved_used(sid: str) -> dict[str, bool]:
        savedsessions.touch(state.db, sid)
        return {"ok": True}

    @app.post("/api/saved-sessions/import")
    def saved_import(body: dict[str, Any]) -> dict[str, int]:
        items = body.get("sessions")
        if not isinstance(items, list):
            raise HTTPException(400, "sessions must be a list")
        return {"imported": savedsessions.import_many(state.db, [x for x in items if isinstance(x, dict)][:200])}

    @app.post("/api/session-folders")
    def folder_add(body: dict[str, Any]) -> dict[str, Any]:
        return {"folders": _saved(savedsessions.add_folder, body.get("name", ""))}

    @app.put("/api/session-folders")
    def folder_rename(body: dict[str, Any]) -> dict[str, bool]:
        _saved(savedsessions.rename_folder, body.get("old", ""), body.get("new", ""))
        return {"ok": True}

    @app.delete("/api/session-folders")
    def folder_delete(name: str) -> dict[str, int]:
        return {"moved": savedsessions.delete_folder(state.db, name)}

    # ---- SFTP / SCP (Utilities > SFTP / SCP) --------------------------------------------------------
    async def _xfer(fn, *args):
        try:
            return await asyncio.get_running_loop().run_in_executor(None, lambda: fn(*args))
        except sftpxfer.XferError as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/api/sftp/sessions")
    def sftp_sessions() -> dict[str, Any]:
        return {"sessions": [s.info() for s in state.xfer.sessions.values()], "default_folder": sftpxfer.default_folder()}

    @app.post("/api/sftp/sessions")
    async def sftp_open(body: SftpIn) -> dict[str, Any]:
        p = body.model_dump()
        password = ""
        if body.auth == "password":
            password = p["password"] = _password("ssh", body.host, body.port, body.username, body.password, body.use_saved)
        try:
            sess = await asyncio.get_running_loop().run_in_executor(None, state.xfer.open, p)
        except sshterm.HostKeyUnknown as e:
            return {"host_key": e.info}
        except (ValueError, OSError, sftpxfer.XferError) as e:
            raise HTTPException(400, str(e)) from None
        finally:
            p["password"] = p["passphrase"] = ""
        out = sess.info()
        if body.save_password and body.auth == "password" and password:
            out["saved_note"] = _save_password("ssh", body.host, body.port, body.username, password)
        return out

    @app.delete("/api/sftp/sessions/{sid}")
    async def sftp_close(sid: str) -> dict[str, bool]:
        await asyncio.get_running_loop().run_in_executor(None, state.xfer.close, sid)
        return {"closed": True}

    @app.get("/api/sftp/{sid}/list")
    async def sftp_list(sid: str, path: str = "") -> dict[str, Any]:
        return await _xfer(state.xfer.listdir, sid, path)

    @app.post("/api/sftp/{sid}/mkdir")
    async def sftp_mkdir(sid: str, body: SftpPathIn) -> dict[str, bool]:
        await _xfer(state.xfer.mkdir, sid, body.path)
        return {"ok": True}

    @app.post("/api/sftp/{sid}/rename")
    async def sftp_rename(sid: str, body: SftpPathIn) -> dict[str, bool]:
        if not body.new:
            raise HTTPException(400, "Give the new name")
        await _xfer(state.xfer.rename, sid, body.path, body.new)
        return {"ok": True}

    @app.post("/api/sftp/{sid}/delete")
    async def sftp_delete(sid: str, body: SftpPathIn) -> dict[str, bool]:
        await _xfer(state.xfer.delete, sid, body.path)
        return {"ok": True}

    @app.post("/api/sftp/{sid}/download")
    async def sftp_download(sid: str, body: SftpDownloadIn) -> list[dict[str, Any]]:
        return await _xfer(state.xfer.download, sid, body.paths, body.folder or sftpxfer.default_folder())

    @app.post("/api/sftp/{sid}/upload")
    async def sftp_upload(sid: str, request: Request, dir: str = "", name: str = "") -> dict[str, Any]:
        """The file's bytes are the request body. They are spooled to a temporary file first, then sent in the background."""
        import tempfile

        if sid not in state.xfer.sessions:
            raise HTTPException(400, "That connection has closed. Connect again.")
        if not name.strip():
            raise HTTPException(400, "The file has no name")
        folder = config.data_dir() / "spool"
        folder.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix="upload-", dir=str(folder))
        try:
            with os.fdopen(fd, "wb") as fh:
                async for chunk in request.stream():
                    fh.write(chunk)
        except Exception:
            Path(tmp).unlink(missing_ok=True)
            raise
        try:
            return await _xfer(state.xfer.upload, sid, Path(tmp), dir, name)
        except HTTPException:
            Path(tmp).unlink(missing_ok=True)
            raise

    @app.get("/api/sftp/{sid}/transfers")
    async def sftp_transfers(sid: str) -> list[dict[str, Any]]:
        return await _xfer(state.xfer.transfers, sid)

    @app.post("/api/sftp/{sid}/transfers/{tid}/cancel")
    async def sftp_cancel(sid: str, tid: str) -> dict[str, bool]:
        await _xfer(state.xfer.cancel, sid, tid)
        return {"ok": True}

    @app.delete("/api/sftp/{sid}/transfers")
    async def sftp_clear(sid: str) -> dict[str, bool]:
        await _xfer(state.xfer.clear_finished, sid)
        return {"ok": True}

    @app.post("/api/ssh/sessions/{sid}/break")
    async def ssh_break(sid: str) -> dict[str, bool]:
        await _blocking(state.ssh.send_break, sid)
        return {"sent": True}

    @app.post("/api/ssh/sessions/{sid}/install_key")
    async def ssh_install_key(sid: str, body: dict[str, str]) -> dict[str, str]:
        msg = await _blocking(state.ssh.install_key, sid, body.get("key_id", ""))
        return {"message": msg}

    @app.websocket("/api/ssh/sessions/{sid}/ws")
    async def ssh_ws(socket: WebSocket, sid: str):
        if not DEV and not secrets.compare_digest(socket.query_params.get("token", ""), state.token):
            await socket.close(code=4401)
            return
        sess = state.ssh.sessions.get(sid)
        if sess is None:
            await socket.close(code=4404)
            return
        await socket.accept()
        q: asyncio.Queue = asyncio.Queue()
        sess.listeners.add(q)
        import base64 as _b64

        if sess.backlog:
            await socket.send_json({"type": "data", "data": _b64.b64encode(bytes(sess.backlog)).decode()})
        if sess.closed:
            await socket.send_json({"type": "closed"})

        async def outgoing():
            while True:
                await socket.send_json(await q.get())

        sender = asyncio.create_task(outgoing())
        try:
            while True:
                msg = await socket.receive_json()
                if msg.get("type") == "data":
                    await asyncio.get_running_loop().run_in_executor(None, state.ssh.write, sid, str(msg.get("data", "")))
                elif msg.get("type") == "resize":
                    state.ssh.resize(sid, int(msg.get("cols", 80)), int(msg.get("rows", 24)))
        except (WebSocketDisconnect, RuntimeError, ValueError):
            pass
        finally:
            sender.cancel()
            sess.listeners.discard(q)

    @app.get("/api/keys")
    def keys() -> list[dict[str, Any]]:
        return sshterm.list_keys()

    @app.post("/api/keys")
    async def new_key(body: KeyIn) -> dict[str, Any]:
        return await _blocking(sshterm.generate_key, body.name, body.type, body.passphrase, body.comment)

    # ---- SMB shares ---------------------------------------------------------------------
    @app.post("/api/smb/shares")
    async def smb_shares(body: SharesIn) -> list[dict[str, str]]:
        pw = _password("smb", body.host, 445, body.user, body.password, body.use_saved)
        shares = await _blocking(winactions.list_shares, body.host, body.user, pw)
        if body.save_password and body.user and pw:
            _save_password("smb", body.host, 445, body.user, pw)
        return shares

    @app.get("/api/smb/mounts")
    async def smb_mounts() -> list[dict[str, str]]:
        return await _blocking(winactions.mounts)

    @app.post("/api/smb/mounts")
    async def smb_mount(body: MountIn) -> dict[str, str]:
        pw = _password("smb", body.host, 445, body.user, body.password, body.use_saved)
        out = await _blocking(winactions.mount, body.host, body.share, body.user, pw, body.letter or None, body.open)
        if body.save_password and body.user and pw:
            out["saved_note"] = _save_password("smb", body.host, 445, body.user, pw)
        return out

    @app.delete("/api/smb/mounts/{letter}")
    async def smb_unmount(letter: str) -> dict[str, bool]:
        await _blocking(winactions.unmount, letter)
        return {"unmounted": True}

    @app.post("/api/open")
    async def open_path(body: dict[str, str]) -> dict[str, bool]:
        path = body.get("path", "")
        if not re.fullmatch(r"[A-Z]:\\?|\\\\[A-Za-z0-9.\-:]+(\\[^\\/:*?\"<>|]+)?", path):
            raise HTTPException(400, "Only drive letters and network share paths can be opened")
        await _blocking(winactions.open_explorer, path)
        return {"opened": True}

    # ---- setup --------------------------------------------------------------------
    @app.post("/api/setup/shortcut")
    async def make_shortcut() -> dict[str, str]:
        return {"path": await _blocking(winactions.create_shortcut)}

    @app.post("/api/restart-admin")
    async def restart_admin() -> dict[str, Any]:
        """Start an elevated copy of the engine (Windows asks for consent), then close this one."""
        if config.is_admin():
            return {"restarting": False, "message": "NetworkTools already runs as administrator."}
        if not config.IS_WINDOWS:
            raise HTTPException(400, "Restarting as administrator is only available on Windows.")
        if desktop.in_shell():
            # the desktop app restarts as a whole: the new, elevated app starts its own engine
            ok = await _blocking(winactions.relaunch_app_elevated, desktop.shell_exe())
            if not ok:
                raise HTTPException(409, "Windows did not start the administrator copy (the prompt was declined or failed).")
            asyncio.get_running_loop().call_later(0.5, desktop.request_quit)
            return {"restarting": True, "message": "NetworkTools is restarting as administrator."}
        ok = await _blocking(winactions.relaunch_elevated)
        if not ok:
            raise HTTPException(409, "Windows did not start the administrator copy (the prompt was declined or failed).")
        asyncio.get_running_loop().call_later(1.0, os._exit, 0)
        return {"restarting": True, "message": "NetworkTools is restarting as administrator in a new window. This tab will close its connection."}

    # ---- saved networks (labels only) -------------------------------------------------------

    @app.get("/api/networks")
    def networks() -> dict[str, Any]:
        return scope.describe(state.db)

    @app.post("/api/networks")
    def add_network(body: NetworkIn) -> dict[str, Any]:
        value = body.value.strip()
        if body.kind == "subnet":
            try:
                value = str(ipaddress.ip_network(value, strict=False))
            except ValueError:
                raise HTTPException(400, f"'{value}' is not a valid subnet, for example 192.168.1.0/24") from None
        return state.db.add_network(body.kind, value, body.label.strip())

    @app.delete("/api/networks/{network_id}")
    def delete_network(network_id: int) -> dict[str, bool]:
        state.db.delete_network(network_id)
        return {"deleted": True}

    # ---- Overview: live internet health and the programs talking to the internet ----------------
    @app.get("/api/pulse/health")
    async def pulse_health() -> dict[str, Any]:
        return await pulse.health()

    @app.get("/api/pulse/talkers")
    async def pulse_talkers() -> dict[str, Any]:
        return await pulse.talkers()

    @app.get("/api/pulse/listening")
    async def pulse_listening() -> dict[str, Any]:
        return await pulse.listening()

    @app.get("/api/pulse/traffic")
    async def pulse_traffic() -> dict[str, Any]:
        return await pulse.traffic()

    @app.get("/api/pulse/wifi")
    async def pulse_wifi() -> dict[str, Any]:
        return await pulse.wifi_neighbors()

    # ---- live connections -------------------------------------------------------
    @app.get("/api/connections")
    async def live_connections() -> dict[str, Any]:
        return await asyncio.get_running_loop().run_in_executor(None, connections.snapshot)

    # ---- processes (Processes page and Connections) --------------------------------
    async def _proc(fn, *args):
        try:
            return await asyncio.get_running_loop().run_in_executor(None, fn, *args)
        except processes.ProcessError as e:
            raise HTTPException(400, str(e)) from None

    @app.post("/api/processes/icons")
    async def program_icons(body: dict[str, list[str]]) -> dict[str, Any]:
        """The Windows icon of each program file, for Processes and Connections (one PowerShell call per new batch)."""
        return await asyncio.get_running_loop().run_in_executor(None, progicons.icons, body.get("paths") or [])

    @app.get("/api/processes")
    async def process_list() -> dict[str, Any]:
        return await _proc(processes.listing)

    # declared before /api/processes/{pid} so "ended" is not read as a PID
    @app.get("/api/processes/ended")
    async def processes_ended() -> list[dict[str, Any]]:
        return processes.ended_list()

    @app.post("/api/processes/ended/{eid}/start")
    async def process_start_again(eid: str) -> dict[str, Any]:
        return await _proc(processes.start_ended, eid)

    @app.delete("/api/processes/ended/{eid}")
    async def process_forget(eid: str) -> dict[str, Any]:
        processes.forget_ended(eid)
        return {"ok": True}

    @app.get("/api/processes/{pid}")
    async def process_details(pid: int) -> dict[str, Any]:
        return await _proc(processes.details, pid)

    @app.get("/api/processes/{pid}/file")
    async def process_file(pid: int) -> dict[str, Any]:
        """The program file behind a process: SHA-256, signature, and VirusTotal when a key is saved."""
        info = await _proc(processes.details, pid)
        return await fileinfo.describe(info.get("exe") or "", apikeys.get(state.db, "virustotal"))

    @app.post("/api/processes/{pid}/terminate")
    async def process_terminate(pid: int, body: ProcessActionIn) -> dict[str, Any]:
        return await _proc(processes.terminate, pid, body.tree, body.started)

    @app.post("/api/processes/{pid}/restart")
    async def process_restart(pid: int, body: ProcessActionIn) -> dict[str, Any]:
        return await _proc(processes.restart, pid, body.tree, body.started)

    # ---- saved SNMP credentials ----------------------------------------------------------
    @app.get("/api/snmp/profiles")
    def snmp_profile_list() -> dict[str, Any]:
        return {"profiles": snmp_profiles.public(state.db), "encrypted": vault.encrypted()}

    @app.delete("/api/snmp/profiles/{name}")
    def snmp_profile_delete(name: str) -> dict[str, bool]:
        snmp_profiles.delete(state.db, name)
        return {"deleted": True}

    # ---- firewall blocks (Connections, Processes) --------------------------------------
    @app.get("/api/firewall/blocks")
    def firewall_blocks() -> list[dict[str, Any]]:
        return firewall.blocks(state.db)

    @app.post("/api/firewall/blocks")
    async def firewall_block(body: BlockIn) -> dict[str, Any]:
        try:
            return await asyncio.get_running_loop().run_in_executor(None, firewall.block, state.db, body.kind, body.target, body.label)
        except firewall.FirewallError as e:
            raise HTTPException(400, str(e)) from None

    @app.delete("/api/firewall/blocks")
    async def firewall_unblock(name: str) -> dict[str, Any]:
        try:
            return await asyncio.get_running_loop().run_in_executor(None, firewall.unblock, state.db, name)
        except firewall.FirewallError as e:
            raise HTTPException(400, str(e)) from None

    # ---- who owns an address (Connections owner column) ----------------------------------
    owner_cache: dict[str, tuple[float, dict[str, Any]]] = {}

    @app.post("/api/ipinfo")
    async def ip_owners(body: dict[str, list[str]]) -> dict[str, Any]:
        ips = [ip for ip in dict.fromkeys(body.get("ips") or []) if netinfo.is_public(ip)][:100]
        now = time.time()
        todo = [ip for ip in ips if ip not in owner_cache or now - owner_cache[ip][0] > 86400]
        sem = asyncio.Semaphore(12)

        async def one(ip: str) -> None:
            async with sem:
                info = await netinfo.asn_lookup(ip) or {}
            owner_cache[ip] = (time.time(), {k: info.get(k) for k in ("asn", "as_name", "country", "prefix")})

        await asyncio.gather(*(one(ip) for ip in todo))
        return {ip: owner_cache[ip][1] for ip in ips if ip in owner_cache}

    # ---- clean-up and control of Windows items (persistence check, artifacts) -----------------
    async def _manage(fn, *args):
        try:
            return await asyncio.get_running_loop().run_in_executor(None, fn, *args)
        except manage.ManageError as e:
            raise HTTPException(400, str(e)) from None

    @app.post("/api/manage/plan")
    async def manage_plan(body: ManageIn) -> dict[str, Any]:
        return await _manage(manage.plan, body.item, body.action)

    @app.post("/api/manage/run")
    async def manage_run(body: ManageIn) -> dict[str, Any]:
        return await _manage(manage.run, body.item, body.action)

    @app.post("/api/hardening/fix")
    async def hardening_fix(body: HardeningIn) -> dict[str, Any]:
        try:
            return await asyncio.get_running_loop().run_in_executor(None, hardening.fix, body.id)
        except hardening.HardeningError as e:
            raise HTTPException(400, str(e)) from None

    # ---- fixes from the Firewall rules review and Certificate store audit ----------------
    from . import auditfix

    async def _fix(fn, *args):
        try:
            return await asyncio.get_running_loop().run_in_executor(None, fn, *args)
        except auditfix.FixError as e:
            raise HTTPException(400, str(e)) from None

    @app.post("/api/audit/firewall/fix")
    async def audit_firewall_fix(body: FwFixIn) -> dict[str, Any]:
        return await _fix(auditfix.fw_fix, body.id, body.action)

    @app.post("/api/audit/cert/fix")
    async def audit_cert_fix(body: CertFixIn) -> dict[str, Any]:
        return await _fix(lambda: auditfix.cert_fix(body.store, body.thumbprint, body.action, recent_days=body.recent_days))

    @app.get("/api/audit/changes")
    def audit_changes(tool: str = "") -> list[dict[str, Any]]:
        return [c for c in auditfix.recent_changes(200) if not tool or c.get("tool") == tool][:50]

    # ---- recover files ---------------------------------------------------------------
    from .plugins import recover as recover_tools

    async def _recovery(fn, *args):
        try:
            return await asyncio.get_running_loop().run_in_executor(None, fn, *args)
        except recovery.RecoveryError as e:
            raise HTTPException(400, str(e)) from None
        except (subprocess.SubprocessError, ValueError) as e:
            raise HTTPException(500, f"Could not read the drives: {e}") from None

    @app.get("/api/recover/sources")
    async def recover_sources(fresh: bool = False) -> list[dict[str, str]]:
        """Choices for Deleted files' Recover from: drive letters, then whole disks."""
        drives = await _recovery(recover_tools.drives_now, 0 if fresh else 15)
        return recovery.source_options(drives)

    @app.get("/api/recover/disks")
    async def recover_disks(fresh: bool = False) -> list[dict[str, str]]:
        drives = await _recovery(recover_tools.drives_now, 0 if fresh else 15)
        return [{"value": f"disk:{d['number']}", "label": f"Disk {d['number']}: {d['name'] or d['kind']} ({d['size_text']}"
                 + (f", {', '.join(d['letters'])}" if d["letters"] else ", no drive letter") + (", Windows disk" if d["system"] else "") + ")"}
                for d in drives["disks"]]

    @app.post("/api/recover/recycle")
    async def recover_recycle(body: RestoreIn) -> dict[str, Any]:
        return await _recovery(recovery.restore_recycled, body.ids, body.to, body.folder)

    @app.post("/api/recover/versions")
    async def recover_versions(body: RestoreIn) -> dict[str, Any]:
        if not config.is_admin():
            raise HTTPException(403, recovery.ADMIN_NEEDED)
        return await _recovery(recovery.restore_versions, body.ids, body.to, body.folder, body.originals)

    @app.post("/api/recover/open")
    async def recover_open(body: OpenRecoveryIn) -> dict[str, str]:
        """Open TestDisk or PhotoRec in their own window, for the steps that write (TestDisk's Write) or need a person."""
        exe = recovery.find_testdisk() if body.program == "testdisk" else recovery.find_photorec() if body.program == "photorec" else None
        if not exe:
            raise HTTPException(400, "That program is not installed. Install TestDisk and PhotoRec in Settings > Add-ons.")
        work = config.data_dir() / "recovery"
        work.mkdir(parents=True, exist_ok=True)
        argv = [exe, "/log"] + ([rf"\\.\PhysicalDrive{int(body.disk)}"] if body.disk is not None else [])
        await _blocking(winactions.open_console_program, argv, str(work))
        return {"opened": os.path.basename(exe)}

    @app.post("/api/pick-folder")
    async def pick_folder(body: PickFolderIn) -> dict[str, str]:
        """Show Windows' folder picker on this PC (the engine runs on the same desktop as the browser)."""
        return {"path": await _blocking(winactions.pick_folder, body.title, body.initial)}

    @app.get("/api/manage/backups")
    async def manage_backups() -> list[dict[str, Any]]:
        return await _manage(manage.list_backups)

    @app.post("/api/manage/backups/{backup_id}/restore")
    async def manage_restore(backup_id: str) -> dict[str, Any]:
        return await _manage(manage.restore, backup_id)

    @app.delete("/api/manage/backups/{backup_id}")
    async def manage_backup_delete(backup_id: str) -> dict[str, bool]:
        await _manage(manage.delete_backup, backup_id)
        return {"deleted": True}

    # ---- packet captures --------------------------------------------------------
    @app.post("/api/jobs/{job_id}/stop")
    async def stop_job(job_id: str) -> dict[str, bool]:
        """Ask a long-running tool (capture, monitor) to finish normally and keep its results."""
        return {"stopping": state.jobs.stop(job_id)}

    def _job_capture(job_id: str) -> Path:
        """The capture a run saved, or for Capture file viewer runs, the file it opened."""
        path = capture.capture_path(job_id)
        if not path.exists():
            job = state.db.get_job(job_id)
            if job and job.get("tool") == "capture_file" and job["params"].get("path"):
                return Path(job["params"]["path"])
        return path

    @app.get("/api/captures/{job_id}/file")
    def capture_file(job_id: str):
        path = _job_capture(job_id)
        if not path.exists():
            raise HTTPException(404, "That capture file no longer exists")
        return FileResponse(path, media_type="application/vnd.tcpdump.pcap", filename=path.name)

    @app.delete("/api/captures/{job_id}/file")
    def capture_delete(job_id: str) -> dict[str, bool]:
        path = capture.capture_path(job_id)
        if not path.exists() and _job_capture(job_id) != path:
            raise HTTPException(400, "That file was opened from your disk, so NetworkTools leaves it alone")
        if not path.exists():
            raise HTTPException(404, "That capture file no longer exists")
        try:
            path.unlink()
        except OSError as e:
            raise HTTPException(400, f"Could not delete the capture file: {e}") from None
        return {"deleted": True}

    @app.post("/api/captures/{job_id}/open")
    async def capture_open(job_id: str, body: dict[str, str]) -> dict[str, str]:
        path = _job_capture(job_id)
        if not path.exists():
            raise HTTPException(404, "That capture file no longer exists")
        how = body.get("with", "folder")
        await _blocking(winactions.open_capture, str(path), how)
        return {"opened": str(path)}

    @app.post("/api/reveal")
    async def reveal(body: dict[str, str]) -> dict[str, str]:
        path = (body.get("path") or "").strip()
        if not path:
            raise HTTPException(400, "No file given")
        await _blocking(winactions.reveal, path)
        return {"shown": path}

    # ---- continuous monitor and alerts --------------------------------------------
    def _target_host(host: str) -> str:
        from .plugins._util import check_host

        try:
            return check_host(host)
        except ToolError as e:
            raise HTTPException(400, str(e)) from None

    def _monitor_host(kind: str | None, host: str) -> str:
        if kind == "http":
            from .plugins.web_request import normalize_url

            try:
                return normalize_url(host)
            except ToolError as e:
                raise HTTPException(400, str(e)) from None
        if len(host) > 253:
            raise HTTPException(400, "That host name is too long")
        return _target_host(host)

    @app.get("/api/monitor")
    def monitor_list() -> list[dict[str, Any]]:
        return state.monitor.summary()

    @app.post("/api/monitor")
    def monitor_add(body: TargetIn) -> dict[str, Any]:
        if body.kind == "tcp" and not body.port:
            raise HTTPException(400, "A port check needs a port number")
        t = body.model_dump()
        t["host"] = _monitor_host(body.kind, body.host)
        if body.kind == "cert" and not t.get("port"):
            t["port"] = 443
        return state.db.add_target(t)

    @app.patch("/api/monitor/{target_id}")
    def monitor_patch(target_id: int, body: TargetPatch) -> dict[str, Any]:
        fields = body.model_dump(exclude_unset=True)
        if "host" in fields and fields["host"]:
            current = state.db.get_target(target_id) or {}
            fields["host"] = _monitor_host(fields.get("kind") or current.get("kind"), fields["host"])
        t = state.db.update_target(target_id, fields)
        if t is None:
            raise HTTPException(404, "No such monitored device")
        if t["kind"] == "tcp" and not t["port"]:
            raise HTTPException(400, "A port check needs a port number")
        state.monitor.state(target_id).next_due = 0
        return t

    @app.delete("/api/monitor/{target_id}")
    def monitor_delete(target_id: int) -> dict[str, bool]:
        state.db.delete_target(target_id)
        return {"deleted": True}

    @app.post("/api/monitor/{target_id}/check")
    def monitor_check_now(target_id: int) -> dict[str, bool]:
        state.monitor.state(target_id).next_due = 0
        return {"queued": True}

    @app.get("/api/monitor/{target_id}/history")
    def monitor_history(target_id: int, seconds: int = 3600) -> dict[str, Any]:
        if state.db.get_target(target_id) is None:
            raise HTTPException(404, "No such monitored device")
        return state.monitor.history(target_id, max(300, min(seconds, monitor.KEEP_DAYS * 86400)))

    @app.get("/api/watch")
    async def watch_get() -> dict[str, Any]:
        from .plugins.packet_capture import dumpcap_interfaces

        ifaces = await asyncio.get_running_loop().run_in_executor(None, dumpcap_interfaces)
        return state.watch.describe() | {"interfaces": ifaces}

    @app.put("/api/watch")
    async def watch_put(body: WatchIn) -> dict[str, Any]:
        changes = body.model_dump(exclude_none=True)
        if "known_dhcp" in changes:
            try:
                changes["known_dhcp"] = sorted({str(ipaddress.ip_address(x.strip())) for x in changes["known_dhcp"] if x.strip()})
            except ValueError:
                raise HTTPException(400, "Known DHCP servers must be IP addresses") from None
        if changes.get("interface", "").startswith("-"):
            raise HTTPException(400, "That interface name is not valid")
        await state.watch.configure(changes)
        return state.watch.describe()

    @app.get("/api/alerts")
    def alerts(source: str | None = None) -> dict[str, Any]:
        return {"alerts": state.db.list_alerts(300, source), "unseen": state.db.unseen_alerts()}

    @app.post("/api/alerts/seen")
    async def alerts_seen() -> dict[str, bool]:
        state.db.mark_alerts_seen()
        await state.jobs.broadcast({"type": "alerts_changed"})
        return {"ok": True}

    @app.delete("/api/alerts")
    async def alerts_clear(source: str | None = None) -> dict[str, int]:
        n = state.db.clear_alerts(source)
        await state.jobs.broadcast({"type": "alerts_changed"})
        return {"removed": n}

    # ---- events -------------------------------------------------------------
    @app.websocket("/api/ws")
    async def ws(socket: WebSocket):
        if not DEV and not secrets.compare_digest(socket.query_params.get("token", ""), state.token):
            await socket.close(code=4401)
            return
        await socket.accept()
        q = state.jobs.subscribe()
        try:
            while True:
                msg = await q.get()
                await socket.send_json(msg)
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            state.jobs.unsubscribe(q)

    # ---- the UI -----------------------------------------------------------------
    dist = config.ui_dist_dir()
    if (dist / "assets").exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def ui(path: str):
        index = dist / "index.html"
        if path and (dist / path).is_file() and (dist / path).resolve().is_relative_to(dist.resolve()):
            return FileResponse(dist / path)
        if not index.exists():
            return HTMLResponse("<h1>NetworkTools engine is running</h1><p>The UI has not been built yet. "
                                "Run <code>npm run build</code> in the ui folder.</p>")
        html = index.read_text(encoding="utf-8").replace(
            "<head>", f'<head><meta name="nt-token" content="{state.token}">'
                       + ('<meta name="nt-desktop" content="1">' if desktop.in_shell() else ""), 1)
        return HTMLResponse(html, headers={"Cache-Control": "no-store"})

    return app


app = create_app()


def _free_port(preferred: int) -> int:
    """The preferred port if it is free, otherwise the next free one (another app may already use it)."""
    import socket

    for port in [preferred, *range(preferred + 1, preferred + 50)]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if not config.IS_WINDOWS:  # match uvicorn, so a port in TIME_WAIT still counts as free
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((config.HOST, port))
                return port
            except OSError:
                continue
    raise SystemExit(f"No free port found between {preferred} and {preferred + 49}. Set NETWORKTOOLS_PORT to a free port.")


def run() -> None:
    import uvicorn

    port = _free_port(config.PORT)
    if port != config.PORT:
        print(f"Port {config.PORT} is in use by another program, so NetworkTools is using port {port}.")
    config.PORT = port
    url = f"http://127.0.0.1:{port}/"
    if os.environ.get("NETWORKTOOLS_NO_BROWSER") != "1":
        import threading

        threading.Timer(1.5, lambda: webbrowser.open(url)).start()
    print(f"NetworkTools {__version__} running at {url}  (press Ctrl+C to stop)")
    uvicorn.run(app, host=config.HOST, port=port, log_level="warning")


if __name__ == "__main__":
    run()
