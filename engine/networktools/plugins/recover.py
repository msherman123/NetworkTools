"""Recover files section: Drives, Recycle Bin, Previous versions, Deleted files and Lost partitions.

The heavy lifting is done by Microsoft's Windows File Recovery (winfr) and CGSecurity's PhotoRec and TestDisk.
Recovered files never go to the drive or card being recovered (see recovery.check_destination)."""

from __future__ import annotations

import asyncio
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from .. import config, recovery, winactions
from ..recovery import RecoveryError
from . import register
from .base import Field, Tool, ToolError, parse_ps_json, ps_argv

# The last drive inventory, so the Source list and the destination check don't run PowerShell every time
_DRIVES: dict[str, Any] = {"at": 0.0, "value": None}


def remember_drives(value: dict[str, Any]) -> dict[str, Any]:
    _DRIVES.update(at=time.time(), value=value)
    return value


def drives_now(max_age: float = 15.0) -> dict[str, Any]:
    """The drive inventory (blocking; call from a worker thread)."""
    if _DRIVES["value"] is not None and time.time() - _DRIVES["at"] < max_age:
        return _DRIVES["value"]
    if not config.IS_WINDOWS:
        return remember_drives({"volumes": [], "disks": [], "trim": None, "sysdrive": "C:"})
    kwargs: dict[str, Any] = {"creationflags": subprocess.CREATE_NO_WINDOW}  # type: ignore[attr-defined]
    p = subprocess.run(ps_argv(recovery.DRIVES_PS), capture_output=True, timeout=60, **kwargs)
    rows = parse_ps_json(p.stdout.decode("utf-8", "replace"))
    return remember_drives(recovery.judge_drives(rows[0] if rows else {}))


def _need_admin() -> None:
    if config.IS_WINDOWS and not config.is_admin():
        raise ToolError(recovery.ADMIN_NEEDED)


def _programs() -> dict[str, bool]:
    return {"winfr": bool(recovery.find_winfr()), "photorec": bool(recovery.find_photorec()),
            "testdisk": bool(recovery.find_testdisk())}


class RecoverBase(Tool):
    section = "recover"
    category = "Recover"
    windows_only = True


class RecoverDrives(RecoverBase):
    id = "recover_drives"
    tagline = "See your drives and cards, and the best way to recover files from each."
    name = "Drives and cards"
    order = 10
    icon = "chip"
    view = "drives"
    description = ("Lists this PC's drives, memory cards and USB sticks, with the chance of getting deleted files back from "
                   "each one and the best way to try. Plug a card in (directly or with a card reader) and press Run.")
    fields: list = []

    async def run(self, ctx, params: dict[str, Any]) -> str:
        rows = await ctx.powershell(recovery.DRIVES_PS, timeout=90)
        drives = remember_drives(recovery.judge_drives(rows[0] if rows else {}))
        await ctx.data("drives", {**drives, "admin": config.is_admin(), "programs": _programs()})
        cards = sum(1 for v in drives["volumes"] if v["removable"])
        bare = sum(1 for d in drives["disks"] if not d["letters"] and not d["system"])
        parts = [f"{len(drives['volumes'])} drive{'s' if len(drives['volumes']) != 1 else ''}"]
        if cards:
            parts.append(f"{cards} removable")
        if bare:
            parts.append(f"{bare} disk{'s' if bare != 1 else ''} with no drive letter")
        return ", ".join(parts)


class RecycleBin(RecoverBase):
    id = "recycle_bin"
    tagline = "Browse and restore what is in the Recycle Bin on every drive."
    name = "Recycle Bin"
    order = 20
    icon = "trash"
    view = "recyclebin"
    description = ("Everything in the Recycle Bin on every drive, with where it came from and when it was deleted. "
                   "Put items back where they were, or copy them to a folder and leave them in the Recycle Bin.")
    fields = [Field("who", "Whose items", "select", "me", [{"value": "me", "label": "Mine"},
                                                            {"value": "all", "label": "Every user on this PC (needs administrator)"}])]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        info = (await ctx.powershell(
            "[pscustomobject]@{ sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
            "letters=@(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\\\$' } | "
            "ForEach-Object { $_.Name + ':' }) } | ConvertTo-Json -Compress", timeout=60) or [{}])[0]
        letters = recovery._list(info.get("letters"))
        everyone = params.get("who") == "all"
        if everyone and not config.is_admin():
            await ctx.log("Not running as administrator, so only the Recycle Bin folders Windows lets you read are listed.")
        sids = None if everyone else [info.get("sid", "")]
        items = await asyncio.get_running_loop().run_in_executor(None, recovery.recycle_items, letters, sids)
        await ctx.data("recyclebin", {"items": items, "admin": config.is_admin(), "everyone": everyone})
        if not items:
            return "The Recycle Bin is empty"
        size = sum(i["size"] for i in items)
        return f"{len(items)} item{'s' if len(items) != 1 else ''} ({recovery._size(size)}) in the Recycle Bin"


class PreviousVersions(RecoverBase):
    id = "previous_versions"
    tagline = "Get older copies of files back from Windows shadow copies."
    name = "Previous versions"
    order = 30
    icon = "history"
    view = "versions"
    basic = ["path", "show"]
    description = ("Finds older copies of a file or folder in Windows' shadow copies (restore points and Previous versions), "
                   "including files that have since been deleted, and copies them out.")
    admin_note = "Reading shadow copies needs NetworkTools started as administrator."
    fields = [
        Field("path", "File or folder", placeholder=r"C:\Users\you\Documents", required=True,
              help="The folder the deleted file was in, or the file itself."),
        Field("show", "Show", "select", "differs", [{"value": "differs", "label": "Deleted or changed since"},
                                                    {"value": "deleted", "label": "Only deleted since"},
                                                    {"value": "all", "label": "Everything"}]),
        Field("recurse", "Include subfolders", "bool", False, help="Slower on big folders; stops at 5,000 items per copy."),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        _need_admin()
        target = params["path"].strip().strip('"')
        letter = recovery.drive_letter(target)
        if not letter:
            raise ToolError(r"Give the full path of a file or folder, such as C:\Users\you\Documents")
        rows = await ctx.powershell(recovery.SHADOWS_PS, timeout=90)
        copies = recovery.shadow_copies(rows, letter)
        if not copies:
            await ctx.data("versions", {"target": target, "copies": [], "rows": [], "admin": True})
            return (f"{letter} has no shadow copies. Turn on System Protection for it (System Properties > System Protection) "
                    "so there are previous versions next time.")
        try:
            found = await asyncio.get_running_loop().run_in_executor(
                None, lambda: recovery.versions_of(target, copies, recurse=bool(params.get("recurse"))))
        except RecoveryError as e:
            raise ToolError(str(e)) from None
        show = params.get("show", "differs")
        keep = {"differs": ("Deleted now", "Changed"), "deleted": ("Deleted now",)}.get(show)
        shown = [r for r in found if keep is None or r["status"] in keep]
        await ctx.data("versions", {"target": target, "copies": copies, "rows": shown, "admin": True, "total": len(found)})
        deleted = sum(r["status"] == "Deleted now" for r in found)
        return (f"{len(copies)} shadow cop{'ies' if len(copies) != 1 else 'y'} of {letter}; {len(shown)} version{'s' if len(shown) != 1 else ''} "
                f"shown, {deleted} of them deleted since")


METHODS = [{"value": "auto", "label": "Best for this drive"},
           {"value": "winfr", "label": "Windows File Recovery (keeps names on NTFS)"},
           {"value": "photorec", "label": "PhotoRec (cards, damaged or formatted drives)"}]


class DeletedFiles(RecoverBase):
    id = "recover_deleted"
    needs_programs = ["testdisk", "winfr"]
    needs_any_one = True
    tagline = "Recover deleted files from a drive, memory card or USB stick."
    name = "Deleted files"
    order = 40
    icon = "download"
    view = "recovered"
    stoppable = True
    basic = ["source", "dest", "types", "arrange", "method"]
    description = ("Gets deleted files back from a drive, memory card or USB stick with Windows File Recovery or PhotoRec, "
                   "and saves them to a folder on a different drive. Nothing is ever written to the drive being recovered.")
    admin_note = "Needs NetworkTools started as administrator, because it reads the drive directly."
    fields = [
        Field("source", "Recover from", "select", "", [], required=True, options_from="/api/recover/sources",
              help="Plug the card in first. Choose Whole disk for a card or drive with no letter or one Windows calls RAW."),
        Field("dest", "Save recovered files to", "folder", "", required=True, placeholder=r"D:\Recovered",
              help="Must be on a different drive. Saving to the same drive or card can overwrite what you're recovering."),
        Field("types", "What to recover", "select", "all", recovery.TYPE_OPTIONS),
        Field("extensions", "Extensions", placeholder="jpg, cr2, mp4", show_if={"types": ["custom"]}),
        Field("arrange", "Arrange recovered files", "select", "by_type",
              [{"value": "by_type", "label": "In folders by type (Photos, Videos, Documents…)"},
               {"value": "as_found", "label": "As the recovery program saved them"}]),
        Field("method", "Recovery method", "select", "auto", METHODS),
        Field("own_folder", "Put this run in its own new dated folder", "bool", True),
        Field("report", "Write a report of recovered files (CSV)", "bool", True),
        Field("hashes", "Add SHA-256 hashes to the report", "bool", True, help="Useful as evidence; slower for large recoveries.",
              show_if={"report": [True]}),
        Field("open_after", "Open the folder when finished", "bool", True),
        Field("winfr_mode", "Windows File Recovery mode", "select", "auto",
              [{"value": "auto", "label": "Regular for NTFS, Extensive otherwise"}, {"value": "regular", "label": "Regular (recently deleted, NTFS)"},
               {"value": "extensive", "label": "Extensive (older deletions, formatted, FAT and exFAT)"}], show_if={"method": ["auto", "winfr"]}),
        Field("name_filter", "Only names or folders matching", placeholder=r"\Users\you\Documents\*  or  *report*",
              help="Windows File Recovery only. Separate several with ;. Replaces the file-type choice.", show_if={"method": ["auto", "winfr"]}),
        Field("whole", "Search the whole drive, not only its free space", "bool", False,
              help="PhotoRec only. Finds files on a formatted card too, but also finds the files still there.", show_if={"method": ["auto", "photorec"]}),
        Field("keep_corrupted", "Keep partly recovered files", "bool", False, help="PhotoRec only.", show_if={"method": ["auto", "photorec"]}),
    ]

    def status(self) -> tuple[bool, str]:
        ready, msg = super().status()
        if not ready:
            return ready, msg
        p = _programs()
        if not p["winfr"] and not p["photorec"]:
            return False, ("Needs PhotoRec (free, from TestDisk and PhotoRec) or Microsoft's Windows File Recovery. "
                           "Install one in Settings > Add-ons.")
        return True, "Ready"

    def setup_addon(self) -> str | None:
        return "testdisk"

    def clean(self, params: dict[str, Any]) -> dict[str, Any]:
        out = super().clean(params)
        try:
            out["source"] = recovery.normalize_source(out["source"])
            out["dest"] = out["dest"].strip().strip('"')
            recovery.check_destination(out["source"], out["dest"], _DRIVES["value"])
            if out["types"] == "custom":
                recovery.extensions_for("custom", out.get("extensions", ""))
        except RecoveryError as e:
            raise ToolError(str(e)) from None
        return out

    def _choose(self, params: dict[str, Any], vol: dict[str, Any] | None) -> str:
        p = _programs()
        method = params["method"]
        if method == "auto":
            if params["source"].startswith("disk:") or vol is None:
                method = "photorec"
            elif params.get("name_filter"):
                method = "winfr"
            else:
                method = vol["method"]
            if not p[method]:
                method = "winfr" if method == "photorec" else "photorec"
        if params["source"].startswith("disk:") and method == "winfr":
            raise ToolError("Windows File Recovery needs a drive letter. Choose PhotoRec to scan a whole disk.")
        if not p[method]:
            name = "PhotoRec" if method == "photorec" else "Windows File Recovery"
            item = "TestDisk and PhotoRec" if method == "photorec" else "Windows File Recovery"
            raise ToolError(f"{name} is not installed. Install {item} in Settings > Add-ons, or choose the other method.")
        return method

    async def run(self, ctx, params: dict[str, Any]) -> str:
        _need_admin()
        loop = asyncio.get_running_loop()
        drives = await loop.run_in_executor(None, drives_now, 0)
        source, dest = params["source"], params["dest"]
        try:
            for w in recovery.check_destination(source, dest, drives):
                await ctx.log("Note: " + w)
            exts = recovery.extensions_for(params["types"], params.get("extensions", ""))
        except RecoveryError as e:
            raise ToolError(str(e)) from None
        vol = next((v for v in drives["volumes"] if v["letter"] == source), None)
        if vol and vol["note"]:
            await ctx.log(vol["note"])
        method = self._choose(params, vol)
        folder = recovery.run_folder(dest, source, bool(params.get("own_folder", True)))
        try:
            folder.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            raise ToolError(f"Could not create {folder}: {e}") from None
        await ctx.log(f"Saving recovered files to {folder}")

        if method == "winfr":
            mode = params.get("winfr_mode", "auto")
            if mode == "auto":
                mode = "regular" if vol and vol["fs"].upper() == "NTFS" else "extensive"
            try:
                argv = recovery.winfr_argv(recovery.find_winfr() or "winfr", source, folder, mode,
                                           recovery.winfr_patterns(exts, params.get("name_filter", "")))
            except RecoveryError as e:
                raise ToolError(str(e)) from None
            label = f"Windows File Recovery ({mode} mode)"
        else:
            formats = recovery.photorec_formats(params["types"], params.get("extensions", ""))
            argv = recovery.photorec_argv(recovery.find_photorec() or "photorec_win", source, folder / "recup_dir",
                                          folder / "photorec.log", formats, bool(params.get("whole")), bool(params.get("keep_corrupted")))
            label = "PhotoRec"
        await ctx.log(f"Recovering from {source} with {label}. This can take from minutes to hours; Stop keeps what was found so far.")
        stopped, code, tail = await run_watched(ctx, argv, cwd=folder, folder=folder)

        files = await loop.run_in_executor(None, recovery.list_files, folder, ["recovered-files.csv"])
        if params.get("arrange") == "by_type" and files:
            await ctx.progress(0, 0, f"Sorting {len(files):,} files into folders by type…")
            files = await loop.run_in_executor(None, recovery.organize_by_type, folder, files)
        report = None
        rows: list[dict[str, Any]] = []
        if files:
            hashes = bool(params.get("report")) and bool(params.get("hashes"))
            if hashes:
                await ctx.progress(0, 0, f"Hashing {len(files):,} files for the report…")
            rows = await loop.run_in_executor(None, recovery.describe_files, folder, files, hashes)
            if params.get("report"):
                report = await loop.run_in_executor(None, recovery.write_report, folder, rows,
                                                    {"source": source, "method": label})
            await ctx.table("Recovered files", [
                {"key": "file", "label": "File"}, {"key": "type", "label": "Type"}, {"key": "size_text", "label": "Size"},
                {"key": "modified", "label": "Modified"}, *([{"key": "sha256", "label": "SHA-256"}] if hashes else [])], rows[:2000])
        size = sum(r["size"] for r in rows)
        await ctx.data("recovered", {"folder": str(folder), "report": str(report) if report else "", "files": len(rows),
                                     "size": size, "size_text": recovery._size(size), "by_type": recovery.totals_by_type(rows),
                                     "method": label, "source": source, "stopped": stopped,
                                     "trim": bool(vol and vol["kind"] == "SSD" and drives.get("trim") is not False)})
        if params.get("open_after") and config.IS_WINDOWS:
            try:
                winactions.open_explorer(str(folder))
            except winactions.ActionError:
                pass
        if not rows:
            if code not in (0, None) and not stopped:
                raise ToolError(f"{label} stopped with code {code} and recovered nothing. " + (tail[-300:] if tail else "See the output above."))
            return f"Nothing recovered from {source}. Try Extensive mode, PhotoRec, or Search the whole drive."
        return f"{'Stopped early; ' if stopped else ''}Recovered {len(rows):,} files ({recovery._size(size)}) from {source} to {folder}"


class LostPartitions(RecoverBase):
    id = "lost_partitions"
    needs_programs = ["testdisk"]
    tagline = "Find lost or deleted partitions on a disk or memory card."
    name = "Lost partitions"
    order = 50
    icon = "subnet"
    view = "partitions"
    stoppable = True
    description = ("Looks for deleted or lost partitions on a disk or card with TestDisk, for example a card that suddenly "
                   "has no drive letter or asks to be formatted. Only reads the disk; to write a found partition back, "
                   "open TestDisk from the results.")
    admin_note = "Needs NetworkTools started as administrator."
    fields = [Field("disk", "Disk", "select", "", [], required=True, options_from="/api/recover/disks", help="The disk or card to analyse. Nothing is written to it.")]

    def status(self) -> tuple[bool, str]:
        ready, msg = super().status()
        if not ready:
            return ready, msg
        return (True, "Ready") if recovery.find_testdisk() else (False, "Needs TestDisk. Install TestDisk and PhotoRec in Settings > Add-ons.")

    def setup_addon(self) -> str | None:
        return "testdisk"

    def clean(self, params: dict[str, Any]) -> dict[str, Any]:
        out = super().clean(params)
        m = re.fullmatch(r"(?:disk:)?(\d{1,3})", str(out.get("disk", "")))
        if not m:
            raise ToolError("Choose a disk")
        out["disk"] = f"disk:{int(m.group(1))}"
        return out

    async def run(self, ctx, params: dict[str, Any]) -> str:
        _need_admin()
        n = int(params["disk"][5:])
        work = config.data_dir() / "recovery"
        work.mkdir(parents=True, exist_ok=True)
        log = work / f"testdisk-{ctx.job_id}.log"
        argv = recovery.testdisk_argv(recovery.find_testdisk() or "testdisk_win", n, log)
        await ctx.log(f"Analysing disk {n} for partitions with TestDisk (read only). A large disk can take a while.")
        stopped, code, _tail = await run_watched(ctx, argv, cwd=work, folder=None)
        text = log.read_text("utf-8", "replace") if log.exists() else ""
        found = recovery.parse_testdisk_log(text)
        if found:
            await ctx.table("Partitions TestDisk found", [{"key": "fs", "label": "File system"}, {"key": "label", "label": "Label"},
                                                         {"key": "status", "label": "Type"}, {"key": "detail", "label": "Details"}], found)
        await ctx.data("partitions", {"disk": n, "found": found, "log": str(log) if log.exists() else "", "stopped": stopped})
        if text:
            await ctx.log("TestDisk log:\n" + text[-6000:])
        if not found:
            if code not in (0, None) and not stopped:
                raise ToolError(f"TestDisk stopped with code {code}. See the output above.")
            return f"TestDisk found no partitions on disk {n}. PhotoRec on the whole disk can still find files."
        return f"TestDisk found {len(found)} partition{'s' if len(found) != 1 else ''} on disk {n}"


PROGRESS_RE = re.compile(r"(\d{1,3}(?:\.\d+)?)\s*%")


async def run_watched(ctx, argv: list[str], *, cwd: Path, folder: Path | None, timeout: float | None = None) -> tuple[bool, int | None, str]:
    """Run a recovery program, streaming its output (which redraws lines with \\r), showing how many files it has
    saved so far, and ending it on Stop. Returns (stopped by the person, exit code, last output)."""
    await ctx.command(argv)
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    try:
        proc = await asyncio.create_subprocess_exec(*argv, cwd=str(cwd), stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.STDOUT, stdin=asyncio.subprocess.DEVNULL, **kwargs)
    except FileNotFoundError:
        raise ToolError(f"Could not find the program '{argv[0]}'") from None
    except OSError as e:
        raise ToolError(f"Could not start {os.path.basename(argv[0])}: {e}") from None
    loop = asyncio.get_running_loop()
    started = time.time()
    next_tick = started + 2
    stopped = False
    buf = ""
    last = ""
    tail: list[str] = []
    pct: float | None = None
    enc = "oem" if config.IS_WINDOWS else "utf-8"
    try:
        assert proc.stdout is not None
        while True:
            try:
                chunk = await asyncio.wait_for(proc.stdout.read(4096), 1.0)
            except asyncio.TimeoutError:
                chunk = None
            if chunk == b"":
                break
            if chunk:
                buf += chunk.decode(enc, errors="replace")
                parts = re.split(r"[\r\n]+", buf)
                buf = parts.pop()
                for line in parts:
                    line = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line).strip()
                    if not line or line == last:
                        continue
                    last = line
                    tail = (tail + [line])[-20:]
                    m = PROGRESS_RE.search(line)
                    if m and len(line) < 120:
                        pct = float(m.group(1))
                    else:
                        await ctx.log(line)
            if ctx.stopping and not stopped and proc.returncode is None:
                stopped = True
                await ctx.log("Stopping… files recovered so far are kept.")
                proc.terminate()
            now = time.time()
            if now >= next_tick:
                next_tick = now + 2
                mins = int(now - started) // 60
                text = f"{mins} min" if mins else f"{int(now - started)} s"
                if folder is not None:
                    n, size = await loop.run_in_executor(None, recovery.count_files, folder)
                    text = f"{n:,} files ({recovery._size(size)}) recovered so far · {text}"
                if pct is not None:
                    text = f"{pct:.0f}% · {text}"
                await ctx.progress(int(pct or 0), 100 if pct is not None else 0, text)
            if timeout and now - started > timeout and proc.returncode is None:
                await ctx.log(f"Stopped after {int(timeout // 60)} minutes.")
                proc.terminate()
                stopped = True
    except asyncio.CancelledError:
        if proc.returncode is None:
            proc.kill()
        raise
    code = await proc.wait()
    return stopped, code, "\n".join(tail)


for _t in (RecoverDrives(), RecycleBin(), PreviousVersions(), DeletedFiles(), LostPartitions()):
    register(_t)
