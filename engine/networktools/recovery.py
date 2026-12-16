"""Recover files: drives and memory cards, the Recycle Bin, previous versions (shadow copies), deleted files
(Windows File Recovery or PhotoRec) and lost partitions (TestDisk).

NetworkTools wraps proven recovery programs instead of carving files itself. The one rule everything here
follows: nothing is ever written to the drive being recovered, because a write there can overwrite the very
data being looked for. Recovered files always go to a folder on another drive that the person chooses.
The only exceptions are the Recycle Bin and previous versions, where the files are still intact and
"Put back where it was" never replaces an existing file."""

from __future__ import annotations

import csv
import glob
import hashlib
import os
import re
import shutil
import struct
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import progpaths



class RecoveryError(Exception):
    """A problem with a message meant for the person using the app."""


ADMIN_NEEDED = ("Reading a drive directly is something Windows only allows administrators. "
                "Use Restart as administrator (Settings > General), then run this again.")

# ---- file types ----------------------------------------------------------------------------------
TYPE_OPTIONS = [
    {"value": "all", "label": "Everything"},
    {"value": "photos", "label": "Photos and camera RAW"},
    {"value": "videos", "label": "Videos"},
    {"value": "audio", "label": "Music and audio"},
    {"value": "documents", "label": "Documents (PDF, Office, text)"},
    {"value": "archives", "label": "Archives (zip, rar, 7z)"},
    {"value": "custom", "label": "Only the extensions I list"},
]

GROUP_EXT: dict[str, list[str]] = {
    "photos": ["jpg", "jpeg", "png", "gif", "tif", "tiff", "bmp", "heic", "heif", "webp", "psd",
               "cr2", "cr3", "crw", "nef", "arw", "dng", "orf", "raf", "rw2", "srw", "pef", "x3f"],
    "videos": ["mp4", "mov", "avi", "mkv", "wmv", "mpg", "mpeg", "m4v", "3gp", "mts", "m2ts", "flv", "webm"],
    "audio": ["mp3", "wav", "flac", "m4a", "aac", "ogg", "wma"],
    "documents": ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "odt", "ods", "odp", "csv"],
    "archives": ["zip", "rar", "7z", "gz", "tar"],
}
GROUP_FOLDER = {"photos": "Photos", "videos": "Videos", "audio": "Audio", "documents": "Documents", "archives": "Archives"}

# PhotoRec names formats by family, not extension (CR2 and NEF are found by its "tif" format, MP4 by "mov").
PHOTOREC_GROUP: dict[str, list[str]] = {
    "photos": ["jpg", "png", "gif", "tif", "bmp", "psd", "crw", "raf", "orf", "mrw", "rw2", "x3f", "mov"],
    "videos": ["mov", "riff", "mpg", "mkv", "asf", "flv"],
    "audio": ["mp3", "flac", "ogg", "riff", "asf", "mov"],
    "documents": ["doc", "zip", "pdf", "txt", "rtf"],
    "archives": ["zip", "rar", "7z", "gz"],
}
PHOTOREC_ALIAS = {"jpeg": "jpg", "tiff": "tif", "cr2": "tif", "nef": "tif", "arw": "tif", "dng": "tif", "pef": "tif",
                  "srw": "tif", "mp4": "mov", "m4v": "mov", "m4a": "mov", "3gp": "mov", "heic": "mov", "heif": "mov",
                  "avi": "riff", "wav": "riff", "wmv": "asf", "wma": "asf", "mpeg": "mpg", "docx": "zip", "xlsx": "zip",
                  "pptx": "zip", "odt": "zip", "ods": "zip", "odp": "zip", "xls": "doc", "ppt": "doc", "tgz": "gz"}
EXT_RE = re.compile(r"^[a-z0-9]{1,8}$")


def parse_extensions(text: str) -> list[str]:
    """'jpg, .CR2  mp4' -> ['jpg', 'cr2', 'mp4']"""
    out: list[str] = []
    for part in re.split(r"[\s,;]+", (text or "").lower()):
        part = part.lstrip("*.").strip()
        if not part:
            continue
        if not EXT_RE.match(part):
            raise RecoveryError(f"'{part}' is not a file extension. List extensions like: jpg, cr2, mp4")
        if part not in out:
            out.append(part)
    return out


def extensions_for(types: str, custom: str = "") -> list[str]:
    """Extensions for a file-type choice; [] means everything."""
    if types == "all":
        return []
    if types == "custom":
        exts = parse_extensions(custom)
        if not exts:
            raise RecoveryError("List at least one extension, for example: jpg, cr2, mp4")
        return exts
    return list(GROUP_EXT[types])


def photorec_formats(types: str, custom: str = "") -> list[str]:
    """PhotoRec format names for a file-type choice; [] means every format."""
    if types == "all":
        return []
    names = PHOTOREC_GROUP[types] if types != "custom" else [PHOTOREC_ALIAS.get(e, e) for e in extensions_for(types, custom)]
    return list(dict.fromkeys(names))


def group_of(name: str) -> str:
    ext = os.path.splitext(name)[1].lower().lstrip(".")
    for g, exts in GROUP_EXT.items():
        if ext in exts:
            return g
    return "other"


# ---- finding the recovery programs ---------------------------------------------------------------
def find_winfr() -> str | None:
    found = progpaths.exe("winfr", "winfr.exe") or shutil.which("winfr")
    if found:
        return found
    local = os.environ.get("LOCALAPPDATA")
    if local:
        p = Path(local) / "Microsoft" / "WindowsApps" / "winfr.exe"
        if p.exists():
            return str(p)
    return None


def _cgsecurity(name: str) -> str | None:
    """photorec_win.exe / testdisk_win.exe: on PATH, from winget (CGSecurity.TestDisk), or unzipped somewhere usual."""
    found = progpaths.exe("testdisk", f"{name}.exe") or shutil.which(name)
    if found:
        return found
    roots = []
    for env in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "USERPROFILE"):
        v = os.environ.get(env)
        if v:
            roots.append(v)
    patterns = []
    for r in roots:
        patterns += [os.path.join(r, "Microsoft", "WinGet", "Packages", "CGSecurity.TestDisk*", "**", f"{name}.exe"),
                     os.path.join(r, "Microsoft", "WinGet", "Links", f"{name}.exe"),
                     os.path.join(r, "testdisk*", f"{name}.exe"), os.path.join(r, "Downloads", "testdisk*", "**", f"{name}.exe")]
    patterns += [rf"C:\testdisk*\{name}.exe", rf"C:\Tools\testdisk*\{name}.exe"]
    for pat in patterns:
        hits = sorted(glob.glob(pat, recursive=True), reverse=True)  # newest version folder first
        if hits:
            return hits[0]
    return None


def find_photorec() -> str | None:
    return _cgsecurity("photorec_win")


def find_testdisk() -> str | None:
    return _cgsecurity("testdisk_win")


# ---- drives and memory cards ---------------------------------------------------------------------
DRIVES_PS = r"""
$disks = @(Get-Disk | ForEach-Object { [pscustomobject]@{ Number=$_.Number; Name=[string]$_.FriendlyName; Bus=[string]$_.BusType;
  Size=[int64]$_.Size; Style=[string]$_.PartitionStyle; IsBoot=[bool]$_.IsBoot; IsSystem=[bool]$_.IsSystem;
  ReadOnly=[bool]$_.IsReadOnly; Status=[string]$_.OperationalStatus } })
$media = @(Get-PhysicalDisk | ForEach-Object { [pscustomobject]@{ Id=[string]$_.DeviceId; Media=[string]$_.MediaType } })
$parts = @(Get-Partition | Where-Object { $_.DriveLetter } | ForEach-Object { [pscustomobject]@{ Disk=$_.DiskNumber; Letter=[string]$_.DriveLetter } })
$vols = @(Get-Volume | Where-Object { $_.DriveLetter } | ForEach-Object { [pscustomobject]@{ Letter=[string]$_.DriveLetter;
  FS=[string]$_.FileSystem; Label=[string]$_.FileSystemLabel; Size=[int64]$_.Size; Free=[int64]$_.SizeRemaining;
  Type=[string]$_.DriveType } })
$trim = ((fsutil behavior query DisableDeleteNotify) 2>$null) -join ' '
[pscustomobject]@{ disks=$disks; media=$media; parts=$parts; vols=$vols; trim=$trim; sysdrive=[string]$env:SystemDrive } | ConvertTo-Json -Depth 4 -Compress
"""

BUS = {"7": "USB", "12": "SD", "13": "MMC", "17": "NVMe", "11": "SATA", "3": "ATA", "10": "SAS", "8": "RAID", "1": "SCSI",
       "14": "Virtual", "15": "Storage Spaces"}
MEDIA = {"3": "HDD", "4": "SSD", "5": "SCM", "0": "Unspecified"}
DTYPE = {"2": "Removable", "3": "Fixed", "4": "Network", "5": "CD-ROM", "6": "RAM disk"}


def _size(n: float | int | None) -> str:
    n = float(n or 0)
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def _list(v: Any) -> list[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def trim_enabled(text: str) -> bool | None:
    """fsutil: 'NTFS DisableDeleteNotify = 0  (Allowed)' means TRIM is on."""
    m = re.search(r"NTFS\s+DisableDeleteNotify\s*=\s*(\d)", text or "")
    if not m:
        m = re.search(r"DisableDeleteNotify\s*=\s*(\d)", text or "")
    return None if not m else m.group(1) == "0"


def _kind(bus: str, media: str, dtype: str) -> str:
    if bus in ("SD", "MMC"):
        return "Memory card"
    if bus == "USB":
        return "Memory card or USB stick" if dtype == "Removable" else ("USB SSD" if media == "SSD" else "USB disk")
    if dtype == "Removable":
        return "Memory card or USB stick"
    if media == "SSD" or bus == "NVMe":
        return "SSD"
    if media == "HDD":
        return "Hard disk"
    if bus == "Virtual":
        return "Virtual disk"
    return "Disk"


def judge_drives(raw: dict[str, Any]) -> dict[str, Any]:
    """Turn the PowerShell inventory into drives with a plain-language chance of recovery and a suggested method."""
    disks = {int(d["Number"]): d for d in _list(raw.get("disks")) if d.get("Number") is not None}
    media = {str(m.get("Id")): MEDIA.get(str(m.get("Media")), str(m.get("Media") or "")) for m in _list(raw.get("media"))}
    letter_disk = {str(p["Letter"]).upper(): int(p["Disk"]) for p in _list(raw.get("parts")) if p.get("Letter")}
    trim = trim_enabled(raw.get("trim", ""))
    sysdrive = str(raw.get("sysdrive") or "C:").upper()[:1]

    def disk_info(n: int | None) -> tuple[str, str, str]:
        d = disks.get(n) if n is not None else None
        if not d:
            return "", "", ""
        return BUS.get(str(d.get("Bus")), str(d.get("Bus") or "")), media.get(str(n), ""), str(d.get("Name") or "")

    volumes = []
    for v in _list(raw.get("vols")):
        letter = str(v.get("Letter") or "").upper()[:1]
        if not letter:
            continue
        dtype = DTYPE.get(str(v.get("Type")), str(v.get("Type") or ""))
        if dtype in ("Network", "CD-ROM"):
            continue
        n = letter_disk.get(letter)
        bus, med, dname = disk_info(n)
        kind = _kind(bus, med, dtype)
        fs = str(v.get("FS") or "").strip() or "RAW"
        size, free = int(v.get("Size") or 0), int(v.get("Free") or 0)
        system = letter == sysdrive
        notes: list[str] = []
        if fs.upper() in ("RAW", "UNKNOWN", ""):
            chance, method = "fair", "photorec"
            notes.append("Windows can't read the file system (it shows as RAW). Don't format it. PhotoRec can still find "
                         "photos and other files by their contents, or Lost partitions can look for the old layout.")
        elif kind == "SSD" and trim is not False:
            chance, method = "low", "winfr"
            notes.append("This is an SSD with TRIM, which usually erases deleted files within minutes. "
                         "Check the Recycle Bin and Previous versions first.")
        else:
            chance = "fair" if system else "good"
            method = "winfr" if fs.upper() == "NTFS" and kind in ("SSD", "Hard disk", "Disk", "USB disk", "USB SSD") else "photorec"
            if system:
                notes.append("Windows writes to this drive all the time, and each write can overwrite deleted files. "
                             "Recover as soon as you can, to another drive.")
            elif kind.startswith("Memory card"):
                notes.append("Good chance if nothing new was saved to the card. Stop taking photos on it and don't format it.")
            else:
                notes.append("Good chance if little has been written to it since the files were deleted.")
        if fs.upper() in ("FAT", "FAT32", "EXFAT"):
            notes.append("FAT and exFAT forget file names when files are deleted, so recovered files get new names.")
        volumes.append({
            "letter": f"{letter}:", "label": str(v.get("Label") or ""), "fs": fs, "size": size, "free": free,
            "used": max(size - free, 0), "size_text": _size(size), "free_text": _size(free), "disk": n, "disk_name": dname,
            "bus": bus, "media": med, "kind": kind, "system": system, "removable": dtype == "Removable" or bus in ("SD", "MMC", "USB"),
            "chance": chance, "method": method, "note": " ".join(notes),
        })

    lettered = set(letter_disk.values())
    out_disks = []
    for n, d in sorted(disks.items()):
        bus, med, dname = disk_info(n)
        letters = sorted(f"{l}:" for l, dn in letter_disk.items() if dn == n)
        kind = _kind(bus, med, "Removable" if bus in ("SD", "MMC", "USB") else "Fixed")
        note = ""
        if n not in lettered:
            note = ("No drive letter: the card or disk may be unformatted, damaged or have lost its partitions. "
                    "Scan the whole disk with PhotoRec, or use Lost partitions.")
        out_disks.append({"number": n, "name": dname, "bus": bus, "media": med, "kind": kind, "size": int(d.get("Size") or 0),
                          "size_text": _size(d.get("Size")), "style": str(d.get("Style") or ""), "letters": letters,
                          "system": bool(d.get("IsSystem") or d.get("IsBoot")), "status": str(d.get("Status") or ""),
                          "read_only": bool(d.get("ReadOnly")), "note": note})
    return {"volumes": volumes, "disks": out_disks, "trim": trim, "sysdrive": f"{sysdrive}:"}


def source_options(drives: dict[str, Any]) -> list[dict[str, str]]:
    """Choices for the Source setting: each drive letter, then whole disks (for cards with no letter or a damaged file system)."""
    out = []
    for v in drives["volumes"]:
        name = v["label"] or v["disk_name"] or v["kind"]
        out.append({"value": v["letter"], "label": f"{v['letter']} {name} ({v['fs']}, {v['size_text']}, {v['kind'].lower()})"})
    for d in drives["disks"]:
        if d["system"]:
            continue
        where = ", ".join(d["letters"]) if d["letters"] else "no drive letter"
        out.append({"value": f"disk:{d['number']}", "label": f"Whole disk {d['number']}: {d['name'] or d['kind']} ({d['size_text']}, {where})"})
    return out


def normalize_source(source: str) -> str:
    s = (source or "").strip()
    m = re.fullmatch(r"(?i)disk[: ]?(\d{1,3})", s)
    if m:
        return f"disk:{int(m.group(1))}"
    m = re.fullmatch(r"([A-Za-z]):?\\?", s)
    if m:
        return m.group(1).upper() + ":"
    raise RecoveryError("Choose the drive to recover from, such as E:, or a whole disk.")


def drive_letter(path: str) -> str:
    m = re.match(r"^([A-Za-z]):", path or "")
    return m.group(1).upper() + ":" if m else ""


def source_letters(source: str, drives: dict[str, Any] | None) -> set[str]:
    """Every drive letter that lives on the same physical disk as the source."""
    letters: set[str] = set()
    disk: int | None = None
    if source.startswith("disk:"):
        disk = int(source[5:])
    else:
        letters.add(source)
        if drives:
            for v in drives["volumes"]:
                if v["letter"] == source:
                    disk = v["disk"]
    if drives and disk is not None:
        for v in drives["volumes"]:
            if v["disk"] == disk:
                letters.add(v["letter"])
    return letters


def check_destination(source: str, dest: str, drives: dict[str, Any] | None = None) -> list[str]:
    """Refuse a destination on the media being recovered; return warnings worth showing (for example too little space)."""
    dest = (dest or "").strip().strip('"')
    if not dest:
        raise RecoveryError("Choose where to save the recovered files: a folder on a different drive.")
    if not (re.match(r"^[A-Za-z]:\\", dest) or dest.startswith("\\\\")):
        raise RecoveryError("Give the full path of a folder, such as D:\\Recovered, or a network share like \\\\nas\\recovered.")
    if re.search(r'[*?"<>|]', dest[2:]):
        raise RecoveryError("The folder name has characters Windows doesn't allow (* ? \" < > |).")
    warnings: list[str] = []
    letter = drive_letter(dest)
    if letter:
        same = source_letters(source, drives)
        if letter in same:
            where = ("the drive" if letter == source else f"the same disk or card as {source}") if not source.startswith("disk:") else "the disk"
            raise RecoveryError(f"{letter} is on {where} you are recovering from. Saving there can overwrite the very files you "
                                "are trying to get back. Choose a folder on another drive, such as an external disk.")
        if drives:
            vol = next((v for v in drives["volumes"] if v["letter"] == letter), None)
            if vol is None:
                raise RecoveryError(f"There is no drive {letter} on this PC.")
            src = next((v for v in drives["volumes"] if v["letter"] == source), None)
            need = src["used"] if src else next((d["size"] for d in drives["disks"] if f"disk:{d['number']}" == source), 0)
            if need and vol["free"] < need:
                warnings.append(f"{letter} has {vol['free_text']} free, less than the {_size(need)} that could be recovered. "
                                "Recovery stops if it fills up; choosing fewer file types helps.")
    return warnings


def run_folder(dest: str, source: str, own_folder: bool, now: float | None = None) -> Path:
    base = Path(dest)
    if not own_folder:
        return base
    stamp = datetime.fromtimestamp(now or time.time()).strftime("%Y-%m-%d %H%M")
    tag = source.replace(":", "").replace("disk", "disk ")
    p = base / f"Recovered from {tag} {stamp}"
    i = 2
    while p.exists():
        p = base / f"Recovered from {tag} {stamp} ({i})"
        i += 1
    return p


# ---- command lines ------------------------------------------------------------------------------
def winfr_argv(exe: str, source: str, dest: Path | str, mode: str, patterns: Iterable[str]) -> list[str]:
    """winfr E: D:\\Recovered /extensive /a /n *.jpg ... (/a answers its prompts so it can run unattended)."""
    if source.startswith("disk:"):
        raise RecoveryError("Windows File Recovery needs a drive letter. For a whole disk, use PhotoRec.")
    if mode not in ("regular", "extensive"):
        raise RecoveryError("Unknown Windows File Recovery mode")
    argv = [exe, source, str(dest), f"/{mode}", "/a"]
    for p in patterns:
        argv.append(f"/n{p}")
    return argv


def winfr_patterns(exts: list[str], name_filter: str = "") -> list[str]:
    name_filter = (name_filter or "").strip()
    if name_filter:
        if re.search(r'[<>|"]', name_filter):
            raise RecoveryError("The name filter has characters Windows doesn't allow.")
        return [p.strip() for p in name_filter.split(";") if p.strip()]
    return [f"*.{e}" for e in exts]


def device_path(source: str) -> str:
    return rf"\\.\PhysicalDrive{source[5:]}" if source.startswith("disk:") else rf"\\.\{source}"


def photorec_argv(exe: str, source: str, out_prefix: Path | str, log_path: Path | str, formats: list[str],
                  whole: bool, keep_corrupted: bool) -> list[str]:
    """photorec_win.exe /log /logname X /d D:\\run\\recup_dir /cmd \\\\.\\E: partition_none,options,...,freespace,search"""
    cmd = ["partition_none", "options", "keep_corrupted_file" if keep_corrupted else "keep_corrupted_file_no", "fileopt"]
    if formats:
        cmd += ["everything", "disable"]
        for f in formats:
            if not EXT_RE.match(f):
                raise RecoveryError(f"Unknown file format '{f}'")
            cmd += [f, "enable"]
    else:
        cmd += ["everything", "enable"]
    # a whole disk has no file system to tell free space from used, so it is searched end to end
    cmd.append("wholespace" if whole or source.startswith("disk:") else "freespace")
    cmd.append("search")
    return [exe, "/log", "/logname", str(log_path), "/d", str(out_prefix), "/cmd", device_path(source), ",".join(cmd)]


def testdisk_argv(exe: str, disk: int, log_path: Path | str) -> list[str]:
    """Analyse only: find partitions and stop. Writing a partition table is left to TestDisk itself (Open TestDisk)."""
    return [exe, "/log", "/logname", str(log_path), "/cmd", rf"\\.\PhysicalDrive{int(disk)}", "analyze,search"]


PART_RE = re.compile(r"^\s*(?:(?P<status>[*PLDE])\s+)?(?P<fs>FAT12|FAT16|FAT32|exFAT|NTFS|HFS\+?|ext[234]|Linux|Mac HFS|EFI System|"
                     r"MS Data|Linux filesys\. data|Sys=\w+)\b(?P<rest>.*)$", re.I)


def parse_testdisk_log(text: str) -> list[dict[str, str]]:
    """The partitions TestDisk lists under 'Results' (the last such block wins)."""
    blocks = re.split(r"^\s*Results\s*$", text or "", flags=re.M)
    if len(blocks) < 2:
        return []
    found: list[dict[str, str]] = []
    for line in blocks[-1].splitlines():
        if not line.strip():
            if found:
                break
            continue
        m = PART_RE.match(line)
        if found and re.match(r"^\s*[\w+ ]+,\s", line):  # "FAT32, blocksize=32768, 31 GB" belongs to the line above
            found[-1]["detail"] += " · " + line.strip()
        elif m:
            rest = m.group("rest").strip()
            label = re.search(r"\[(.*?)\]", rest)
            found.append({"status": {"*": "Bootable", "P": "Primary", "L": "Logical", "D": "Deleted", "E": "Extended"}.get(
                (m.group("status") or "").upper(), ""), "fs": m.group("fs"), "label": label.group(1) if label else "",
                "detail": re.sub(r"\s+", " ", rest)})
        elif found and re.match(r"^\s+\S", line) and not re.match(r"^\s*(Disk|Partition|Analyse|Results|Search)", line):
            found[-1]["detail"] += " · " + line.strip()
    return found


# ---- after a recovery ---------------------------------------------------------------------------
def list_files(folder: Path, skip: Iterable[str] = ()) -> list[Path]:
    skip = {s.lower() for s in skip}
    out = []
    for root, _dirs, files in os.walk(folder):
        for f in files:
            if f.lower() in skip or f.lower().endswith(".log") and f.lower().startswith(("photorec", "testdisk", "winfr")):
                continue
            out.append(Path(root) / f)
    return out


def count_files(folder: Path) -> tuple[int, int]:
    n = size = 0
    for root, _dirs, files in os.walk(folder):
        for f in files:
            n += 1
            try:
                size += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return n, size


def _unique(p: Path) -> Path:
    if not p.exists():
        return p
    stem, ext = p.stem, p.suffix
    i = 2
    while (p.parent / f"{stem} ({i}){ext}").exists():
        i += 1
    return p.parent / f"{stem} ({i}){ext}"


def organize_by_type(folder: Path, files: list[Path]) -> list[Path]:
    """Move recovered files into Photos, Videos, Audio, Documents, Archives and Other. Returns the new paths."""
    out = []
    for f in files:
        sub = GROUP_FOLDER.get(group_of(f.name), "Other")
        target_dir = folder / sub
        if f.parent == target_dir:
            out.append(f)
            continue
        target_dir.mkdir(parents=True, exist_ok=True)
        target = _unique(target_dir / f.name)
        try:
            shutil.move(str(f), str(target))
            out.append(target)
        except OSError:
            out.append(f)
    # remove folders left empty by the move (the recovery tools' own folders)
    for root, dirs, files in sorted(os.walk(folder), key=lambda x: -len(x[0])):
        if root != str(folder) and not dirs and not files:
            try:
                os.rmdir(root)
            except OSError:
                pass
    return out


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def describe_files(folder: Path, files: list[Path], hashes: bool) -> list[dict[str, Any]]:
    rows = []
    for f in files:
        try:
            st = f.stat()
        except OSError:
            continue
        row = {"file": str(f.relative_to(folder)) if str(f).startswith(str(folder)) else str(f), "type": group_of(f.name).capitalize(),
               "size": st.st_size, "size_text": _size(st.st_size),
               "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"), "path": str(f)}
        if hashes:
            try:
                row["sha256"] = sha256(f)
            except OSError:
                row["sha256"] = ""
        rows.append(row)
    return rows


def write_report(folder: Path, rows: list[dict[str, Any]], meta: dict[str, Any]) -> Path:
    """recovered-files.csv in the run folder: what was recovered, from where, with hashes when asked (for evidence)."""
    path = folder / "recovered-files.csv"
    keys = ["file", "type", "size", "modified"] + (["sha256"] if rows and "sha256" in rows[0] else [])
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        fh.write(f"# Recovered by NetworkTools on {datetime.now().strftime('%Y-%m-%d %H:%M')} from {meta.get('source')} "
                 f"with {meta.get('method')}\n")
        w = csv.DictWriter(fh, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    return path


def totals_by_type(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by: dict[str, dict[str, Any]] = {}
    for r in rows:
        t = by.setdefault(r["type"], {"type": r["type"], "files": 0, "size": 0})
        t["files"] += 1
        t["size"] += r["size"]
    return sorted(by.values(), key=lambda x: -x["files"])


# ---- Recycle Bin --------------------------------------------------------------------------------
def parse_i_file(data: bytes) -> dict[str, Any] | None:
    """A $I file in $Recycle.Bin: version (1 = Vista to 8.1, 2 = Windows 10 and later), original size,
    deletion time (FILETIME) and original path."""
    if len(data) < 24:
        return None
    version, size, ft = struct.unpack_from("<qqq", data, 0)
    if version == 1:
        path = data[24:24 + 520].decode("utf-16-le", "replace").split("\x00", 1)[0]
    elif version == 2 and len(data) >= 28:
        (n,) = struct.unpack_from("<i", data, 24)
        path = data[28:28 + max(n, 0) * 2].decode("utf-16-le", "replace").rstrip("\x00")
    else:
        return None
    deleted = (ft - 116444736000000000) / 10_000_000 if ft > 116444736000000000 else 0
    return {"size": size, "deleted": deleted, "original": path}


R_PATH_RE = re.compile(r"^[A-Za-z]:\\\$Recycle\.Bin\\S-1-[\d-]+\\\$R[^\\/]+$", re.I)


def recycle_items(letters: list[str], sids: list[str] | None) -> list[dict[str, Any]]:
    """Items in each drive's $Recycle.Bin, for the given user SIDs (None = every user whose folder can be read)."""
    items = []
    for letter in letters:
        root = Path(f"{letter}\\") / "$Recycle.Bin"
        try:
            folders = [p for p in root.iterdir() if p.is_dir() and p.name.upper().startswith("S-1-")]
        except OSError:
            continue
        for user_dir in folders:
            if sids is not None and user_dir.name not in sids:
                continue
            try:
                entries = list(user_dir.glob("$I*"))
            except OSError:
                continue
            for i_file in entries:
                r_file = user_dir / ("$R" + i_file.name[2:])
                try:
                    info = parse_i_file(i_file.read_bytes())
                except OSError:
                    continue
                if not info or not r_file.exists():
                    continue
                orig = info["original"]
                items.append({
                    "id": str(r_file), "name": os.path.basename(orig.rstrip("\\")) or orig, "original": orig,
                    "folder": os.path.dirname(orig), "deleted": info["deleted"], "size": info["size"], "size_text": _size(info["size"]),
                    "is_dir": r_file.is_dir(), "drive": letter, "user": user_dir.name, "type": "Folder" if r_file.is_dir() else group_of(orig).capitalize(),
                    "exists_now": os.path.exists(orig),
                })
    items.sort(key=lambda x: -x["deleted"])
    return items


def _copy(src: Path, dst: Path) -> None:
    if src.is_dir():
        shutil.copytree(src, dst)
    else:
        shutil.copy2(src, dst)


def restore_recycled(ids: list[str], to: str, folder: str = "") -> dict[str, Any]:
    """Put items back where they were (never replacing a file that is there now), or copy them to a folder
    and leave them in the Recycle Bin."""
    if not ids:
        raise RecoveryError("Choose at least one item")
    if to not in ("original", "folder"):
        raise RecoveryError("Unknown restore option")
    if to == "folder":
        if not (re.match(r"^[A-Za-z]:\\", folder or "") or (folder or "").startswith("\\\\")):
            raise RecoveryError("Choose the folder to copy the items to.")
        Path(folder).mkdir(parents=True, exist_ok=True)
    done, skipped = [], []
    for rid in ids:
        if not R_PATH_RE.match(rid):
            skipped.append({"item": rid, "why": "not a Recycle Bin item"})
            continue
        r_file = Path(rid)
        i_file = r_file.with_name("$I" + r_file.name[2:])
        try:
            info = parse_i_file(i_file.read_bytes())
        except OSError:
            info = None
        if not info or not r_file.exists():
            skipped.append({"item": rid, "why": "no longer in the Recycle Bin"})
            continue
        orig = info["original"]
        name = os.path.basename(orig.rstrip("\\")) or r_file.name
        try:
            if to == "original":
                if os.path.exists(orig):
                    skipped.append({"item": name, "why": f"{orig} already exists, so it was left in the Recycle Bin"})
                    continue
                os.makedirs(os.path.dirname(orig) or ".", exist_ok=True)
                os.replace(str(r_file), orig)
                try:
                    i_file.unlink()
                except OSError:
                    pass
                done.append({"item": name, "to": orig})
            else:
                target = _unique(Path(folder) / name)
                _copy(r_file, target)
                done.append({"item": name, "to": str(target)})
        except OSError as e:
            skipped.append({"item": name, "why": str(e)})
    verb = "Put back" if to == "original" else "Copied"
    msg = f"{verb} {len(done)} item{'s' if len(done) != 1 else ''}"
    if skipped:
        msg += f"; {len(skipped)} skipped"
    return {"done": done, "skipped": skipped, "message": msg}


# ---- previous versions (shadow copies) -------------------------------------------------------------
SHADOWS_PS = r"""
$vols = @{}; Get-CimInstance Win32_Volume | Where-Object { $_.DriveLetter } | ForEach-Object { $vols[$_.DeviceID] = $_.DriveLetter }
@(Get-CimInstance Win32_ShadowCopy | ForEach-Object { [pscustomobject]@{ Id=[string]$_.ID; Device=[string]$_.DeviceObject;
  Letter=[string]$vols[$_.VolumeName]; Created=$(if ($_.InstallDate) { $_.InstallDate.ToUniversalTime().ToString('o') } else { '' }) } }) | ConvertTo-Json -Compress
"""
SHADOW_RE = re.compile(r"^\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy\d+(\\.*)?$", re.I)


def parse_iso(s: str) -> float:
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return 0.0


def shadow_copies(rows: list[dict[str, Any]], letter: str | None = None) -> list[dict[str, Any]]:
    out = [{"id": r.get("Id", ""), "device": r.get("Device", ""), "letter": (r.get("Letter") or "").upper(),
            "created": parse_iso(r.get("Created", ""))} for r in rows if r.get("Device")]
    if letter:
        out = [s for s in out if s["letter"] == letter.upper()]
    return sorted(out, key=lambda s: -s["created"])


def _entry(path: str) -> dict[str, Any] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return {"size": st.st_size, "mtime": st.st_mtime, "is_dir": os.path.isdir(path)}


def versions_of(target: str, copies: list[dict[str, Any]], *, recurse: bool = False, limit: int = 5000) -> list[dict[str, Any]]:
    """Versions of a file, or of a folder's contents, in each shadow copy, compared with what is there now."""
    letter = drive_letter(target)
    if not letter or len(target) < 3:
        raise RecoveryError("Give the full path of a file or folder, such as C:\\Users\\you\\Documents")
    parts = [p for p in target[3:].split("\\") if p]
    rows: list[dict[str, Any]] = []
    for s in copies:
        base = os.path.join(s["device"], *parts) if parts else s["device"] + os.sep
        snap = _entry(base)
        if snap is None:
            continue
        if not snap["is_dir"]:
            rows.append(_compare(s, base, target, snap))
            continue
        count = 0
        walker = os.walk(base) if recurse else [(base, *_split(base))]
        for root, dirs, files in walker:
            for name in list(dirs) + list(files):
                p = os.path.join(root, name)
                e = _entry(p)
                if e is None:
                    continue
                now_path = "\\".join([target.rstrip("\\"), *os.path.relpath(p, base).split(os.sep)])
                rows.append(_compare(s, p, now_path, e))
                count += 1
                if count >= limit:
                    break
            if count >= limit:
                break
    return rows


def _split(folder: str) -> tuple[list[str], list[str]]:
    dirs, files = [], []
    try:
        for e in os.scandir(folder):
            (dirs if e.is_dir() else files).append(e.name)
    except OSError:
        pass
    return dirs, files


def _compare(s: dict[str, Any], snap_path: str, now_path: str, e: dict[str, Any]) -> dict[str, Any]:
    now = _entry(now_path)
    if now is None:
        status = "Deleted now"
    elif e["is_dir"]:
        status = "Folder"
    elif now["size"] != e["size"] or int(now["mtime"]) != int(e["mtime"]):
        status = "Changed"
    else:
        status = "Same"
    return {"id": snap_path, "path": now_path, "name": now_path.rstrip("\\").rsplit("\\", 1)[-1], "snapshot": s["created"],
            "size": e["size"], "size_text": "" if e["is_dir"] else _size(e["size"]), "modified": e["mtime"],
            "is_dir": e["is_dir"], "status": status}


def restore_versions(ids: list[str], to: str, folder: str = "", originals: dict[str, str] | None = None) -> dict[str, Any]:
    """Copy versions out of shadow copies: to a folder, or back where they were when nothing is there now."""
    if not ids:
        raise RecoveryError("Choose at least one version")
    if to == "folder":
        if not (re.match(r"^[A-Za-z]:\\", folder or "") or (folder or "").startswith("\\\\")):
            raise RecoveryError("Choose the folder to copy the versions to.")
        Path(folder).mkdir(parents=True, exist_ok=True)
    elif to != "original":
        raise RecoveryError("Unknown restore option")
    done, skipped = [], []
    for sid in ids:
        if not SHADOW_RE.match(sid) or ".." in sid.split("\\"):
            skipped.append({"item": sid, "why": "not a previous version"})
            continue
        name = os.path.basename(sid.rstrip("\\"))
        try:
            if to == "original":
                orig = (originals or {}).get(sid, "")
                if not drive_letter(orig):
                    skipped.append({"item": name, "why": "original location unknown"})
                    continue
                if os.path.exists(orig):
                    skipped.append({"item": name, "why": f"{orig} exists now, so it was not replaced. Copy it to a folder instead."})
                    continue
                os.makedirs(os.path.dirname(orig), exist_ok=True)
                _copy(Path(sid), Path(orig))
                done.append({"item": name, "to": orig})
            else:
                target = _unique(Path(folder) / name)
                _copy(Path(sid), target)
                done.append({"item": name, "to": str(target)})
        except OSError as e:
            skipped.append({"item": name, "why": str(e)})
    msg = f"{'Put back' if to == 'original' else 'Copied'} {len(done)} item{'s' if len(done) != 1 else ''}"
    if skipped:
        msg += f"; {len(skipped)} skipped"
    return {"done": done, "skipped": skipped, "message": msg}


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()

