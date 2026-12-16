"""Every external program NetworkTools can use, what each one unlocks, and how to get it.

One list feeds the "needs X" panel on every tool page and the full list in Settings > Add-ons, so the
wording, Install buttons, download links and manual steps are the same everywhere.

Each program has one or more "ways" to get it: an Install button (an Install add-ons item, run with winget or
WSL), an official download page, and short manual steps for when winget is missing or not wanted. Download
pages were checked in December 2026; winget package IDs were checked against microsoft/winget-pkgs.

A program found in an unusual place can be pointed at with Browse (progpaths), and every finder checks that first.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import config, progpaths

WINGET_HELP = "https://apps.microsoft.com/detail/9nblggh4nns1"  # App Installer, which delivers winget


@dataclass
class Way:
    title: str
    steps: list[str] = field(default_factory=list)
    install: str = ""  # an Install add-ons item (install_component), shown as a button
    link: str = ""  # an official download page, opened in the browser
    link_label: str = ""
    needs_winget: bool = False  # the Install button runs winget
    recommended: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class Program:
    id: str
    name: str
    enables: str  # one line: what it unlocks
    used_by: list[str]  # tool ids (or page ids such as "watch") that use it
    find: Callable[[], str | None]
    ways: list[Way]
    browse: list[str] = field(default_factory=list)  # file names Browse accepts; empty = cannot be browsed to (a driver)
    detail: str = ""  # a longer note shown under the details


# ---- finders that live here ---------------------------------------------------------------------------
def find_npcap() -> str | None:
    if not config.IS_WINDOWS:
        return None
    p = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
    return p if os.path.isdir(p) else None


def rpcclient_places() -> list[str]:
    """Usual places for a Windows rpcclient.exe: Cygwin or MSYS2 builds, or a folder of tools."""
    home = os.environ.get("USERPROFILE", "")
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    local = os.environ.get("LOCALAPPDATA", "")
    places = [r"C:\cygwin64\bin", r"C:\cygwin\bin", r"C:\msys64\usr\bin", os.path.join(pf, "Samba", "bin"),
              r"C:\Tools\samba", r"C:\Tools\samba\bin", r"C:\Tools"]
    if home:
        places += [os.path.join(home, "Tools", "samba"), os.path.join(home, "Tools")]
    if local:
        places.append(os.path.join(local, "Programs", "Samba", "bin"))
    return [os.path.join(p, "rpcclient.exe") for p in places]


_WSL_CACHE: dict[str, Any] = {"at": 0.0, "path": None, "distro": False}
WSL_CACHE_SECONDS = 120


def wsl_exe() -> str | None:
    if not config.IS_WINDOWS:
        return None
    p = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "wsl.exe")
    return p if os.path.isfile(p) else shutil.which("wsl")


def wsl_rpcclient(fresh: bool = False, wait: bool = True) -> str | None:
    """rpcclient inside the default WSL distribution (Ubuntu's smbclient package has it), or None.
    Starting WSL can take a few seconds, so the answer is kept for two minutes. wait=False never blocks: it
    returns the last answer and checks again in the background when that answer is old."""
    wsl = wsl_exe()
    if not wsl:
        return None
    if not fresh and time.time() - _WSL_CACHE["at"] < WSL_CACHE_SECONDS:
        return _WSL_CACHE["path"]
    if not wait:
        if not _WSL_CACHE.get("checking"):
            _WSL_CACHE["checking"] = True
            threading.Thread(target=_check_wsl_in_background, daemon=True).start()
        return _WSL_CACHE["path"]
    path = None
    distro = bool(wsl_distros())
    if distro:
        try:  # the first command after boot starts the Linux VM, which can take a while
            r = subprocess.run([wsl, "-e", "sh", "-c", "command -v rpcclient"], capture_output=True, timeout=60,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            out = wsl_text(r.stdout).strip()
            if r.returncode == 0 and out.startswith("/"):
                path = out.splitlines()[0].strip()
        except (OSError, subprocess.TimeoutExpired):
            path = None
    _WSL_CACHE.update(at=time.time(), path=path, distro=distro)
    return path


def _check_wsl_in_background() -> None:
    try:
        wsl_rpcclient(fresh=True)
    finally:
        _WSL_CACHE["checking"] = False


def wsl_text(raw: bytes) -> str:
    """wsl.exe prints UTF-16 unless WSL_UTF8=1; PowerShell's Tee-Object writes UTF-16 with a BOM."""
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", "replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    if raw.count(b"\x00") > len(raw) // 4:
        return raw.decode("utf-16-le", "replace").replace("\x00", "")
    return raw.decode("utf-8", "replace")


async def wsl_distros_async(ctx: Any) -> list[str]:
    """Installed WSL distributions (wsl -l -q), or [] when none or WSL isn't set up."""
    import asyncio

    wsl = wsl_exe()
    if not wsl:
        return []
    env = {**os.environ, "WSL_UTF8": "1"}
    try:
        proc = await asyncio.create_subprocess_exec(wsl, "-l", "-q", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                                                    env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        raw, _ = await asyncio.wait_for(proc.communicate(), 30)
    except (OSError, asyncio.TimeoutError):
        return []
    if proc.returncode != 0:
        return []
    return parse_distros(wsl_text(raw))


def parse_distros(text: str) -> list[str]:
    """Names from `wsl -l -q`, skipping Docker Desktop's internal ones."""
    return [n for n in (ln.strip() for ln in text.splitlines()) if n and not n.lower().startswith("docker-desktop")]


def wsl_distros() -> list[str]:
    """The same as wsl_distros_async, for the background check. `wsl -l -q` doesn't start the Linux VM, so it is quick."""
    wsl = wsl_exe()
    if not wsl:
        return []
    try:
        r = subprocess.run([wsl, "-l", "-q"], capture_output=True, timeout=30, env={**os.environ, "WSL_UTF8": "1"},
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return []
    return parse_distros(wsl_text(r.stdout)) if r.returncode == 0 else []


def forget_wsl() -> None:
    _WSL_CACHE.update(at=0.0, path=None, distro=False)


def wsl_has_distro() -> bool:
    """Whether a Linux distribution answered the last WSL check (wsl.exe itself ships with Windows)."""
    return bool(_WSL_CACHE.get("distro"))


def find_rpcclient(fresh: bool = False, wait: bool = True) -> str | None:
    """A path to rpcclient.exe on Windows, or "WSL: /usr/bin/rpcclient" when it is only inside WSL."""
    found = progpaths.exe("rpcclient", "rpcclient.exe") or shutil.which("rpcclient")
    if found:
        return found
    if config.IS_WINDOWS:
        for p in rpcclient_places():
            if os.path.isfile(p):
                return p
    inside = wsl_rpcclient(fresh, wait)
    return f"WSL: {inside}" if inside else None


def rpcclient_argv(fresh: bool = False) -> list[str] | None:
    """The start of an rpcclient command line, running it through WSL when that is where it is."""
    found = find_rpcclient(fresh)
    if not found:
        return None
    if found.startswith("WSL: "):
        return [wsl_exe() or "wsl.exe", "-e", found[5:]]
    return [found]


def _nmap() -> str | None:
    from .plugins.port_scan import find_nmap
    return find_nmap()


def _dumpcap() -> str | None:
    from .capture import find_dumpcap
    return find_dumpcap()


def _photorec() -> str | None:
    from .recovery import find_photorec, find_testdisk
    return find_photorec() or find_testdisk()


def _winfr() -> str | None:
    from .recovery import find_winfr
    return find_winfr()


def _browser() -> str | None:
    from .webdepth import find_browser
    return find_browser()


# ---- the list ---------------------------------------------------------------------------------------------
PROGRAMS: list[Program] = [
    Program(
        "nmap", "Nmap", "Full scan profiles, UDP and vulnerability scripts in Port scanner, plus TCP traceroute.",
        ["port_scan", "traceroute"], _nmap,
        [Way("Download from nmap.org", recommended=True, link="https://nmap.org/download.html#windows", link_label="nmap.org downloads",
             steps=["Under Microsoft Windows binaries, download the latest stable self-installer (nmap-<version>-setup.exe).",
                    "Run it and keep Npcap ticked, so Npcap is installed too.",
                    "Come back here and press Check again."]),
         Way("Install with winget", install="nmap", needs_winget=True,
             steps=["winget only offers Nmap 7.80 (2019). It works, but the download above is newer."])],
        browse=["nmap.exe"]),
    Program(
        "npcap", "Npcap", "The capture driver that Wireshark's dumpcap and Nmap's raw scans use.",
        ["packet_capture", "watch", "port_scan"], find_npcap,
        [Way("Install it with Wireshark or Nmap", recommended=True, install="wireshark", needs_winget=True,
             steps=["The Wireshark and Nmap installers both include Npcap. Keep the Install Npcap box ticked.",
                    "If Wireshark is already installed, run its installer again or use the download below."]),
         Way("Download from npcap.com", link="https://npcap.com/#download", link_label="npcap.com downloads",
             steps=["Download the Npcap installer (npcap-<version>.exe) and run it.",
                    "The free edition has no silent install, so its setup window always opens.",
                    "Restart NetworkTools afterwards."])],
        detail="Npcap is not in winget: its free licence doesn't allow repackaging."),
    Program(
        "wireshark", "Wireshark", "Packet capture without admin rights, DHCP listening in Network watch, and Open in Wireshark.",
        ["packet_capture", "watch"], _dumpcap,
        [Way("Install with winget", recommended=True, install="wireshark", needs_winget=True,
             steps=["Wireshark's setup window opens. Keep Install Npcap ticked on the Packet Capture page."]),
         Way("Download from wireshark.org", link="https://www.wireshark.org/download.html", link_label="wireshark.org downloads",
             steps=["Download the Windows x64 Installer and run it.", "Keep Install Npcap ticked.", "Press Check again here."])],
        browse=["dumpcap.exe", "Wireshark.exe"]),
    Program(
        "testdisk", "TestDisk and PhotoRec", "Recovers deleted files from cards and damaged drives (PhotoRec) and finds lost partitions (TestDisk).",
        ["recover_deleted", "lost_partitions"], _photorec,
        [Way("Install with winget", recommended=True, install="testdisk", needs_winget=True,
             steps=["winget unpacks CGSecurity's zip (7.3, marked WIP by its author). No setup window opens."]),
         Way("Download from cgsecurity.org", link="https://www.cgsecurity.org/wiki/TestDisk_Download", link_label="cgsecurity.org downloads",
             steps=["Download the Windows 64-bit zip (7.2 is the latest stable).",
                    r"Unzip it to C:\Tools so it becomes C:\Tools\testdisk-7.2 (found automatically), or anywhere and use Browse.",
                    "Press Check again here."])],
        browse=["photorec_win.exe", "testdisk_win.exe"]),
    Program(
        "winfr", "Windows File Recovery", "Microsoft's deleted-file recovery, which keeps file names on NTFS drives.",
        ["recover_deleted"], _winfr,
        [Way("Install from Microsoft Store with winget", recommended=True, install="winfr", needs_winget=True),
         Way("Open in Microsoft Store", link="https://apps.microsoft.com/detail/9n26s50ln705", link_label="Microsoft Store",
             steps=["Press Get in Microsoft Store.", "Press Check again here."])],
        browse=["winfr.exe"]),
    Program(
        "browser", "Chrome or Edge", "Screenshots of web pages in the Host dossier (taken by a hidden browser window).",
        ["investigate"], _browser,
        [Way("Edge", recommended=True, link="https://www.microsoft.com/edge/download", link_label="Microsoft Edge download",
             steps=["Edge comes with Windows 10 and 11. If it was removed, reinstall it from the download page."]),
         Way("Install Google Chrome with winget", install="chrome", needs_winget=True),
         Way("Download Google Chrome", link="https://www.google.com/chrome/", link_label="google.com/chrome")],
        browse=["msedge.exe", "chrome.exe"]),
    Program(
        "rpcclient", "rpcclient (Samba)", "Users, groups and the password policy in the Host dossier's null-session check.",
        ["investigate"], find_rpcclient,
        [Way("WSL with Ubuntu", recommended=True,
             steps=["1. Press Install WSL with Ubuntu. Windows asks for admin rights and may need a restart.",
                    "2. Open Ubuntu once from the Start menu and choose a user name and password.",
                    "3. Press Install Samba tools in WSL. It installs Ubuntu's smbclient package, which includes rpcclient.",
                    "NetworkTools then runs rpcclient through WSL automatically."],
             install="wsl"),
         Way("Samba tools in WSL (after step 2)", install="rpcclient_wsl",
             steps=["Runs apt-get install smbclient as root inside your default WSL distribution. No password is asked."]),
         Way("Cygwin",
             steps=["Cygwin's package list has no Samba tools (checked December 2026), so its setup can't install rpcclient.",
                    r"If you build Samba yourself under Cygwin, NetworkTools finds C:\cygwin64\bin\rpcclient.exe on its own.",
                    "Otherwise use the WSL way above."]),
         Way("Use an rpcclient.exe you already have",
             steps=["Samba publishes source code only, so there is no official standalone Windows download.",
                    r"If you have a Windows build (for example from a toolkit), put it in C:\Tools\samba or press Browse and pick rpcclient.exe.",
                    "Keep any DLLs that came with it in the same folder."])],
        browse=["rpcclient.exe"],
        detail="Searched automatically: PATH, C:\\cygwin64\\bin, C:\\cygwin\\bin, C:\\msys64\\usr\\bin, C:\\Program Files\\Samba\\bin, "
               "C:\\Tools\\samba, C:\\Tools, %USERPROFILE%\\Tools and the default WSL distribution."),
]
BY_ID = {p.id: p for p in PROGRAMS}


def find(program_id: str, quick: bool = False) -> str | None:
    """quick=True never waits for WSL (used while listing tools)."""
    p = BY_ID.get(program_id)
    if not p:
        return None
    try:
        if program_id == "rpcclient":
            return find_rpcclient(wait=not quick)
        return p.find()
    except Exception:  # noqa: BLE001  a finder must never break a page
        return None


def describe(program_id: str, tool_names: dict[str, str] | None = None) -> dict[str, Any]:
    p = BY_ID[program_id]
    found = find(program_id)
    names = tool_names or {}
    return {
        "id": p.id, "name": p.name, "enables": p.enables, "found": found, "custom": progpaths.get(p.id),
        "used_by": [{"id": t, "name": names.get(t) or {"watch": "Network watch"}.get(t, t)} for t in p.used_by],
        "ways": [w.to_dict() for w in p.ways], "browse": p.browse, "detail": p.detail,
    }


def describe_all(tool_names: dict[str, str] | None = None) -> list[dict[str, Any]]:
    return [describe(p.id, tool_names) for p in PROGRAMS]


def check_path(program_id: str, path: str) -> str:
    """Validate a path chosen with Browse. Returns the cleaned path or raises ValueError with a readable message."""
    p = BY_ID.get(program_id)
    if not p:
        raise ValueError("Unknown program")
    if not p.browse:
        raise ValueError(f"{p.name} is a driver, so it can't be chosen with Browse. Install it instead.")
    path = (path or "").strip().strip('"')
    if not path:
        raise ValueError("Choose a file")
    if not os.path.isfile(path):
        raise ValueError(f"{path} was not found")
    if os.path.basename(path).lower() not in [b.lower() for b in p.browse]:
        raise ValueError(f"Choose {' or '.join(p.browse)} for {p.name}")
    return path
