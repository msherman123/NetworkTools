from __future__ import annotations

import asyncio
import base64
import os
import shutil
import tempfile
from typing import Any

from .. import addons, config, programs, winactions
from . import register
from .base import Field, Tool, ToolError

# Install add-ons items. Most run winget; the two WSL items get Samba's rpcclient without winget.
LABELS = {"nmap": "Nmap 7.80 from winget (deeper port and service scans)",
          "wireshark": "Wireshark (packet analysis; its setup also installs Npcap)",
          "testdisk": "TestDisk and PhotoRec (recover deleted files and lost partitions)",
          "winfr": "Windows File Recovery (Microsoft's deleted-file recovery)",
          "chrome": "Google Chrome (web page screenshots in the Host dossier)",
          "wsl": "WSL with Ubuntu (step 1 for rpcclient)",
          "rpcclient_wsl": "Samba tools in WSL (step 2 for rpcclient: users and groups over a null session)"}
SHORT = {"nmap": "Nmap", "wireshark": "Wireshark", "testdisk": "TestDisk and PhotoRec", "winfr": "Windows File Recovery",
         "chrome": "Google Chrome", "wsl": "WSL with Ubuntu", "rpcclient_wsl": "Samba tools (rpcclient) in WSL"}
WSL_ITEMS = ("wsl", "rpcclient_wsl")
APT_SMBCLIENT = "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y smbclient"


# Prints the default distribution's name, then smbclient's package status (empty when it isn't installed)
APT_CHECK = "printf '%s\\n' \"$WSL_DISTRO_NAME\"; dpkg-query -W -f='${Status}' smbclient 2>/dev/null; true"


def parse_apt_check(out: str) -> tuple[str, bool]:
    lines = [x.strip() for x in out.replace("\x00", "").splitlines()]
    distro = lines[0] if lines else ""
    return distro, any("install ok installed" in x for x in lines[1:])


def winget_found_existing(out: str) -> bool:
    """winget says so when the package was already there (it then tries an upgrade instead of an install)."""
    low = out.lower()
    return "already installed" in low or "found an existing package" in low or "no available upgrade" in low


def wsl_install_argv(log_path: str) -> list[str]:
    """wsl --install -d Ubuntu needs admin rights. Start-Process -Verb RunAs shows Windows' admin prompt and opens an
    elevated PowerShell window that runs the install and copies everything wsl.exe prints into log_path, so this job
    can show the real reason when it fails (an elevated window's output can't be read directly).
    WSL_UTF8=1 makes wsl.exe print UTF-8 instead of UTF-16. --no-launch: Ubuntu's first start (choosing a user
    name) happens when you open Ubuntu from the Start menu, not inside this window."""
    inner = ("$env:WSL_UTF8 = '1'; "
             f"& wsl.exe --install -d Ubuntu --no-launch 2>&1 | Tee-Object -FilePath '{log_path.replace(chr(39), chr(39) * 2)}'; "
             "$code = $LASTEXITCODE; Write-Host ''; Write-Host 'This window closes in 15 seconds.'; Start-Sleep 15; exit $code")
    encoded = base64.b64encode(inner.encode("utf-16-le")).decode("ascii")
    script = ("try { $p = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass',"
              f"'-EncodedCommand','{encoded}' -Verb RunAs -Wait -PassThru -ErrorAction Stop; exit $p.ExitCode }} "
              "catch { Write-Output ('NT-ELEVATION-FAILED: ' + $_.Exception.Message); exit 1223 }")
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]


# What wsl.exe prints when an install fails, and what to do about it (first match wins).
WSL_HINTS: list[tuple[str, str]] = [
    (r"already exists|ERROR_ALREADY_EXISTS|is already installed", "already"),
    (r"NT-ELEVATION-FAILED|canceled by the user|cancelled by the user",
     "The admin prompt was declined or closed. Press Install WSL with Ubuntu again and choose Yes."),
    (r"0x80370102|virtuali[sz]ation|HCS_E_HYPERV_NOT_INSTALLED",
     "Hardware virtualization is off. Turn on Intel VT-x or AMD SVM in the PC's BIOS/UEFI settings, then try again."),
    (r"0x8007019e|0x800701bc|Virtual Machine Platform|optional component|WslRegisterDistribution failed",
     "A Windows feature WSL needs isn't active yet. Restart Windows, then press the button again."),
    (r"restart|reboot", "Windows needs a restart to finish installing WSL. Restart, then press the button again."),
    (r"0x80072ee[27]|0x80072efd|network|could not resolve|timed out",
     "WSL couldn't download Ubuntu. Check the internet connection (or proxy), then try again."),
    (r"0x80070422|Microsoft Store|store is (disabled|blocked)",
     "WSL downloads Ubuntu through Microsoft Store, which looks disabled on this PC. Enable it or ask your administrator."),
    (r"Invalid command line|Unknown option|--no-launch",
     "This Windows has an old WSL. Update Windows (or install WSL from Microsoft Store), then try again."),
]


def explain_wsl(output: str) -> str:
    """'already' when Ubuntu is already there, otherwise a sentence saying what to do ('' when nothing matched)."""
    import re

    for pattern, advice in WSL_HINTS:
        if re.search(pattern, output, re.I):
            return advice
    return ""


def read_wsl_log(path: str) -> str:
    try:
        with open(path, "rb") as f:
            return programs.wsl_text(f.read())
    except OSError:
        return ""


def rpcclient_wsl_argv(wsl: str) -> list[str]:
    """Ubuntu's smbclient package holds rpcclient. As root (wsl -u root), apt asks for no password."""
    return [wsl, "-u", "root", "-e", "sh", "-c", APT_SMBCLIENT]


class InstallComponent(Tool):
    id = "install_component"
    tagline = "Install the optional programs that unlock more features."
    section = "utilities"
    order = 90
    subgroup = "Consoles and add-ons"
    nav = False  # opened from Settings > Add-ons and the install buttons, not listed under Utilities
    basic = ['item']
    raw_open = True
    name = "Install add-ons"
    category = "Utilities"
    icon = "install"
    description = ("Installs optional programs that unlock more features, using Windows Package Manager (winget), or WSL "
                   "for Samba's rpcclient. Settings > Add-ons lists every program with download links and manual steps.")
    windows_only = True
    fields = [Field("item", "Add-on", "select", "wireshark", [{"value": k, "label": v} for k, v in LABELS.items()])]

    def status(self) -> tuple[bool, str]:
        ready, msg = super().status()
        if not ready:
            return ready, msg
        if shutil.which("winget"):
            return True, "Ready"
        return (True, "Ready for WSL items. winget is missing: get App Installer from Microsoft Store for the others.") \
            if programs.wsl_exe() else (False, "Windows Package Manager (winget) is not installed")

    def clean(self, params: dict[str, Any]) -> dict[str, Any]:
        if params.get("item") == "npcap":  # older links: Npcap comes with Wireshark's installer
            params = {**params, "item": "wireshark"}
        return super().clean(params)

    async def run(self, ctx, params: dict[str, Any]) -> str:
        item = params["item"]
        if item == "wsl":
            return await self._install_wsl(ctx)
        if item == "rpcclient_wsl":
            wsl = programs.wsl_exe()
            if not wsl:
                raise ToolError("WSL is not installed. Install WSL with Ubuntu first.")
            code, out = await ctx.run_process([wsl, "-u", "root", "-e", "sh", "-c", "command -v apt-get"], timeout=120)
            if code != 0 or "apt-get" not in out:
                raise ToolError("Your default WSL distribution has no apt-get. Install Ubuntu (WSL with Ubuntu) or make a "
                                "Debian or Ubuntu distribution the default with wsl --set-default.")
            code, out = await ctx.run_process([wsl, "-u", "root", "-e", "sh", "-c", APT_CHECK], timeout=120, stream=False, show=False)
            distro, already = parse_apt_check(out)
            if already:
                programs.forget_wsl()
                return (f"smbclient is already installed in WSL{f' ({distro})' if distro else ''}, so nothing was installed. "
                        "NetworkTools runs rpcclient through WSL automatically.")
            await ctx.log("Installing Ubuntu's smbclient package (it includes rpcclient) as root inside WSL.")
            code, out = await ctx.run_process(rpcclient_wsl_argv(wsl), timeout=1800)
            if code != 0:
                raise ToolError(f"apt-get ended with code {code}. See the output above.")
            addons.record(ctx.db, "rpcclient_wsl", kind="apt", package=addons.APT_PACKAGE, distro=distro)
            programs.forget_wsl()
            if not programs.wsl_rpcclient(fresh=True):
                raise ToolError("smbclient installed, but rpcclient was not found in WSL afterwards.")
            return "rpcclient is ready in WSL. The Host dossier's null-session check now lists users and groups."
        if not shutil.which("winget"):
            raise ToolError("Windows Package Manager (winget) is not installed. Get App Installer from Microsoft Store "
                            f"({programs.WINGET_HELP}), or use the download link in Settings > Add-ons.")
        argv = winactions.winget_install_argv(item)
        if "--interactive" in argv:
            await ctx.log("The add-on's own setup window will open. Follow it to finish; this job waits for it.")
        code, out = await ctx.run_process(argv, timeout=1800)
        if winget_found_existing(out):
            return (f"{SHORT[item]} was already installed, so winget didn't install it again. NetworkTools only offers to "
                    "uninstall add-ons it installed itself.")
        if code != 0:
            raise ToolError(f"winget exited with code {code}. See the output above, or use the download link in Settings > Add-ons.")
        addons.record(ctx.db, item, **addons.winget_entry(item))
        return f"{SHORT[item]} installed. Restart NetworkTools if a tool still says it is missing."


    async def _install_wsl(self, ctx) -> str:
        wsl = programs.wsl_exe()
        if wsl:
            if programs.wsl_rpcclient(fresh=True):
                return "WSL already has rpcclient. Nothing to install."
            loop = asyncio.get_running_loop()
            distros = [d for d in (await loop.run_in_executor(None, addons.wsl_distros) or [])
                       if not d.lower().startswith("docker-desktop")]
            if distros:
                names = ", ".join(distros)
                await ctx.log(f"WSL already has: {names}")
                return (f"WSL is already installed with {names}, so there's nothing to install here. "
                        "Next: Install Samba tools in WSL.")
        # What was there before decides what NetworkTools may later offer to uninstall
        had_wsl = await asyncio.get_running_loop().run_in_executor(None, addons.wsl_package_present)
        fd, log_path = tempfile.mkstemp(prefix="wsl-install-", suffix=".log", dir=str(config.data_dir()))
        os.close(fd)
        await ctx.log("Windows asks for admin rights, then a PowerShell window shows the WSL and Ubuntu install. "
                      "This job waits for it and shows what it printed.")
        try:
            code, out = await ctx.run_process(wsl_install_argv(log_path), timeout=3600)
            text = read_wsl_log(log_path)
        finally:
            try:
                os.remove(log_path)
            except OSError:
                pass
        for line in text.splitlines():
            if line.strip():
                await ctx.log(f"wsl: {line.strip()}")
        programs.forget_wsl()
        advice = explain_wsl(text + "\n" + out)
        if advice == "already":
            return "Ubuntu is already installed in WSL. Next: Install Samba tools in WSL."
        if code != 0:
            last = next((ln.strip() for ln in reversed(text.splitlines()) if ln.strip()), "")
            reason = f" wsl said: {last}" if last else ""
            raise ToolError(f"wsl --install failed (code {code if code < 2**31 else code - 2**32}).{reason} "
                            f"{advice or 'See the output above.'}".strip())
        addons.record(ctx.db, "wsl", kind="wsl", distro="Ubuntu", wsl_added=not had_wsl)
        if advice and "restart" in advice.lower():
            return "WSL is installed but Windows needs a restart. Restart, open Ubuntu once from the Start menu, then install Samba tools in WSL."
        return ("WSL with Ubuntu is installed. Restart Windows if it asked, open Ubuntu once from the Start menu to choose "
                "a user name, then install Samba tools in WSL.")


register(InstallComponent())
