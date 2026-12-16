from __future__ import annotations

import shutil
from typing import Any

from .. import programs, winactions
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


def wsl_install_argv() -> list[str]:
    """wsl --install -d Ubuntu needs admin rights: Start-Process -Verb RunAs shows Windows' admin prompt and a
    console window with the progress, then hands back the exit code."""
    script = ("$p = Start-Process -FilePath wsl.exe -ArgumentList '--install','-d','Ubuntu' -Verb RunAs -Wait -PassThru; "
              "exit $p.ExitCode")
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]


def rpcclient_wsl_argv(wsl: str) -> list[str]:
    """Ubuntu's smbclient package holds rpcclient. As root (wsl -u root), apt asks for no password."""
    return [wsl, "-u", "root", "-e", "sh", "-c", APT_SMBCLIENT]


class InstallComponent(Tool):
    id = "install_component"
    tagline = "Install the optional programs that unlock more features."
    section = "utilities"
    order = 90
    subgroup = "Consoles and add-ons"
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
            if programs.wsl_exe() and programs.wsl_rpcclient(fresh=True):
                return "WSL already has rpcclient. Nothing to install."
            await ctx.log("Windows asks for admin rights, then a console window shows the WSL and Ubuntu install. "
                          "This job waits for it. Windows may ask you to restart afterwards.")
            code, out = await ctx.run_process(wsl_install_argv(), timeout=3600)
            if code != 0:
                raise ToolError(f"wsl --install ended with code {code}. If you said no to the admin prompt, run it again.")
            programs.forget_wsl()
            return ("WSL with Ubuntu is installed. Restart Windows if it asked, open Ubuntu once from the Start menu to choose "
                    "a user name, then install Samba tools in WSL.")
        if item == "rpcclient_wsl":
            wsl = programs.wsl_exe()
            if not wsl:
                raise ToolError("WSL is not installed. Install WSL with Ubuntu first.")
            code, out = await ctx.run_process([wsl, "-u", "root", "-e", "sh", "-c", "command -v apt-get"], timeout=120)
            if code != 0 or "apt-get" not in out:
                raise ToolError("Your default WSL distribution has no apt-get. Install Ubuntu (WSL with Ubuntu) or make a "
                                "Debian or Ubuntu distribution the default with wsl --set-default.")
            await ctx.log("Installing Ubuntu's smbclient package (it includes rpcclient) as root inside WSL.")
            code, out = await ctx.run_process(rpcclient_wsl_argv(wsl), timeout=1800)
            if code != 0:
                raise ToolError(f"apt-get ended with code {code}. See the output above.")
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
        if code != 0 and "already installed" not in out.lower():
            raise ToolError(f"winget exited with code {code}. See the output above, or use the download link in Settings > Add-ons.")
        return f"{SHORT[item]} installed. Restart NetworkTools if a tool still says it is missing."


register(InstallComponent())
