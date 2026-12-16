from __future__ import annotations

import asyncio
import shutil
from typing import Any

from .. import addons, programs
from . import register
from .base import Field, Tool, ToolError


class UninstallAddon(Tool):
    """Removes an add-on that Install add-ons put on this PC. Started from Settings > Add-ons > Installed, which only
    lists add-ons NetworkTools recorded as its own; anything else is refused here too."""

    id = "uninstall_addon"
    name = "Uninstall add-on"
    tagline = "Remove an add-on that NetworkTools installed."
    category = "Utilities"
    section = "utilities"
    icon = "trash"
    nav = False  # started from Settings > Add-ons > Installed
    raw_open = True
    windows_only = True
    description = ("Uninstalls an add-on that NetworkTools installed: winget packages with winget uninstall, the Samba tools "
                   "with apt-get remove inside WSL, and WSL with Ubuntu by unregistering the distribution (which deletes "
                   "everything inside it) and, optionally, wsl --uninstall.")
    fields = [
        Field("item", "Add-on", "select", "", [{"value": k, "label": v} for k, v in addons.NAMES.items()], required=True),
        Field("remove_wsl", "Also uninstall WSL itself", "bool", False, show_if={"item": ["wsl"]},
              help="Only when NetworkTools installed WSL and no other Linux distribution uses it."),
        Field("confirm_delete", "I understand the Ubuntu distribution and all its files are deleted", "bool", False,
              show_if={"item": ["wsl"]}),
        Field("autoremove", "Also remove packages that were only needed by smbclient", "bool", True,
              show_if={"item": ["rpcclient_wsl"]}),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        item = params["item"]
        name = addons.NAMES.get(item, item)
        entry = addons.load(ctx.db).get(item)
        if not entry:
            raise ToolError(f"NetworkTools didn't install {name}, so it won't uninstall it. "
                            "Use Windows Settings > Apps > Installed apps instead.")
        loop = asyncio.get_running_loop()
        kind = entry.get("kind")

        if kind == "winget":
            if not shutil.which("winget"):
                raise ToolError("Windows Package Manager (winget) is not installed, so it can't uninstall. "
                                "Use Windows Settings > Apps > Installed apps instead.")
            step = addons.plan(item, entry)[0]
            if item in addons.INTERACTIVE_UNINSTALL:
                await ctx.log(f"{name}'s own uninstall window opens. Follow it to finish; this job waits for it.")
            if item == "wireshark":
                await ctx.log("Wireshark's uninstaller asks whether to remove Npcap too. Nmap also uses Npcap, so keep it if you use Nmap.")
            code, out = await ctx.run_process(step["argv"], timeout=1800)
            low = out.lower()
            if "no installed package found" in low:
                addons.forget(ctx.db, item)
                return f"{name} was already gone, so NetworkTools removed it from the Installed list."
            if code != 0:
                raise ToolError(f"winget uninstall ended with code {code}. See the output above. "
                                "You can also remove it in Windows Settings > Apps > Installed apps.")
            addons.forget(ctx.db, item)
            return f"{name} is uninstalled. Tools that used it show how to get it again."

        wsl = programs.wsl_exe()
        if not wsl:
            addons.forget(ctx.db, item)
            if item == "rpcclient_wsl":
                addons.forget(ctx.db, "rpcclient_wsl")
            return f"WSL is no longer on this PC, so {name} is already gone. NetworkTools removed it from the Installed list."

        if kind == "apt":
            distros = await loop.run_in_executor(None, addons.wsl_distros)
            if entry.get("distro") and distros is not None and not addons.has_distro(distros, entry["distro"]):
                addons.forget(ctx.db, item)
                return f"The {entry['distro']} distribution is gone, and smbclient with it. Removed from the Installed list."
            step = addons.plan(item, entry, autoremove=bool(params.get("autoremove", True)))[0]
            await ctx.log(f"Removing {addons.APT_PACKAGE} as root inside WSL. Nothing else in the distribution is touched"
                          + (", apart from packages installed only for it." if params.get("autoremove", True) else "."))
            code, out = await ctx.run_process(step["argv"], timeout=1800)
            if code != 0:
                raise ToolError(f"apt-get ended with code {code}. See the output above.")
            addons.forget(ctx.db, item)
            programs.forget_wsl()
            return "The Samba tools are removed from WSL. The Host dossier's null-session check no longer lists users and groups."

        if kind == "wsl":
            if not params.get("confirm_delete"):
                raise ToolError("Unregistering deletes the Ubuntu distribution and every file inside it. "
                                "Tick the confirmation box to go ahead.")
            distro = entry.get("distro") or "Ubuntu"
            distros = await loop.run_in_executor(None, addons.wsl_distros)
            others = [d for d in (distros or []) if d.lower() != distro.lower()]
            remove_wsl = bool(params.get("remove_wsl"))
            if remove_wsl and not entry.get("wsl_added"):
                raise ToolError("WSL was already on this PC before NetworkTools installed Ubuntu, so it won't uninstall WSL. "
                                "Untick Also uninstall WSL itself.")
            if remove_wsl and others:
                raise ToolError(f"Other Linux distributions still use WSL ({', '.join(others)}), so it won't uninstall WSL. "
                                "Untick Also uninstall WSL itself.")
            steps = addons.plan(item, entry, remove_wsl=remove_wsl)
            done = []
            for step in steps:
                if step["argv"][1:2] == ["--unregister"] and distros is not None and not addons.has_distro(distros, distro):
                    await ctx.log(f"{distro} is not registered in WSL any more. Skipping the unregister step.")
                    continue
                await ctx.log(step["label"] + (". Windows asks for admin rights." if step["admin"] else "."))
                code, out = await ctx.run_process(step["argv"], timeout=1800)
                if code != 0:
                    if step["admin"]:
                        raise ToolError(f"wsl --uninstall ended with code {code}. If you said no to the admin prompt, run it "
                                        "again. Older WSL versions can't uninstall themselves: turn off Windows Subsystem for "
                                        "Linux in Windows Features instead.")
                    if "--unregister" in step["argv"]:
                        raise ToolError(f"wsl --unregister ended with code {code}. See the output above.")
                    await ctx.log("That step didn't finish. It only matters if an Ubuntu app is still in the Start menu.")
                done.append(step["label"])
            addons.forget(ctx.db, "wsl")
            addons.forget(ctx.db, "rpcclient_wsl")  # the Samba tools lived inside that distribution
            programs.forget_wsl()
            tail = (" WSL itself is uninstalled. Windows may ask you to restart." if remove_wsl
                    else " WSL itself is still installed." + (" Other distributions are untouched." if others else ""))
            return f"The {distro} distribution is unregistered and its files are deleted.{tail}"

        raise ToolError(f"Don't know how to uninstall {name}")


register(UninstallAddon())
