"""Network watch: flags devices that appear on the network for the first time, and DHCP servers that are not
the ones you expect (a rogue DHCP server can hand out a gateway or DNS server that intercepts traffic).

Two sources, used together:
  * this PC's ARP table, read every 30 seconds (always works, no extra software);
  * passive listening for ARP and DHCP packets with Wireshark's dumpcap (needs Wireshark + Npcap). This is
    what sees DHCP servers, and it notices devices the moment they ask for an address.
"""

from __future__ import annotations

import asyncio
import logging
import re
import subprocess
import time
from typing import Any, Awaitable, Callable

from . import capture, config, oui
from .db import Database
from .parsers import parse_neighbors

log = logging.getLogger("networktools.watch")

DEFAULTS = {"enabled": False, "interface": "", "known_dhcp": [], "alert_new_devices": True, "alert_dhcp": True,
            "baseline_done": False}
FILTER = "arp or (udp and (port 67 or port 68))"


def parse_ipconfig_dhcp(output: str) -> list[str]:
    """DHCP servers this PC got its addresses from, from `ipconfig /all` (English Windows)."""
    return list(dict.fromkeys(re.findall(r"DHCP Server[ .]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", output)))


def _run(argv: list[str], timeout: float = 20) -> str:
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    try:
        r = subprocess.run(argv, capture_output=True, timeout=timeout, **kwargs)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout.decode("oem" if config.IS_WINDOWS else "utf-8", "replace")


def own_dhcp_servers() -> list[str]:
    return parse_ipconfig_dhcp(_run(["ipconfig", "/all"])) if config.IS_WINDOWS else []


class NetworkWatch:
    def __init__(self, db: Database, broadcast: Callable[[dict[str, Any]], Awaitable[None]]):
        self.db = db
        self.broadcast = broadcast
        self.task: asyncio.Task[None] | None = None
        self.listener: asyncio.Task[None] | None = None
        self.proc: asyncio.subprocess.Process | None = None
        self.status: dict[str, Any] = {}
        self.dhcp_servers: dict[str, dict[str, Any]] = {}
        self._dhcp_alerted: dict[str, float] = {}
        self._reset_status()

    def _reset_status(self) -> None:
        self.status = {"running": False, "listening": False, "started": None, "packets": 0, "arp_polls": 0,
                       "new_devices": 0, "last_error": "", "command": ""}

    # ---- settings ------------------------------------------------------------
    def settings(self) -> dict[str, Any]:
        return {**DEFAULTS, **(self.db.get_setting("watch", {}) or {})}

    async def configure(self, changes: dict[str, Any]) -> dict[str, Any]:
        s = {**self.settings(), **{k: v for k, v in changes.items() if k in DEFAULTS and k != "baseline_done"}}
        if s["enabled"] and not s["known_dhcp"]:
            s["known_dhcp"] = await asyncio.get_running_loop().run_in_executor(None, own_dhcp_servers)
        self.db.set_setting("watch", s)
        await self.restart()
        return s

    def describe(self) -> dict[str, Any]:
        return {"settings": self.settings(), "status": self.status, "passive_available": bool(capture.find_dumpcap()),
                "dhcp_servers": sorted(self.dhcp_servers.values(), key=lambda d: -d["last"])}

    # ---- lifecycle --------------------------------------------------------------
    async def restart(self) -> None:
        await self.stop()
        if self.settings()["enabled"]:
            self.start()

    def start(self) -> None:
        self._reset_status()
        self.status.update(running=True, started=time.time())
        self.task = asyncio.create_task(self._poll_loop())
        if capture.find_dumpcap():
            self.listener = asyncio.create_task(self._listen())

    async def stop(self) -> None:
        for t in (self.task, self.listener):
            if t:
                t.cancel()
        await asyncio.gather(*(t for t in (self.task, self.listener) if t), return_exceptions=True)
        if self.proc and self.proc.returncode is None:
            self.proc.kill()
        self.task = self.listener = self.proc = None
        self.status.update(running=False, listening=False)

    # ---- new devices -----------------------------------------------------------
    def _known(self, mac: str, ip: str = "") -> bool:
        keys = [f"mac:{mac.lower()}"] + ([f"ip:{ip}"] if ip else [])
        return bool(self.db.query(f"SELECT 1 FROM devices WHERE key IN ({','.join('?' * len(keys))}) LIMIT 1", keys))

    async def saw_device(self, ip: str, mac: str, how: str, hostname: str = "") -> None:
        mac = mac.upper().replace("-", ":")
        if not mac or mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") or int(mac[:2], 16) & 1:
            return
        if self._known(mac, ip if ip and ip != "0.0.0.0" else ""):
            return
        vendor = oui.lookup(mac) if oui.available() else None
        dev = self.db.upsert_device({"ip": ip if ip and ip != "0.0.0.0" else None, "mac": mac, "vendor": vendor,
                                     "hostname": hostname or None, "kind": None, "name": None}, "LAN")
        self.status["new_devices"] += 1
        settings = self.settings()
        if not settings["baseline_done"] or not settings["alert_new_devices"]:
            return
        what = ", ".join(x for x in (hostname, vendor) if x) or "unknown maker"
        alert = self.db.add_alert("watch", f"New device on the network: {ip or mac}",
                                  f"{mac} ({what}) was seen for the first time ({how}).", "warn", f"newdev:{mac}",
                                  {"device_id": dev["id"], "ip": ip, "mac": mac})
        await self.broadcast({"type": "alert", "alert": alert})
        await self.broadcast({"type": "devices_changed"})

    async def poll_arp(self) -> None:
        argv = ["arp", "-a"] if config.IS_WINDOWS else ["ip", "neigh"]
        out = await asyncio.get_running_loop().run_in_executor(None, _run, argv)
        for n in parse_neighbors(out):
            await self.saw_device(n["ip"], n["mac"], "in this PC's ARP table")
        self.status["arp_polls"] += 1
        s = self.settings()
        if not s["baseline_done"]:  # the first look only learns what is already there
            s["baseline_done"] = True
            self.db.set_setting("watch", s)

    async def _poll_loop(self) -> None:
        while True:
            try:
                await self.poll_arp()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                log.exception("ARP poll failed")
                self.status["last_error"] = f"ARP table: {e}"
            await asyncio.sleep(30)

    # ---- DHCP ------------------------------------------------------------------
    async def saw_dhcp(self, p: capture.Packet) -> None:
        d = p.dhcp or {}
        if d.get("type") in ("Discover", "Request", "Inform") and d.get("client_mac"):
            await self.saw_device(d.get("yiaddr") or p.src, d["client_mac"], f"asking for an address (DHCP {d['type']})",
                                  d.get("hostname") or "")
            return
        if d.get("type") not in ("Offer", "ACK", "NAK"):
            return
        server = d.get("server_id") or p.src
        now = time.time()
        entry = self.dhcp_servers.setdefault(server, {"ip": server, "mac": p.src_mac, "first": now, "last": now, "count": 0,
                                                      "router": d.get("router"), "dns": d.get("dns"), "known": False})
        entry.update(last=now, router=d.get("router") or entry["router"], dns=d.get("dns") or entry["dns"])
        entry["count"] += 1
        s = self.settings()
        if not s["known_dhcp"]:  # nothing configured: the first server seen becomes the expected one
            s["known_dhcp"] = [server]
            self.db.set_setting("watch", s)
            alert = self.db.add_alert("watch", f"Learned DHCP server {server}",
                                      f"No expected DHCP server was set, so {server} is now the expected one. Any other DHCP "
                                      "server will raise an alert. Change this under Monitor > Network watch.", "ok",
                                      f"dhcp:{server}", {"server": server})
            await self.broadcast({"type": "alert", "alert": alert})
        entry["known"] = server in s["known_dhcp"]
        if entry["known"] or not s["alert_dhcp"]:
            return
        if now - self._dhcp_alerted.get(server, 0) < 3600:
            return
        self._dhcp_alerted[server] = now
        gw = f" It hands out gateway {entry['router']}" if entry["router"] else ""
        dns = f" and DNS {', '.join(entry['dns'])}" if entry["dns"] else ""
        expected = ", ".join(s["known_dhcp"]) or "none set"
        alert = self.db.add_alert("watch", f"Unexpected DHCP server: {server}",
                                  f"{server} ({p.src_mac or 'unknown MAC'}) sent a DHCP {d['type']}.{gw}{dns}{'.' if gw else ''} "
                                  f"Expected DHCP servers: {expected}. If this one is legitimate, mark it as known.",
                                  "bad", f"dhcp:{server}", {"server": server, "mac": p.src_mac})
        await self.broadcast({"type": "alert", "alert": alert})

    async def handle(self, p: capture.Packet) -> None:
        self.status["packets"] += 1
        if p.dhcp:
            await self.saw_dhcp(p)
        elif p.arp:
            await self.saw_device(p.arp["sender_ip"], p.arp["sender_mac"], "announcing itself with ARP")

    async def _listen(self) -> None:
        exe = capture.find_dumpcap()
        iface = self.settings()["interface"]
        if not iface:
            from .plugins.packet_capture import dumpcap_interfaces

            found = await asyncio.get_running_loop().run_in_executor(None, dumpcap_interfaces)
            real = [i for i in found if "loopback" not in i["name"].lower() and "etw" not in i["device"].lower()]
            if not real:
                self.status["last_error"] = "Wireshark could not list any interfaces (is Npcap installed?)"
                return
            iface = real[0]["device"]
        argv = [exe or "dumpcap", "-i", iface, "-f", FILTER, "-w", "-", "-q"]
        self.status["command"] = subprocess.list2cmdline(argv)
        self.status["interface"] = iface
        kwargs: dict[str, Any] = {}
        if config.IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
        while True:
            try:
                self.proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE,
                                                                 stderr=asyncio.subprocess.PIPE, **kwargs)
                self.status["listening"] = True
                reader = capture.CaptureReader()
                assert self.proc.stdout is not None
                while chunk := await self.proc.stdout.read(65536):
                    for raw in reader.feed(chunk):
                        await self.handle(capture.decode(raw))
                await self.proc.wait()
                err = (await self.proc.stderr.read()).decode("utf-8", "replace").strip() if self.proc.stderr else ""
                self.status.update(listening=False, last_error=f"Listener stopped: {err[-300:] or 'code ' + str(self.proc.returncode)}")
            except asyncio.CancelledError:
                if self.proc and self.proc.returncode is None:
                    self.proc.kill()
                raise
            except Exception as e:
                log.exception("listener failed")
                self.status.update(listening=False, last_error=f"Listener: {e}")
            await asyncio.sleep(15)  # try again (for example after the network adapter came back)
