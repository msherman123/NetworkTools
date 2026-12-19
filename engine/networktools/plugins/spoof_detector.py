"""Spoofing detector: looks for name-poisoning tools (LLMNR / NBT-NS / mDNS), a gateway MAC that changed or is
shared (ARP spoofing), addresses used by two devices at once, and the IPv6 versions: rogue router advertisements,
neighbor-discovery spoofing, unexpected IPv6 DNS servers and unexpected DHCPv6 servers (spoof6.py)."""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path
from typing import Any

from .. import capture, config, netcheck, spoof, spoof6
from ..parsers import parse_neighbors
from . import register
from .base import Field, Tool

STATUS = {"ok": "OK", "warn": "Check", "bad": "Problem", "info": "Info"}
SETTING = "spoof_gateways"
SETTING6 = "spoof6_baseline"


class SpoofDetector(Tool):
    id = "spoof_detector"
    tagline = "Look for spoofing and name-poisoning attacks on the local network."
    section = "discover"
    order = 40
    subgroup = "Threats"
    name = "Spoofing detector"
    category = "Discovery"
    icon = "alert"
    basic = ["rounds", "ipv6"]
    extra_programs = ["wireshark", "npcap"]
    description = ("Checks the local network for name-poisoning tools that steal Windows password hashes (LLMNR, "
                   "NBT-NS, mDNS), a gateway whose MAC changed or is shared (ARP spoofing), duplicate addresses, and "
                   "the IPv6 attacks: rogue router advertisements, neighbor-discovery spoofing and unexpected DHCPv6 "
                   "or IPv6 DNS servers (mitm6).")
    fields = [
        Field("rounds", "Bait queries per protocol", "int", 3,
              help="Each round asks for a new random name that no real device has. Poisoning tools answer anyway."),
        Field("ipv6", "Check IPv6 too", "bool", True,
              help="Rogue router advertisements, neighbor-discovery spoofing and unexpected DHCPv6 or IPv6 DNS servers."),
        Field("listen", "Listen for IPv6 advertisements (seconds)", "int", 20,
              help="Needs Wireshark. Hears router advertisements and DHCPv6 answers that Windows ignored. 0 skips listening."),
        Field("trust_gateway", "Trust the current gateway", "bool", False,
              help="Use after replacing the router or adding a server: remembers the current gateway MAC, IPv6 routers, "
                   "IPv6 DNS servers and DHCPv6 servers as the right ones."),
        Field("alert", "Add an alert when something is found", "bool", True),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        loop = asyncio.get_running_loop()
        rounds = max(1, min(int(params.get("rounds") or 3), 10))
        rows: list[dict[str, str]] = []
        cols = [{"key": "check", "label": "Check"}, {"key": "status", "label": "Status", "kind": "status"},
                {"key": "result", "label": "Result"}, {"key": "detail", "label": "Details"}]

        async def show(live: bool = True) -> None:
            await ctx.table("Findings", cols, [{**r, "status": STATUS[r["status"]]} for r in rows], live=live)

        # 1. name-poisoning bait
        await ctx.log(f"Asking LLMNR, NBT-NS and mDNS for {rounds} random names that do not exist…")
        responders: dict[str, dict[str, Any]] = {}
        errors: dict[str, str] = {}
        do6 = bool(params.get("ipv6", True))
        total = rounds * 3 + 2 + (1 if do6 else 0)
        step = 0
        for r in range(rounds):
            name = spoof.bait_name()
            results = await asyncio.gather(*(loop.run_in_executor(None, spoof.probe, kind, name) for kind in ("LLMNR", "NBT-NS", "mDNS")))
            for kind, answers in zip(("LLMNR", "NBT-NS", "mDNS"), results):
                step += 1
                for a in answers:
                    if "error" in a:
                        errors[kind] = a["error"]
                        continue
                    hit = responders.setdefault(a["from"], {"protocols": set(), "names": set(), "answers": set()})
                    hit["protocols"].add(kind)
                    hit["names"].add(name)
                    hit["answers"].update(a["answers"])
                    await ctx.log(f"{a['from']} answered {kind} for {name} (which does not exist)")
            await ctx.progress(step, total, f"Bait round {r + 1} of {rounds}")
        if responders:
            for ip, h in sorted(responders.items()):
                rows.append({"check": "Name poisoning", "status": "bad",
                             "result": f"{ip} answers {', '.join(sorted(h['protocols']))} for names that do not exist",
                             "detail": "This is how Responder-style tools capture Windows password hashes. Find the device "
                                       "(Host dossier on " + ip + "), and turn off LLMNR and NetBIOS over TCP/IP on PCs "
                                       "(Hardening check)."})
        else:
            rows.append({"check": "Name poisoning", "status": "ok",
                         "result": f"No answers to {rounds * 3} bait queries", "detail": "No LLMNR, NBT-NS or mDNS poisoner seen."})
        for kind, err in errors.items():
            rows.append({"check": f"{kind} bait", "status": "info", "result": "Could not send", "detail": err[:200]})
        await show()

        # 2. gateway MAC
        gateways = await netcheck.default_gateways()
        for gw in gateways:
            ping = ["ping", "-n", "1", "-w", "1000", gw] if config.IS_WINDOWS else ["ping", "-c", "1", "-W", "1", gw]
            await netcheck.run(ping, 5)  # puts the gateway in the ARP table
        _, arp = await netcheck.run(["arp", "-a"] if config.IS_WINDOWS else ["ip", "neigh"])
        neighbors = parse_neighbors(arp)
        baseline: dict[str, str] = dict(ctx.db.get_setting(SETTING, {}) or {})
        changed = False
        for gw in gateways:
            for f in spoof.gateway_findings(gw, neighbors, {} if params.get("trust_gateway") else baseline):
                rows.append({"check": "Gateway MAC", **f})
            mac = next((n["mac"] for n in neighbors if n["ip"] == gw), "")
            if mac and (params.get("trust_gateway") or gw not in baseline):
                baseline[gw] = mac
                changed = True
        if not gateways:
            rows.append({"check": "Gateway MAC", "status": "info", "result": "No default gateway", "detail": ""})
        if changed:
            ctx.db.set_setting(SETTING, baseline)
        step += 1
        await ctx.progress(step, total, "Gateway checked")
        await show()

        # 3. duplicate addresses
        dups = spoof.duplicate_ips(ctx.db.query("SELECT ip, mac, last_seen FROM devices WHERE ip IS NOT NULL AND mac IS NOT NULL"))
        if config.IS_WINDOWS:
            try:
                mine = await ctx.powershell("@(Get-NetIPAddress -AddressState Duplicate -ErrorAction SilentlyContinue | "
                                            "Select-Object IPAddress, InterfaceAlias) | ConvertTo-Json", show=False)
            except Exception:
                mine = []
            for m in mine:
                if m.get("IPAddress"):
                    rows.append({"check": "Duplicate address", "status": "bad",
                                 "result": f"Windows reports this PC's {m['IPAddress']} is also used by another device",
                                 "detail": f"On {m.get('InterfaceAlias')}. Renew the DHCP lease (Network settings)."})
        for d in dups:
            rows.append({"check": "Duplicate address", "status": "warn", "result": f"{d['ip']} is used by {len(d['macs'])} devices",
                         "detail": ", ".join(d["macs"]) + ". Seen with both MACs within 15 minutes: a misconfigured device "
                                                         "or someone impersonating it."})
        if not dups and not any(r["check"] == "Duplicate address" for r in rows):
            rows.append({"check": "Duplicate address", "status": "ok", "result": "None seen",
                         "detail": "Based on devices found by discovery and Network watch."})
        step += 1
        await ctx.progress(step, total, "Duplicate addresses checked")
        await show()

        # 4. IPv6
        if do6:
            gw4_macs = {n["mac"] for n in neighbors if n["ip"] in gateways}
            try:
                found, details = await self.check_ipv6(ctx, params, gw4_macs, neighbors, gateways)
                rows.extend(found)
                if details:
                    await ctx.table("IPv6 routers and servers", [
                        {"key": "role", "label": "Role"}, {"key": "address", "label": "Address"}, {"key": "mac", "label": "MAC"},
                        {"key": "adapter", "label": "Adapter"}, {"key": "how", "label": "Seen by"},
                        {"key": "notes", "label": "Details"}], details, group="IPv6 details")
            except Exception as e:  # never lose the IPv4 results to an IPv6 problem
                rows.append({"check": "IPv6", "status": "info", "result": "IPv6 checks could not run", "detail": str(e)[:300]})
        await ctx.progress(total, total, "Done")
        await show(live=False)

        bad = [r for r in rows if r["status"] == "bad"]
        if bad and params.get("alert"):
            for r in bad:
                ctx.db.add_alert("spoof", r["result"], r["detail"], "bad", f"spoof:{r['result']}")
        warns = sum(1 for r in rows if r["status"] == "warn")
        if bad:
            return f"{len(bad)} problem{'s' if len(bad) != 1 else ''} found: " + bad[0]["result"]
        return f"Nothing suspicious" + (f" ({warns} to check)" if warns else "")


    # ---- IPv6 -----------------------------------------------------------------------------------------------------

    async def ipv6_state(self, ctx) -> dict[str, list[dict[str, Any]]]:
        if config.IS_WINDOWS:
            got = await ctx.powershell(spoof6.WINDOWS_SCRIPT, show=False, timeout=60)
            return spoof6.normalize_windows(got[0] if got and isinstance(got[0], dict) else {})

        async def j(*args: str) -> list:
            _, out = await netcheck.run(["ip", "-6", "-j", *args])
            try:
                v = json.loads(out or "[]")
                return v if isinstance(v, list) else []
            except ValueError:
                return []

        try:
            resolv = Path("/etc/resolv.conf").read_text(errors="replace")
        except OSError:
            resolv = ""
        return spoof6.normalize_linux(await j("route", "show", "default"), await j("neigh"), await j("addr"), resolv)

    async def listen(self, ctx, seconds: int, adapters: list[str]) -> tuple[list[dict[str, Any]], str]:
        """Hear router advertisements, neighbor advertisements and DHCPv6 answers with dumpcap for `seconds`."""
        exe = capture.find_dumpcap()
        if not exe or seconds <= 0:
            return [], "" if exe or seconds <= 0 else "missing"
        from .packet_capture import dumpcap_interfaces

        found = await asyncio.get_running_loop().run_in_executor(None, dumpcap_interfaces)
        real = [i for i in found if "loopback" not in i["name"].lower() and "etw" not in i["device"].lower()]
        pick = [i for i in real if i["name"] in adapters] or real[:1]
        if not pick:
            return [], "Wireshark could not list any interfaces (is Npcap installed?)"
        argv = [exe]
        for i in pick[:3]:
            argv += ["-i", i["device"]]
        argv += ["-f", spoof6.CAPTURE_FILTER, "-a", f"duration:{seconds}", "-w", "-", "-q"]
        await ctx.command(argv)
        kwargs: dict[str, Any] = {}
        if config.IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
        heard: list[dict[str, Any]] = []
        try:
            proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, **kwargs)
        except OSError as e:
            return [], str(e)
        reader = capture.CaptureReader()
        assert proc.stdout is not None
        try:
            while True:
                try:
                    chunk = await asyncio.wait_for(proc.stdout.read(65536), seconds + 10)
                except asyncio.TimeoutError:
                    break
                if not chunk or ctx.stopping:
                    break
                for raw in reader.feed(chunk):
                    h = spoof6.decode_frame(raw.linktype, raw.data)
                    if h:
                        heard.append(h)
        finally:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            await proc.wait()
        err = ""
        if not heard and proc.stderr is not None and proc.returncode not in (0, None, -9, 1):
            err = (await proc.stderr.read()).decode("utf-8", "replace").strip()[-300:]
        return heard, err

    async def check_ipv6(self, ctx, params: dict[str, Any], gw4_macs: set[str], arp4: list[dict[str, str]],
                         gateways4: list[str]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
        loop = asyncio.get_running_loop()
        await ctx.log("Checking IPv6: routers, neighbor cache, DNS servers and DHCPv6…")
        state = await self.ipv6_state(ctx)
        ifaces = [i for i in state["interfaces"] if i["index"]]
        if not ifaces and not state["addresses"]:
            return [{"check": "IPv6", "status": "info", "result": "IPv6 is turned off on this PC",
                     "detail": "No adapter has IPv6, so IPv6 attacks cannot reach this PC."}], []
        # adapters that carry traffic: the ones with an IPv6 router, else every connected one
        adapters = sorted({r["adapter"] for r in state["routes"]} or {i["adapter"] for i in ifaces})
        send_on = [i for i in ifaces if i["adapter"] in adapters] or ifaces
        seconds = max(0, min(int(params.get("listen") if params.get("listen") is not None else 20), 120))
        listen_task = asyncio.create_task(self.listen(ctx, seconds, adapters))
        await asyncio.sleep(1.5 if seconds and capture.find_dumpcap() else 0)  # let dumpcap start before we ask
        if await loop.run_in_executor(None, spoof6.router_solicit, send_on):
            await ctx.log("Asked routers to advertise (router solicitation).")
        await ctx.log(f"Sending a DHCPv6 test from a random client ID on {', '.join(i['adapter'] for i in send_on)}…")
        dhcp = await loop.run_in_executor(None, spoof6.dhcp6_probe, send_on, 4.0)
        if not dhcp["own_port"]:
            await ctx.log("UDP 546 is held by Windows' DHCP client; relying on the Wireshark listen for answers.")
        if seconds and capture.find_dumpcap():
            await ctx.log(f"Listening {seconds} s for router advertisements and DHCPv6 answers…")
        heard, listen_err = await listen_task
        if listen_err and listen_err != "missing":
            await ctx.log(f"Listen: {listen_err}")
        listened = bool(seconds) and not listen_err and bool(capture.find_dumpcap())
        state = await self.ipv6_state(ctx)  # answers above put the servers in the neighbor cache
        baseline = dict(ctx.db.get_setting(SETTING6, {}) or {})
        rows, details, new_base = spoof6.judge(state, gw4_macs=gw4_macs, arp4=arp4, gateways4=gateways4, heard=heard,
                                               dhcp=dhcp, baseline=baseline, trust=bool(params.get("trust_gateway")),
                                               listened=listened)
        if listen_err == "missing" and seconds:
            rows.append({"check": "IPv6 listen", "status": "info", "result": "Not listened: Wireshark is not installed",
                         "detail": "Without it only routers Windows accepted are checked. Install it in Settings > Add-ons."})
        elif listen_err:
            rows.append({"check": "IPv6 listen", "status": "info", "result": "Could not listen", "detail": listen_err})
        if new_base != baseline:
            ctx.db.set_setting(SETTING6, new_base)
        return rows, details


register(SpoofDetector())
