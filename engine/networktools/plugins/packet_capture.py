"""Packet capture and analyzer: capture on an interface, then show protocols, conversations, the Windows
process behind each conversation, DNS lookups and DHCP. The capture is kept as a pcapng file to save or
open in Wireshark.

Two capture engines:
  * Wireshark's dumpcap (with Npcap): pick the interface, live counts while it runs, no admin needed.
  * Windows' built-in pktmon: always present on Windows 10 2004+, needs admin, all network cards at once.
"""

from __future__ import annotations

import asyncio
import subprocess
import time
from typing import Any

from .. import capture, config
from . import register
from .base import Field, Tool, ToolError

ENGINES = [{"value": "auto", "label": "Automatic (Wireshark if installed, otherwise Windows pktmon)"},
           {"value": "dumpcap", "label": "Wireshark dumpcap (needs Wireshark + Npcap)"},
           {"value": "pktmon", "label": "Windows pktmon (built in, needs admin)"}]

_iface_cache: tuple[float, list[dict[str, str]]] = (0.0, [])


def dumpcap_interfaces() -> list[dict[str, str]]:
    global _iface_cache
    ts, cached = _iface_cache
    if cached and time.time() - ts < 60:
        return cached
    exe = capture.find_dumpcap()
    if not exe:
        return []
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    try:
        out = subprocess.run([exe, "-D"], capture_output=True, text=True, timeout=15, errors="replace", **kwargs).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    found = capture.parse_dumpcap_interfaces(out)
    _iface_cache = (time.time(), found)
    return found


def _size(n: float) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


class PacketCapture(Tool):
    id = "packet_capture"
    needs_programs = ["wireshark", "npcap"]
    tagline = "Record network traffic and see which programs it belongs to."
    section = "capture"
    order = 10
    basic = ['interface', 'host', 'process', 'duration']
    subgroup = "Capture"
    name = "Packet capture"
    category = "Forensics"
    icon = "capture"
    view = "capture"
    stoppable = True
    description = ("Captures traffic on a network interface, then shows protocols, conversations, DNS lookups and "
                   "which Windows program each conversation belongs to. Saves a pcapng file for Wireshark.")
    admin_note = ("With Wireshark installed, capture works as a standard user. Without it, Windows pktmon is used, "
                  "which needs NetworkTools started as administrator.")
    fields = [
        Field("engine", "Capture engine", "select", "auto", ENGINES),
        Field("interface", "Interface", "select", "", [],
              help="Wireshark engine only. pktmon captures on all network cards.", show_if={"engine": ["auto", "dumpcap"]}),
        Field("duration", "Stop after (seconds)", "int", 60, help="0 = keep capturing until you press Stop"),
        Field("max_packets", "Stop after this many packets", "int", 200000),
        Field("host", "Only this host or subnet", placeholder="192.168.1.10 or 10.0.0.0/24"),
        Field("port", "Only this port", "int", None, placeholder="443"),
        Field("protocol", "Only this protocol", "select", "", [{"value": k, "label": k.upper() or "Any"} for k in capture.PROTOCOLS]),
        Field("bpf", "Advanced capture filter (BPF)", placeholder="tcp[tcpflags] & tcp-syn != 0",
              help="Wireshark engine only. Combined with the fields above using AND.", show_if={"engine": ["auto", "dumpcap"]}),
        Field("process", "Only traffic of this program", placeholder="chrome.exe or a PID",
              help="Captures everything, then keeps only conversations that belong to this program in the saved file "
                   "and results. Matching is by the ports the program has open while the capture runs."),
    ]

    def _engine(self, want: str) -> str | None:
        if want in ("auto", "dumpcap") and capture.find_dumpcap():
            return "dumpcap"
        if want in ("auto", "pktmon") and capture.find_pktmon():
            return "pktmon"
        return None

    def setup_addon(self) -> str | None:
        return "npcap" if capture.find_dumpcap() else "wireshark"

    def status(self) -> tuple[bool, str]:
        if capture.find_dumpcap():
            if config.IS_WINDOWS and not dumpcap_interfaces():
                return True, ("Ready with Windows pktmon (needs admin). Wireshark is installed but no interfaces were "
                              "found: install Npcap from Settings > Add-ons.") if capture.find_pktmon() else \
                    (False, "Wireshark is installed, but the Npcap capture driver is missing.")
            return True, "Ready (Wireshark dumpcap)"
        if capture.find_pktmon():
            if not config.is_admin():
                return True, ("Ready with Windows pktmon, which needs NetworkTools started as administrator. Install "
                              "Wireshark (Settings > Add-ons) to capture as a standard user and pick interfaces.")
            return True, "Ready (Windows pktmon). Install Wireshark to pick an interface and see live counts."
        return False, "Needs Wireshark, which includes the capture program and the Npcap driver."

    def describe(self) -> dict[str, Any]:
        d = super().describe()
        ifaces = dumpcap_interfaces()
        for f in d["fields"]:
            if f["name"] == "interface":
                f["options"] = [{"value": i["device"], "label": f"{i['name']}"} for i in ifaces] or \
                    [{"value": "", "label": "All network cards (pktmon)"}]
                f["default"] = f["options"][0]["value"]
        return d

    async def run(self, ctx, params: dict[str, Any]) -> str:
        engine = self._engine(params["engine"])
        if engine is None:
            raise ToolError("No capture engine is available. Install Wireshark from Settings > Add-ons.")
        try:
            bpf = capture.build_bpf(params.get("host") or "", params.get("port"), params.get("protocol") or "",
                                    params.get("bpf") or "" if engine == "dumpcap" else "")
        except ValueError as e:
            raise ToolError(str(e)) from None
        duration = max(0, int(params.get("duration") or 0))
        max_packets = max(1, min(int(params.get("max_packets") or 200000), 2_000_000))
        process = (params.get("process") or "").strip()
        path = capture.capture_path(ctx.job_id)
        loop = asyncio.get_running_loop()
        an = capture.Analyzer(local=await loop.run_in_executor(None, capture.local_ips))
        await loop.run_in_executor(None, capture.sample_ports, an.ports)

        if engine == "dumpcap":
            await self._dumpcap(ctx, params, bpf, duration, max_packets, path, an)
        else:
            await self._pktmon(ctx, params, duration, path, an)
            await ctx.log("Reading the capture file…")
            an2 = capture.Analyzer(local=an.local, ports=an.ports)
            await loop.run_in_executor(None, _feed_file, an2, path, max_packets)
            an = an2

        result = an.result()
        result["engine"] = "Wireshark dumpcap" if engine == "dumpcap" else "Windows pktmon"
        result["file"] = str(path)
        result["file_size"] = path.stat().st_size if path.exists() else 0
        result["filter"] = bpf
        if process:
            keep = [c for c in result["conversations"] if capture.conversation_matches(c, process)]
            result["process_filter"] = process
            result["conversations"] = keep
            result["conversation_count"] = len(keep)
            result["processes"] = [p for p in result["processes"] if capture.conversation_matches(p, process)]
            kept = await loop.run_in_executor(None, _filter_file, path, an, process)
            result["packets_kept"] = kept
            result["file_size"] = path.stat().st_size if path.exists() else 0
            await ctx.log(f"Kept {kept} packets that belong to {process} in the saved file.")
        await ctx.data("capture", result)
        top = ", ".join(p["process"] for p in result["processes"][:3] if p["pid"])
        return (f"{result['packets']:,} packets, {_size(result['bytes'])}, {result['conversation_count']} conversations"
                + (f" · top: {top}" if top else ""))

    async def _dumpcap(self, ctx, params, bpf, duration, max_packets, path, an) -> None:
        exe = capture.find_dumpcap()
        assert exe
        iface = params.get("interface") or ""
        if not iface:
            ifaces = dumpcap_interfaces()
            if not ifaces:
                raise ToolError("Wireshark could not list any interfaces. Install Npcap from Settings > Add-ons, "
                                "or start NetworkTools as administrator if Npcap is limited to admins.")
            iface = ifaces[0]["device"]
        if iface.startswith("-") or len(iface) > 200:
            raise ToolError("That interface name is not valid")
        argv = [exe, "-i", iface, "-w", "-", "-q", "-c", str(max_packets)]
        if duration:
            argv += ["-a", f"duration:{duration}"]
        if bpf:
            argv += ["-f", bpf]
        await ctx.command(argv)
        kwargs: dict[str, Any] = {}
        if config.IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
        proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, **kwargs)
        reader = capture.CaptureReader()
        started = time.time()
        next_tick = started + 1
        loop = asyncio.get_running_loop()
        stopped_by_user = False
        try:
            with open(path, "wb") as out:
                assert proc.stdout is not None
                while True:
                    try:
                        chunk = await asyncio.wait_for(proc.stdout.read(65536), 0.5)
                    except asyncio.TimeoutError:
                        chunk = None
                    if chunk == b"":
                        break
                    if chunk:
                        out.write(chunk)
                        try:
                            for raw in reader.feed(chunk):
                                an.add(capture.decode(raw))
                        except ValueError as e:
                            await ctx.log(f"Could not read the stream: {e}")
                    if ctx.stopping and proc.returncode is None and not stopped_by_user:
                        stopped_by_user = True
                        await ctx.log("Stopping the capture…")
                        proc.terminate()
                    if time.time() >= next_tick:
                        next_tick = time.time() + 2
                        await loop.run_in_executor(None, capture.sample_ports, an.ports)
                        elapsed = int(time.time() - started)
                        await ctx.progress(elapsed, duration or 0, f"{an.packets:,} packets · {_size(an.bytes)} · {elapsed} s")
                        await ctx.data("capture_live", an.live())
        except asyncio.CancelledError:
            if proc.returncode is None:
                proc.kill()
            raise
        code = await proc.wait()
        err = (await proc.stderr.read()).decode("utf-8", "replace").strip() if proc.stderr else ""
        if err:
            for line in err.splitlines()[-8:]:
                if line.strip() and not line.startswith("Capturing on"):
                    await ctx.log(line)
        if an.packets == 0 and code not in (0, None) and not stopped_by_user:
            low = err.lower()
            if "permission" in low or "access" in low or "denied" in low:
                raise ToolError("Npcap refused to capture. Npcap may be limited to administrators: start NetworkTools "
                                "as administrator, or reinstall Npcap without 'Restrict Npcap driver's access to Administrators only'.")
            raise ToolError(f"The capture program stopped with code {code}. See the output above.")

    async def _pktmon(self, ctx, params, duration, path, an) -> None:
        if not config.is_admin():
            raise ToolError("Windows pktmon needs administrator rights. Start NetworkTools as administrator, or install "
                            "Wireshark from Settings > Add-ons to capture as a standard user.")
        exe = capture.find_pktmon()
        assert exe
        etl = path.with_suffix(".etl")
        await ctx.run_process([exe, "stop"], stream=False, timeout=30)
        await ctx.run_process([exe, "filter", "remove"], stream=False, timeout=30)
        for args in _pktmon_filters(params):
            code, out = await ctx.run_process([exe, "filter", "add", *args], timeout=30)
            if code != 0:
                raise ToolError(f"pktmon would not accept the filter: {out[-300:]}")
        code, out = await ctx.run_process([exe, "start", "--capture", "--comp", "nics", "--pkt-size", "0", "-f", str(etl)], timeout=60)
        if code != 0:
            raise ToolError(f"pktmon could not start (code {code}). See the output above.")
        started = time.time()
        loop = asyncio.get_running_loop()
        try:
            while True:
                elapsed = time.time() - started
                if duration and elapsed >= duration:
                    break
                if await ctx.sleep_or_stop(2):
                    await ctx.log("Stopping the capture…")
                    break
                await loop.run_in_executor(None, capture.sample_ports, an.ports)
                size = etl.stat().st_size if etl.exists() else 0
                await ctx.progress(int(elapsed), duration or 0, f"{_size(size)} captured · {int(elapsed)} s")
        finally:
            await ctx.run_process([exe, "stop"], stream=False, timeout=120)
            await ctx.run_process([exe, "filter", "remove"], stream=False, timeout=30)
        code, out = await ctx.run_process([exe, "etl2pcap", str(etl), "--out", str(path)], stream=False, timeout=600)
        if code != 0 or not path.exists():
            raise ToolError(f"Converting the capture to pcapng failed (code {code}): {out[-300:]}")
        try:
            etl.unlink()
        except OSError:
            pass


def _pktmon_filters(params: dict[str, Any]) -> list[list[str]]:
    """pktmon filters for the simple fields (pktmon has no BPF)."""
    args: list[str] = []
    host = (params.get("host") or "").strip()
    if host:
        args += ["-i", host]
    if params.get("port"):
        args += ["-p", str(int(params["port"]))]
    proto = params.get("protocol") or ""
    if proto in ("tcp", "udp", "icmp"):
        args += ["-t", proto.upper()]
    elif proto in ("dns",):
        args += ["-p", "53"] if "-p" not in args else []
    elif proto == "arp":
        args += ["-d", "ARP"]
    return [["NetworkTools", *args]] if args else []


def _feed_file(an: capture.Analyzer, path, max_packets: int) -> None:
    for i, raw in enumerate(capture.read_file(path)):
        if i >= max_packets:
            break
        an.add(capture.decode(raw))


def _filter_file(path, an: capture.Analyzer, process: str) -> int:
    """Rewrite the capture keeping only packets of conversations that belong to the program."""
    keep_keys = set()
    for key, c in an.convs.items():
        proc = an.process_for(c)
        if capture.conversation_matches({"pid": proc[0] if proc else None, "process": proc[1] if proc else ""}, process):
            keep_keys.add(key)
    kept = []
    for raw in capture.read_file(path):
        p = capture.decode(raw)
        if not (p.src and p.dst and p.proto):
            continue
        if capture.conv_key(p)[0] in keep_keys:
            kept.append(raw)
    linktypes = {r.linktype for r in kept}
    out = path.with_name(path.stem + "-filtered.pcap")
    if len(linktypes) <= 1:
        capture.write_pcap(out, kept)
        path.unlink()
        out.rename(path)  # same name, so Save and Open in Wireshark use the filtered file (Wireshark reads pcap fine)
    return len(kept)


register(PacketCapture())
