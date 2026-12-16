"""Traceroute with a route map: the hops to a host, then repeated pings to every hop for latency, jitter
and loss, plus who owns each hop (ASN, network name, country) and its DNS name."""

from __future__ import annotations

import asyncio
import shutil
from typing import Any

from .. import config, netinfo
from ..parsers import parse_ping, parse_traceroute
from . import register
from ._util import check_host, resolve, reverse_dns
from .base import Field, Tool, ToolError


def hop_scope(ip: str | None) -> str:
    if not ip:
        return "none"
    return "public" if netinfo.is_public(ip) else "private"


def build_route(hops: list[dict[str, Any]], pings: dict[str, dict[str, Any]], owners: dict[str, dict[str, Any]],
                names: dict[str, str | None], target_ip: str) -> dict[str, Any]:
    """Merge traceroute hops with ping stats and owner info, and explain where loss really starts."""
    out = []
    for h in hops:
        ip = h["address"]
        p = pings.get(ip or "", {})
        o = owners.get(ip or "", {}) or {}
        times = p.get("times_ms") or []
        jitter = round(sum(abs(a - b) for a, b in zip(times, times[1:])) / (len(times) - 1), 1) if len(times) > 1 else None
        out.append({
            "hop": h["hop"], "ip": ip, "name": names.get(ip or "") or None, "scope": hop_scope(ip),
            "tracert_ms": h["avg_ms"], "sent": p.get("sent"), "received": p.get("received"),
            "loss_pct": p.get("loss_pct"), "min_ms": p.get("min_ms"), "avg_ms": p.get("avg_ms") if p else h["avg_ms"],
            "max_ms": p.get("max_ms"), "jitter_ms": jitter,
            "asn": o.get("asn"), "as_name": o.get("as_name"), "country": o.get("country"), "prefix": o.get("prefix"),
            "note": "",
        })
    # Loss at a middle hop that later hops do not share is the router de-prioritising pings to itself,
    # not real loss on the path. Real loss carries on to every hop after it.
    answered = [x for x in out if x["loss_pct"] is not None]
    for i, x in enumerate(answered):
        if not x["loss_pct"]:
            continue
        later = [y["loss_pct"] for y in answered[i + 1:]]
        if later and min(later) < x["loss_pct"] * 0.5:
            x["note"] = "Probably rate limiting on this router (later hops do not lose packets)"
        elif not (answered[i - 1]["loss_pct"] if i else 0):
            x["note"] = "Loss starts here and carries on to the destination" if later else "Loss at the destination"
    for x in out:
        if x["ip"] is None:
            x["note"] = "No reply (this router does not answer traceroute)"
    # network owners along the way, in order, merged when consecutive hops share one
    path: list[dict[str, Any]] = []
    for x in out:
        if not x["ip"]:
            continue
        label = (x["as_name"] or f"AS{x['asn']}") if x["asn"] else ("Private network" if x["scope"] == "private" else "Unknown")
        if path and path[-1]["label"] == label:
            path[-1]["hops"].append(x["hop"])
        else:
            path.append({"label": label, "asn": x["asn"], "country": x["country"], "hops": [x["hop"]]})
    last = out[-1] if out else None
    reached = bool(last and last["ip"] == target_ip)
    return {"hops": out, "networks": path, "reached": reached,
            "final_ms": last["avg_ms"] if reached and last else None,
            "countries": list(dict.fromkeys(x["country"] for x in out if x["country"]))}


def compare_routes(old: list[dict[str, Any]], new: list[dict[str, Any]]) -> dict[str, Any]:
    """Hop-by-hop differences between an earlier route and this one."""
    before = {h["hop"]: h for h in old}
    after = {h["hop"]: h for h in new}
    rows = []
    for n in sorted(set(before) | set(after)):
        b, a = before.get(n) or {}, after.get(n) or {}
        bip, aip = b.get("ip"), a.get("ip")
        bms, ams = b.get("avg_ms"), a.get("avg_ms")
        if bip != aip:
            change = "added" if not b else "gone" if not a else "different router"
        elif bms is not None and ams is not None and ams - bms >= max(10, bms * 0.5):
            change = "slower"
        elif bms is not None and ams is not None and bms - ams >= max(10, ams * 0.5):
            change = "faster"
        elif (b.get("loss_pct") or 0) < 5 <= (a.get("loss_pct") or 0):
            change = "new loss"
        else:
            change = ""
        rows.append({"hop": n, "before": bip, "after": aip, "before_ms": bms, "after_ms": ams,
                     "before_loss": b.get("loss_pct"), "after_loss": a.get("loss_pct"), "change": change})
    changed = [r for r in rows if r["change"]]
    path_changed = any(r["change"] in ("added", "gone", "different router") for r in rows)
    return {"rows": rows, "changed": len(changed), "path_changed": path_changed}


def parse_nmap_trace(xml_text: str) -> list[dict[str, Any]]:
    """Hops from the <trace> element of `nmap --traceroute -oX` output."""
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    out = []
    for hop in root.iter("hop"):
        try:
            ttl = int(hop.get("ttl", "0"))
        except ValueError:
            continue
        rtt = hop.get("rtt")
        out.append({"hop": ttl, "address": hop.get("ipaddr"), "avg_ms": round(float(rtt), 1) if rtt else None})
    known = {h["hop"] for h in out}
    for n in range(1, max(known, default=0)):
        if n not in known:  # nmap leaves out hops that did not answer
            out.append({"hop": n, "address": None, "avg_ms": None})
    return sorted(out, key=lambda h: h["hop"])


class Traceroute(Tool):
    id = "traceroute"
    extra_programs = ["nmap"]
    tagline = "Map the path to a host hop by hop, with latency and who owns each hop."
    section = "troubleshoot"
    order = 20
    basic = ['host', 'method', 'port']
    subgroup = "Path"
    name = "Traceroute"
    category = "Troubleshooting"
    icon = "route"
    view = "route"
    description = ("Maps the path from this PC to a host: every hop with latency, jitter and packet loss, and who owns "
                   "it (network name, ASN and country).")
    fields = [
        Field("host", "Host or IP address", required=True, placeholder="8.8.8.8"),
        Field("method", "Probe with", "select", "icmp",
              [{"value": "icmp", "label": "ICMP (standard traceroute)"},
               {"value": "tcp", "label": "TCP to a port (gets through firewalls that drop ICMP; needs Nmap and admin)"}]),
        Field("port", "TCP port", "int", 443, show_if={"method": ["tcp"]}),
        Field("max_hops", "Maximum hops", "int", 30),
        Field("probes", "Pings to each hop", "int", 10, help="More pings give a truer loss figure. All hops are pinged at once."),
        Field("owners", "Look up who owns each hop (ASN, network, country)", "bool", True,
              help="Asks Team Cymru's public DNS service, for public addresses only"),
        Field("names", "Look up DNS names of hops", "bool", True),
    ]

    def status(self) -> tuple[bool, str]:
        if not config.IS_WINDOWS and not shutil.which("traceroute"):
            return False, "Install traceroute"
        return True, "Ready"

    async def run(self, ctx, params: dict[str, Any]) -> str:
        host = check_host(params["host"])
        target_ip = await resolve(host)
        max_hops = max(1, min(int(params["max_hops"] or 30), 64))
        tcp_port = 0
        if params.get("method") == "tcp":
            tcp_port = int(params.get("port") or 443)
            if not 0 < tcp_port < 65536:
                raise ToolError("The TCP port must be between 1 and 65535")
        method_label = f"TCP {tcp_port}" if tcp_port else "ICMP"
        probes = max(1, min(int(params.get("probes") or 10), 100))
        if config.IS_WINDOWS:
            argv = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", target_ip]
        else:
            argv = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", target_ip]
        one = (["ping", "-n", str(probes), "-w", "1000", "{hop}"] if config.IS_WINDOWS
               else ["ping", "-c", str(probes), "-W", "1", "-i", "0.2", "{hop}"])
        hops: list[dict[str, Any]] = []
        pings: dict[str, dict[str, Any]] = {}
        owners: dict[str, dict[str, Any]] = {}
        names: dict[str, str | None] = {}
        pending: set[str] = set()
        tasks: list[asyncio.Task] = []
        sem = asyncio.Semaphore(16)
        state = {"tracing": True}

        def snapshot() -> dict[str, Any]:
            route = build_route(hops, pings, owners, names, target_ip)
            for h in route["hops"]:
                h["measuring"] = bool(h["ip"] and h["ip"] in pending)
            route.update({"target": host, "target_ip": target_ip, "probes": probes, "method": method_label,
                          "running": state["tracing"] or bool(pending), "tracing": state["tracing"]})
            return route

        async def measure(ip: str) -> None:
            """Ping one hop and look up who owns it, as soon as traceroute finds it."""
            async def ping() -> None:
                async with sem:
                    try:
                        _, out = await ctx.run_process([a if a != "{hop}" else ip for a in one], stream=False,
                                                       show=False, timeout=probes * 2 + 10)
                    except asyncio.TimeoutError:
                        out = ""
                pings[ip] = parse_ping(out)

            async def lookup() -> None:
                if params.get("owners", True) and netinfo.is_public(ip):
                    owners[ip] = await netinfo.asn_lookup(ip) or {}
                if params.get("names", True):
                    names[ip] = await reverse_dns(ip)
                await ctx.data("route", snapshot(), live=True)

            try:
                await asyncio.gather(ping(), lookup())
            finally:
                pending.discard(ip)
                await ctx.data("route", snapshot(), live=True)

        async def on_line(line: str) -> None:
            found = parse_traceroute(line)
            if not found:
                return
            hop = found[0]
            hops[:] = [h for h in hops if h["hop"] != hop["hop"]] + [hop]
            ip = hop["address"]
            if ip and ip not in pending and ip not in pings:
                pending.add(ip)
                tasks.append(asyncio.create_task(measure(ip)))
            await ctx.progress(len(hops), max_hops, f"Hop {hop['hop']}: {ip or 'no reply'}")
            await ctx.data("route", snapshot())  # every new hop shows at once

        if config.IS_WINDOWS:
            argv = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", target_ip]
        else:
            argv = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", target_ip]
        await ctx.progress(0, max_hops, "Finding the hops")
        try:
            if tcp_port:
                for hop in await self._tcp_hops(ctx, target_ip, tcp_port, max_hops):
                    hops.append(hop)
                    ip = hop["address"]
                    if ip and ip not in pending and ip not in pings:
                        pending.add(ip)
                        tasks.append(asyncio.create_task(measure(ip)))
                await ctx.data("route", snapshot())
            else:
                await ctx.run_process(argv, timeout=max_hops * 12 + 15, on_line=on_line)
            await ctx.command([a if a != "{hop}" else "<each hop, as soon as it is found>" for a in one])
            state["tracing"] = False
            if pending:
                await ctx.progress(1, 2, f"Pinging {len(pending)} hops {probes} times each")
            await asyncio.gather(*tasks)
        finally:
            for t in tasks:
                t.cancel()
        route = snapshot()
        prev = ctx.db.previous_data(self.id, "route", ctx.job_id, {"host": params["host"]})
        if prev and (prev[1] or {}).get("hops"):
            job, old = prev
            route["compare"] = {"job_id": job["id"], "when": job["started"], "method": old.get("method", "ICMP"),
                                **compare_routes(old["hops"], route["hops"])}
        await ctx.data("route", route)
        nets = " → ".join(n["label"] for n in route["networks"])
        cmp = route.get("compare")
        if cmp and cmp["path_changed"]:
            nets += " · path changed since last time"
        if route["reached"]:
            return f"{len(hops)} hops to {host}, {route['final_ms']} ms · {nets}"
        return f"{host} not reached in {len(hops)} hops · {nets}"


    async def _tcp_hops(self, ctx, target_ip: str, port: int, max_hops: int) -> list[dict[str, Any]]:
        """TCP traceroute with Nmap: SYN probes to the port, so firewalls that drop ICMP and UDP still show the path."""
        import os
        import tempfile

        from .port_scan import find_nmap

        nmap = find_nmap()
        if not nmap:
            raise ToolError("TCP traceroute uses Nmap. Install it from Settings > Add-ons, or choose ICMP.")
        if not config.is_admin():
            raise ToolError("TCP traceroute needs administrator rights (Nmap sends raw SYN packets). Use Restart as "
                            "administrator in Settings > Add-ons, or choose ICMP.")
        fd, xml_path = tempfile.mkstemp(prefix="trace-", suffix=".xml", dir=str(config.data_dir()))
        os.close(fd)
        argv = [nmap, "-sS", "-Pn", "-n", "-p", str(port), "--traceroute", "--max-retries", "1", "-oX", xml_path, target_ip]
        try:
            code, _ = await ctx.run_process(argv, timeout=max_hops * 10 + 60)
            with open(xml_path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        finally:
            try:
                os.unlink(xml_path)
            except OSError:
                pass
        hops = [h for h in parse_nmap_trace(text[text.find("<?xml"):] if "<?xml" in text else text) if h["hop"] <= max_hops]
        if code != 0 and not hops:
            raise ToolError(f"Nmap failed (exit code {code})")
        if not hops:
            await ctx.log("Nmap found no hops (the host may be on this network, or the port is filtered).")
        return hops


register(Traceroute())
