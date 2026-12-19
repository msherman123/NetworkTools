from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any

from .. import config, netnames, probes
from ..parsers import parse_ping
from . import register
from ._util import check_host, reverse_dns
from .base import Field, Tool, ToolError

MAX_SWEEP = 4096  # a /20
TIME_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.I)
TTL_RE = re.compile(r"ttl[=:]\s*(\d+)", re.I)
RANGE_RE = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s*-\s*(\d+(?:\.\d+\.\d+\.\d+)?)$")
# "Pinging example.com [93.184.216.34] with" (Windows) or "PING example.com (93.184.216.34) 56(84)" (Linux, macOS)
ADDR_RE = re.compile(r"^\s*ping(?:ing)?\s+\S+\s+[\[(]([0-9a-f.:]+)[\])]", re.I | re.M)


def parse_targets(text: str) -> tuple[str, list[str]] | None:
    """A network to sweep: CIDR (192.168.1.0/24) or a range (192.168.1.10-50 or 192.168.1.10-192.168.1.50).
    Returns (label, addresses), or None when the text is a single host."""
    text = (text or "").strip()
    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise ToolError(f"'{text}' is not a valid network. Use a form like 192.168.1.0/24") from None
        if net.version != 4:
            raise ToolError("Only IPv4 networks can be swept in this version")
        if net.num_addresses > MAX_SWEEP + 2:
            raise ToolError(f"{net} has {net.num_addresses:,} addresses; the limit is {MAX_SWEEP:,} (/20)")
        hosts = [str(h) for h in net.hosts()] if net.prefixlen < 31 else [str(h) for h in net]
        return str(net), hosts
    m = RANGE_RE.match(text)
    if m:
        try:
            start = ipaddress.IPv4Address(m[1])
            end_text = m[2] if "." in m[2] else m[1].rsplit(".", 1)[0] + "." + m[2]
            end = ipaddress.IPv4Address(end_text)
        except ValueError:
            raise ToolError(f"'{text}' is not a valid address range") from None
        if end < start:
            raise ToolError("The end of the range comes before the start")
        count = int(end) - int(start) + 1
        if count > MAX_SWEEP:
            raise ToolError(f"That range has {count:,} addresses; the limit is {MAX_SWEEP:,}")
        return f"{start}-{end}", [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]
    return None


def range_networks(addresses: list[str]) -> list[str]:
    """The smallest set of CIDR blocks that covers a list of consecutive addresses."""
    first, last = ipaddress.IPv4Address(addresses[0]), ipaddress.IPv4Address(addresses[-1])
    return [str(n) for n in ipaddress.summarize_address_range(first, last)]


class Series:
    """Reply times of a single-host ping run (None = no reply), with the summary the chart shows."""

    def __init__(self, host: str) -> None:
        import time

        self.host = host
        self.start = time.time()
        self.samples: list[tuple[float, float | None, int | None]] = []
        self.ip: str | None = None

    def add(self, ms: float | None, ttl: int | None = None) -> None:
        import time

        self.samples.append((round(time.time() - self.start, 2), ms, ttl))

    def note_addr(self, text: str) -> None:
        """Remember the address a name resolved to, from ping's first line."""
        if not self.ip:
            m = ADDR_RE.search(text)
            if m:
                self.ip = m[1]

    def loss(self) -> float:
        n = len(self.samples)
        return round(100 * sum(1 for _, v, _ in self.samples if v is None) / n, 1) if n else 0.0

    def out(self) -> dict[str, Any]:
        got = [v for _, v, _ in self.samples if v is not None]
        ttls = [t for _, v, t in self.samples if v is not None and t]
        ttl = max(set(ttls), key=ttls.count) if ttls else None
        jit = [abs(a - b) for a, b in zip(got, got[1:])]
        return {"host": self.host, "ip": self.ip or (self.host if re.match(r"^[0-9.]+$|:", self.host) else None),
                "ttl": ttl, "os": probes.ttl_short(ttl) if ttl else None, "start": self.start, "sent": len(self.samples), "received": len(got), "loss": self.loss(),
                "min": round(min(got), 1) if got else None, "max": round(max(got), 1) if got else None,
                "avg": round(sum(got) / len(got), 1) if got else None,
                "jitter": round(sum(jit) / len(jit), 1) if jit else None,
                "samples": [[t, v, ttl] for t, v, ttl in self.samples[-3600:]]}


class Ping(Tool):
    id = "ping"
    tagline = "Check whether a host answers and how fast, or sweep a whole range."
    section = "troubleshoot"
    order = 10
    basic = ['host', 'count']
    subgroup = "Path"
    name = "Ping"
    category = "Troubleshooting"
    icon = "pulse"
    view = "ping"
    stoppable = True
    description = ("Checks whether a host answers and how long replies take, with a latency chart; keep pinging until "
                   "you press Stop. Enter a network or range instead to sweep it and list every address that answers.")
    fields = [
        Field("host", "Host, IP address or network", required=True,
              placeholder="192.168.1.1, example.com, 192.168.1.0/24 or 192.168.1.10-50",
              help="A single host is pinged repeatedly. A network (CIDR) or range is swept: each address is pinged "
                   "once. Sweeps cover up to 4,096 addresses."),
        Field("count", "Number of pings (single host)", "int", 4, help="0 = keep pinging until you press Stop"),
        Field("interval", "Seconds between pings (keep pinging)", "int", 1, show_if={"count": [0, "0"]}),
        Field("timeout", "Wait for each reply (ms)", "int", 800),
        Field("resolve_names", "Look up names of hosts that answer (sweep)", "bool", True),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        sweep = parse_targets(params["host"])
        if sweep:
            return await self._sweep(ctx, params, *sweep)
        host = check_host(params["host"])
        if params.get("count") in (0, "0"):
            return await self._continuous(ctx, params, host)
        count = max(1, min(int(params["count"] or 4), 500))
        argv = ["ping", "-n", str(count), host] if config.IS_WINDOWS else ["ping", "-c", str(count), host]
        cols = [
            {"key": "host", "label": "Host"}, {"key": "received", "label": "Replies"},
            {"key": "loss", "label": "Loss"}, {"key": "min", "label": "Min"},
            {"key": "avg", "label": "Average"}, {"key": "max", "label": "Max"},
        ]

        def row(r: dict[str, Any], seen: int) -> dict[str, Any]:
            return {
                "host": host, "received": f"{r['received']} of {r['sent'] or seen or count}",
                "loss": f"{r['loss_pct']}%" if r["loss_pct"] is not None else "—",
                "min": f"{r['min_ms']} ms" if r["min_ms"] is not None else "—",
                "avg": f"{r['avg_ms']} ms" if r["avg_ms"] is not None else "—",
                "max": f"{r['max_ms']} ms" if r["max_ms"] is not None else "—",
            }

        so_far: list[str] = []
        series = Series(host)

        async def on_line(line: str) -> None:
            # each reply (or timeout) line updates the table while ping is still running
            so_far.append(line)
            series.note_addr(line)
            if TTL_RE.search(line) or re.search(r"timed out|unreachable|no answer", line, re.I):
                ttl_m = TTL_RE.search(line)
                t = TIME_RE.search(line) if ttl_m else None
                series.add(float(t[1]) if t else (0.5 if ttl_m else None), int(ttl_m[1]) if ttl_m else None)
                await ctx.data("ping", series.out(), live=True)
                seen = sum(1 for x in so_far if TTL_RE.search(x) or re.search(r"timed out|unreachable|no answer", x, re.I))
                await ctx.progress(seen, count, f"{seen} of {count} sent")
                # the chart shows these figures; the table stays for exports
                await ctx.table("Result", cols, [row(parse_ping("\n".join(so_far)), seen)], hidden=True)

        _, output = await ctx.run_process(argv, timeout=count * 5 + 10, on_line=on_line)
        r = parse_ping(output)
        if series.samples:
            await ctx.data("ping", series.out())
        await ctx.table("Result", cols, [row(r, count)], hidden=bool(series.samples))
        if r["received"] == 0:
            return f"No replies from {host}"
        return f"{r['received']} of {r['sent'] or count} replies from {host}, average {r['avg_ms']} ms"

    async def _continuous(self, ctx, params: dict[str, Any], host: str) -> str:
        """One ping at a time until Stop (or 24 hours), drawing the chart as replies come in."""
        import time

        wait = max(100, min(int(params["timeout"] or 800), 5000))
        every = max(1, min(int(params.get("interval") or 1), 3600))
        argv = (["ping", "-n", "1", "-w", str(wait), host] if config.IS_WINDOWS
                else ["ping", "-c", "1", "-W", str(max(1, round(wait / 1000))), host])
        await ctx.command(argv)
        await ctx.log(f"Pinging {host} every {every} s until you press Stop.")
        series = Series(host)
        end = time.time() + 86400
        while not ctx.stopping and time.time() < end:
            started = time.monotonic()
            try:
                code, out = await ctx.run_process(argv, stream=False, timeout=wait / 1000 + 5, show=False)
            except asyncio.TimeoutError:
                code, out = 1, ""
            ttl = TTL_RE.search(out)
            t = TIME_RE.search(out)
            ms = (float(t[1]) if t else 0.5) if code == 0 and ttl else None
            series.note_addr(out)
            series.add(ms, int(ttl[1]) if ttl else None)
            n = len(series.samples)
            await ctx.log(f"Reply from {host}: {t[1] if t else '<1'} ms" if ms is not None else f"No reply from {host}")
            await ctx.progress(n, 0, f"{n:,} sent · {series.loss()}% lost")
            await ctx.data("ping", series.out(), live=True)
            if await ctx.sleep_or_stop(max(0.0, every - (time.monotonic() - started))):
                break
        out = series.out()
        await ctx.data("ping", out)
        await ctx.table("Result", [{"key": "host", "label": "Host"}, {"key": "received", "label": "Replies"},
                                   {"key": "loss", "label": "Loss"}, {"key": "min", "label": "Min"}, {"key": "avg", "label": "Average"},
                                   {"key": "max", "label": "Max"}, {"key": "jitter", "label": "Jitter"}],
                        [{"host": host, "received": f"{out['received']} of {out['sent']}", "loss": f"{out['loss']}%",
                          **{k: f"{out[k]} ms" if out[k] is not None else "—" for k in ("min", "avg", "max", "jitter")}}],
                        hidden=bool(out["sent"]))
        if not out["received"]:
            return f"No replies from {host} in {out['sent']} pings"
        return f"{out['received']} of {out['sent']} replies from {host}, average {out['avg']} ms, {out['loss']}% lost"

    async def _sweep(self, ctx, params: dict[str, Any], label: str, hosts: list[str]) -> str:
        wait = max(100, min(int(params["timeout"] or 800), 5000))
        argv_one = (["ping", "-n", "1", "-w", str(wait), "{ip}"] if config.IS_WINDOWS
                    else ["ping", "-c", "1", "-W", str(max(1, round(wait / 1000))), "{ip}"])
        await ctx.command([a if a != "{ip}" else f"<each of {len(hosts):,} addresses in {label}>" for a in argv_one])
        await ctx.log(f"Sweeping {len(hosts):,} addresses in {label}…")
        sem = asyncio.Semaphore(64)
        alive: dict[str, dict[str, Any]] = {}
        names: dict[str, str | None] = {}
        looking: set[str] = set()
        done = 0
        title = f"Hosts that answered in {label}"
        cols = [
            {"key": "ip", "label": "IP address"}, {"key": "name", "label": "Name"},
            {"key": "time", "label": "Reply time"}, {"key": "ttl", "label": "TTL"}, {"key": "os", "label": "Likely OS"},
        ]

        async def grid(live: bool = True) -> None:
            """The sweep as a map of every address (the view draws one cell per address, coloured when it answered)."""
            await ctx.data("ping_sweep", {
                "label": label, "first": hosts[0], "total": len(hosts), "done": done, "running": live,
                "alive": {ip: {"ms": r["ms"], "ttl": r["ttl"], "os": probes.ttl_short(r["ttl"]) or None,
                               "name": names.get(ip), "looking": ip in looking} for ip, r in alive.items()},
            }, live=live)

        def rows_now() -> list[dict[str, Any]]:
            rows = []
            for ip in sorted(alive, key=lambda a: ipaddress.ip_address(a)):
                r = alive[ip]
                ms = r["ms"]
                rows.append({"ip": ip, "name": "Looking up…" if ip in looking else (names.get(ip) or "—"),
                             "time": "<1 ms" if ms is not None and ms < 1 else (f"{ms:g} ms" if ms is not None else "—"),
                             "ttl": str(r["ttl"]), "os": probes.ttl_short(r["ttl"]) or "—"})
            return rows

        async def probe(ip: str) -> None:
            nonlocal done
            async with sem:
                try:
                    code, out = await ctx.run_process([a if a != "{ip}" else ip for a in argv_one], stream=False,
                                                      timeout=wait / 1000 + 5, show=False)
                except asyncio.TimeoutError:
                    code, out = 1, ""
                # Windows ping can exit 0 for "Destination host unreachable"; require a real reply
                ttl = TTL_RE.search(out)
                if code == 0 and ttl:
                    t = TIME_RE.search(out)
                    alive[ip] = {"ms": float(t[1]) if t else None, "ttl": int(ttl[1])}
                    await ctx.log(f"{ip} replied" + (f" in {t[1]} ms" if t else ""))
                    await ctx.table(title, cols, rows_now(), live=True)
                done += 1
                if done % 16 == 0 or done == len(hosts):
                    await ctx.progress(done, len(hosts), f"{len(alive)} replied")
                    await grid()

        await asyncio.gather(*(probe(h) for h in hosts))
        found = sorted(alive, key=lambda ip: ipaddress.ip_address(ip))
        await ctx.table(title, cols, rows_now())

        if params["resolve_names"] and found:
            await ctx.log("Looking up names (DNS, mDNS and NetBIOS)…")
            looking.update(found)

            async def name_of(ip: str) -> None:
                rd, ln = await asyncio.gather(reverse_dns(ip), netnames.best_name(ip))
                friendly = (ln.get("name") or rd or "")
                names[ip] = (friendly.removesuffix(".local") or None) if friendly else None
                looking.discard(ip)
                await ctx.table(title, cols, rows_now(), live=True)
                await grid()

            await asyncio.gather(*(name_of(ip) for ip in found))

        rows = rows_now()
        for ip in found:
            ctx.db.upsert_device({"ip": ip, "hostname": names.get(ip)}, "LAN")
        await grid(live=False)
        await ctx.table(title, cols, rows)
        return f"{len(found)} of {len(hosts):,} addresses in {label} answered"


register(Ping())
