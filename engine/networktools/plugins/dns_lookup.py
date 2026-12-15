"""DNS toolkit: lookups against any resolver with comparison, a propagation check, a DNS leak test, and the
history of names this PC looked up (Windows DNS cache and, optionally, the DNS-Client event log with the
process that asked)."""

from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype
import dns.resolver
import dns.reversename

from .. import config, netinfo
from . import register
from ._util import check_host
from .base import Field, Tool, ToolError

TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "SRV", "CAA", "PTR", "DS", "DNSKEY", "HTTPS"]

# well-known public resolvers, spread over operators and countries
PUBLIC = [
    ("Cloudflare", "1.1.1.1", "Global"), ("Google", "8.8.8.8", "Global"), ("Quad9", "9.9.9.9", "Global"),
    ("OpenDNS (Cisco)", "208.67.222.222", "US"), ("Level3 / Lumen", "4.2.2.1", "US"), ("Hurricane Electric", "74.82.42.42", "US"),
    ("Neustar UltraDNS", "64.6.64.6", "US"), ("Comodo Secure", "8.26.56.26", "US"), ("Control D", "76.76.2.0", "CA"),
    ("AdGuard", "94.140.14.14", "CY"), ("DNS.WATCH", "84.200.69.80", "DE"), ("CleanBrowsing", "185.228.168.9", "Global"),
    ("Yandex", "77.88.8.8", "RU"), ("Alibaba", "223.5.5.5", "CN"), ("114DNS", "114.114.114.114", "CN"),
    ("NextDNS", "45.90.28.0", "Global"),
]
RESOLVER_CHOICES = [{"value": "system", "label": "This PC's resolver"}] + \
    [{"value": ip, "label": f"{name} ({ip})"} for name, ip, _ in PUBLIC[:6]] + \
    [{"value": "custom", "label": "Another server (type it below)"}, {"value": "compare", "label": "Compare: this PC + 6 public resolvers"}]


def _qname(name: str, rtype: str):
    if rtype == "PTR":
        try:
            return dns.reversename.from_address(name)
        except Exception:
            raise ToolError("A PTR lookup needs an IP address") from None
    return name


def answer_rows(ans) -> tuple[list[str], int | None]:
    values = sorted(a.to_text() for a in ans)
    return values, (ans.rrset.ttl if ans.rrset is not None else None)


async def query(server: str | None, name: str, rtype: str, tcp: bool = False, timeout: float = 4.0) -> dict[str, Any]:
    """Ask one resolver (None = this PC's). Returns values, ttl, time and a status word."""
    def go() -> dict[str, Any]:
        r = dns.resolver.Resolver(configure=server is None)
        if server:
            host, _, port = server.partition("#")
            r.nameservers = [host]
            if port:
                r.port = int(port)
        r.lifetime = timeout
        start = time.perf_counter()
        try:
            ans = r.resolve(_qname(name, rtype), rtype, tcp=tcp, raise_on_no_answer=False)
            ms = round((time.perf_counter() - start) * 1000, 1)
            if ans.rrset is None:
                return {"status": "no records", "values": [], "ttl": None, "ms": ms, "server": ans.nameserver}
            values, ttl = answer_rows(ans)
            return {"status": "ok", "values": values, "ttl": ttl, "ms": ms, "server": ans.nameserver}
        except dns.resolver.NXDOMAIN:
            return {"status": "does not exist", "values": [], "ttl": None, "ms": round((time.perf_counter() - start) * 1000, 1)}
        except dns.exception.Timeout:
            return {"status": "timed out", "values": [], "ttl": None, "ms": None}
        except dns.resolver.NoNameservers as e:
            return {"status": "refused or failed", "values": [], "ttl": None, "ms": None, "error": str(e)[:200]}
        except ToolError:
            raise
        except Exception as e:  # malformed answers, unreachable servers
            return {"status": "error", "values": [], "ttl": None, "ms": None, "error": str(e)[:200]}
    return await asyncio.get_running_loop().run_in_executor(None, go)


ANSWERED = ("ok", "does not exist", "no records")


def _key(r: dict[str, Any]) -> tuple:
    return (r["status"], tuple(r["values"]))


def agreement(results: list[dict[str, Any]]) -> tuple[list[str] | None, int]:
    """The most common answer (a list of values, or ['does not exist'] / ['no records']) and how many gave it.
    Timeouts and errors are not answers, so they never count as agreeing or differing."""
    counts: dict[tuple, int] = {}
    for r in results:
        if r["status"] in ANSWERED:
            counts[_key(r)] = counts.get(_key(r), 0) + 1
    if not counts:
        return None, 0
    (status, values), n = max(counts.items(), key=lambda kv: kv[1])
    return (list(values) if status == "ok" else [status]), n


def differs(r: dict[str, Any], common: list[str] | None) -> bool:
    if common is None or r["status"] not in ANSWERED:
        return False
    mine = r["values"] if r["status"] == "ok" else [r["status"]]
    return mine != common


def _server(value: str) -> str:
    """An IP address, optionally with a port as in dig: 192.168.1.1#5353."""
    host, _, port = value.strip().partition("#")
    try:
        ip = str(ipaddress.ip_address(host))
        if port and not 0 < int(port) < 65536:
            raise ValueError
    except ValueError:
        raise ToolError(f"'{value}' is not a DNS server IP address (add a port like this: 192.168.1.1#5353)") from None
    return f"{ip}#{int(port)}" if port else ip


class DnsLookup(Tool):
    id = "dns_lookup"
    tagline = "Look up any DNS record and compare the answers different servers give."
    section = "dns"
    order = 10
    basic = ['name', 'rtype']
    name = "DNS lookup"
    category = "DNS"
    icon = "globe"
    view = "dns"
    description = "Looks up any record type against this PC's resolver, a public resolver or any server you name, and compares answers side by side."
    fields = [
        Field("name", "Name or IP address", required=True, placeholder="example.com"),
        Field("rtype", "Record type", "select", "A", [{"value": t, "label": t} for t in TYPES],
              help="PTR does a reverse lookup of an IP address"),
        Field("resolver", "Ask", "select", "system", RESOLVER_CHOICES),
        Field("server", "Other DNS server(s)", placeholder="192.168.1.1, 10.0.0.53#5353",
              help="For 'Another server', or extra servers to add to a comparison. Add #port for a non-standard port.", show_if={"resolver": ["custom", "compare"]}),
        Field("tcp", "Use TCP instead of UDP", "bool", False),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        name = check_host(params["name"])
        rtype = params["rtype"]
        mode = params["resolver"]
        extra = [_server(s) for s in (params.get("server") or "").replace(";", ",").split(",") if s.strip()]
        if mode == "custom" and not extra:
            raise ToolError("Type the DNS server to ask")
        targets: list[tuple[str, str | None]] = []
        if mode == "compare":
            targets = [("This PC's resolver", None)] + [(f"{n} ({ip})", ip) for n, ip, _ in PUBLIC[:6]]
        elif mode == "system":
            targets = [("This PC's resolver", None)]
        elif mode != "custom":
            targets = [(next((f"{n} ({ip})" for n, ip, _ in PUBLIC if ip == mode), mode), mode)]
        targets += [(f"{s} (yours)", s) for s in extra]
        await ctx.log(f"Asking {len(targets)} resolver(s) for {rtype} {name}" + (" over TCP" if params.get("tcp") else ""))
        results = await asyncio.gather(*(query(ip, name, rtype, bool(params.get("tcp"))) for _, ip in targets))
        rows = [{"resolver": label, "ip": ip or (r.get("server") or "system"), **r} for (label, ip), r in zip(targets, results)]
        common, n = agreement(rows)
        for r in rows:
            r["differs"] = differs(r, common)
        await ctx.data("dns", {"mode": "lookup", "name": name, "rtype": rtype, "rows": rows, "common": common, "agree": n})
        oks = [r for r in rows if r["status"] == "ok"]
        if len(rows) > 1:
            diff = sum(1 for r in rows if r["differs"])
            return f"{rtype} {name}: {n} of {len(rows)} resolvers agree" + (f", {diff} differ" if diff else "")
        return f"{rtype} {name}: " + (", ".join(oks[0]["values"][:3]) if oks else rows[0]["status"])


class DnsPropagation(Tool):
    id = "dns_propagation"
    tagline = "Check whether a DNS change has reached resolvers around the world."
    section = "dns"
    order = 20
    basic = ['name', 'rtype']
    name = "DNS propagation"
    category = "DNS"
    icon = "globe"
    view = "dns"
    description = ("Checks a record on the domain's own (authoritative) name servers and on 16 public resolvers around "
                   "the world, to see whether a change has spread everywhere.")
    fields = [
        Field("name", "Name", required=True, placeholder="www.example.com"),
        Field("rtype", "Record type", "select", "A", [{"value": t, "label": t} for t in TYPES if t != "PTR"]),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        name = check_host(params["name"])
        rtype = params["rtype"]
        await ctx.progress(0, 2, "Finding the domain's own name servers")
        auth = await authoritative(name)
        await ctx.log("Authoritative servers: " + (", ".join(f"{h} ({ip})" for h, ip in auth) or "none found"))
        await ctx.progress(1, 2, f"Asking {len(auth) + len(PUBLIC)} servers")
        auth_results = await asyncio.gather(*(direct(ip, name, rtype) for _, ip in auth))
        pub_results = await asyncio.gather(*(query(ip, name, rtype) for _, ip, _ in PUBLIC))
        rows = [{"resolver": f"{h} (authoritative)", "ip": ip, "where": "Authoritative", **r}
                for (h, ip), r in zip(auth, auth_results)]
        rows += [{"resolver": n, "ip": ip, "where": where, **r} for (n, ip, where), r in zip(PUBLIC, pub_results)]
        truth, _ = agreement([r for r in rows if r["where"] == "Authoritative"])
        if truth is None:
            truth, _ = agreement(rows)
        for r in rows:
            r["differs"] = differs(r, truth)
        public = [r for r in rows if r["where"] != "Authoritative"]
        matched = sum(1 for r in public if r["status"] in ANSWERED and not r["differs"])
        await ctx.data("dns", {"mode": "propagation", "name": name, "rtype": rtype, "rows": rows, "common": truth,
                               "agree": matched, "total": len(public)})
        return f"{rtype} {name}: {matched} of {len(public)} public resolvers match the authoritative answer"


async def authoritative(name: str) -> list[tuple[str, str]]:
    """(host, ip) of the name servers for the zone that holds name."""
    def go() -> list[tuple[str, str]]:
        r = dns.resolver.Resolver()
        r.lifetime = 5
        try:
            zone = dns.resolver.zone_for_name(name, resolver=r)
            ns = sorted(a.to_text().rstrip(".") for a in r.resolve(zone, "NS"))
        except Exception:
            return []
        out = []
        for host in ns[:6]:
            try:
                out.append((host, r.resolve(host, "A")[0].to_text()))
            except Exception:
                continue
        return out
    return await asyncio.get_running_loop().run_in_executor(None, go)


async def direct(server: str, name: str, rtype: str, timeout: float = 4.0) -> dict[str, Any]:
    """Ask a server directly without recursion (how you ask an authoritative server)."""
    def go() -> dict[str, Any]:
        q = dns.message.make_query(name, rtype)
        q.flags &= ~dns.flags.RD
        start = time.perf_counter()
        try:
            resp = dns.query.udp(q, server, timeout=timeout)
            if resp.flags & dns.flags.TC:
                resp = dns.query.tcp(q, server, timeout=timeout)
        except dns.exception.Timeout:
            return {"status": "timed out", "values": [], "ttl": None, "ms": None}
        except Exception as e:
            return {"status": "error", "values": [], "ttl": None, "ms": None, "error": str(e)[:200]}
        ms = round((time.perf_counter() - start) * 1000, 1)
        if resp.rcode() == 3:
            return {"status": "does not exist", "values": [], "ttl": None, "ms": ms}
        want = dns.rdatatype.from_text(rtype)
        sets = [rr for rr in resp.answer if rr.rdtype == want] or [rr for rr in resp.answer]
        if not sets:
            return {"status": "no records", "values": [], "ttl": None, "ms": ms}
        return {"status": "ok", "values": sorted(a.to_text() for a in sets[0]), "ttl": sets[0].ttl, "ms": ms}
    return await asyncio.get_running_loop().run_in_executor(None, go)


class DnsLeakTest(Tool):
    id = "dns_leak"
    tagline = "See which DNS servers really carry this PC's lookups to the internet."
    section = "dns"
    order = 30
    basic = []
    name = "DNS leak test"
    category = "DNS"
    icon = "shield"
    view = "dnsleak"
    description = ("Shows which DNS servers this PC is set to use on each network adapter, and which resolvers actually "
                   "carry your lookups out to the internet, with who runs them. Use it with a VPN on to check that DNS "
                   "does not escape the tunnel.")
    fields = [Field("rounds", "Rounds", "int", 6, help="Each round asks Akamai and Google which resolver reached them")]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        rounds = max(1, min(int(params.get("rounds") or 6), 30))
        adapters: list[dict[str, Any]] = []
        if config.IS_WINDOWS:
            adapters = await ctx.powershell(
                "Get-DnsClientServerAddress -AddressFamily IPv4,IPv6 | Where-Object { $_.ServerAddresses } | "
                "ForEach-Object { $a = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue; "
                "[pscustomobject]@{ Interface = $_.InterfaceAlias; Index = $_.InterfaceIndex; Family = $(if ($_.AddressFamily -eq 2) {'IPv4'} else {'IPv6'}); "
                "Servers = @($_.ServerAddresses); Status = $(if ($a) { [string]$a.Status } else { '' }); "
                "Description = $(if ($a) { $a.InterfaceDescription } else { '' }) } } | ConvertTo-Json -Depth 3", timeout=60)
        seen: dict[str, dict[str, Any]] = {}
        await ctx.log("Each round looks up whoami.akamai.net (A) and o-o.myaddr.l.google.com (TXT) through this PC's "
                      "normal resolver; the answers are the addresses of the resolvers that reached Akamai and Google.")
        for i in range(rounds):
            await ctx.progress(i, rounds, f"Round {i + 1} of {rounds}")
            for ip, how in await egress_resolvers():
                e = seen.setdefault(ip, {"ip": ip, "hits": 0, "via": set()})
                e["hits"] += 1
                e["via"].add(how)
        resolvers = []
        for e in seen.values():
            owner = await netinfo.asn_lookup(e["ip"]) or {}
            resolvers.append({"ip": e["ip"], "hits": e["hits"], "via": sorted(e["via"]), "asn": owner.get("asn"),
                              "as_name": owner.get("as_name"), "country": owner.get("country")})
        resolvers.sort(key=lambda r: -r["hits"])
        up = [a for a in adapters if (a.get("Status") or "Up") == "Up"]
        vpnish = [a for a in up if any(k in f"{a.get('Interface', '')} {a.get('Description', '')}".lower()
                                       for k in ("vpn", "wireguard", "tap", "tun", "openvpn", "nordlynx", "wintun", "anyconnect",
                                                 "fortinet", "globalprotect", "pangp", "zerotier", "tailscale"))]
        owners = sorted({r["as_name"] or r["ip"] for r in resolvers})
        verdict = ""
        if vpnish and len(up) > len(vpnish):
            others = sorted({a["Interface"] for a in up if a not in vpnish})
            verdict = (f"A VPN adapter is up ({', '.join(sorted({a['Interface'] for a in vpnish}))}), but other adapters "
                       f"also have DNS servers ({', '.join(others)}). Windows may send lookups to either; check that the "
                       "resolvers below belong to your VPN provider.")
        await ctx.data("dnsleak", {"adapters": adapters, "resolvers": resolvers, "rounds": rounds, "vpn": [a["Interface"] for a in vpnish],
                                   "verdict": verdict})
        return f"Lookups leave through {len(resolvers)} resolver(s): " + (", ".join(owners) or "none answered")


async def egress_resolvers() -> list[tuple[str, str]]:
    """The public IPs of the resolvers that reach Akamai and Google when this PC looks a name up."""
    def go() -> list[tuple[str, str]]:
        out = []
        r = dns.resolver.Resolver()
        r.lifetime = 5
        r.cache = None
        try:
            for a in r.resolve("whoami.akamai.net", "A"):
                out.append((a.to_text(), "Akamai"))
        except Exception:
            pass
        try:
            for t in r.resolve("o-o.myaddr.l.google.com", "TXT"):
                text = t.to_text().strip('"')
                if text and not text.startswith("edns"):
                    try:
                        out.append((str(ipaddress.ip_address(text)), "Google"))
                    except ValueError:
                        pass
        except Exception:
            pass
        return out
    return await asyncio.get_running_loop().run_in_executor(None, go)


for tool in (DnsLookup(), DnsPropagation(), DnsLeakTest()):
    register(tool)
