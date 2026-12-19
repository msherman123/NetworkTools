from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from typing import Any, Awaitable, Callable

from .. import authcheck, certs, config, cve, domain, keys as apikeys, mail, netinfo, netnames, netpos, netsvc, oui, probes, reputation, risk, services, tlsfp, webdepth, winactions
from ..parsers import parse_neighbors
from ..recon import upnp_label
from . import register
from ._util import check_host, resolve, reverse_dns
from .base import Field, Tool, ToolError
from .ping import parse_targets
from .port_scan import COMMON_PORTS

WEB = {80: False, 443: True, 5000: False, 5001: True, 8000: False, 8008: False, 8080: False, 8081: False, 8443: True,
       8888: False, 9000: False, 3000: False, 32400: False}
BANNERS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 587: "SMTP"}
MAX_RANGE = 1024
TLS_PORTS = {465, 636, 993, 995, 5986, 8883}
# ports tried to find hosts that ignore ping
ALIVE_PORTS = (445, 80, 443, 22, 139, 3389, 8080, 554, 53, 62078)
PARALLEL_HOSTS = 8

Emit = Callable[[str, Any], Awaitable[None]]


async def _none() -> None:
    return None


class Investigate(Tool):
    id = "investigate"
    extra_programs = ["rpcclient", "browser"]
    tagline = "Everything about one host in one place, or a whole range at a glance."
    section = ""
    order = 0
    nav = False  # has its own page
    name = "Host dossier"
    category = "Host dossier"
    icon = "investigate"
    description = ("Everything NetworkTools can learn about an IP or a range: names, MAC and maker, likely OS, open "
                   "ports, web pages and certificates, service banners, SNMP details and SMB shares you can mount.")
    fields = [
        Field("target", "IP address, host name or range", required=True,
              placeholder="192.168.1.20, 192.168.1.0/24 or 192.168.1.10-50",
              help="A range is first checked for hosts that answer, then each one is investigated. Up to 1,024 addresses."),
        Field("username", "User name for shares (optional)", placeholder="user or DOMAIN\\user"),
        Field("password", "Password (optional, never saved)", "password"),
        Field("snmp_community", "SNMP community", default="public"),
        Field("check_cves", "Check service versions against known CVEs (queries the NVD online)", "bool", False,
              help="Only software product names and versions are sent to the NVD; results are cached for a week."),
        Field("null_session", "Try anonymous (null-session) enumeration of SMB shares, users and policy", "bool", False,
              help="Lists what the host leaks to an unauthenticated connection. Needs Samba's rpcclient for users/groups."),
        Field("check_default_creds", "Check services for well-known default logins", "bool", False,
              help="Tries a short list of factory default logins against open SSH, FTP and HTTP-Basic services."),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        sweep = parse_targets(params["target"])
        if sweep:
            return await self._range(ctx, params, *sweep)
        host = check_host(params["target"])
        ip = await resolve(host)
        started = time.time()
        await ctx.data("target", {"host": host, "ip": ip})
        dom_task = None
        if domain.is_domain(host):
            async def dom() -> None:
                try:
                    info = await domain.gather(host)
                except Exception as e:  # never stop the dossier for this
                    info = {"name": host, "error": str(e)[:200]}
                await ctx.data("domain", info)
            dom_task = asyncio.create_task(dom())
        r = await self._one(ctx, ip, params, ctx.data, progress=True)
        if dom_task:
            await dom_task
        await ctx.progress(5, 5, "Done")
        return f"{r['name'] or ip}: {self._summary(r)} ({time.time() - started:.0f} s)"

    # ---- a range -------------------------------------------------------------
    async def _range(self, ctx, params: dict[str, Any], label: str, hosts: list[str]) -> str:
        if len(hosts) > MAX_RANGE:
            raise ToolError(f"That range has {len(hosts):,} addresses; Investigate takes up to {MAX_RANGE:,} (/22)")
        started = time.time()
        await ctx.data("range", {"label": label, "count": len(hosts)})
        await ctx.log(f"Looking for hosts that answer in {label} ({len(hosts):,} addresses)…")
        alive = await self._find_alive(ctx, hosts)
        alive = sorted(alive, key=lambda ip: ipaddress.ip_address(ip))
        await ctx.data("alive", alive)
        await ctx.log(f"{len(alive)} hosts answered; investigating each one")
        if not alive:
            return f"No hosts answered in {label}"

        neighbors = await self._neighbors(ctx)
        sem = asyncio.Semaphore(PARALLEL_HOSTS)
        done = 0
        results: list[dict[str, Any]] = []

        async def one(ip: str) -> None:
            nonlocal done
            async with sem:
                collected: dict[str, Any] = {"target": {"host": ip, "ip": ip}}

                async def keep(key: str, value: Any) -> None:
                    collected[key] = value
                try:
                    r = await self._one(ctx, ip, params, keep, neighbors=neighbors)
                    collected["summary"] = self._summary(r)
                except Exception as e:  # one host failing must not stop the rest
                    collected["error"] = str(e) or type(e).__name__
                results.append(collected)
                await ctx.data("host", collected)
                done += 1
                await ctx.progress(len(hosts) + done, len(hosts) + len(alive), f"Investigated {done} of {len(alive)}")

        await asyncio.gather(*(one(ip) for ip in alive))
        shares = sum(len([s for s in r.get("shares") or [] if s.get("type") == "Disk"]) for r in results)
        web = sum(len(r.get("web") or []) for r in results)
        return (f"{len(alive)} hosts in {label}: {shares} shares, {web} web pages "
                f"({time.time() - started:.0f} s)")

    async def _find_alive(self, ctx, hosts: list[str]) -> set[str]:
        argv_one = (["ping", "-n", "1", "-w", "700", "{ip}"] if config.IS_WINDOWS else ["ping", "-c", "1", "-W", "1", "{ip}"])
        await ctx.command([a if a != "{ip}" else f"<each of {len(hosts):,} addresses>" for a in argv_one])
        sem = asyncio.Semaphore(64)
        alive: set[str] = set()
        done = 0

        async def tcp(ip: str, port: int) -> bool:
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), 0.8)
                w.close()
                return True
            except (OSError, asyncio.TimeoutError):
                return False

        async def check(ip: str) -> None:
            nonlocal done
            async with sem:
                try:
                    code, out = await ctx.run_process([a if a != "{ip}" else ip for a in argv_one], stream=False,
                                                      timeout=5, show=False)
                except (ToolError, asyncio.TimeoutError):
                    code, out = 1, ""
                if code == 0 and "ttl" in out.lower():
                    alive.add(ip)
                elif any(await asyncio.gather(*(tcp(ip, p) for p in ALIVE_PORTS))):
                    alive.add(ip)
                done += 1
                if done % 16 == 0 or done == len(hosts):
                    await ctx.progress(done, len(hosts) * 2, f"Checked {done} of {len(hosts)} · {len(alive)} answered")

        await asyncio.gather(*(check(h) for h in hosts))
        return alive

    async def _neighbors(self, ctx) -> dict[str, str]:
        argv = ["arp", "-a"] if config.IS_WINDOWS else ["ip", "neigh"]
        try:
            _, out = await ctx.run_process(argv, stream=False, show=False)
        except ToolError:
            return {}
        return {n["ip"]: n["mac"] for n in parse_neighbors(out)}

    # ---- one host ------------------------------------------------------------
    async def _one(self, ctx, ip: str, params: dict[str, Any], emit: Emit, *, progress: bool = False,
                   neighbors: dict[str, str] | None = None) -> dict[str, Any]:
        async def step(n: int, text: str) -> None:
            if progress:
                await ctx.progress(n, 6, text)

        seen: dict[str, Any] = {}  # everything emitted for this host, for the risk summary
        send = emit

        async def emit(key: str, value: Any) -> None:  # noqa: F811 - records each result as it is sent
            seen[key] = value
            await send(key, value)

        await step(0, "Names and address")
        rdns, local = await asyncio.gather(reverse_dns(ip), netnames.best_name(ip))
        ttl = await self._ttl(ctx, ip)
        mac = None
        if ipaddress.ip_address(ip).is_private:
            if neighbors is None:
                neighbors = await self._neighbors(ctx)
            mac = neighbors.get(ip)
        nb = local.get("netbios") or {}
        mac = mac or nb.get("mac")
        logged_on = self._logged_on_user(nb)
        identity = {"ip": ip, "reverse_dns": rdns, "local_name": local.get("name"), "name_source": local.get("source"),
                    "netbios": nb or None, "logged_on_user": logged_on, "mac": mac,
                    "vendor": oui.lookup(mac) if mac else None,
                    "random_mac": bool(mac and oui.is_locally_administered(mac)), "ttl": ttl,
                    "os_hint": probes.ttl_hint(ttl)}
        await emit("identity", identity)

        # network position: TTL distance, MAC privacy, shared MAC / name now; path MTU and traceroute from this
        # PC are slower, so they run in the background (single host only) and are added when they finish.
        position: dict[str, Any] = {"ttl": netpos.ttl_guess(ttl), "mac_privacy": netpos.mac_privacy(mac),
                                    "shared_mac": netpos.shared_mac(ip, mac, neighbors or {}),
                                    "same_name": netpos.same_name(ctx.db, ip, [rdns, local.get("name"), nb.get("name")])}
        position = {k: v for k, v in position.items() if v}
        if position:
            await emit("position", position)
        slow = ([asyncio.create_task(netpos.path_mtu(ctx, ip)), asyncio.create_task(netpos.trace(ctx, ip))]
                if progress else [])

        await step(1, "Checking common ports")
        ports = await self._ports(ip)
        await emit("ports", ports)
        await ctx.log(f"{ip}: {len(ports)} open ports: {', '.join(str(p['port']) for p in ports) or 'none'}")

        await step(2, "Reading web pages, certificates and banners")
        open_set = {p["port"] for p in ports}
        web = [w for w in await asyncio.gather(*(probes.http_probe(ip, p, tls) for p, tls in WEB.items() if p in open_set)) if w]
        if web:
            from .. import recon
            extras = await asyncio.gather(*(probes.http_extra(ip, w["port"], w["scheme"] == "https") for w in web))
            tlsinfo = await asyncio.gather(*(recon.tls_scan(ip, w["port"]) if w["scheme"] == "https"
                                             else _none() for w in web))
            for w, x, t in zip(web, extras, tlsinfo):
                w.update(x)
                if t:
                    w["tls"] = t
            # deeper web checks per endpoint; the screenshot is taken once, for the primary page of a single host
            primary = max(web, key=lambda w: (w["scheme"] == "https", w["port"] in (443, 80)))
            depth = await asyncio.gather(*(webdepth.probe(ip, w["port"], w["scheme"] == "https",
                                                          want_screenshot=progress and w is primary) for w in web))
            for w, d in zip(web, depth):
                w.update(d)
        banners = []
        for port, label in BANNERS.items():
            if port in open_set:
                text = await probes.banner(ip, port)
                if text:
                    banners.append({"port": port, "service": label, "banner": text})
        await emit("web", web)
        await emit("banners", banners)

        # TLS and identity: full certificate chain, expiry, name mismatch, JA3S, and PTR vs forward DNS
        host_label = rdns or local.get("name")
        tls_ports = sorted({w["port"] for w in web if w["scheme"] == "https"} | (open_set & TLS_PORTS))
        if tls_ports:
            sni = host_label if host_label and "." in host_label else None
            certs_r, fps_r = await asyncio.gather(
                asyncio.gather(*(certs.scan(ip, p, sni) for p in tls_ports)),
                asyncio.gather(*(tlsfp.fingerprint(ip, p, sni) for p in tls_ports)))
            tls_identity = [{"port": p, **({"cert": c} if c else {}), **({"fingerprint": f} if f else {})}
                            for p, c, f in zip(tls_ports, certs_r, fps_r) if c or f]
            if tls_identity:
                await emit("tls_identity", tls_identity)
        dnsc = await certs.dns_consistency(ip, rdns)
        if dnsc:
            await emit("dns_check", dnsc)

        await step(3, "Fingerprinting services")
        deep = await self._fingerprint(ip, open_set, web, rdns or local.get("name"))
        await emit("fingerprint", deep)

        # public-IP context: ASN/country, WHOIS and a Shodan link (public addresses only)
        netctx: dict[str, Any] = {}
        if netinfo.is_public(ip):
            asn, who = await asyncio.gather(netinfo.asn_lookup(ip), netinfo.whois_lookup(ip))
            if asn:
                netctx["asn"] = asn
            if who:
                netctx["whois"] = who
            netctx["shodan"] = netinfo.shodan_url(ip)
            await emit("netinfo", netctx)
            # reputation and exposure: blocklists, Shodan InternetDB, GreyNoise, CT logs, passive DNS,
            # plus AbuseIPDB / VirusTotal / Censys when their key is set in Settings.
            rep_keys = {name: apikeys.get(ctx.db, name) for name in apikeys.KEYS}
            rep = await reputation.gather(ip, rdns or local.get("name"), rep_keys)
            if rep:
                await emit("reputation", rep)

        # known-CVE matching from the versions services announced (opt-in; queries the NVD online)
        products = cve.extract_products(web, banners, deep)
        if products:
            matches = await cve.match(products, config.data_dir() / "cve", online=bool(params.get("check_cves")))
            if matches:
                await emit("cves", matches)

        # opt-in active checks: anonymous enumeration and default-login checks
        if params.get("null_session"):
            # always answer, so the dossier never shows an empty null-session card
            if not open_set & {139, 445}:
                await emit("null_session", {"skipped": "Skipped: SMB ports 139 and 445 are closed on this host, "
                                                       "so there is nothing to enumerate anonymously."})
            elif config.IS_WINDOWS:
                try:
                    null = await asyncio.get_running_loop().run_in_executor(None, winactions.null_session_enum, ip)
                    await emit("null_session", null)
                except winactions.ActionError as e:
                    await emit("null_session", {"error": str(e)})
                except Exception as e:  # noqa: BLE001 - show the reason instead of losing the whole section
                    await emit("null_session", {"error": f"Anonymous enumeration failed: {e}"})
            else:
                await emit("null_session", {"error": "Null-session enumeration needs Windows"})
        if params.get("check_default_creds"):
            hits = await authcheck.run(ip, open_set, web)
            await emit("default_creds", hits)

        await step(4, "Asking SNMP")
        snmp = await probes.snmp(ip, params["snmp_community"] or "public")
        await emit("snmp_info", snmp)  # not "snmp": that key is the SNMP walk results view

        # database, message-queue and container services (MySQL, Postgres, Mongo, Redis, Elastic,
        # MQTT, Docker, Kubernetes, ...). All TCP, so they appear in open_set in single and range scans.
        svc = await services.gather(ip, open_set)
        if svc:
            await emit("services", svc)

        # mail: SMTP banner + open-relay test on open SMTP ports, and SPF/DKIM/DMARC for the domain
        domain = None
        host_name = rdns or local.get("name")
        if host_name and "." in host_name:
            domain = host_name.rstrip(".").split(".", 1)[1] if host_name.count(".") > 1 else host_name.rstrip(".")
        mailinfo = await mail.gather(ip, open_set, domain)
        if mailinfo:
            await emit("mail", mailinfo)

        # SNMP community sweep, NTP, TFTP and anonymous LDAP. The UDP ones (SNMP/NTP/TFTP) run only for
        # a single host so a wide range scan stays fast; LDAP is TCP and runs whenever its port is open.
        infra_ports = set(open_set)
        if progress:
            infra_ports |= {69, 123, 161}  # probe the common UDP services on a single host
        infra = await netsvc.gather(ip, infra_ports, params["snmp_community"] or "")
        if infra:
            await emit("infra", infra)

        await step(5, "Listing shares")
        shares: list[dict[str, str]] = []
        if open_set & {139, 445}:
            if config.IS_WINDOWS:
                await ctx.command(["net", "view", f"\\\\{ip}", "/all"])
                try:
                    shares = await asyncio.get_running_loop().run_in_executor(
                        None, winactions.list_shares, ip, params["username"] or "", params["password"] or "")
                    await emit("shares", shares)
                except winactions.ActionError as e:
                    await emit("shares_error", str(e))
                    await ctx.log(f"{ip}: {e}")
            else:
                await emit("shares_error", "Listing shares needs Windows")
        else:
            await emit("shares_error", "No file sharing (SMB) ports are open on this host")

        if slow:
            await ctx.log(f"{ip}: measuring path MTU and route")
            mtu, route = await asyncio.gather(*slow, return_exceptions=True)
            mtu = None if isinstance(mtu, Exception) else mtu
            route = None if isinstance(route, Exception) else route
            if mtu:
                position["mtu"] = {"bytes": mtu, "note": netpos.describe_mtu(mtu)}
            if route:
                position["path"] = route
            if mtu or route:
                await emit("position", position)

        name = ((local.get("name") or "").removesuffix(".local") or nb.get("name") or snmp.get("name")
                or upnp_label((deep or {}).get("ssdp")) or None)
        svc_rows = [{"port": p["port"], "protocol": "tcp", "service": p["service"], "product": ""} for p in ports]
        extra: dict[str, Any] = {"services": svc_rows, "investigated": time.time()}
        if nb:
            extra["netbios"] = {k: nb.get(k) for k in ("name", "workgroup", "file_server")}
        if snmp:
            extra["snmp"] = snmp
        if web:
            extra["web"] = [{k: w[k] for k in ("scheme", "port", "title", "server")} for w in web]
        if shares:
            extra["shares"] = [s["name"] for s in shares if s["type"] == "Disk"]
        if deep:
            extra["fingerprint"] = {k: v for k, v in deep.items() if k in ("smb", "ssh", "rdp", "ssdp", "winrm", "rpc")}
        dev = ctx.db.upsert_device({"ip": ip, "mac": mac, "vendor": identity["vendor"], "hostname": rdns or local.get("name"),
                                    "name": name, "extra": extra}, "LAN")
        await emit("device_id", dev["id"])

        findings = risk.assess(seen)
        await emit("risk", {"findings": findings, **risk.summarize(findings)})

        # save a compact snapshot so a later run can be compared with this one (and by scheduled re-checks)
        snap = {"name": name, "os": identity.get("os_hint"), "mac": mac,
                "risk_ids": sorted(f["id"] for f in findings),
                "risk_titles": {f["id"]: f"{f['title']} [{f['severity']}]" for f in findings},
                "cert_sha": {str(t["port"]): t["cert"]["sha256"] for t in seen.get("tls_identity") or [] if t.get("cert")},
                "ja3s": {str(t["port"]): t["fingerprint"]["ja3s"] for t in seen.get("tls_identity") or [] if t.get("fingerprint")},
                "ports": sorted(p["port"] for p in ports),
                "services": {p["port"]: p["service"] for p in ports},
                "shares": sorted(s["name"] for s in shares if s["type"] == "Disk"),
                "web": sorted(f"{w['scheme']}:{w['port']}" for w in web),
                "smb_signing": (deep.get("smb") or {}).get("signing"),
                "smbv1": (deep.get("smb") or {}).get("smbv1"),
                "ssh_hostkey": (deep.get("ssh") or {}).get("fingerprint_sha256")}
        ctx.db.save_snapshot(ip, snap)
        # keep every finding with its details, so the Overview can show what was found later without a new run
        svc = {p["port"]: p["service"] for p in ports}
        for f in findings:
            ev = {k: v for k, v in {"seen": f.get("detail"), "port": f.get("port"), "service": svc.get(f.get("port")),
                                    "mac": mac, "vendor": identity.get("vendor"), "os": identity.get("os_hint")}.items() if v}
            f["evidence"] = ev
        try:
            ctx.db.record_findings(ip, dev.get("name") or name or "", findings, getattr(ctx, "job_id", None))
        except Exception as e:  # never lose the dossier over the findings list
            await ctx.log(f"Could not save the findings: {e}")
        return {"name": dev.get("name") or name, "ports": ports, "shares": shares, "web": web, "fingerprint": deep}

    @staticmethod
    def _logged_on_user(nb: dict[str, Any]) -> str | None:
        """The <03> NetBIOS name that isn't the computer name is the logged-on / messenger user."""
        computer = (nb.get("name") or "").upper()
        for entry in nb.get("names") or []:
            m = re.match(r"(.+?)<03>", entry)
            if m and m.group(1).strip().upper() not in ("", computer):
                return m.group(1).strip()
        return None

    async def _fingerprint(self, ip: str, open_set: set[int], web: list[dict[str, Any]],
                           hostname: str | None) -> dict[str, Any]:
        from .. import recon
        jobs: dict[str, Any] = {}
        if 22 in open_set:
            jobs["ssh"] = recon.ssh_scan(ip)
        if 445 in open_set:
            jobs["smb"] = recon.smb_scan(ip)
        if 3389 in open_set:
            jobs["rdp"] = recon.rdp_scan(ip)
        if 21 in open_set:
            jobs["ftp"] = recon.ftp_anon(ip)
        jobs["ssdp"] = recon.ssdp_describe(ip)
        # a DNS server: try a zone transfer for the host's own domain, if it has one
        if 53 in open_set and hostname and "." in hostname:
            domain = hostname.split(".", 1)[1].rstrip(".")
            if domain:
                jobs["zone_transfer"] = recon.zone_transfer(ip, domain)
        results = await asyncio.gather(*jobs.values(), return_exceptions=True)
        out: dict[str, Any] = {}
        for key, value in zip(jobs, results):
            if isinstance(value, Exception) or not value:
                continue
            out[key] = value
        # cheap detections from open ports alone
        if open_set & {5985, 5986}:
            out["winrm"] = {"http": 5985 in open_set, "https": 5986 in open_set}
        if 135 in open_set:
            out["rpc"] = {"endpoint_mapper": True}
        return out

    @staticmethod
    def _summary(r: dict[str, Any]) -> str:
        bits = [f"{len(r['ports'])} open ports"]
        disk = sum(1 for s in r["shares"] if s["type"] == "Disk")
        if disk:
            bits.append(f"{disk} shares")
        if r["web"]:
            bits.append(f"{len(r['web'])} web pages")
        return ", ".join(bits)

    async def _ttl(self, ctx, ip: str) -> int | None:
        argv = ["ping", "-n", "1", "-w", "1000", ip] if config.IS_WINDOWS else ["ping", "-c", "1", "-W", "1", ip]
        try:
            _, out = await ctx.run_process(argv, stream=False, timeout=5, show=False)
        except (ToolError, asyncio.TimeoutError):
            return None
        m = re.search(r"ttl[=:](\d+)", out, re.I)
        return int(m.group(1)) if m else None

    async def _ports(self, ip: str) -> list[dict[str, Any]]:
        sem = asyncio.Semaphore(100)
        found: list[dict[str, Any]] = []

        async def check(port: int) -> None:
            async with sem:
                try:
                    _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), 1.5)
                    writer.close()
                    found.append({"port": port, "service": COMMON_PORTS[port]})
                except (OSError, asyncio.TimeoutError):
                    pass

        await asyncio.gather(*(check(p) for p in COMMON_PORTS))
        return sorted(found, key=lambda p: p["port"])


register(Investigate())
