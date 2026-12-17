"""Domain recon: one page with everything public about an internet domain (DNS records, mail security, DNSSEC,
certificate-log subdomains, registration and a zone transfer test). The work is in domainrecon.py."""

from __future__ import annotations

import asyncio
from typing import Any

from .. import domain, domainrecon, mail, netinfo, reputation
from . import register
from .base import Field, Tool, ToolError

STATUS = {"ok": "OK", "warn": "Check", "bad": "Problem", "info": "Info"}
ORDER = {"bad": 0, "warn": 1, "ok": 2, "info": 3}


def clean_domain(text: str) -> str:
    """Accept a pasted URL or e-mail address too: https://www.example.com/x -> www.example.com, a@b.com -> b.com."""
    t = (text or "").strip().lower()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0].split("?", 1)[0]
    if "@" in t:
        t = t.rsplit("@", 1)[1]
    t = t.split(":", 1)[0].rstrip(".")
    return t


class DomainRecon(Tool):
    id = "domain_recon"
    name = "Domain recon"
    tagline = "DNS, mail security, subdomains and registration for an internet domain on one page."
    section = "discover"
    order = 45
    subgroup = "Recon"
    category = "Discovery"
    icon = "globe"
    run_label = "Run recon"
    basic = ["domain"]
    description = ("For a domain you enter, gathers its DNS records, mail security (SPF, DMARC, DKIM, MTA-STS), DNSSEC, "
                   "subdomains seen in certificate transparency logs (crt.sh), registration details (RDAP, then WHOIS) "
                   "and whether its name servers allow a zone transfer. Everything is public and read-only.")
    note = ("Uses public sources only: DNS through this PC's resolver, crt.sh, RDAP and WHOIS servers. A zone transfer "
            "test asks each name server for a copy of the zone, which a well-run server refuses.")
    fields = [
        Field("domain", "Domain", "text", "", required=True, placeholder="example.com",
              help="A domain or host name. A pasted URL or e-mail address works too."),
        Field("subdomains", "Find subdomains in certificate logs", "bool", True,
              help="Asks crt.sh for every name on certificates issued for the domain. Can take up to 30 seconds."),
        Field("resolve", "Check which subdomains still resolve", "bool", True,
              help="Looks up each subdomain found (first 300) and flags names that point to something that no longer "
                   "exists, a common subdomain takeover risk.", show_if={"subdomains": [True]}),
        Field("zone_transfer", "Test zone transfer (AXFR)", "bool", True,
              help="Asks every name server for the whole zone. Servers that agree give away every name in it."),
        Field("selectors", "Extra DKIM selectors", "text", "", placeholder="s2048, mykey",
              help=f"Tried after the {len(mail.DKIM_SELECTORS)} common ones. Separate with commas."),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        name = clean_domain(params.get("domain", ""))
        if not domain.is_domain(name):
            raise ToolError("Enter a domain name such as example.com")
        reg = domain.registered_domain(name)
        apex = reg  # mail, DNSSEC, registration and subdomains belong to the registered domain
        extra = [s.strip() for s in str(params.get("selectors") or "").replace(";", ",").split(",") if s.strip()]
        selectors = list(dict.fromkeys(mail.DKIM_SELECTORS + extra))
        d: dict[str, Any] = {"name": name, "registered": reg}
        steps = ["records", "mail", "registration", "dnssec"] + (["subdomains"] if params.get("subdomains") else []) \
            + (["zone"] if params.get("zone_transfer") else [])
        done = 0

        async def step(text: str) -> None:
            nonlocal done
            done += 1
            await ctx.progress(done, len(steps) + 1, text)

        await ctx.log(f"Domain recon for {name}" + (f" (registered domain {reg})" if reg != name else ""))
        await ctx.progress(0, len(steps) + 1, "Looking up DNS records…")

        # everything independent runs at once; each part reports as it finishes
        async def get_records():
            recs, err = await domainrecon.records(name)
            if reg != name:
                apex_recs, _ = await domainrecon.records(reg)
                for k in ("NS", "MX", "SOA", "CAA"):
                    if apex_recs.get(k) and not recs.get(k):
                        recs[k] = apex_recs[k]
            d["records"], d["nxdomain"] = recs, err == "nxdomain"
            d["srv"] = await domainrecon.srv(apex)
            await step("DNS records done")

        async def get_mail():
            d["mail"] = await domainrecon.mail_security(apex, selectors)
            await step("Mail security done")

        async def get_registration():
            d["registration"] = await domainrecon.registration(reg)
            await step("Registration done")

        async def get_dnssec():
            d["dnssec"] = await domainrecon.dnssec(reg)
            await step("DNSSEC done")

        async def get_subdomains():
            if not params.get("subdomains"):
                return
            await ctx.log(f"Asking crt.sh for certificates issued for *.{reg}…")
            subs, wild = await asyncio.gather(reputation.crtsh(reg, timeout=30, limit=2000), domainrecon.wildcard(reg))
            d["subdomains"], d["wildcard"] = [s for s in subs if s.endswith("." + reg)], wild
            d["ct_ok"] = True
            if not subs:
                d["ct_ok"] = await _crtsh_answers(reg)
            await ctx.log(f"{len(d['subdomains'])} subdomains in certificate logs")
            if params.get("resolve") and d["subdomains"]:
                await ctx.log(f"Resolving {min(len(d['subdomains']), 300)} subdomains…")
                res = await domainrecon.resolve_subdomains(d["subdomains"][:300])
                rows = []
                for r in res:
                    status, note = domainrecon.subdomain_status(r, wild)
                    rows.append({"name": r["name"], "status": status, "addresses": ", ".join(r["addresses"][:4]),
                                 "cname": r["cname"], "note": note})
                rows += [{"name": s, "status": "", "addresses": "", "cname": "", "note": "Not checked (over 300)"}
                         for s in d["subdomains"][300:]]
                d["subdomain_rows"] = rows
            else:
                d["subdomain_rows"] = [{"name": s} for s in d["subdomains"]]
            await step("Subdomains done")

        await asyncio.gather(get_records(), get_mail(), get_registration(), get_dnssec(), get_subdomains())
        if d.get("nxdomain") and not d["records"]:
            raise ToolError(f"{name} does not exist in DNS")
        d["dns_limited"] = bool(d["records"]) and not d["records"].get("NS") and not d["records"].get("SOA")
        if d["dns_limited"]:
            await ctx.log("This PC's resolver returned no NS or SOA record for the domain; DNS checks are skipped.")

        if params.get("zone_transfer"):
            ns = d["records"].get("NS") or d["registration"].get("name_servers", [])
            if ns:
                await ctx.log(f"Trying a zone transfer from {len(ns)} name servers…")
                d["zone_transfer"] = await domainrecon.zone_transfers(reg, ns)
            await step("Zone transfer done")

        # who hosts the addresses
        addrs = [*d["records"].get("A", []), *d["records"].get("AAAA", [])][:10]
        owners = await asyncio.gather(*(netinfo.asn_lookup(a) for a in addrs), return_exceptions=True)
        hosting = [{"address": a, "asn": f"AS{o['asn']}" if isinstance(o, dict) and o.get("asn") else "",
                    "owner": o.get("as_name", "") if isinstance(o, dict) else "",
                    "country": o.get("country", "") if isinstance(o, dict) else ""} for a, o in zip(addrs, owners)]

        await self._report(ctx, d, hosting)
        rows = domainrecon.findings(d)
        bad = [r for r in rows if r["status"] == "bad"]
        warn = [r for r in rows if r["status"] == "warn"]
        await ctx.progress(len(steps) + 1, len(steps) + 1, "Done")
        if bad:
            return f"{name}: {len(bad)} problem{'s' if len(bad) != 1 else ''} ({', '.join(r['check'] for r in bad[:3])})" \
                + (f", {len(warn)} to check" if warn else "")
        return f"{name}: no problems" + (f", {len(warn)} to check" if warn else "")

    async def _report(self, ctx, d: dict[str, Any], hosting: list[dict[str, str]]) -> None:
        recs, reg, m = d.get("records", {}), d.get("registration", {}), d.get("mail", {})
        mx = [x.split()[-1].rstrip(".") for x in sorted(recs.get("MX", []), key=lambda v: int(v.split()[0]) if v.split()[0].isdigit() else 99)]
        left = domainrecon.days_until(reg.get("expires", "")) if reg.get("expires") else None
        sec = d.get("dnssec", {})
        summary = [
            ("Domain", d["name"] if d["name"] == d["registered"] else f"{d['name']} (in {d['registered']})"),
            ("Registrar", reg.get("registrar", "")),
            ("Registered", reg.get("created", "")),
            ("Expires", (reg.get("expires", "") + (f" (in {left} days)" if left is not None and left >= 0 else " (expired)" if left is not None else ""))
             if reg.get("expires") else ""),
            ("Name servers", ", ".join((recs.get("NS") or reg.get("name_servers", []))[:4])),
            ("Mail servers", ", ".join(mx[:3]) + (f" +{len(mx) - 3}" if len(mx) > 3 else "") if mx and mx != [""] else "None"),
            ("Addresses", ", ".join([*recs.get("A", []), *recs.get("AAAA", [])][:4])),
            ("Hosted by", ", ".join(sorted({h["owner"] for h in hosting if h["owner"]}))[:120]),
            ("DNSSEC", "Signed" if sec.get("signed") else "Not signed" if sec else ""),
            ("Subdomains", str(len(d["subdomains"])) + (" (wildcard DNS)" if d.get("wildcard") else "") if "subdomains" in d else ""),
        ]
        if d.get("dns_limited"):  # the resolver gave partial answers: don't show "None" and "Not signed" as facts
            summary = [(k, v) for k, v in summary if k not in ("Mail servers", "DNSSEC")]
        if "subdomains" in d and not d["subdomains"] and not d.get("ct_ok", True):
            summary = [(k, "crt.sh did not answer" if k == "Subdomains" else v) for k, v in summary]
        await ctx.table("Summary", [{"key": "field", "label": "Field"}, {"key": "value", "label": "Value"}],
                        [{"field": k, "value": v} for k, v in summary if v])

        rows = sorted(domainrecon.findings(d), key=lambda r: ORDER[r["status"]])
        await ctx.table("Findings", [{"key": "check", "label": "Check"}, {"key": "status", "label": "Status", "kind": "status"},
                                     {"key": "result", "label": "Result"}, {"key": "detail", "label": "Details"}],
                        [{**r, "status": STATUS[r["status"]]} for r in rows])

        # details, folded under the summary
        rec_rows = [{"type": t, "name": d["name"] if t not in ("NS", "MX", "SOA", "CAA") or d["name"] == d["registered"] else d["registered"],
                     "value": v} for t in domainrecon.RECORD_TYPES for v in recs.get(t, [])] + d.get("srv", [])
        await ctx.table("DNS records", [{"key": "type", "label": "Type"}, {"key": "name", "label": "Name"},
                                        {"key": "value", "label": "Value"}], rec_rows, group="DNS records")
        if hosting:
            await ctx.table("Who hosts the addresses", [{"key": "address", "label": "Address"}, {"key": "asn", "label": "ASN"},
                                                         {"key": "owner", "label": "Network owner"}, {"key": "country", "label": "Country"}],
                            hosting, group="DNS records")

        if m and not d.get("dns_limited"):
            spf, dmarc = m.get("spf") or {}, m.get("dmarc") or {}
            mail_rows = [
                ("SPF record", spf.get("record", "Missing")),
                ("SPF DNS lookups", str(spf["lookups"]) + " (includes not followed)" if spf else ""),
                ("DMARC record", dmarc.get("record", "Missing")),
                ("DMARC reports to", dmarc.get("rua", "")),
                ("DKIM selectors tried", str(m.get("dkim_tried", 0))),
                ("MTA-STS", m.get("mta_sts", "") or "Not set"),
                ("TLS reporting", m.get("tls_rpt", "") or "Not set"),
                ("BIMI logo", m.get("bimi", "") or "Not set"),
            ]
            await ctx.table("Mail security records", [{"key": "field", "label": "Record"}, {"key": "value", "label": "Value"}],
                            [{"field": k, "value": v} for k, v in mail_rows if v], group="Mail security")
            if m.get("dkim"):
                await ctx.table("DKIM keys", [{"key": "selector", "label": "Selector"}, {"key": "key_type", "label": "Key"},
                                              {"key": "key_bits", "label": "Size"}, {"key": "record", "label": "Record"}],
                                [{**k, "key_type": "revoked" if k["revoked"] else k["key_type"],
                                  "key_bits": f"~{k['key_bits']} bits" if k.get("key_bits") else ""} for k in m["dkim"]],
                                group="Mail security")

        if "subdomains" in d:
            sub_cols = [{"key": "name", "label": "Subdomain"}]
            if any("status" in r for r in d.get("subdomain_rows", [])):
                sub_cols += [{"key": "status", "label": "Status", "kind": "status"}, {"key": "addresses", "label": "Addresses"},
                             {"key": "cname", "label": "CNAME"}, {"key": "note", "label": "Note"}]
            sub_rows = sorted(d.get("subdomain_rows", []), key=lambda r: (r.get("status") != "Check", r["name"]))
            await ctx.table(f"Subdomains ({len(sub_rows)})", sub_cols, sub_rows, group="Subdomains")

        if reg:
            reg_rows = [("Source", reg.get("source", "")), ("Registrar", reg.get("registrar", "")),
                        ("Registrant", reg.get("registrant", "")), ("Country", reg.get("country", "")),
                        ("Created", reg.get("created", "")), ("Updated", reg.get("updated", "")),
                        ("Expires", reg.get("expires", "")), ("Status", ", ".join(reg.get("status", []))),
                        ("Name servers", ", ".join(reg.get("name_servers", []))), ("DNSSEC", reg.get("dnssec", "")),
                        ("Abuse contact", reg.get("abuse", "")), ("Server", reg.get("server", ""))]
            await ctx.table("Registration", [{"key": "field", "label": "Field"}, {"key": "value", "label": "Value"}],
                            [{"field": k, "value": v} for k, v in reg_rows if v], group="Registration")

        if d.get("zone_transfer"):
            await ctx.table("Zone transfer", [{"key": "server", "label": "Name server"}, {"key": "ip", "label": "IP address"},
                                              {"key": "result", "label": "Transfer", "kind": "status"}, {"key": "records", "label": "Names given away"}],
                            [{"server": z["server"], "ip": z["ip"], "result": "Problem" if z["allowed"] else "OK",
                              "records": z["records"] or ""} for z in d["zone_transfer"]], group="Zone transfer")


async def _crtsh_answers(reg: str) -> bool:
    """Tell 'no certificates' from 'crt.sh did not answer' (it is often slow or down)."""
    from .. import httpclient

    data = await httpclient.get_json("https://crt.sh/", params={"q": reg, "output": "json"}, timeout=20)
    return data is not None


register(DomainRecon())
