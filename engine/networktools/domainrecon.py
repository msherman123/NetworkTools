"""Domain recon: everything public about an internet domain on one page. DNS records, mail security (SPF, DMARC,
DKIM, MTA-STS, TLS reporting), DNSSEC, subdomains from certificate transparency logs (crt.sh), registration
details from RDAP with WHOIS as the fallback, and a zone transfer test against each name server.

Everything here is read-only and fails quietly: a lookup that can't be made is left out, never raised.
The parsers and judges are plain functions so they can be tested without a network."""

from __future__ import annotations

import asyncio
import datetime as dt
import secrets
from typing import Any

from . import domain, httpclient, mail, netinfo, recon, reputation

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]
# Service records worth knowing about on a public domain (mail clients, chat, calendars, Microsoft 365)
SRV_NAMES = ["_autodiscover._tcp", "_sip._tls", "_sipfederationtls._tcp", "_xmpp-server._tcp", "_submission._tcp",
             "_imaps._tcp", "_caldavs._tcp", "_carddavs._tcp"]
RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"


# ---- DNS ---------------------------------------------------------------------------------------------------------
def _resolver(timeout: float, server: str = ""):
    import dns.resolver

    r = dns.resolver.Resolver()
    r.lifetime = timeout
    r.timeout = min(timeout, 3.0)
    if server:
        r.nameservers = [server]
    return r


def _answer_text(rtype: str, rdata: Any) -> str:
    t = rdata.to_text()
    if rtype == "TXT":
        strings = getattr(rdata, "strings", None)
        if strings:
            return "".join(s.decode("utf-8", "replace") if isinstance(s, bytes) else str(s) for s in strings)
        return t.replace('" "', "").strip('"')
    return t.rstrip(".") if rtype in ("CNAME", "NS") else t


def _lookup(name: str, rtype: str, timeout: float, server: str = "") -> tuple[list[str], str]:
    """(values, error). error is "" for an answer, "nxdomain", "none" (name exists, no such record) or a message."""
    try:
        import dns.resolver
    except ImportError:
        return [], "dnspython is not installed"
    try:
        ans = _resolver(timeout, server).resolve(name, rtype)
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except dns.resolver.NoAnswer:
        return [], "none"
    except dns.resolver.NoNameservers:
        return [], "no name server answered (SERVFAIL)"
    except Exception as e:  # timeouts and anything else
        return [], type(e).__name__
    return sorted({_answer_text(rtype, r) for r in ans}), ""


def _records(name: str, timeout: float) -> tuple[dict[str, list[str]], str]:
    out: dict[str, list[str]] = {}
    nx = ""
    for rtype in RECORD_TYPES:
        vals, err = _lookup(name, rtype, timeout)
        if err == "nxdomain":
            nx = "nxdomain"
            break
        if vals:
            out[rtype] = vals[:100]
    return out, nx


async def records(name: str, timeout: float = 4.0) -> tuple[dict[str, list[str]], str]:
    return await asyncio.get_running_loop().run_in_executor(None, _records, name, timeout)


def _srv(name: str, timeout: float) -> list[dict[str, str]]:
    out = []
    for prefix in SRV_NAMES:
        vals, _ = _lookup(f"{prefix}.{name}", "SRV", timeout)
        for v in vals:
            out.append({"type": "SRV", "name": f"{prefix}.{name}", "value": v.rstrip(".")})
    return out


async def srv(name: str, timeout: float = 3.0) -> list[dict[str, str]]:
    return await asyncio.get_running_loop().run_in_executor(None, _srv, name, timeout)


def _dnssec(name: str, timeout: float) -> dict[str, Any]:
    ds, _ = _lookup(name, "DS", timeout)
    keys, _ = _lookup(name, "DNSKEY", timeout)
    return {"ds": len(ds), "dnskey": len(keys), "signed": bool(ds and keys), "partial": bool(keys) != bool(ds)}


async def dnssec(name: str, timeout: float = 4.0) -> dict[str, Any]:
    return await asyncio.get_running_loop().run_in_executor(None, _dnssec, name, timeout)


def _wildcard(name: str, timeout: float) -> list[str]:
    vals, _ = _lookup(f"nt-{secrets.token_hex(6)}.{name}", "A", timeout)
    return vals


async def wildcard(name: str, timeout: float = 3.0) -> list[str]:
    """Addresses a made-up subdomain resolves to: non-empty means the domain has a wildcard record."""
    return await asyncio.get_running_loop().run_in_executor(None, _wildcard, name, timeout)


def _resolve_sub(name: str, timeout: float) -> dict[str, Any]:
    cname, _ = _lookup(name, "CNAME", timeout)
    addrs, err = _lookup(name, "A", timeout)
    if not addrs:
        v6, err6 = _lookup(name, "AAAA", timeout)
        addrs = v6
        err = err if not v6 else ""
    return {"name": name, "cname": cname[0] if cname else "", "addresses": addrs, "error": err}


async def resolve_subdomains(names: list[str], timeout: float = 3.0, parallel: int = 20) -> list[dict[str, Any]]:
    loop = asyncio.get_running_loop()
    sem = asyncio.Semaphore(parallel)

    async def one(n: str) -> dict[str, Any]:
        async with sem:
            return await loop.run_in_executor(None, _resolve_sub, n, timeout)

    return list(await asyncio.gather(*(one(n) for n in names)))


def subdomain_status(sub: dict[str, Any], wildcard_addrs: list[str]) -> tuple[str, str]:
    """(status word, note) for one subdomain from resolve_subdomains."""
    if sub.get("cname") and not sub.get("addresses") and sub.get("error") == "nxdomain":
        return "Check", f"Points to {sub['cname']}, which does not exist: a possible subdomain takeover"
    if sub.get("addresses"):
        if wildcard_addrs and set(sub["addresses"]) <= set(wildcard_addrs):
            return "Info", "Answers with the wildcard address"
        return "OK", ""
    if sub.get("error") == "nxdomain":
        return "Info", "No longer in DNS (seen on an old certificate)"
    return "Info", "No address"


# ---- Mail security -----------------------------------------------------------------------------------------------
def spf_lookups(record: str) -> int:
    """DNS lookups the record's own terms cause (includes are not followed). SPF allows at most 10 in total."""
    n = 0
    for term in record.split()[1:]:
        t = term.lower().lstrip("+-~?")
        if t in ("a", "mx", "ptr") or t.startswith(("include:", "a:", "a/", "mx:", "mx/", "ptr:", "exists:", "redirect=")):
            n += 1
    return n


def parse_tagged(record: str) -> dict[str, str]:
    """v=DMARC1; p=reject; rua=mailto:... -> {"v": "DMARC1", "p": "reject", ...}"""
    out: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            k, _, v = part.partition("=")
            out[k.strip().lower()] = v.strip()
    return out


def _mail(name: str, selectors: list[str], timeout: float) -> dict[str, Any]:
    txt = mail._txt_records(name, timeout)
    out: dict[str, Any] = {"spf": mail.classify_spf(txt), "spf_count": sum(1 for t in txt if t.lower().startswith("v=spf1"))}
    if out["spf"]:
        out["spf"]["lookups"] = spf_lookups(out["spf"]["record"])
    dmarc_txt = mail._txt_records(f"_dmarc.{name}", timeout)
    out["dmarc"] = mail.classify_dmarc(dmarc_txt)
    if out["dmarc"]:
        tags = parse_tagged(out["dmarc"]["record"])
        out["dmarc"]["rua"] = tags.get("rua", "")
        out["dmarc"]["ruf"] = tags.get("ruf", "")
    dkim = []
    for sel in selectors:
        for r in mail._txt_records(f"{sel}._domainkey.{name}", timeout):
            if "v=dkim1" in r.lower() or "p=" in r.lower():
                tags = parse_tagged(r)
                key = tags.get("p", "")
                dkim.append({"selector": sel, "key_type": tags.get("k", "rsa"), "revoked": key == "",
                             "key_bits": _rsa_bits(key) if tags.get("k", "rsa") == "rsa" else None, "record": r[:300]})
                break
    out["dkim"] = dkim
    out["dkim_tried"] = len(selectors)
    sts = [t for t in mail._txt_records(f"_mta-sts.{name}", timeout) if t.lower().startswith("v=stsv1")]
    out["mta_sts"] = sts[0] if sts else ""
    rpt = [t for t in mail._txt_records(f"_smtp._tls.{name}", timeout) if t.lower().startswith("v=tlsrptv1")]
    out["tls_rpt"] = rpt[0] if rpt else ""
    bimi = [t for t in mail._txt_records(f"default._bimi.{name}", timeout) if t.lower().startswith("v=bimi1")]
    out["bimi"] = bimi[0] if bimi else ""
    return out


def _rsa_bits(b64: str) -> int | None:
    """Rough RSA key size from a DKIM p= value (DER SubjectPublicKeyInfo); None if it can't be read."""
    import base64

    try:
        der = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    except Exception:
        return None
    if len(der) < 64:
        return None
    # the modulus dominates the key: DER of a 1024-bit key is ~162 bytes, 2048-bit ~294, 4096-bit ~550
    for bits, top in ((1024, 200), (2048, 330), (3072, 460), (4096, 600)):
        if len(der) <= top:
            return bits
    return None


async def mail_security(name: str, selectors: list[str], timeout: float = 4.0) -> dict[str, Any]:
    return await asyncio.get_running_loop().run_in_executor(None, _mail, name, selectors, timeout)


# ---- Registration: RDAP first, WHOIS as fallback ------------------------------------------------------------------
def rdap_base(bootstrap: Any, name: str) -> str:
    """The RDAP server for a domain from IANA's bootstrap file (longest matching suffix wins)."""
    if not isinstance(bootstrap, dict):
        return ""
    labels = name.lower().rstrip(".").split(".")
    best, best_len = "", 0
    for entry in bootstrap.get("services", []):
        try:
            suffixes, urls = entry[0], entry[1]
        except (IndexError, TypeError):
            continue
        for suf in suffixes:
            n = len(suf.split("."))
            if n > best_len and ".".join(labels[-n:]) == suf.lower():
                url = next((u for u in urls if u.startswith("https://")), urls[0] if urls else "")
                if url:
                    best, best_len = url, n
    return best


def _vcard(entity: dict[str, Any], field: str) -> str:
    try:
        for item in entity.get("vcardArray", [None, []])[1]:
            if item[0] == field:
                v = item[3]
                return " ".join(v) if isinstance(v, list) else str(v)
    except (IndexError, TypeError):
        pass
    return ""


def parse_rdap(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict) or "ldhName" not in data and "events" not in data:
        return {}
    out: dict[str, Any] = {"source": "RDAP"}
    for ev in data.get("events", []) or []:
        action, date = str(ev.get("eventAction", "")).lower(), str(ev.get("eventDate", ""))[:10]
        key = {"registration": "created", "expiration": "expires", "last changed": "updated"}.get(action)
        if key and date:
            out[key] = date
    for ent in data.get("entities", []) or []:
        roles = [r.lower() for r in ent.get("roles", []) or []]
        if "registrar" in roles and "registrar" not in out:
            out["registrar"] = _vcard(ent, "fn") or ent.get("handle", "")
            abuse = next((e for e in ent.get("entities", []) or [] if "abuse" in [r.lower() for r in e.get("roles", [])]), None)
            if abuse:
                out["abuse"] = _vcard(abuse, "email") or _vcard(abuse, "tel")
        if "registrant" in roles and "registrant" not in out:
            org = _vcard(ent, "org") or _vcard(ent, "fn")
            if org and "redact" not in org.lower():
                out["registrant"] = org
    out["status"] = [str(s) for s in data.get("status", []) or []]
    out["name_servers"] = sorted({str(ns.get("ldhName", "")).lower().rstrip(".") for ns in data.get("nameservers", []) or []
                                  if ns.get("ldhName")})
    sec = data.get("secureDNS") or {}
    if "delegationSigned" in sec:
        out["dnssec"] = "signed" if sec.get("delegationSigned") else "unsigned"
    return out


async def rdap(name: str, timeout: float = 8.0) -> dict[str, Any]:
    bootstrap = await httpclient.get_json(RDAP_BOOTSTRAP, timeout=timeout)
    base = rdap_base(bootstrap, name) or "https://rdap.org/"
    data = await httpclient.get_json(base.rstrip("/") + "/domain/" + name, timeout=timeout,
                                     headers={"Accept": "application/rdap+json, application/json"})
    info = parse_rdap(data)
    if info:
        info["server"] = base
    return info


async def registration(name: str) -> dict[str, Any]:
    """RDAP, filled in from WHOIS where RDAP has a gap (or WHOIS alone where there's no RDAP)."""
    r, w = await asyncio.gather(rdap(name), domain.whois(name), return_exceptions=True)
    r = r if isinstance(r, dict) else {}
    w = w if isinstance(w, dict) else {}
    if not r:
        return {**w, "source": "WHOIS"} if any(v for k, v in w.items() if k != "server") else {}
    for k, v in w.items():
        if v and not r.get(k) and k != "server":
            r[k] = v
    if w and any(w.get(k) for k in ("registrar", "created", "expires")):
        r["source"] = "RDAP + WHOIS"
    return r


def days_until(date: str, today: dt.date | None = None) -> int | None:
    try:
        d = dt.date.fromisoformat(str(date)[:10])
    except ValueError:
        return None
    return (d - (today or dt.date.today())).days


# ---- Zone transfer ---------------------------------------------------------------------------------------------
async def zone_transfers(name: str, name_servers: list[str]) -> list[dict[str, Any]]:
    """Try AXFR against every address of every name server. Most refuse; one that agrees gives the zone away."""
    loop = asyncio.get_running_loop()
    targets: list[tuple[str, str]] = []
    for ns in name_servers[:8]:
        addrs, _ = await loop.run_in_executor(None, _lookup, ns, "A", 3.0, "")
        targets += [(ns, a) for a in addrs[:2]]
    results = await asyncio.gather(*(recon.zone_transfer(ip, name) for _, ip in targets), return_exceptions=True)
    return [{"server": ns, "ip": ip, "allowed": isinstance(res, dict), "records": res.get("records") if isinstance(res, dict) else 0,
             "names": res.get("names", []) if isinstance(res, dict) else []}
            for (ns, ip), res in zip(targets, results)]


# ---- Judging ---------------------------------------------------------------------------------------------------
def findings(d: dict[str, Any]) -> list[dict[str, str]]:
    """Rows of {check, status (ok|warn|bad|info), result, detail} for the gathered facts."""
    rows: list[dict[str, str]] = []
    add = lambda check, status, result, detail="": rows.append({"check": check, "status": status, "result": result, "detail": detail})  # noqa: E731
    recs = d.get("records", {})
    mx = recs.get("MX", [])
    null_mx = len(mx) == 1 and mx[0].split()[-1] in (".", "")
    receives_mail = bool(mx) and not null_mx
    m = d.get("mail", {})

    # registration
    reg = d.get("registration", {})
    left = days_until(reg.get("expires", "")) if reg.get("expires") else None
    if left is None:
        add("Registration", "info", "Expiry date not published" if reg else "No RDAP or WHOIS answer",
            "Some registries (many country codes) hide dates.")
    elif left < 0:
        add("Registration", "bad", f"Expired {-left} days ago ({reg['expires']})", "An expired domain can be re-registered by anyone.")
    elif left < 30:
        add("Registration", "bad", f"Expires in {left} days ({reg['expires']})", "Renew it now, or turn on auto-renew.")
    elif left < 90:
        add("Registration", "warn", f"Expires in {left} days ({reg['expires']})", "Check auto-renew is on.")
    else:
        add("Registration", "ok", f"Expires in {left} days ({reg['expires']})", reg.get("registrar", ""))
    locks = [s for s in reg.get("status", []) if "transfer" in s.lower() and ("prohibit" in s.lower() or "lock" in s.lower())]
    if reg.get("status"):
        if locks:
            add("Transfer lock", "ok", "On", ", ".join(reg["status"][:4]))
        else:
            add("Transfer lock", "warn", "Off", "Without clientTransferProhibited the domain is easier to hijack through the registrar.")

    # Every real zone has NS and SOA records. If neither came back while the name exists, the resolver is answering
    # only some record types (some VPNs, captive portals and sandboxes do), so "missing" would be a false alarm.
    if d.get("dns_limited"):
        add("DNS answers", "warn", "This PC's resolver returned only some record types",
            "No NS or SOA record came back, which every real domain has, so DNS checks (name servers, mail, CAA, DNSSEC) "
            "were skipped. Try again on another network or off the VPN.")
        if d.get("subdomains") is not None:
            add("Subdomains", "info", f"{len(d['subdomains'])} seen in certificate logs" if d.get("ct_ok", True) else "crt.sh did not answer")
        return rows

    # name servers
    ns = recs.get("NS", []) or reg.get("name_servers", [])
    if not ns:
        add("Name servers", "bad", "None found", "")
    elif len(ns) < 2:
        add("Name servers", "warn", f"Only {len(ns)}: {ns[0]}", "A single name server is a single point of failure.")
    else:
        add("Name servers", "ok", f"{len(ns)} name servers", ", ".join(ns[:4]))

    # DNSSEC
    sec = d.get("dnssec", {})
    if sec.get("signed"):
        add("DNSSEC", "ok", "Signed", f"{sec.get('ds')} DS, {sec.get('dnskey')} DNSKEY records")
    elif sec.get("partial"):
        add("DNSSEC", "warn", "Half set up", "There are DNSKEY records but no DS at the parent (or the other way round): "
                                             "validating resolvers may fail.")
    elif sec:
        add("DNSSEC", "info", "Not signed", "DNS answers for this domain can't be verified, so they are easier to spoof.")

    # zone transfer
    zt = d.get("zone_transfer")
    if zt:
        open_ = [z for z in zt if z["allowed"]]
        if open_:
            add("Zone transfer", "bad", f"Allowed by {', '.join(sorted({z['server'] for z in open_}))}",
                f"Anyone can download the whole zone ({open_[0]['records']} names). Restrict AXFR to secondary servers.")
        else:
            add("Zone transfer", "ok", f"Refused by all {len(zt)} name server addresses", "")

    # CAA
    if recs.get("CAA"):
        cas = sorted({c.split('"')[1] if '"' in c else c for c in recs["CAA"] if " issue" in c})
        add("CAA", "ok", "Set" + (f": {', '.join(cas)}" if cas else ""), "Only these certificate authorities may issue certificates.")
    elif "CAA" in d.get("checked", RECORD_TYPES):
        add("CAA", "info", "Not set", "Any certificate authority may issue certificates for this domain.")

    # mail
    spf = m.get("spf")
    if null_mx:
        add("Mail", "info", "Does not receive mail (null MX)", "")
    elif receives_mail:
        add("Mail", "info", f"{len(mx)} mail server{'s' if len(mx) != 1 else ''}", ", ".join(x.split()[-1].rstrip(".") for x in mx[:4]))
    if m:
        if m.get("spf_count", 0) > 1:
            add("SPF", "bad", f"{m['spf_count']} SPF records", "More than one SPF record makes SPF fail (permerror). Merge them.")
        elif not spf:
            add("SPF", "bad" if receives_mail else "warn", "Missing",
                "Anyone can send mail as this domain." if receives_mail else "Add v=spf1 -all so nobody can send mail as it.")
        else:
            pol = spf["policy"]
            status = "bad" if pol.startswith("pass-all") else "warn" if pol.startswith(("neutral", "none")) else "ok"
            add("SPF", status, pol, spf["record"])
            if spf.get("lookups", 0) > 10:
                add("SPF lookups", "bad", f"{spf['lookups']} DNS lookups", "SPF allows 10; more causes permerror.")
            elif spf.get("lookups", 0) >= 8:
                add("SPF lookups", "warn", f"{spf['lookups']} DNS lookups before includes", "Close to the limit of 10.")
        dmarc = m.get("dmarc")
        if not dmarc:
            add("DMARC", "bad" if receives_mail or spf else "warn", "Missing",
                "Receivers get no policy for mail that fails SPF and DKIM, and you get no reports.")
        else:
            p = dmarc.get("policy", "none").lower()
            pct = dmarc.get("pct") or "100"
            status = "ok" if p in ("reject", "quarantine") and pct == "100" else "warn"
            add("DMARC", status, f"p={p}" + (f", pct={pct}" if pct != "100" else "") + (", reports on" if dmarc.get("rua") else ""),
                "p=none only monitors: spoofed mail is still delivered." if p == "none" else dmarc["record"])
        dkim = m.get("dkim", [])
        live = [k for k in dkim if not k["revoked"]]
        if live:
            weak = [k["selector"] for k in live if k.get("key_bits") and k["key_bits"] < 2048]
            add("DKIM", "warn" if weak else "ok", f"Found: {', '.join(k['selector'] for k in live)}",
                f"1024-bit key on {', '.join(weak)}: use 2048-bit." if weak else "")
        elif receives_mail:
            add("DKIM", "info", f"None of {m.get('dkim_tried', 0)} common selectors found",
                "The domain may still sign mail with a selector not on the list. Add yours under Advanced options.")
        if receives_mail:
            add("MTA-STS", "ok" if m.get("mta_sts") else "info", "Set" if m.get("mta_sts") else "Not set",
                "Makes sending servers require TLS when delivering here." if not m.get("mta_sts") else m["mta_sts"])
            add("TLS reporting", "ok" if m.get("tls_rpt") else "info", "Set" if m.get("tls_rpt") else "Not set",
                m.get("tls_rpt") or "No reports of failed TLS deliveries (_smtp._tls).")

    # subdomains
    subs = d.get("subdomains")
    if subs is not None:
        dangling = [s for s in d.get("subdomain_rows", []) if s.get("status") == "Check"]
        if dangling:
            add("Subdomain takeover", "bad", f"{len(dangling)} subdomain{'s' if len(dangling) != 1 else ''} point to names that don't exist",
                ", ".join(s["name"] for s in dangling[:5]))
        add("Subdomains", "info", f"{len(subs)} seen in certificate logs" if d.get("ct_ok", True) else "crt.sh did not answer",
            "Wildcard DNS: made-up names resolve too." if d.get("wildcard") else "")
    return rows
