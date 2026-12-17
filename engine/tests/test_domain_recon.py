"""Domain recon: parsers and judges run offline; the tool run is tested with every network call replaced."""

import asyncio
import datetime as dt

from networktools import domainrecon
from networktools.plugins import domain_recon, get


def test_clean_domain():
    assert domain_recon.clean_domain(" https://WWW.Example.com/path?q=1 ") == "www.example.com"
    assert domain_recon.clean_domain("someone@example.org") == "example.org"
    assert domain_recon.clean_domain("example.net:8443") == "example.net"
    assert domain_recon.clean_domain("example.com.") == "example.com"


def test_spf_lookups_and_tags():
    assert domainrecon.spf_lookups("v=spf1 include:_spf.google.com include:mailgun.org a mx ip4:1.2.3.4 -all") == 4
    assert domainrecon.spf_lookups("v=spf1 ip4:1.2.3.4 ~all") == 0
    assert domainrecon.spf_lookups("v=spf1 redirect=_spf.example.com") == 1
    tags = domainrecon.parse_tagged("v=DMARC1; p=reject; rua=mailto:d@example.com; pct=50")
    assert tags["p"] == "reject" and tags["rua"] == "mailto:d@example.com" and tags["pct"] == "50"


def test_rdap_bootstrap_and_parse():
    boot = {"services": [[["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
                         [["uk"], ["http://x/", "https://rdap.nominet.uk/uk/"]],
                         [["co.uk"], ["https://co.example/"]]]}
    assert domainrecon.rdap_base(boot, "example.com") == "https://rdap.verisign.com/com/v1/"
    assert domainrecon.rdap_base(boot, "example.co.uk") == "https://co.example/"
    assert domainrecon.rdap_base(boot, "example.org.uk") == "https://rdap.nominet.uk/uk/"
    assert domainrecon.rdap_base(boot, "example.zz") == "" and domainrecon.rdap_base(None, "a.com") == ""
    data = {"ldhName": "EXAMPLE.COM", "status": ["client transfer prohibited"],
            "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                       {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
                       {"eventAction": "last changed", "eventDate": "2026-08-14T07:01:38Z"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "RESERVED-IANA"]]],
                          "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@iana.org"]]]}]},
                         {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"]]]}],
            "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}],
            "secureDNS": {"delegationSigned": True}}
    r = domainrecon.parse_rdap(data)
    assert r["created"] == "1995-08-14" and r["expires"] == "2027-08-13" and r["updated"] == "2026-08-14"
    assert r["registrar"] == "RESERVED-IANA" and r["abuse"] == "abuse@iana.org" and "registrant" not in r
    assert r["name_servers"] == ["a.iana-servers.net", "b.iana-servers.net"] and r["dnssec"] == "signed"
    assert domainrecon.parse_rdap({"errorCode": 404}) == {} and domainrecon.parse_rdap(None) == {}


def test_days_until():
    assert domainrecon.days_until("2027-01-10", dt.date(2027, 1, 1)) == 9
    assert domainrecon.days_until("2027-01-10T00:00:00Z", dt.date(2027, 1, 11)) == -1
    assert domainrecon.days_until("13-Aug-2027") is None


def test_subdomain_status():
    assert domainrecon.subdomain_status({"cname": "old.herokuapp.com", "addresses": [], "error": "nxdomain"}, [])[0] == "Check"
    assert domainrecon.subdomain_status({"cname": "", "addresses": ["1.2.3.4"], "error": ""}, [])[0] == "OK"
    assert domainrecon.subdomain_status({"cname": "", "addresses": ["9.9.9.9"], "error": ""}, ["9.9.9.9"])[0] == "Info"
    assert domainrecon.subdomain_status({"cname": "", "addresses": [], "error": "nxdomain"}, [])[0] == "Info"


def _by_check(rows):
    return {r["check"]: r for r in rows}


def test_findings_weak_domain():
    soon = (dt.date.today() + dt.timedelta(days=10)).isoformat()
    d = {"records": {"MX": ["10 mx.example.com."], "NS": ["ns1.example.com"]},
         "registration": {"expires": soon, "status": ["active"]},
         "dnssec": {"ds": 0, "dnskey": 0, "signed": False, "partial": False},
         "zone_transfer": [{"server": "ns1.example.com", "ip": "1.2.3.4", "allowed": True, "records": 40, "names": []}],
         "mail": {"spf": {"record": "v=spf1 +all", "policy": "pass-all (+all) — ineffective", "lookups": 0}, "spf_count": 1,
                  "dmarc": {"record": "v=DMARC1; p=none", "policy": "none", "pct": ""}, "dkim": [], "dkim_tried": 18,
                  "mta_sts": "", "tls_rpt": ""},
         "subdomains": ["a.example.com"], "subdomain_rows": [{"name": "a.example.com", "status": "Check"}]}
    f = _by_check(domainrecon.findings(d))
    assert f["Registration"]["status"] == "bad" and f["Transfer lock"]["status"] == "warn"
    assert f["Name servers"]["status"] == "warn" and f["Zone transfer"]["status"] == "bad"
    assert f["SPF"]["status"] == "bad" and f["DMARC"]["status"] == "warn" and f["DKIM"]["status"] == "info"
    assert f["Subdomain takeover"]["status"] == "bad" and f["CAA"]["status"] == "info"


def test_findings_good_domain_and_null_mx():
    later = (dt.date.today() + dt.timedelta(days=400)).isoformat()
    d = {"records": {"MX": ["10 a.mx.example.com.", "20 b.mx.example.com."], "NS": ["ns1.x", "ns2.x"],
                     "CAA": ['0 issue "letsencrypt.org"']},
         "registration": {"expires": later, "status": ["client transfer prohibited"], "registrar": "R"},
         "dnssec": {"ds": 1, "dnskey": 2, "signed": True, "partial": False},
         "zone_transfer": [{"server": "ns1.x", "ip": "1.1.1.1", "allowed": False, "records": 0, "names": []}],
         "mail": {"spf": {"record": "v=spf1 include:a -all", "policy": "strict (-all)", "lookups": 1}, "spf_count": 1,
                  "dmarc": {"record": "v=DMARC1; p=reject; rua=mailto:x@y", "policy": "reject", "pct": "", "rua": "mailto:x@y"},
                  "dkim": [{"selector": "google", "key_type": "rsa", "revoked": False, "key_bits": 2048, "record": ""}],
                  "dkim_tried": 18, "mta_sts": "v=STSv1; id=1", "tls_rpt": "v=TLSRPTv1; rua=mailto:x@y"}}
    f = _by_check(domainrecon.findings(d))
    assert all(r["status"] in ("ok", "info") for r in f.values()), f
    assert f["CAA"]["result"] == "Set: letsencrypt.org" and f["DMARC"]["status"] == "ok"
    d2 = {"records": {"MX": ["0 ."]}, "mail": {"spf": None, "spf_count": 0, "dmarc": None, "dkim": []}}
    f2 = _by_check(domainrecon.findings(d2))
    assert f2["Mail"]["result"].startswith("Does not receive mail") and f2["SPF"]["status"] == "warn"
    assert "DKIM" not in f2 and "MTA-STS" not in f2


def test_tool_run_offline(monkeypatch):
    tool = get("domain_recon")
    assert tool and tool.describe()["section"] == "discover" and tool.describe()["tagline"]

    async def records(name, timeout=4.0):
        return ({"A": ["93.184.215.14"], "NS": ["ns1.example.com", "ns2.example.com"], "MX": ["10 mx.example.com"]}, "")

    async def srv(name, timeout=3.0):
        return [{"type": "SRV", "name": "_autodiscover._tcp." + name, "value": "0 0 443 mail.example.com"}]

    async def mail_security(name, selectors, timeout=4.0):
        return {"spf": None, "spf_count": 0, "dmarc": None, "dkim": [], "dkim_tried": len(selectors), "mta_sts": "", "tls_rpt": "", "bimi": ""}

    async def registration(name):
        return {"source": "RDAP", "registrar": "Example Registrar", "expires": "2099-01-01", "status": ["client transfer prohibited"]}

    async def dnssec(name, timeout=4.0):
        return {"ds": 0, "dnskey": 0, "signed": False, "partial": False}

    async def crtsh(domain, timeout=12.0, limit=200):
        return ["www.example.com", "old.example.com", "other.org"]

    async def wildcard(name, timeout=3.0):
        return []

    async def resolve_subdomains(names, timeout=3.0, parallel=20):
        return [{"name": n, "cname": "gone.cloudapp.net" if n.startswith("old") else "", "addresses": [] if n.startswith("old") else ["1.2.3.4"],
                 "error": "nxdomain" if n.startswith("old") else ""} for n in names]

    async def zone_transfers(name, ns):
        return [{"server": s, "ip": "10.0.0.1", "allowed": False, "records": 0, "names": []} for s in ns]

    async def asn_lookup(ip, timeout=4.0):
        return {"asn": "15133", "as_name": "EDGECAST", "country": "US"}

    for mod, name, fn in [(domainrecon, "records", records), (domainrecon, "srv", srv), (domainrecon, "mail_security", mail_security),
                          (domainrecon, "registration", registration), (domainrecon, "dnssec", dnssec),
                          (domainrecon, "wildcard", wildcard), (domainrecon, "resolve_subdomains", resolve_subdomains),
                          (domainrecon, "zone_transfers", zone_transfers), (domain_recon.reputation, "crtsh", crtsh),
                          (domain_recon.netinfo, "asn_lookup", asn_lookup)]:
        monkeypatch.setattr(mod, name, fn)

    tables = {}

    class Ctx:
        async def log(self, text): pass
        async def progress(self, *a): pass
        async def table(self, title, cols, rows, live=False, hidden=False, group=""):
            tables[title] = (rows, group)

    summary = asyncio.run(tool.run(Ctx(), tool.clean({"domain": "https://example.com/", "selectors": "mykey"})))
    assert summary.startswith("example.com: ") and "problem" in summary
    assert list(tables)[:2] == ["Summary", "Findings"]  # key info first
    findings = {r["check"]: r for r in tables["Findings"][0]}
    assert findings["SPF"]["status"] == "Problem" and findings["Subdomain takeover"]["status"] == "Problem"
    assert tables["Findings"][0][0]["status"] == "Problem"  # problems sort first
    subs = tables["Subdomains (2)"]
    assert subs[1] == "Subdomains" and subs[0][0]["name"] == "old.example.com"  # takeover candidates first; other.org dropped
    assert tables["DNS records"][1] == "DNS records" and any(r["type"] == "SRV" for r in tables["DNS records"][0])
    assert any(r["field"] == "DKIM selectors tried" and r["value"] == str(len(domain_recon.mail.DKIM_SELECTORS) + 1)
               for r in tables["Mail security records"][0])


def test_findings_skip_dns_checks_when_resolver_is_partial():
    d = {"records": {"A": ["1.2.3.4"]}, "dns_limited": True, "registration": {}, "dnssec": {"signed": False},
         "mail": {"spf": None, "spf_count": 0, "dmarc": None, "dkim": []}}
    f = _by_check(domainrecon.findings(d))
    assert f["DNS answers"]["status"] == "warn" and "SPF" not in f and "Name servers" not in f and "DMARC" not in f
