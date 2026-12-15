from networktools import risk


def titles(d):
    return [f["title"] for f in risk.assess(d)]


def test_empty_is_clean():
    assert risk.assess({}) == []
    assert risk.summarize([])["worst"] == "none"


def test_ordering_worst_first():
    d = {"default_creds": [{"service": "ssh", "port": 22, "username": "admin", "password": "admin"}],
         "ports": [{"port": 23}], "web": [{"port": 80, "scheme": "http", "cookies": {"insecure": ["sid"]}}]}
    f = risk.assess(d)
    assert [x["severity"] for x in f] == ["critical", "high", "low"]
    s = risk.summarize(f)
    assert s["worst"] == "critical" and s["counts"]["critical"] == 1 and s["total"] == 3


def test_exposed_services():
    d = {"services": [{"port": 6379, "service": "Redis", "auth_required": False},
                      {"port": 27017, "service": "MongoDB", "auth_required": True},
                      {"port": 2375, "service": "Docker Engine API", "exposed": True},
                      {"port": 3306, "service": "MySQL/MariaDB", "version": "8.0"}]}
    f = {x["title"]: x["severity"] for x in risk.assess(d)}
    assert f["Redis reachable without authentication"] == "critical"
    assert f["MongoDB is reachable over the network (authentication required)"] == "low"
    assert f["Docker API reachable without authentication"] == "critical"
    assert f["MySQL/MariaDB is reachable over the network"] == "low"


def test_cve_severity_by_cvss():
    d = {"cves": [{"product": "nginx", "version": "1.0", "cves": [{"id": "CVE-1", "cvss": 9.8}, {"id": "CVE-2", "cvss": 5.0}]}]}
    sev = {x["title"].split()[0]: x["severity"] for x in risk.assess(d)}
    assert sev == {"CVE-1": "critical", "CVE-2": "medium"}


def test_mail_dns_only_judged_when_smtp_present():
    dns = {"domain": "x.test", "spf": {"missing": True}, "dmarc": {"missing": True}}
    assert risk.assess({"mail": {"dns": dns}}) == []
    t = titles({"mail": {"smtp": [{"port": 25, "open_relay": True, "starttls": True}], "dns": dns}})
    assert "SMTP open relay" in t and "No SPF record" in t and "No DMARC record" in t


def test_tls_and_reputation_and_position():
    d = {"tls_identity": [{"port": 443, "cert": {"expired": False, "days_until_expiry": 5, "self_signed": True, "name_mismatch": True}}],
         "reputation": {"dnsbl": [{"list": "Spamhaus ZEN"}], "abuseipdb": {"score": 80, "reports": 4}},
         "position": {"shared_mac": ["10.0.0.3"]}}
    f = {x["title"]: x["severity"] for x in risk.assess(d)}
    assert f["Certificate expires soon"] == "medium" and f["Self-signed certificate"] == "low"
    assert f["Certificate name does not match the host"] == "medium"
    assert f["Listed on 1 DNS blocklist(s)"] == "high" and f["AbuseIPDB confidence 80%"] == "high"
    assert f["Another IP shares this MAC address"] == "medium"


def test_duplicates_removed():
    d = {"infra": {"snmp_communities": [{"community": "public"}, {"community": "public"}]}}
    assert len(risk.assess(d)) == 1
