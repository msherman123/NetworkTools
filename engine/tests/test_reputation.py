"""Parser tests for the reputation sources. These use recorded responses, so they run without network."""

from networktools import reputation


def test_internetdb():
    data = {"ip": "1.2.3.4", "ports": [443, 22, 80], "hostnames": ["a.example.com"],
            "cpes": ["cpe:/a:nginx:nginx"], "tags": ["cdn"], "vulns": ["CVE-2021-1234", "CVE-2020-0001"]}
    out = reputation.parse_internetdb(data)
    assert out["ports"] == [22, 80, 443]
    assert out["vulns"] == ["CVE-2020-0001", "CVE-2021-1234"]
    assert out["tags"] == ["cdn"]


def test_internetdb_empty_and_bad():
    assert reputation.parse_internetdb({"ip": "1.2.3.4", "ports": [], "hostnames": [], "cpes": [], "tags": [], "vulns": []}) is None
    assert reputation.parse_internetdb({"detail": "No information available"}) is None
    assert reputation.parse_internetdb("nope") is None


def test_greynoise():
    out = reputation.parse_greynoise({"ip": "1.2.3.4", "noise": True, "riot": False,
                                      "classification": "malicious", "name": "Scanner", "last_seen": "2024-01-01"})
    assert out["noise"] is True and out["classification"] == "malicious"
    assert reputation.parse_greynoise({"ip": "1.2.3.4", "message": "IP not observed"}) is None


def test_abuseipdb():
    out = reputation.parse_abuseipdb({"data": {"abuseConfidenceScore": 72, "totalReports": 15,
                                     "isTor": True, "isp": "Example", "usageType": "Data Center",
                                     "lastReportedAt": "2024-02-02T00:00:00+00:00", "countryCode": "US"}})
    assert out["score"] == 72 and out["reports"] == 15 and out["tor"] is True
    assert reputation.parse_abuseipdb({"errors": [{"detail": "bad key"}]}) is None


def test_virustotal():
    out = reputation.parse_virustotal({"data": {"attributes": {
        "last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 60, "undetected": 10},
        "reputation": -5, "as_owner": "Example AS"}}})
    assert out["malicious"] == 3 and out["suspicious"] == 1 and out["as_owner"] == "Example AS"
    assert reputation.parse_virustotal({}) is None


def test_censys():
    out = reputation.parse_censys({"result": {"services": [{"port": 443, "service_name": "HTTP"},
                                   {"port": 22, "service_name": "SSH"}],
                                   "dns": {"names": ["host.example.com"]},
                                   "autonomous_system": {"asn": 15169, "name": "GOOGLE"}}})
    assert {s["port"] for s in out["services"]} == {443, 22}
    assert out["asn"] == 15169 and out["names"] == ["host.example.com"]
    assert reputation.parse_censys({"result": {"services": [], "names": []}}) is None


def test_crtsh():
    data = [{"common_name": "a.example.com", "name_value": "a.example.com\n*.example.com"},
            {"common_name": "b.example.com", "name_value": "admin@example.com"}]
    names = reputation.parse_crtsh(data, skip="example.com")
    assert "a.example.com" in names and "b.example.com" in names
    assert "example.com" not in names  # the queried domain itself is skipped (also from *.example.com)
    assert "admin@example.com" not in names  # e-mail SANs dropped
    assert reputation.parse_crtsh("oops") == []


def test_hackertarget_hosts():
    text = "a.example.com\nb.example.com\nmail.example.com"
    assert reputation.parse_hackertarget_hosts(text) == ["a.example.com", "b.example.com", "mail.example.com"]
    assert reputation.parse_hackertarget_hosts("error check your search parameter") == []
    assert reputation.parse_hackertarget_hosts("API count exceeded - Increase Quota with Membership") == []


def test_reverse_octets():
    assert reputation._reverse_octets("1.2.3.4") == "4.3.2.1"
    assert reputation._reverse_octets("2001:db8::1") is None  # IPv4 only
