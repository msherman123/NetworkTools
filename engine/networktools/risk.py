"""Ranks what Investigate found into one list, worst first, for the summary at the top of a report.

A pure function of the collected results (the same dict the UI draws from), so it is easy to test, is reused
by exports, and gives scheduled re-checks something stable to compare. Severities: critical, high, medium,
low, info. The rules are deliberately plain; each finding says what was seen and why it matters.
"""

from __future__ import annotations

from typing import Any

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
EXPOSED_OK = ("Redis", "MongoDB", "Elasticsearch", "Memcached", "CouchDB", "MQTT")


def _add(out: list[dict[str, Any]], sev: str, area: str, title: str, detail: str = "", port: int | None = None) -> None:
    out.append({"severity": sev, "area": area, "title": title, "detail": detail, "port": port,
                "id": f"{area}:{title}:{port or ''}"})


def assess(d: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    ports = {p["port"] for p in d.get("ports") or []}
    fp = d.get("fingerprint") or {}

    # --- credentials and anonymous access
    for h in d.get("default_creds") or []:
        _add(out, "critical", "Credentials", f"Default login works on {h.get('service')}",
             f"{h.get('username')} / {h.get('password') or '(blank)'} accepted", h.get("port"))
    ns = d.get("null_session") or {}
    if ns.get("anonymous"):
        _add(out, "medium", "SMB", "Anonymous (null-session) access allowed",
             "The host answers unauthenticated enumeration of shares, users or policy", 445)
    if (fp.get("ftp") or {}).get("anonymous"):
        _add(out, "high", "FTP", "Anonymous FTP login allowed", "", 21)
    if fp.get("zone_transfer"):
        _add(out, "high", "DNS", "DNS zone transfer allowed",
             f"{fp['zone_transfer'].get('records')} records for {fp['zone_transfer'].get('domain')}", 53)

    # --- exposed services
    for s in d.get("services") or []:
        name, port = s.get("service", ""), s.get("port")
        if s.get("exposed") and name.startswith("Docker"):
            _add(out, "critical", "Containers", "Docker API reachable without authentication",
                 "Anyone who can reach this port can run containers on the host", port)
        elif s.get("anonymous") and name == "Kubelet":
            _add(out, "critical", "Containers", "Kubelet allows anonymous access",
                 f"{s.get('pods', 0)} pods listed", port)
        elif s.get("anonymous_version"):
            _add(out, "medium", "Containers", "Kubernetes API answers anonymous requests", s.get("version") or "", port)
        elif name.split("/")[0] in EXPOSED_OK or name in EXPOSED_OK:
            if s.get("auth_required") is False or s.get("anonymous"):
                _add(out, "critical", "Databases", f"{name} reachable without authentication",
                     s.get("version") or "", port)
            elif s.get("auth_required") is True:
                _add(out, "low", "Databases", f"{name} is reachable over the network (authentication required)", "", port)
        elif name in ("MySQL/MariaDB", "MySQL", "PostgreSQL"):
            _add(out, "low", "Databases", f"{name} is reachable over the network", s.get("version") or "", port)
    mail = d.get("mail") or {}
    for s in mail.get("smtp") or []:
        if s.get("open_relay"):
            _add(out, "critical", "Mail", "SMTP open relay", s.get("relay_reply") or "", s.get("port"))
        if not s.get("starttls"):
            _add(out, "medium", "Mail", "SMTP does not offer STARTTLS", "", s.get("port"))
    mdns = mail.get("dns") or {}
    if mail.get("smtp") and mdns:
        if (mdns.get("spf") or {}).get("missing"):
            _add(out, "medium", "Mail", "No SPF record", mdns.get("domain", ""))
        elif "+all" in str((mdns.get("spf") or {}).get("policy", "")):
            _add(out, "high", "Mail", "SPF allows any sender (+all)", mdns.get("domain", ""))
        dm = mdns.get("dmarc") or {}
        if dm.get("missing"):
            _add(out, "medium", "Mail", "No DMARC record", mdns.get("domain", ""))
        elif dm.get("policy") == "none":
            _add(out, "low", "Mail", "DMARC policy is monitor-only (p=none)", mdns.get("domain", ""))
    infra = d.get("infra") or {}
    for c in infra.get("snmp_communities") or []:
        sev = "medium" if c.get("community") == "public" else "high"
        _add(out, sev, "SNMP", f"SNMP answers to community '{c.get('community')}'", c.get("name") or "", 161)
    if (infra.get("ntp") or {}).get("monlist"):
        _add(out, "high", "NTP", "NTP monlist enabled (DDoS amplification)", "", 123)
    if (infra.get("tftp") or {}).get("present"):
        _add(out, "medium", "TFTP", "TFTP server present (no authentication by design)", "", 69)
    if (infra.get("ldap") or {}).get("anonymous_bind"):
        _add(out, "medium", "LDAP", "LDAP allows anonymous bind", ", ".join((infra["ldap"].get("naming_contexts") or [])[:2]), 389)

    # --- legacy / weak protocols
    if 23 in ports:
        _add(out, "high", "Remote access", "Telnet is open (cleartext)", "", 23)
    smb = fp.get("smb") or {}
    if smb.get("smbv1"):
        _add(out, "high", "SMB", "SMBv1 enabled", "Legacy protocol with known remote exploits", 445)
    if smb.get("signing") == "off":
        _add(out, "medium", "SMB", "SMB signing not required", "Allows relay attacks", 445)
    rdp = fp.get("rdp") or {}
    if rdp and rdp.get("nla") is False:
        _add(out, "high", "Remote access", "RDP does not require Network Level Authentication", "", 3389)
    if 5985 in ports and not 5986 in ports:
        _add(out, "low", "Remote access", "WinRM listens over plain HTTP", "", 5985)
    if d.get("snmp_info") or d.get("snmp"):
        _add(out, "low", "SNMP", "SNMP answers the configured community", "")

    # --- known vulnerabilities
    for m in d.get("cves") or []:
        for c in m.get("cves") or []:
            score = c.get("cvss") or 0
            sev = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
            _add(out, sev, "Vulnerabilities", f"{c.get('id')} in {m.get('product')} {m.get('version')}",
                 f"CVSS {c.get('cvss')}")

    # --- web
    for w in d.get("web") or []:
        port = w.get("port")
        for f in w.get("sensitive_files") or []:
            if f.get("looks_real"):
                _add(out, "critical", "Web", f"Sensitive file exposed: {f['path']}", f"on {w.get('scheme')}:{port}", port)
            else:
                _add(out, "medium", "Web", f"File present: {f['path']}", f"on {w.get('scheme')}:{port}", port)
        cors = w.get("cors") or {}
        if cors.get("risk"):
            _add(out, "high" if "credentials" in cors["risk"] else "medium", "Web", f"CORS: {cors['risk']}", "", port)
        risky = (w.get("http_methods") or {}).get("risky") or []
        if risky:
            _add(out, "medium", "Web", f"Risky HTTP methods allowed: {', '.join(risky)}", "", port)
        bad = (w.get("cookies") or {}).get("insecure") or []
        if bad:
            _add(out, "low", "Web", f"Cookies missing Secure/HttpOnly: {', '.join(bad[:4])}", "", port)
        if len(w.get("missing_security_headers") or []) >= 4:
            _add(out, "low", "Web", "Most security headers missing", ", ".join(w["missing_security_headers"][:6]), port)
        if (w.get("tls") or {}).get("weak"):
            _add(out, "medium", "TLS", "Weak TLS versions or ciphers", "; ".join(w["tls"]["weak"][:3]), port)
        if w.get("login_page"):
            _add(out, "info", "Web", "Login page exposed", "", port)

    # --- certificates and identity
    for t in d.get("tls_identity") or []:
        c = t.get("cert") or {}
        port = t.get("port")
        if c.get("expired"):
            _add(out, "high", "TLS", "Certificate expired", f"{abs(c.get('days_until_expiry', 0))} days ago", port)
        elif c.get("days_until_expiry") is not None and c["days_until_expiry"] <= 30:
            _add(out, "medium", "TLS", "Certificate expires soon", f"in {c['days_until_expiry']} days", port)
        if c.get("self_signed"):
            _add(out, "low", "TLS", "Self-signed certificate", "", port)
        if c.get("name_mismatch"):
            _add(out, "medium", "TLS", "Certificate name does not match the host", "", port)
    dc = d.get("dns_check") or {}
    if dc.get("match") is False:
        _add(out, "low", "DNS", "Reverse DNS does not resolve back to this IP", f"{dc.get('ptr')} → {', '.join(dc.get('forward') or [])}")

    # --- reputation
    rep = d.get("reputation") or {}
    if rep.get("dnsbl"):
        _add(out, "high", "Reputation", f"Listed on {len(rep['dnsbl'])} DNS blocklist(s)", ", ".join(b["list"] for b in rep["dnsbl"]))
    ab = rep.get("abuseipdb") or {}
    if (ab.get("score") or 0) >= 50:
        _add(out, "high", "Reputation", f"AbuseIPDB confidence {ab['score']}%", f"{ab.get('reports')} reports")
    elif (ab.get("score") or 0) > 0:
        _add(out, "medium", "Reputation", f"AbuseIPDB confidence {ab['score']}%", f"{ab.get('reports')} reports")
    vt = rep.get("virustotal") or {}
    if (vt.get("malicious") or 0) >= 3:
        _add(out, "high", "Reputation", f"{vt['malicious']} VirusTotal engines flag this IP", "")
    elif (vt.get("malicious") or 0) > 0:
        _add(out, "medium", "Reputation", f"{vt['malicious']} VirusTotal engine(s) flag this IP", "")
    gn = rep.get("greynoise") or {}
    if gn.get("classification") == "malicious":
        _add(out, "high", "Reputation", "GreyNoise classifies this IP as malicious", gn.get("name") or "")
    elif gn.get("noise"):
        _add(out, "low", "Reputation", "Seen scanning the internet (GreyNoise)", gn.get("name") or "")
    vulns = (rep.get("internetdb") or {}).get("vulns") or []
    if vulns:
        _add(out, "high", "Reputation", f"Shodan lists {len(vulns)} known vulnerabilities for this IP", ", ".join(vulns[:5]))

    # --- network position
    pos = d.get("position") or {}
    if pos.get("shared_mac"):
        _add(out, "medium", "Network", "Another IP shares this MAC address", ", ".join(pos["shared_mac"][:4]))
    if (pos.get("mac_privacy") or {}).get("randomized"):
        _add(out, "info", "Network", "Randomized (private) MAC address", "Likely a phone or laptop; the vendor is hidden")

    # drop exact duplicates, then sort worst first
    seen: set[str] = set()
    uniq = [f for f in out if not (f["id"] in seen or seen.add(f["id"]))]
    uniq.sort(key=lambda f: (ORDER[f["severity"]], f["area"], f["title"]))
    return uniq


def summarize(findings: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {k: 0 for k in ORDER}
    for f in findings:
        counts[f["severity"]] += 1
    worst = next((k for k in ORDER if counts[k]), "none")
    return {"worst": worst, "counts": counts, "total": len(findings)}


_SEV = ["critical", "high", "medium", "low", "info"]


def top_from_snapshots(snaps: list[dict[str, Any]], limit: int = 8) -> dict[str, Any]:
    """Flatten saved dossier snapshots into the worst findings across hosts (titles are "Title [severity]")."""
    items = []
    for s in snaps:
        d = s["data"]
        for rid, text in (d.get("risk_titles") or {}).items():
            title, sev = text, "info"
            if text.endswith("]") and " [" in text:
                title, sev = text[:-1].rsplit(" [", 1)
            items.append({"ip": s["ip"], "name": d.get("name") or "", "when": s["created"], "id": rid, "title": title,
                          "severity": sev if sev in _SEV else "info"})
    items.sort(key=lambda x: (_SEV.index(x["severity"]), -x["when"]))
    counts = {k: sum(1 for i in items if i["severity"] == k) for k in _SEV}
    return {"hosts": len(snaps), "total": len(items), "counts": counts, "findings": items[:limit]}
