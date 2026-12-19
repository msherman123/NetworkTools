"""Ranks what Investigate found into one list, worst first, for the summary at the top of a report.

A pure function of the collected results (the same dict the UI draws from), so it is easy to test, is reused
by exports, and gives scheduled re-checks something stable to compare. Severities: critical, high, medium,
low, info. The rules are deliberately plain; each finding says what was seen and why it matters.
"""

from __future__ import annotations

import re
from typing import Any

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
EXPOSED_OK = ("Redis", "MongoDB", "Elasticsearch", "Memcached", "CouchDB", "MQTT")


def _add(out: list[dict[str, Any]], sev: str, area: str, title: str, detail: str = "", port: int | None = None) -> None:
    why, fix = advice(area, title)
    out.append({"severity": sev, "area": area, "title": title, "detail": detail, "port": port,
                "id": f"{area}:{title}:{port or ''}", "why": why, "fix": fix})


# Why each kind of finding matters and what to do about it, matched on the finding's title (first match wins).
# Kept here, next to the rules, so the dossier, the saved findings and the Overview all say the same thing.
ADVICE: list[tuple[str, str, str]] = [
    (r"^Default login works", "Anyone on the network can sign in with the maker's default password.",
     "Change the password on the device now, and turn off that account if it isn't needed."),
    (r"null-session", "Anyone on the network can list this host's shares, users and password policy without signing in.",
     "Set RestrictAnonymous=1 and RestrictNullSessAccess=1 (Windows) or 'restrict anonymous = 2' (Samba)."),
    (r"^Anonymous FTP", "Anyone can read, and maybe write, files on this FTP server without a password.",
     "Turn off anonymous login in the FTP server settings, or replace FTP with SFTP."),
    (r"zone transfer", "Anyone can download every name in this DNS zone, a map of your network.",
     "Allow zone transfers (AXFR) only to your secondary DNS servers."),
    (r"^Docker API", "Whoever reaches this port controls the host: they can start containers with full access.",
     "Bind the Docker API to localhost or a socket, or require TLS client certificates (dockerd --tlsverify)."),
    (r"Kubelet|Kubernetes API", "Anonymous requests can read cluster details or run commands in pods.",
     "Set --anonymous-auth=false and use Webhook authorization on the kubelet and API server."),
    (r"without authentication$", "Anyone on the network can read or change the data in this service.",
     "Turn on authentication, and bind the service to localhost or a private interface."),
    (r"reachable over the network", "A database that other devices can reach is a target for password guessing.",
     "Allow only the hosts that need it (firewall), or bind it to localhost."),
    (r"open relay", "Anyone can send mail through this server, so it will be used for spam and get blocklisted.",
     "Allow relaying only for authenticated users and your own networks."),
    (r"STARTTLS", "Mail to and from this server crosses the network in clear text.", "Turn on STARTTLS with a valid certificate."),
    (r"SPF|DMARC", "Others can send mail that looks like it comes from this domain.",
     "Publish SPF ending in -all or ~all and a DMARC record with p=quarantine or p=reject."),
    (r"^SNMP answers to community", "SNMP with a guessable community string gives out the device's configuration, and maybe write access.",
     "Change the community string, or move to SNMPv3 with authentication; allow it only from your management hosts."),
    (r"monlist", "The NTP server can be abused to flood others with traffic.", "Upgrade NTP or add 'disable monitor' to its configuration."),
    (r"^TFTP", "TFTP has no passwords; anyone can fetch (and often upload) files such as device configs.",
     "Turn the TFTP server off when you aren't using it."),
    (r"anonymous bind", "Anyone can read the directory: users, groups and computers.", "Turn off anonymous binds on the LDAP server."),
    (r"^Telnet", "Telnet sends usernames and passwords in clear text.", "Turn off Telnet and use SSH instead."),
    (r"SMBv1", "SMBv1 is the protocol that WannaCry and NotPetya spread through.",
     "Turn off SMBv1: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol (Windows), or 'server min protocol = SMB2' (Samba)."),
    (r"SMB signing", "Without signing, an attacker on the network can relay sign-ins to this host.",
     "Require SMB signing: Set-SmbServerConfiguration -RequireSecuritySignature $true."),
    (r"Network Level Authentication", "Without NLA, anyone can reach the Windows sign-in screen and pre-auth RDP bugs.",
     "Turn on 'Allow connections only from computers running Remote Desktop with Network Level Authentication'."),
    (r"WinRM listens over plain HTTP", "WinRM over HTTP relies on Kerberos/NTLM encryption only.", "Use WinRM over HTTPS (5986) with a certificate."),
    (r"^SNMP answers the configured", "SNMP gives out details about this device.", "Use SNMPv3, or restrict SNMP to your management hosts."),
    (r"^CVE-", "The software version on this host has a published vulnerability.", "Update the software to a fixed version."),
    (r"^Sensitive file exposed", "A file with secrets (keys, passwords, backups) can be downloaded from the web server.",
     "Remove the file from the web root and change any secret it held."),
    (r"^File present", "A file that is often sensitive is served by the web server.", "Check the file and remove it if it shouldn't be public."),
    (r"^CORS", "Other websites can read this site's responses in a visitor's browser.", "Allow only the origins that need access; never reflect any origin with credentials."),
    (r"HTTP methods", "Methods like PUT, DELETE or TRACE can let others change files or steal cookies.", "Turn off the HTTP methods the site doesn't use."),
    (r"^Cookies missing", "Cookies without Secure/HttpOnly can be stolen over plain HTTP or by scripts.", "Set the Secure and HttpOnly flags on session cookies."),
    (r"security headers", "Missing headers make clickjacking and script injection easier.", "Add Content-Security-Policy, X-Frame-Options, HSTS and X-Content-Type-Options."),
    (r"Weak TLS", "Old TLS versions and ciphers can be broken or downgraded.", "Allow only TLS 1.2 and 1.3 with modern ciphers."),
    (r"Login page exposed", "A login page invites password guessing.", "Make sure it uses a strong password, and limit who can reach it."),
    (r"Certificate expired", "Browsers warn, and people learn to click through warnings.", "Renew the certificate."),
    (r"expires soon", "The certificate will stop being trusted soon.", "Renew the certificate before it expires."),
    (r"Self-signed", "Visitors can't tell this certificate from an attacker's.", "Use a certificate from a trusted or internal CA."),
    (r"name does not match", "Browsers will warn, and it can mean the wrong server answered.", "Issue a certificate for the name people use to reach the host."),
    (r"Reverse DNS", "Mismatched DNS can confuse logs and some mail checks.", "Fix the PTR record so it resolves back to this address."),
    (r"blocklist|AbuseIPDB|VirusTotal|GreyNoise", "Others have reported this address for abuse or malware.",
     "Check the host for compromise; if it's yours, look for unexpected outbound traffic."),
    (r"Shodan lists", "Internet scanners already list known vulnerabilities for this address.", "Update the exposed services, or stop exposing them to the internet."),
    (r"shares this MAC", "Two IPs on one MAC can be normal (a router or VM host) or a sign of ARP spoofing.",
     "Check which device owns the MAC; run the Spoofing detector if it isn't a router or VM host."),
    (r"Randomized", "The device hides its maker on purpose.", "Nothing to fix; identify it by name or by asking who owns it."),
]
_ADVICE = [(re.compile(rx, re.I), why, fix) for rx, why, fix in ADVICE]


def advice(area: str, title: str) -> tuple[str, str]:
    """(why it matters, suggested fix) for a finding, or empty strings."""
    for rx, why, fix in _ADVICE:
        if rx.search(title):
            return why, fix
    return "", ""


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
