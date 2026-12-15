"""Mail-server checks for Investigate: SMTP banner and capabilities, a polite open-relay test,
and the sender-authentication DNS records (SPF, DKIM, DMARC) for the host's domain.

The open-relay test asks the server to accept a message addressed off-site but never sends DATA and
issues RSET immediately, so nothing is actually relayed. All of it is read-only and fails quietly.
"""

from __future__ import annotations

import asyncio
from typing import Any

MY_HELO = "networktools.local"
RELAY_FROM = "relay-test@example.com"
RELAY_TO = "relay-test@example.net"  # a domain the server does not host; acceptance = open relay


async def _read_reply(reader, timeout: float) -> str:
    """Read a (possibly multi-line) SMTP reply; the last line has 'NNN ' with a space."""
    lines: list[str] = []
    while True:
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout)
        except (OSError, asyncio.TimeoutError):
            break
        if not raw:
            break
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        lines.append(line)
        if len(line) >= 4 and line[3] == " ":
            break
    return "\n".join(lines)


def parse_ehlo(text: str) -> list[str]:
    """The capability keywords a server lists after EHLO (STARTTLS, AUTH, SIZE, ...)."""
    caps: list[str] = []
    for line in text.splitlines():
        body = line[4:].strip() if len(line) > 4 else ""
        if body:
            caps.append(body)
    return caps


async def smtp(ip: str, port: int = 25, timeout: float = 6.0, relay_check: bool = True) -> dict[str, Any] | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    out: dict[str, Any] = {"port": port}
    try:
        greeting = await _read_reply(reader, timeout)
        if not greeting.startswith("220"):
            writer.close()
            return None
        out["banner"] = greeting.splitlines()[0][4:].strip()[:200]

        async def cmd(line: str) -> str:
            writer.write((line + "\r\n").encode())
            await writer.drain()
            return await _read_reply(reader, timeout)

        ehlo = await cmd(f"EHLO {MY_HELO}")
        caps = parse_ehlo(ehlo)
        out["capabilities"] = caps
        out["starttls"] = any(c.upper().startswith("STARTTLS") for c in caps)
        out["auth"] = next((c for c in caps if c.upper().startswith("AUTH")), "")

        if relay_check:
            mail_from = await cmd(f"MAIL FROM:<{RELAY_FROM}>")
            if mail_from.startswith(("250", "251")):
                rcpt = await cmd(f"RCPT TO:<{RELAY_TO}>")
                out["open_relay"] = rcpt.startswith(("250", "251"))
                out["relay_reply"] = rcpt.splitlines()[0][:160] if rcpt else ""
                await cmd("RSET")  # never send DATA; undo the transaction
            else:
                out["open_relay"] = False
        try:
            await cmd("QUIT")
        except Exception:
            pass
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()
    return out


# ---- SPF / DKIM / DMARC over DNS ---------------------------------------------------
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2",
                  "mandrill", "mxvault", "sig1", "smtp", "zoho", "fm1", "fm2", "fm3"]


def _txt_records(name: str, timeout: float) -> list[str]:
    try:
        import dns.resolver
    except ImportError:
        return []
    try:
        ans = dns.resolver.resolve(name, "TXT", lifetime=timeout)
    except Exception:
        return []
    out = []
    for r in ans:
        out.append("".join(s.decode() if isinstance(s, bytes) else str(s) for s in getattr(r, "strings", []))
                   or str(r).strip('"'))
    return out


def classify_spf(records: list[str]) -> dict[str, Any] | None:
    for r in records:
        if r.lower().startswith("v=spf1"):
            policy = "none"
            if "-all" in r:
                policy = "strict (-all)"
            elif "~all" in r:
                policy = "soft (~all)"
            elif "?all" in r:
                policy = "neutral (?all)"
            elif "+all" in r:
                policy = "pass-all (+all) — ineffective"
            return {"record": r[:300], "policy": policy}
    return None


def classify_dmarc(records: list[str]) -> dict[str, Any] | None:
    for r in records:
        if r.lower().startswith("v=dmarc1"):
            parts = dict(p.strip().split("=", 1) for p in r.split(";") if "=" in p)
            return {"record": r[:300], "policy": parts.get("p", "none").strip(),
                    "subdomain_policy": parts.get("sp", "").strip(), "pct": parts.get("pct", "").strip()}
    return None


def _dns_mail(domain: str, timeout: float) -> dict[str, Any]:
    out: dict[str, Any] = {"domain": domain}
    spf = classify_spf(_txt_records(domain, timeout))
    out["spf"] = spf or {"missing": True}
    dmarc = classify_dmarc(_txt_records(f"_dmarc.{domain}", timeout))
    out["dmarc"] = dmarc or {"missing": True}
    found = []
    for sel in DKIM_SELECTORS:
        recs = _txt_records(f"{sel}._domainkey.{domain}", timeout)
        if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in recs):
            found.append(sel)
    out["dkim_selectors"] = found
    return out


async def mail_dns(domain: str, timeout: float = 4.0) -> dict[str, Any] | None:
    if not domain or "." not in domain:
        return None
    return await asyncio.get_running_loop().run_in_executor(None, _dns_mail, domain, timeout)


async def gather(ip: str, open_ports: set[int], domain: str | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    smtp_ports = [p for p in (25, 587, 465) if p in open_ports]
    if smtp_ports:
        servers = await asyncio.gather(*(smtp(ip, p) for p in smtp_ports), return_exceptions=True)
        out["smtp"] = [s for s in servers if isinstance(s, dict)]
    if domain and smtp_ports:  # SPF/DKIM/DMARC only matter for a host that actually runs a mail server
        dns_rec = await mail_dns(domain)
        if dns_rec:
            out["dns"] = dns_rec
    return out
