"""Small, polite probes used by Investigate: HTTP(S) title and server, TLS certificate, service banners and SNMP."""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
from typing import Any


async def http_probe(ip: str, port: int, tls: bool, timeout: float = 4.0) -> dict[str, Any] | None:
    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx), timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None
    cert = None
    try:
        if tls:
            sslobj = writer.get_extra_info("ssl_object")
            der = sslobj.getpeercert(binary_form=True) if sslobj else None
            cert = parse_cert(der) if der else None
        writer.write(f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: NetworkTools\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        data = b""
        while len(data) < 65536:
            chunk = await asyncio.wait_for(reader.read(8192), timeout)
            if not chunk:
                break
            data += chunk
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        data = b""
    finally:
        writer.close()
    text = data.decode("utf-8", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    status = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})\s*(.*)", head)
    headers = dict(re.findall(r"^([A-Za-z0-9-]+):\s*(.*?)\s*$", head, re.M))
    lower = {k.lower(): v for k, v in headers.items()}
    title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return {
        "port": port, "scheme": "https" if tls else "http",
        "status": f"{status.group(1)} {status.group(2)}".strip() if status else "",
        "server": lower.get("server", ""), "powered_by": lower.get("x-powered-by", ""),
        "location": lower.get("location", ""),
        "title": re.sub(r"\s+", " ", title.group(1)).strip()[:120] if title else "",
        "auth": lower.get("www-authenticate", "")[:80], "cert": cert,
    }


async def _http_get_text(url: str, timeout: float = 4.0, max_bytes: int = 262144) -> str | None:
    """Fetch a full URL (http or https) and return its body text. Used for UPnP descriptions and robots.txt."""
    m = re.match(r"(https?)://([^/:]+)(?::(\d+))?(/.*)?$", url, re.I)
    if not m:
        return None
    scheme, host, port, path = m.group(1).lower(), m.group(2), m.group(3), m.group(4) or "/"
    tls = scheme == "https"
    port_n = int(port) if port else (443 if tls else 80)
    status, _, body = await fetch(host, port_n, tls, path, timeout, max_bytes)
    return body if status is not None else None


async def fetch(ip: str, port: int, tls: bool, path: str = "/", timeout: float = 4.0,
                max_bytes: int = 262144) -> tuple[str | None, dict[str, str], str]:
    """One GET. Returns (status line, lower-cased headers, body). status is None when the request failed."""
    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx), timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None, {}, ""
    try:
        writer.write(f"GET {path} HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: NetworkTools\r\n"
                     f"Accept: */*\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        data = b""
        while len(data) < max_bytes:
            chunk = await asyncio.wait_for(reader.read(8192), timeout)
            if not chunk:
                break
            data += chunk
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        data = b""
    finally:
        writer.close()
    text = data.decode("utf-8", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    status = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3}.*)", head)
    headers = {k.lower(): v for k, v in re.findall(r"^([A-Za-z0-9-]+):\s*(.*?)\s*$", head, re.M)}
    return (status.group(1).strip() if status else None), headers, body


SECURITY_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options",
                    "x-content-type-options", "referrer-policy", "permissions-policy"]
ADMIN_PATHS = ["/admin", "/login", "/admin/login", "/manage", "/wp-login.php", "/phpmyadmin",
               "/.git/config", "/.env", "/server-status", "/api", "/cgi-bin/"]
_LOGIN_HINT = re.compile(r"type=[\"']?password|name=[\"']?password|login|sign in", re.I)


async def http_extra(ip: str, port: int, tls: bool, timeout: float = 4.0) -> dict[str, Any]:
    """robots.txt, security-header audit, a short list of interesting paths, and a login-page hint."""
    out: dict[str, Any] = {}
    status, headers, body = await fetch(ip, port, tls, "/", timeout)
    if status is None:
        return out
    out["missing_security_headers"] = [h for h in SECURITY_HEADERS if h not in headers]
    if _LOGIN_HINT.search(body[:4000]):
        out["login_page"] = True
    rstatus, _, rbody = await fetch(ip, port, tls, "/robots.txt", timeout, max_bytes=8192)
    if rstatus and rstatus.startswith("2") and rbody.strip() and "<html" not in rbody[:200].lower():
        out["robots"] = rbody.strip()[:400]
    found = []
    results = await asyncio.gather(*(fetch(ip, port, tls, p, timeout, max_bytes=2048) for p in ADMIN_PATHS))
    for p, (st, _h, _b) in zip(ADMIN_PATHS, results):
        if st and st[:3] in ("200", "301", "302", "401", "403"):
            found.append({"path": p, "status": st[:3]})
    if found:
        out["paths"] = found
    return out


def parse_cert(der: bytes) -> dict[str, Any] | None:
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
    except ImportError:
        return None
    try:
        c = x509.load_der_x509_certificate(der)
    except Exception:
        return None

    def cn(name) -> str:
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else name.rfc4514_string()

    try:
        sans = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(v) for v in sans.get_values_for_type(x509.DNSName)] + \
                [str(v) for v in sans.get_values_for_type(x509.IPAddress)]
    except Exception:
        names = []
    not_after = getattr(c, "not_valid_after_utc", None) or c.not_valid_after
    return {"subject": cn(c.subject), "issuer": cn(c.issuer), "self_signed": c.subject == c.issuer,
            "expires": not_after.strftime("%Y-%m-%d"), "names": names[:10]}


async def banner(ip: str, port: int, timeout: float = 3.0) -> str:
    """The first line a service sends on connect (SSH, FTP, SMTP, Telnet...)."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return ""
    try:
        data = await asyncio.wait_for(reader.read(512), timeout)
    except (OSError, asyncio.TimeoutError):
        data = b""
    finally:
        writer.close()
    line = data.decode("utf-8", errors="replace").strip().splitlines()
    return re.sub(r"[^\x20-\x7e]", "", line[0])[:160] if line else ""


# ---- SNMP v2c GET (sysDescr, sysName, sysLocation, sysContact) ---------------------
SNMP_OIDS = {"1.3.6.1.2.1.1.1.0": "description", "1.3.6.1.2.1.1.5.0": "name", "1.3.6.1.2.1.1.6.0": "location",
             "1.3.6.1.2.1.1.4.0": "contact"}


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def _oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(enc)
    return _tlv(0x06, out)


def snmp_get_packet(community: str, request_id: int = 0x4E54) -> bytes:
    varbinds = b"".join(_tlv(0x30, _oid(o) + b"\x05\x00") for o in SNMP_OIDS)
    pdu = _tlv(0xA0, _tlv(0x02, request_id.to_bytes(2, "big")) + _tlv(0x02, b"\x00") + _tlv(0x02, b"\x00")
               + _tlv(0x30, varbinds))
    return _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x04, community.encode()) + pdu)


def _read(data: bytes, pos: int) -> tuple[int, bytes, int]:
    tag = data[pos]
    n = data[pos + 1]
    pos += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(data[pos:pos + k], "big")
        pos += k
    return tag, data[pos:pos + n], pos + n


def _decode_oid(b: bytes) -> str:
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def parse_snmp(data: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        _, msg, _ = _read(data, 0)
        _, _, p = _read(msg, 0)  # version
        _, _, p = _read(msg, p)  # community
        _, pdu, _ = _read(msg, p)
        _, _, q = _read(pdu, 0)  # request id
        _, _, q = _read(pdu, q)  # error status
        _, _, q = _read(pdu, q)  # error index
        _, binds, _ = _read(pdu, q)
        r = 0
        while r < len(binds):
            _, vb, r = _read(binds, r)
            _, oid, s = _read(vb, 0)
            tag, value, _ = _read(vb, s)
            key = SNMP_OIDS.get(_decode_oid(oid))
            if key and tag == 0x04:
                out[key] = value.decode("utf-8", errors="replace").strip()
    except (IndexError, ValueError):
        pass
    return out


async def snmp(ip: str, community: str = "public", timeout: float = 2.0) -> dict[str, str]:
    def query() -> dict[str, str]:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            try:
                s.sendto(snmp_get_packet(community), (ip, 161))
                data, _ = s.recvfrom(8192)
            except OSError:
                return {}
            return parse_snmp(data)

    return await asyncio.get_running_loop().run_in_executor(None, query)


def ttl_short(ttl: int | None) -> str:
    """A one- or two-word OS guess from the reply TTL, for narrow table columns."""
    if not ttl:
        return ""
    return "Linux or Apple" if ttl <= 64 else "Windows" if ttl <= 128 else "Network device"


def ttl_hint(ttl: int | None) -> str:
    if not ttl:
        return ""
    if ttl <= 64:
        return "Linux, macOS, iOS, Android or embedded (TTL 64)"
    if ttl <= 128:
        return "Windows (TTL 128)"
    return "Network equipment or Solaris (TTL 255)"
