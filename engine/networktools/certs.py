"""TLS certificate and identity detail for Investigate: the certificate chain (when the Python build
exposes it), validity and days-to-expiry, serial, signature and key details, a SHA-256 fingerprint,
and name-mismatch / self-signed flags. Also a forward-vs-reverse DNS consistency check.

Read-only: it opens a TLS connection, reads the presented certificate(s) and closes. Certificates are
never verified against a trust store (the point is to see what the host presents, warts and all).
"""

from __future__ import annotations

import asyncio
import hashlib
import socket
import ssl
from datetime import datetime, timezone
from typing import Any


def _fetch_der_chain(ip: str, port: int, server_name: str | None, timeout: float) -> list[bytes]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        raw = socket.create_connection((ip, port), timeout)
    except OSError:
        return []
    try:
        raw.settimeout(timeout)
        with ctx.wrap_socket(raw, server_hostname=server_name or None) as s:
            chain: list[bytes] = []
            getter = getattr(s, "get_unverified_chain", None)
            if getter:
                try:
                    chain = [c.public_bytes(ssl.Encoding.DER) if hasattr(c, "public_bytes") else c for c in getter()]
                except Exception:
                    chain = []
            if not chain:
                der = s.getpeercert(binary_form=True)
                if der:
                    chain = [der]
            return chain
    except (OSError, ssl.SSLError):
        return []


def _parse_one(der: bytes) -> dict[str, Any] | None:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes as _h
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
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
        sans_ext = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(v) for v in sans_ext.get_values_for_type(x509.DNSName)] + \
                [str(v) for v in sans_ext.get_values_for_type(x509.IPAddress)]
    except Exception:
        names = []
    not_before = getattr(c, "not_valid_before_utc", None) or c.not_valid_before
    not_after = getattr(c, "not_valid_after_utc", None) or c.not_valid_after
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
        not_before = not_before.replace(tzinfo=timezone.utc)
    days = (not_after - datetime.now(timezone.utc)).days
    pub = c.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        key = f"RSA {pub.key_size}"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key = f"EC {pub.curve.name}"
    else:
        key = type(pub).__name__
    try:
        sig_alg = c.signature_hash_algorithm.name if c.signature_hash_algorithm else ""
    except Exception:
        sig_alg = ""
    return {
        "subject": cn(c.subject), "issuer": cn(c.issuer), "self_signed": c.subject == c.issuer,
        "valid_from": not_before.strftime("%Y-%m-%d"), "expires": not_after.strftime("%Y-%m-%d"),
        "days_until_expiry": days, "expired": days < 0,
        "serial": format(c.serial_number, "x"), "signature": sig_alg, "key": key,
        "names": names[:30],
        "sha256": hashlib.sha256(der).hexdigest(),
    }


def _name_matches(host: str, cert: dict[str, Any]) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host:
        return True  # nothing to check against
    candidates = [cert.get("subject", "")] + (cert.get("names") or [])
    for c in candidates:
        c = str(c).lower().lstrip("*.").rstrip(".")
        if not c:
            continue
        if c == host or (c and host.endswith("." + c)) or ("cn=" in c and host in c):
            return True
    return False


def chain_detail(ip: str, port: int, server_name: str | None, timeout: float = 6.0) -> dict[str, Any] | None:
    ders = _fetch_der_chain(ip, port, server_name, timeout)
    if not ders:
        return None
    parsed = [p for p in (_parse_one(d) for d in ders) if p]
    if not parsed:
        return None
    leaf = parsed[0]
    out = {
        "leaf": leaf,
        "chain": [{"subject": p["subject"], "issuer": p["issuer"]} for p in parsed],
        "chain_length": len(parsed),
        "sha256": leaf["sha256"],
        "self_signed": leaf["self_signed"],
        "expired": leaf["expired"],
        "days_until_expiry": leaf["days_until_expiry"],
    }
    if server_name:
        out["name_mismatch"] = not _name_matches(server_name, leaf)
    return out


async def scan(ip: str, port: int, server_name: str | None = None, timeout: float = 6.0) -> dict[str, Any] | None:
    return await asyncio.get_running_loop().run_in_executor(None, chain_detail, ip, port, server_name, timeout)


# ---- forward vs reverse DNS --------------------------------------------------------
def _forward(name: str, timeout: float) -> list[str]:
    try:
        import dns.resolver
    except ImportError:
        try:
            return [socket.gethostbyname(name)]
        except OSError:
            return []
    out: list[str] = []
    for rtype in ("A", "AAAA"):
        try:
            ans = dns.resolver.resolve(name, rtype, lifetime=timeout)
            out += [r.address for r in ans]
        except Exception:
            pass
    return out


def check_dns_consistency(ip: str, rdns: str | None, timeout: float = 4.0) -> dict[str, Any] | None:
    """Does the PTR name resolve back to this IP? A mismatch is common for spoofed or stale records."""
    if not rdns:
        return None
    addrs = _forward(rdns.rstrip("."), timeout)
    if not addrs:
        return {"ptr": rdns, "forward": [], "match": None}
    return {"ptr": rdns, "forward": addrs[:8], "match": ip in addrs}


async def dns_consistency(ip: str, rdns: str | None, timeout: float = 4.0) -> dict[str, Any] | None:
    if not rdns:
        return None
    return await asyncio.get_running_loop().run_in_executor(None, check_dns_consistency, ip, rdns, timeout)
