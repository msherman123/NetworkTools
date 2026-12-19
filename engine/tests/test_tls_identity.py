"""Stage-4 tests: certificate chain detail, JA3S and DNS consistency, against a local TLS server."""

import asyncio
import datetime
import ssl

import pytest

from networktools import certs, tlsfp


def make_cert(tmp_path, cn="host.example.test", days=30, self_signed=True):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=max(1, 1 - days + 1)))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    crt, k = tmp_path / "c.pem", tmp_path / "k.pem"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return str(crt), str(k)


async def _serve(tmp_path, **kw):
    crt, key = make_cert(tmp_path, **kw)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)

    async def handle(r, w):
        try:
            await asyncio.sleep(0.05)
        finally:
            w.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
    return server, server.sockets[0].getsockname()[1]


def test_chain_detail_self_signed(tmp_path):
    async def go():
        server, port = await _serve(tmp_path, cn="host.example.test", days=10)
        try:
            return await certs.scan("127.0.0.1", port, "host.example.test")
        finally:
            server.close()
    out = asyncio.run(go())
    assert out["self_signed"] is True and out["expired"] is False
    assert 8 <= out["days_until_expiry"] <= 10
    assert out["name_mismatch"] is False
    assert out["leaf"]["key"].startswith("EC") and len(out["sha256"]) == 64


def test_name_mismatch_flagged(tmp_path):
    async def go():
        server, port = await _serve(tmp_path, cn="host.example.test")
        try:
            return await certs.scan("127.0.0.1", port, "other.example.org")
        finally:
            server.close()
    assert asyncio.run(go())["name_mismatch"] is True


def test_expired_flagged(tmp_path):
    async def go():
        server, port = await _serve(tmp_path, days=-2)
        try:
            return await certs.scan("127.0.0.1", port)
        finally:
            server.close()
    out = asyncio.run(go())
    assert out["expired"] is True and out["days_until_expiry"] < 0


def test_ja3s_against_local_server(tmp_path):
    async def go():
        server, port = await _serve(tmp_path)
        try:
            return await tlsfp.fingerprint("127.0.0.1", port, "host.example.test")
        finally:
            server.close()
    out = asyncio.run(go())
    assert out and len(out["ja3s"]) == 32 and out["tls_version"] in ("TLS 1.3", "TLS 1.2")
    # same client offer + same server config gives the same hash
    assert out["ja3s_string"].count(",") == 2


def test_ja3s_non_tls_returns_none():
    async def go():
        async def handle(r, w):
            w.write(b"SSH-2.0-test\r\n")
            await w.drain()
            w.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            return await tlsfp.fingerprint("127.0.0.1", port)
        finally:
            server.close()
    assert asyncio.run(go()) is None


def test_ja3s_math():
    text, digest = tlsfp.ja3s(771, 49199, [65281, 0, 11])
    assert text == "771,49199,65281-0-11" and len(digest) == 32


def test_client_hello_shape():
    pkt = tlsfp.build_client_hello("example.com", random=b"\x01" * 32, key_share=b"\x02" * 32)
    assert pkt[0] == 0x16 and pkt[5] == 0x01
    assert tlsfp.parse_server_hello(b"\x15\x03\x03\x00\x02\x02\x28") is None  # alert


def test_dns_consistency_offline(monkeypatch):
    monkeypatch.setattr(certs, "_forward", lambda name, timeout: ["10.0.0.5"])
    assert certs.check_dns_consistency("10.0.0.5", "a.test.")["match"] is True
    assert certs.check_dns_consistency("10.0.0.6", "a.test.")["match"] is False
    monkeypatch.setattr(certs, "_forward", lambda name, timeout: [])
    assert certs.check_dns_consistency("10.0.0.6", "a.test.")["match"] is None
    assert certs.check_dns_consistency("10.0.0.6", None) is None
