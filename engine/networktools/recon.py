"""Read-only reconnaissance probes for Investigate.

Everything here only *reads*: it negotiates, reads banners and fetches public resources. Nothing logs in with
real credentials, writes, or changes a target. Each probe fails quietly (returns None or {}) so one closed port
never stops an investigation.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import socket
import ssl
import struct
from typing import Any

# ---- TLS: which protocol versions and ciphers a port accepts -----------------------
# Only versions a modern OpenSSL can still *offer*. TLS 1.0/1.1 are flagged weak when they succeed.
_TLS_VERSIONS = [
    ("TLS 1.3", ssl.TLSVersion.TLSv1_3, False),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2, False),
    ("TLS 1.1", ssl.TLSVersion.TLSv1_1, True),
    ("TLS 1.0", ssl.TLSVersion.TLSv1, True),
]
_WEAK_CIPHER = re.compile(r"RC4|DES|MD5|NULL|EXPORT|anon|CBC", re.I)


def _tls_context(minv: ssl.TLSVersion, maxv: ssl.TLSVersion) -> ssl.SSLContext | None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = minv
        ctx.maximum_version = maxv
    except ValueError:
        return None  # this OpenSSL build cannot offer that version
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


async def tls_scan(ip: str, port: int, timeout: float = 4.0) -> dict[str, Any] | None:
    """Try each TLS version. Returns accepted versions, the cipher each negotiates, and weak findings."""
    accepted: list[dict[str, Any]] = []
    weak: list[str] = []
    for label, ver, is_weak in _TLS_VERSIONS:
        ctx = _tls_context(ver, ver)
        if ctx is None:
            continue
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx), timeout)
        except (OSError, asyncio.TimeoutError, ssl.SSLError, ValueError):
            continue
        try:
            sslobj = writer.get_extra_info("ssl_object")
            cipher = sslobj.cipher() if sslobj else None
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ssl.SSLError):
                pass
        name = cipher[0] if cipher else ""
        accepted.append({"version": label, "cipher": name, "bits": cipher[2] if cipher else None})
        if is_weak:
            weak.append(f"{label} enabled")
        if name and _WEAK_CIPHER.search(name):
            weak.append(f"weak cipher {name} ({label})")
    if not accepted:
        return None
    return {"versions": accepted, "weak": sorted(set(weak))}


# ---- SSH: banner, host-key fingerprint, algorithms, auth methods -------------------
def _ssh_namelists(ip: str, port: int, timeout: float) -> dict[str, Any] | None:
    """Read the server ident line and its KEXINIT, which advertises every algorithm it supports."""
    try:
        s = socket.create_connection((ip, port), timeout)
    except OSError:
        return None
    try:
        s.settimeout(timeout)
        s.sendall(b"SSH-2.0-NetworkTools\r\n")
        buf = b""
        while b"\n" not in buf and len(buf) < 1024:
            chunk = s.recv(256)
            if not chunk:
                break
            buf += chunk
        banner_line, _, rest = buf.partition(b"\n")
        banner = banner_line.decode("latin-1", "replace").strip()
        data = rest
        while len(data) < 6:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        plen = struct.unpack(">I", data[:4])[0]
        while len(data) < 4 + plen:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        return None
    finally:
        s.close()
    try:
        pad = data[4]
        payload = data[5:4 + plen - pad]
        if not payload or payload[0] != 20:  # SSH_MSG_KEXINIT
            return {"banner": banner}
        pos = 17  # msg type + 16-byte cookie
        fields = []
        for _ in range(10):
            (ln,) = struct.unpack(">I", payload[pos:pos + 4])
            pos += 4
            fields.append(payload[pos:pos + ln].decode("latin-1", "replace"))
            pos += ln
    except (IndexError, struct.error):
        return {"banner": banner}
    return {"banner": banner, "kex": fields[0], "host_key_algos": fields[1],
            "ciphers": fields[2], "macs": fields[4]}


def _ssh_hostkey_and_auth(ip: str, port: int, timeout: float) -> dict[str, Any]:
    try:
        import paramiko
    except ImportError:
        return {}
    out: dict[str, Any] = {}
    try:
        sock = socket.create_connection((ip, port), timeout)
    except OSError:
        return {}
    t = paramiko.Transport(sock)
    try:
        t.start_client(timeout=timeout)
        key = t.get_remote_server_key()
        raw = key.asbytes()
        out["host_key_type"] = key.get_name()
        out["fingerprint_sha256"] = "SHA256:" + __import__("base64").b64encode(
            hashlib.sha256(raw).digest()).decode().rstrip("=")
        out["fingerprint_md5"] = "MD5:" + ":".join(f"{b:02x}" for b in hashlib.md5(raw).digest())
        try:
            t.auth_none("nt-probe-" + __import__("os").urandom(3).hex())
        except paramiko.BadAuthenticationType as e:
            out["auth_methods"] = list(e.allowed_types)
        except paramiko.AuthenticationException:
            out["auth_methods"] = ["password"]
        except paramiko.SSHException:
            pass
    except (paramiko.SSHException, OSError, EOFError):
        pass
    finally:
        t.close()
    return out


async def ssh_scan(ip: str, port: int = 22, timeout: float = 5.0) -> dict[str, Any] | None:
    loop = asyncio.get_running_loop()
    lists, keyauth = await asyncio.gather(
        loop.run_in_executor(None, _ssh_namelists, ip, port, timeout),
        loop.run_in_executor(None, _ssh_hostkey_and_auth, ip, port, timeout),
    )
    if not lists and not keyauth:
        return None
    out: dict[str, Any] = dict(lists or {})
    out.update(keyauth or {})
    return out or None


# ---- SMB: dialect, signing, and whether SMBv1 is still enabled ---------------------
def _recv_smb(s: socket.socket) -> bytes:
    hdr = s.recv(4)
    if len(hdr) < 4:
        return b""
    length = struct.unpack(">I", b"\x00" + hdr[1:])[0]
    body = b""
    while len(body) < length:
        chunk = s.recv(length - len(body))
        if not chunk:
            break
        body += chunk
    return body


_SMB2_DIALECTS = {0x0202: "SMB 2.0.2", 0x0210: "SMB 2.1", 0x0300: "SMB 3.0", 0x0302: "SMB 3.0.2",
                  0x0311: "SMB 3.1.1", 0x02FF: "SMB 2+ (wildcard)"}


def _smb_negotiate(ip: str, timeout: float) -> dict[str, Any]:
    out: dict[str, Any] = {}
    # ---- SMB2 negotiate ----
    try:
        s = socket.create_connection((ip, 445), timeout)
        s.settimeout(timeout)
    except OSError:
        return out
    try:
        dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
        neg = struct.pack("<HHHHI", 36, len(dialects), 0x01, 0, 0) + struct.pack("<II", 0, 0) + b"\x00" * 8
        neg += b"".join(struct.pack("<H", d) for d in dialects)
        header = struct.pack("<4sHHIHHIIQ", b"\xfeSMB", 64, 0, 0, 0x0000, 1, 0, 0, 0) + b"\x00" * 24
        pkt = header + neg
        s.sendall(struct.pack(">I", len(pkt)) + pkt)
        body = _recv_smb(s)
        if body[:4] == b"\xfeSMB":
            sec_mode, dialect = struct.unpack("<HH", body[64 + 2:64 + 6])
            out["dialect"] = _SMB2_DIALECTS.get(dialect, f"0x{dialect:04x}")
            out["signing"] = "required" if sec_mode & 0x02 else ("enabled" if sec_mode & 0x01 else "off")
    except (OSError, struct.error, IndexError):
        pass
    finally:
        s.close()
    # ---- SMB1 negotiate (detect legacy SMBv1) ----
    try:
        s = socket.create_connection((ip, 445), timeout)
        s.settimeout(timeout)
    except OSError:
        return out
    try:
        dialect_str = b"\x02NT LM 0.12\x00"
        smb1 = b"\xffSMB" + bytes([0x72]) + b"\x00\x00\x00\x00" + b"\x18\x01\x28" + b"\x00" * 22
        smb1 += b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        smb1 += b"\x00"  # word count
        smb1 += struct.pack("<H", len(dialect_str)) + dialect_str
        s.sendall(struct.pack(">I", len(smb1)) + smb1)
        body = _recv_smb(s)
        out["smbv1"] = bool(body[:4] == b"\xffSMB" and len(body) > 8 and body[9:13] == b"\x00\x00\x00\x00")
    except (OSError, struct.error, IndexError):
        out.setdefault("smbv1", False)
    finally:
        s.close()
    return out


async def smb_scan(ip: str, timeout: float = 4.0) -> dict[str, Any] | None:
    out = await asyncio.get_running_loop().run_in_executor(None, _smb_negotiate, ip, timeout)
    return out or None


# ---- SSDP / UPnP: ask for the device description, read model and firmware ----------
_SSDP_MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\nHOST: {ip}:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
    "ST: upnp:rootdevice\r\n\r\n"
)


def _ssdp_location(ip: str, timeout: float) -> str | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(_SSDP_MSEARCH.format(ip=ip).encode(), (ip, 1900))
            data, addr = s.recvfrom(4096)
        except OSError:
            return None
        if addr[0] != ip:
            return None
    m = re.search(r"^location:\s*(\S+)", data.decode("latin-1", "replace"), re.I | re.M)
    return m.group(1) if m else None


async def ssdp_describe(ip: str, timeout: float = 2.0) -> dict[str, Any] | None:
    loop = asyncio.get_running_loop()
    location = await loop.run_in_executor(None, _ssdp_location, ip, timeout)
    if not location:
        return None
    out: dict[str, Any] = {"location": location}
    try:
        from .probes import _http_get_text  # lazy to avoid a cycle at import time
        xml = await _http_get_text(location, timeout)
    except Exception:
        xml = None
    if xml:
        for tag in ("friendlyName", "modelName", "modelNumber", "manufacturer", "modelDescription"):
            m = re.search(fr"<{tag}>(.*?)</{tag}>", xml, re.I | re.S)
            if m:
                out[tag] = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
    return out


# ---- FTP: is anonymous login allowed? ----------------------------------------------
async def ftp_anon(ip: str, port: int = 21, timeout: float = 4.0) -> dict[str, Any] | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None

    async def line() -> str:
        try:
            return (await asyncio.wait_for(reader.readline(), timeout)).decode("latin-1", "replace").strip()
        except (OSError, asyncio.TimeoutError):
            return ""

    async def cmd(text: str) -> str:
        writer.write((text + "\r\n").encode())
        await writer.drain()
        return await line()

    out: dict[str, Any] = {"anonymous": False}
    try:
        await line()  # greeting
        r = await cmd("USER anonymous")
        if r.startswith("3"):
            r = await cmd("PASS NetworkTools@example.com")
        out["anonymous"] = r.startswith("2")
        if out["anonymous"]:
            out["welcome"] = r[:120]
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        try:
            writer.write(b"QUIT\r\n")
            await writer.drain()
        except OSError:
            pass
        writer.close()
    return out if out["anonymous"] else None


# ---- RDP: which security the server negotiates, and its TLS certificate ------------
_RDP_PROTOCOLS = {0x00: "Standard RDP security", 0x01: "TLS", 0x02: "CredSSP (NLA required)",
                  0x08: "RDSTLS", 0x10: "CredSSP with Early User Auth"}


def _rdp_probe(ip: str, port: int, timeout: float) -> dict[str, Any] | None:
    try:
        s = socket.create_connection((ip, port), timeout)
        s.settimeout(timeout)
    except OSError:
        return None
    out: dict[str, Any] = {}
    try:
        # X.224 Connection Request with an RDP negotiation request asking for TLS + CredSSP
        neg = struct.pack("<BBHI", 0x01, 0x00, 8, 0x03)  # type, flags, length, requested protocols
        cookie = b"Cookie: mstshash=\r\n"
        x224 = bytes([len(cookie) + 6 + len(neg) - 1]) + b"\xe0\x00\x00\x00\x00" + cookie + neg
        tpkt = struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224
        s.sendall(tpkt)
        resp = s.recv(512)
        if len(resp) >= 11 and resp[0] == 3:
            x = resp[5:]
            if x and x[0] == 0x02:  # RDP_NEG_RSP
                selected = struct.unpack("<I", x[4:8])[0]
                out["security"] = _RDP_PROTOCOLS.get(selected, f"0x{selected:02x}")
                out["nla"] = bool(selected & 0x02)
            elif x and x[0] == 0x03:  # RDP_NEG_FAILURE
                out["security"] = "negotiation failed (likely standard RDP only)"
                out["nla"] = False
    except (OSError, struct.error, IndexError):
        pass
    finally:
        s.close()
    if not out:
        return None
    # grab the certificate over TLS if the server offered it
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout) as raw:
            raw.settimeout(timeout)
            neg = struct.pack("<BBHI", 0x01, 0x00, 8, 0x01)  # ask for TLS
            x224 = bytes([6 + len(neg) - 1]) + b"\xe0\x00\x00\x00\x00" + neg
            raw.sendall(struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224)
            raw.recv(512)
            with ctx.wrap_socket(raw, server_hostname=ip) as tls:
                der = tls.getpeercert(binary_form=True)
        if der:
            from .probes import parse_cert
            cert = parse_cert(der)
            if cert:
                out["cert"] = cert
    except (OSError, ssl.SSLError, struct.error):
        pass
    return out


async def rdp_scan(ip: str, port: int = 3389, timeout: float = 4.0) -> dict[str, Any] | None:
    return await asyncio.get_running_loop().run_in_executor(None, _rdp_probe, ip, port, timeout)


# ---- DNS zone transfer (AXFR) ------------------------------------------------------
async def zone_transfer(ip: str, domain: str, timeout: float = 5.0) -> dict[str, Any] | None:
    """If the host is a DNS server, try an AXFR for a domain. A successful transfer is a misconfiguration."""
    if not domain:
        return None
    try:
        import dns.query
        import dns.zone
    except ImportError:
        return None
    try:
        zone = await asyncio.wait_for(
            asyncio.get_running_loop().run_in_executor(
                None, lambda: dns.zone.from_xfr(dns.query.xfr(ip, domain, timeout=timeout, lifetime=timeout))),
            timeout + 2)
    except Exception:
        return None
    names = [str(n) for n in zone.nodes][:50]
    return {"domain": domain, "records": len(zone.nodes), "names": names}


def upnp_label(ssdp: dict[str, Any] | None) -> str | None:
    """A device name from its UPnP description: its friendly name, else maker and model (e.g. "TP-Link Archer GE650")."""
    if not ssdp:
        return None
    friendly = (ssdp.get("friendlyName") or "").strip()
    if friendly:
        return friendly
    model = (ssdp.get("modelName") or "").strip()
    if not model:
        return None
    maker = (ssdp.get("manufacturer") or "").split()[0] if ssdp.get("manufacturer") else ""
    return model if not maker or model.lower().startswith(maker.lower()) else f"{maker} {model}"
