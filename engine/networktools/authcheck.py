"""Opt-in default-credential checks for Investigate.

This tries a short, fixed list of well-known factory default logins against services that are already open, to
flag devices left on their defaults — the same check a security audit does. It is NOT a password cracker: the
list is tiny, it stops at the first that works per service, and it only runs when the person turns it on. It
never uses the person's own passwords, and nothing is stored.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any

# A few well-known factory defaults, by service. Deliberately short — this flags "still on defaults", nothing more.
SSH_DEFAULTS = [("root", "root"), ("root", "toor"), ("root", "admin"), ("admin", "admin"),
                ("admin", "password"), ("ubnt", "ubnt"), ("pi", "raspberry"), ("user", "user")]
FTP_DEFAULTS = [("admin", "admin"), ("admin", "password"), ("root", "root"), ("ftp", "ftp"), ("user", "user")]
HTTP_DEFAULTS = [("admin", "admin"), ("admin", "password"), ("admin", ""), ("root", "root"),
                 ("administrator", "admin"), ("ubnt", "ubnt")]
MAX_PER_SERVICE = 8


def _try_ssh(ip: str, port: int, user: str, pw: str, timeout: float) -> bool:
    try:
        import paramiko
    except ImportError:
        return False
    try:
        sock = socket.create_connection((ip, port), timeout)
    except OSError:
        return False
    t = paramiko.Transport(sock)
    try:
        t.start_client(timeout=timeout)
        t.auth_password(user, pw)
        return t.is_authenticated()
    except Exception:
        return False
    finally:
        t.close()


async def check_ssh(ip: str, port: int, timeout: float = 5.0) -> dict[str, Any] | None:
    loop = asyncio.get_running_loop()
    for user, pw in SSH_DEFAULTS[:MAX_PER_SERVICE]:
        if await loop.run_in_executor(None, _try_ssh, ip, port, user, pw, timeout):
            return {"service": "SSH", "port": port, "username": user, "password": pw}
    return None


async def check_ftp(ip: str, port: int, timeout: float = 5.0) -> dict[str, Any] | None:
    for user, pw in FTP_DEFAULTS[:MAX_PER_SERVICE]:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except (OSError, asyncio.TimeoutError):
            return None

        async def line() -> str:
            try:
                return (await asyncio.wait_for(reader.readline(), timeout)).decode("latin-1", "replace")
            except (OSError, asyncio.TimeoutError):
                return ""

        ok = False
        try:
            await line()
            writer.write(f"USER {user}\r\n".encode()); await writer.drain()
            r = await line()
            if r.startswith("3"):
                writer.write(f"PASS {pw}\r\n".encode()); await writer.drain()
                r = await line()
            ok = r.startswith("2")
        except (OSError, asyncio.TimeoutError):
            ok = False
        finally:
            try:
                writer.write(b"QUIT\r\n"); await writer.drain()
            except OSError:
                pass
            writer.close()
        if ok:
            return {"service": "FTP", "port": port, "username": user, "password": pw}
    return None


async def check_http_basic(ip: str, port: int, tls: bool, timeout: float = 5.0) -> dict[str, Any] | None:
    """Only meaningful when the server asked for HTTP Basic auth. Tries the default list once each."""
    import base64

    from .probes import fetch

    # confirm the root actually challenges with Basic
    status, headers, _ = await fetch(ip, port, tls, "/", timeout)
    if not (status and status.startswith("401") and "basic" in headers.get("www-authenticate", "").lower()):
        return None
    import ssl as _ssl

    for user, pw in HTTP_DEFAULTS[:MAX_PER_SERVICE]:
        token = base64.b64encode(f"{user}:{pw}".encode()).decode()
        ctx = None
        if tls:
            ctx = _ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = _ssl.CERT_NONE
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx), timeout)
            writer.write(f"GET / HTTP/1.1\r\nHost: {ip}\r\nAuthorization: Basic {token}\r\n"
                         f"User-Agent: NetworkTools\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout)
            writer.close()
        except (OSError, asyncio.TimeoutError, _ssl.SSLError):
            continue
        head = data.decode("latin-1", "replace")
        if head.startswith("HTTP/") and " 401" not in head.split("\r\n", 1)[0] and " 403" not in head.split("\r\n", 1)[0]:
            return {"service": f"HTTP{'S' if tls else ''}", "port": port, "username": user, "password": pw}
    return None


async def run(ip: str, open_set: set[int], web: list[dict[str, Any]]) -> list[dict[str, Any]]:
    jobs = []
    if 22 in open_set:
        jobs.append(check_ssh(ip, 22))
    if 21 in open_set:
        jobs.append(check_ftp(ip, 21))
    for w in web or []:
        if w.get("auth", "").lower().startswith("basic") or "basic" in (w.get("auth") or "").lower():
            jobs.append(check_http_basic(ip, w["port"], w["scheme"] == "https"))
    results = await asyncio.gather(*jobs, return_exceptions=True)
    return [r for r in results if r and not isinstance(r, Exception)]
