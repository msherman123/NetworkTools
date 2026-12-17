"""Web request: a curl-like request with a timing breakdown (DNS, connect, TLS, first byte, download), every
redirect along the way, the response headers and the start of the body."""

from __future__ import annotations

import asyncio
import socket
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

from . import register
from .base import Field, Tool, ToolError

METHODS = ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"]
MAX_BODY = 512 * 1024


def normalize_url(text: str) -> str:
    url = (text or "").strip()
    if not url:
        raise ToolError("Enter a web address")
    if "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ToolError("Only http:// and https:// addresses can be requested")
    if not parts.hostname:
        raise ToolError(f"'{text}' is not a valid web address")
    return url


def parse_headers(text: str) -> dict[str, str]:
    """'Name: value' lines, one per line."""
    out: dict[str, str] = {}
    for n, line in enumerate((text or "").splitlines(), 1):
        if not line.strip():
            continue
        name, sep, value = line.partition(":")
        if not sep or not name.strip() or any(c in name for c in " \t"):
            raise ToolError(f"Header line {n} should look like 'Name: value'")
        out[name.strip()] = value.strip()
    return out


def ms(a: float | None, b: float | None) -> float | None:
    return round((b - a) * 1000, 1) if a is not None and b is not None else None


class Timing:
    """Collects httpcore trace events for one request."""

    def __init__(self) -> None:
        self.t: dict[str, float] = {}
        self.tls: dict[str, Any] = {}

    async def __call__(self, name: str, info: dict[str, Any]) -> None:
        self.t.setdefault(name, time.perf_counter())
        if name == "connection.start_tls.complete":
            ssl = getattr(info.get("return_value"), "get_extra_info", lambda _k: None)("ssl_object")
            if ssl is not None:
                self.tls = {"version": ssl.version(), "cipher": (ssl.cipher() or [""])[0]}

    def phases(self, start: float, dns_ms: float | None, end: float) -> dict[str, float | None]:
        t = self.t
        connect = ms(t.get("connection.connect_tcp.started"), t.get("connection.connect_tcp.complete"))
        tls = ms(t.get("connection.start_tls.started"), t.get("connection.start_tls.complete"))
        sent = t.get("http11.send_request_body.complete") or t.get("http2.send_request_body.complete") \
            or t.get("http11.send_request_headers.complete") or t.get("http2.send_request_headers.complete")
        first = t.get("http11.receive_response_headers.complete") or t.get("http2.receive_response_headers.complete")
        return {"dns": dns_ms, "connect": connect, "tls": tls, "wait": ms(sent, first), "download": ms(first, end),
                "total": round((end - start) * 1000 + (dns_ms or 0), 1)}


async def dns_time(host: str, port: int) -> tuple[float | None, list[str]]:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return None, [host]
    except OSError:
        pass
    loop = asyncio.get_running_loop()
    t0 = time.perf_counter()
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), 10)
    except (OSError, asyncio.TimeoutError):
        raise ToolError(f"Could not find the address of {host} (DNS lookup failed)") from None
    return round((time.perf_counter() - t0) * 1000, 1), list(dict.fromkeys(i[4][0] for i in infos))


class WebRequest(Tool):
    id = "web_request"
    tagline = "Request a web address and see its timings, redirects and headers."
    section = "troubleshoot"
    order = 30
    subgroup = "Web"
    name = "Web request"
    category = "Troubleshooting"
    icon = "globe"
    raw_open = False
    basic = ["url", "method"]
    description = ("Requests a web address like curl and shows how long each step took (DNS, connect, TLS, waiting, "
                   "download), every redirect, the response headers and the start of the page.")
    fields = [
        Field("url", "Web address", required=True, placeholder="https://192.168.1.1 or example.com/login"),
        Field("method", "Method", "select", "GET", [{"value": m, "label": m} for m in METHODS]),
        Field("headers", "Extra headers", "multiline", placeholder="Authorization: Bearer …\nAccept: application/json",
              help="One 'Name: value' per line."),
        Field("body", "Request body", "multiline", placeholder='{"name": "value"}', show_if={"method": ["POST", "PUT", "PATCH", "DELETE"]}),
        Field("follow", "Follow redirects", "bool", True),
        Field("verify", "Check the TLS certificate", "bool", False,
              help="Off by default so devices with self-signed certificates still answer. Turn on to see whether "
                   "the certificate is trusted."),
        Field("timeout", "Give up after (seconds)", "int", 15),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        try:
            import httpx
        except ImportError:
            raise ToolError("The httpx package is missing. Run start.ps1 again to reinstall the engine.") from None
        url = normalize_url(params["url"])
        method = params["method"]
        headers = {"User-Agent": "NetworkTools", **parse_headers(params.get("headers") or "")}
        body = (params.get("body") or "").encode() if method in ("POST", "PUT", "PATCH", "DELETE") else None
        timeout = max(1, min(int(params.get("timeout") or 15), 120))
        await ctx.command(["curl", "-sS", "-X", method, *sum((["-H", f"{k}: {v}"] for k, v in headers.items()), []),
                           *(["--data", "<body>"] if body else []), *(["-L"] if params["follow"] else []),
                           *([] if params["verify"] else ["-k"]), url])

        hops: list[dict[str, Any]] = []
        cols = [{"key": "step", "label": "#"}, {"key": "status", "label": "Status"}, {"key": "url", "label": "Address"},
                {"key": "ip", "label": "Server address"}, {"key": "total", "label": "Time"}, {"key": "to", "label": "Goes to"}]
        last: dict[str, Any] = {}
        async with httpx.AsyncClient(verify=bool(params["verify"]), follow_redirects=False, timeout=timeout,
                                     trust_env=True) as client:
            for step in range(1, 12):
                parts = urlsplit(url)
                port = parts.port or (443 if parts.scheme == "https" else 80)
                dns_ms, addrs = await dns_time(parts.hostname or "", port)
                timing = Timing()
                start = time.perf_counter()
                try:
                    r = await client.request(method, url, headers=headers, content=body, extensions={"trace": timing})
                    data = b""
                    async for chunk in r.aiter_bytes():
                        if len(data) < MAX_BODY:
                            data += chunk
                except httpx.ConnectError as e:
                    msg = str(e) or "connection refused"
                    if "CERTIFICATE_VERIFY_FAILED" in msg:
                        raise ToolError(f"The certificate of {parts.hostname} is not trusted ({msg.split(':')[-1].strip()}). "
                                        "Turn off 'Check the TLS certificate' to continue anyway.") from None
                    raise ToolError(f"Could not connect to {parts.hostname}:{port}: {msg}") from None
                except httpx.TimeoutException:
                    raise ToolError(f"{parts.hostname} did not answer within {timeout} seconds") from None
                except httpx.HTTPError as e:
                    raise ToolError(f"The request failed: {e}") from None
                end = time.perf_counter()
                ph = timing.phases(start, dns_ms, end)
                stream = r.extensions.get("network_stream")
                peer = ""
                if stream is not None:
                    try:
                        sa = stream.get_extra_info("server_addr")
                        peer = sa[0] if sa else ""
                    except Exception:
                        peer = ""
                loc = r.headers.get("location")
                nxt = urljoin(url, loc) if loc and r.is_redirect else ""
                hops.append({"step": step, "status": f"{r.status_code} {r.reason_phrase}", "url": url,
                             "ip": peer or (addrs[0] if addrs else ""), "total": f"{ph['total']} ms", "to": nxt or "—"})
                await ctx.table("Requests and redirects", cols, hops, live=True)
                last = {"r": r, "data": data, "ph": ph, "tls": timing.tls, "url": url, "addrs": addrs}
                if not (params["follow"] and nxt):
                    break
                if r.status_code in (301, 302, 303) and method not in ("GET", "HEAD"):
                    method, body = "GET", None
                url = nxt
            else:
                await ctx.log("Stopped after 11 redirects (a redirect loop?)")
        # a single request adds nothing to the Response card, so it folds away; a redirect chain stays in view
        await ctx.table("Requests and redirects", cols, hops, group="Requests and redirects" if len(hops) == 1 else "")

        r, ph = last["r"], last["ph"]
        labels = [("dns", "DNS lookup"), ("connect", "TCP connect"), ("tls", "TLS handshake"),
                  ("wait", "Waiting for the server (first byte)"), ("download", "Download"), ("total", "Total")]
        summary_rows = [
            {"item": "Status", "value": f"{r.status_code} {r.reason_phrase}"},
            {"item": "HTTP version", "value": r.http_version},
            {"item": "Server addresses", "value": ", ".join(last["addrs"]) or "—"},
            {"item": "Content type", "value": r.headers.get("content-type", "—")},
            {"item": "Size", "value": f"{len(last['data']):,} bytes" + (" (first 512 KB)" if len(last["data"]) >= MAX_BODY else "")},
        ]
        if last["tls"]:
            summary_rows.append({"item": "TLS", "value": f"{last['tls']['version']}, {last['tls']['cipher']}"})
        await ctx.table("Response", [{"key": "item", "label": "Item"}, {"key": "value", "label": "Value"}], summary_rows)
        await ctx.table("Timing of the last request", [{"key": "phase", "label": "Step"}, {"key": "value", "label": "Time"}],
                        [{"phase": lab, "value": f"{ph[k]} ms" if ph[k] is not None else "—"} for k, lab in labels
                         if ph[k] is not None or k in ("dns", "total")])
        await ctx.table("Response headers", [{"key": "name", "label": "Header"}, {"key": "value", "label": "Value"}],
                        [{"name": k, "value": v} for k, v in r.headers.multi_items()], group="Response headers")
        if last["data"] and method != "HEAD":
            text = last["data"][:4000].decode(r.encoding or "utf-8", "replace")
            await ctx.log("Body (first 4,000 characters):\n" + text)
        redirects = len(hops) - 1
        return (f"{r.status_code} {r.reason_phrase} from {urlsplit(last['url']).hostname} in {ph['total']} ms"
                + (f" after {redirects} redirect{'s' if redirects != 1 else ''}" if redirects else ""))


register(WebRequest())
