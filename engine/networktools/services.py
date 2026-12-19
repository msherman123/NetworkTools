"""Read-only detail probes for database, message-queue and container services.

Each probe negotiates just far enough to read a version or to tell whether the service lets an
anonymous client in — it never authenticates with real credentials, writes, or changes a target.
The important finding for most of these is "reachable without authentication", which is the common
misconfiguration. Everything fails quietly (returns None) so one dead port never stops the rest.
"""

from __future__ import annotations

import asyncio
import re
import struct
from typing import Any

from . import httpclient


async def _open(ip: str, port: int, timeout: float):
    return await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)


# ---- MySQL / MariaDB (3306): server greeting carries the version ------------------
def parse_mysql_greeting(data: bytes) -> dict[str, Any] | None:
    if len(data) < 6 or data[4] != 10:  # packet type 10 = HandshakeV10
        # an ERR packet (0xff) often means "host not allowed" — still proves MySQL
        if len(data) >= 5 and data[4] == 0xff:
            msg = data[7:].split(b"\x00")[0].decode("utf-8", "replace")
            return {"service": "MySQL", "error": msg[:160]}
        return None
    rest = data[5:]
    end = rest.find(b"\x00")
    version = rest[:end].decode("utf-8", "replace") if end >= 0 else ""
    return {"service": "MySQL/MariaDB", "version": version}


async def mysql(ip: str, port: int = 3306, timeout: float = 4.0) -> dict[str, Any] | None:
    try:
        reader, writer = await _open(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        data = await asyncio.wait_for(reader.read(1024), timeout)
    except (OSError, asyncio.TimeoutError):
        data = b""
    finally:
        writer.close()
    return parse_mysql_greeting(data)


# ---- PostgreSQL (5432): SSLRequest tells us it is Postgres and whether TLS is on ---
async def postgres(ip: str, port: int = 5432, timeout: float = 4.0) -> dict[str, Any] | None:
    try:
        reader, writer = await _open(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        writer.write(struct.pack(">ii", 8, 80877103))  # SSLRequest
        await writer.drain()
        reply = await asyncio.wait_for(reader.read(1), timeout)
    except (OSError, asyncio.TimeoutError):
        reply = b""
    finally:
        writer.close()
    if reply == b"S":
        return {"service": "PostgreSQL", "tls": True}
    if reply == b"N":
        return {"service": "PostgreSQL", "tls": False}
    return None


# ---- Redis (6379): INFO over the inline protocol -----------------------------------
def parse_redis_info(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"service": "Redis"}
    if text.startswith("-NOAUTH") or "NOAUTH Authentication required" in text:
        out["auth_required"] = True
        return out
    if text.startswith("-"):
        out["error"] = text.splitlines()[0].lstrip("-")[:120]
        return out
    out["auth_required"] = False  # INFO answered without AUTH
    for line in text.splitlines():
        for field in ("redis_version", "os", "redis_mode", "role"):
            if line.startswith(field + ":"):
                out[field] = line.split(":", 1)[1].strip()
    return out


async def redis(ip: str, port: int = 6379, timeout: float = 4.0) -> dict[str, Any] | None:
    try:
        reader, writer = await _open(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        writer.write(b"INFO\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(8192), timeout)
    except (OSError, asyncio.TimeoutError):
        data = b""
    finally:
        writer.close()
    if not data:
        return None
    text = data.decode("utf-8", "replace")
    # RESP bulk string starts with "$<len>\r\n"; strip that header if present
    if text.startswith("$"):
        text = text.split("\r\n", 1)[1] if "\r\n" in text else text
    return parse_redis_info(text)


# ---- Memcached (11211): "version" command -----------------------------------------
async def memcached(ip: str, port: int = 11211, timeout: float = 4.0) -> dict[str, Any] | None:
    try:
        reader, writer = await _open(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        writer.write(b"version\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(256), timeout)
    except (OSError, asyncio.TimeoutError):
        data = b""
    finally:
        writer.close()
    text = data.decode("utf-8", "replace").strip()
    if text.startswith("VERSION"):
        return {"service": "Memcached", "version": text.split(" ", 1)[1].strip(), "auth_required": False}
    return None


# ---- MongoDB (27017): isMaster, then listDatabases to test anonymous access --------
def _mongo_query(collection: bytes, doc: bytes, request_id: int = 1) -> bytes:
    body = struct.pack("<i", 0) + collection + b"\x00" + struct.pack("<ii", 0, -1) + doc
    header = struct.pack("<iiii", 16 + len(body), request_id, 0, 2004)  # OP_QUERY
    return header + body


def _bson_cstring(s: str) -> bytes:
    return s.encode() + b"\x00"


def _bson_doc(pairs: list[tuple[int, str, bytes]]) -> bytes:
    body = b"".join(bytes([t]) + _bson_cstring(name) + val for t, name, val in pairs)
    return struct.pack("<i", 4 + len(body) + 1) + body + b"\x00"


def parse_mongo_reply(data: bytes) -> dict[str, Any]:
    """Pull version and a few strings out of a BSON OP_REPLY without a full BSON parser."""
    out: dict[str, Any] = {"service": "MongoDB"}
    # BSON string: fieldname "version\0", a 4-byte little-endian length, then the string
    m = re.search(rb"version\x00[\x00-\xff]{4}([\x20-\x7e]{3,40})", data)
    if m:
        out["version"] = m.group(1).split(b"\x00")[0].decode("utf-8", "replace")
    if b"requires authentication" in data or b"Unauthorized" in data or b"not authorized" in data:
        out["auth_required"] = True
    elif b"databases" in data or b"totalSize" in data:
        out["auth_required"] = False  # listDatabases answered without auth — exposed
    sm = re.search(rb"setName\x00[\x00-\xff]{4}([\x20-\x7e]{1,40})\x00", data)
    if sm:
        out["replica_set"] = sm.group(1).decode("utf-8", "replace")
    return out


async def mongodb(ip: str, port: int = 27017, timeout: float = 4.0) -> dict[str, Any] | None:
    try:
        reader, writer = await _open(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        # buildInfo gives the version; listDatabases probes anonymous access
        build = _bson_doc([(0x10, "buildInfo", struct.pack("<i", 1))])
        listdb = _bson_doc([(0x10, "listDatabases", struct.pack("<i", 1))])
        writer.write(_mongo_query(b"admin.$cmd", build, 1))
        writer.write(_mongo_query(b"admin.$cmd", listdb, 2))
        await writer.drain()
        data = b""
        for _ in range(4):
            chunk = await asyncio.wait_for(reader.read(8192), timeout)
            if not chunk:
                break
            data += chunk
            if len(data) > 32768:
                break
    except (OSError, asyncio.TimeoutError):
        data = b""
    finally:
        writer.close()
    if not data:
        return None
    return parse_mongo_reply(data)


# ---- Elasticsearch (9200) and CouchDB (5984): HTTP JSON banners --------------------
async def elasticsearch(ip: str, port: int = 9200, tls: bool = False, timeout: float = 6.0) -> dict[str, Any] | None:
    scheme = "https" if tls else "http"
    data = await httpclient.get_json(f"{scheme}://{ip}:{port}/", timeout=timeout)
    if not isinstance(data, dict):
        # a 401 means it is there but needs auth; get_json returns None on 4xx, so try text
        return None
    ver = (data.get("version") or {}).get("number")
    if not (ver or data.get("cluster_name") or data.get("tagline")):
        return None
    return {"service": "Elasticsearch", "version": ver, "cluster": data.get("cluster_name"),
            "tagline": data.get("tagline"), "auth_required": False}


async def couchdb(ip: str, port: int = 5984, timeout: float = 6.0) -> dict[str, Any] | None:
    data = await httpclient.get_json(f"http://{ip}:{port}/", timeout=timeout)
    if not isinstance(data, dict) or "couchdb" not in data:
        return None
    return {"service": "CouchDB", "version": data.get("version"), "auth_required": False}


# ---- MQTT (1883 / 8883): CONNECT, read CONNACK return code -------------------------
def _mqtt_connect_packet() -> bytes:
    # MQTT 3.1.1 CONNECT with an empty client id and the clean-session flag
    payload = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack(">H", 0)
    return b"\x10" + bytes([len(payload)]) + payload


MQTT_CONNACK = {0: "accepted (anonymous allowed)", 1: "unacceptable protocol version",
                2: "identifier rejected", 3: "server unavailable", 4: "bad username or password",
                5: "not authorized"}


async def mqtt(ip: str, port: int = 1883, tls: bool = False, timeout: float = 4.0) -> dict[str, Any] | None:
    ctx = None
    if tls:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        writer.write(_mqtt_connect_packet())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(8), timeout)
    except (OSError, asyncio.TimeoutError):
        data = b""
    finally:
        writer.close()
    if len(data) >= 4 and data[0] == 0x20:  # CONNACK
        code = data[3]
        return {"service": "MQTT", "connack": MQTT_CONNACK.get(code, f"code {code}"),
                "anonymous": code == 0}
    return None


# ---- Docker Engine API (2375 plain / 2376 TLS) -------------------------------------
async def docker(ip: str, port: int = 2375, tls: bool = False, timeout: float = 6.0) -> dict[str, Any] | None:
    scheme = "https" if tls else "http"
    data = await httpclient.get_json(f"{scheme}://{ip}:{port}/version", timeout=timeout)
    if not isinstance(data, dict) or not (data.get("Version") or data.get("ApiVersion")):
        return None
    return {"service": "Docker Engine API", "version": data.get("Version"),
            "api_version": data.get("ApiVersion"), "os": data.get("Os"), "arch": data.get("Arch"),
            "exposed": True}  # an answer here means the API is reachable unauthenticated


# ---- Kubernetes API server (6443) and kubelet (10250) ------------------------------
async def kubernetes(ip: str, port: int = 6443, timeout: float = 6.0) -> dict[str, Any] | None:
    data = await httpclient.get_json(f"https://{ip}:{port}/version", timeout=timeout)
    if not isinstance(data, dict) or not data.get("gitVersion"):
        return None
    return {"service": "Kubernetes API", "version": data.get("gitVersion"),
            "platform": data.get("platform"), "anonymous_version": True}


async def kubelet(ip: str, port: int = 10250, timeout: float = 6.0) -> dict[str, Any] | None:
    # /pods on a kubelet with anonymous auth on is a serious exposure
    data = await httpclient.get_json(f"https://{ip}:{port}/pods", timeout=timeout)
    if not isinstance(data, dict) or data.get("kind") != "PodList":
        return None
    pods = len(data.get("items") or [])
    return {"service": "Kubelet", "anonymous": True, "pods": pods}


# ---- Orchestration: run the probe for each service port that is open ---------------
PROBES = {
    3306: lambda ip: mysql(ip),
    5432: lambda ip: postgres(ip),
    6379: lambda ip: redis(ip),
    11211: lambda ip: memcached(ip),
    27017: lambda ip: mongodb(ip),
    9200: lambda ip: elasticsearch(ip),
    5984: lambda ip: couchdb(ip),
    1883: lambda ip: mqtt(ip, 1883, False),
    8883: lambda ip: mqtt(ip, 8883, True),
    2375: lambda ip: docker(ip, 2375, False),
    2376: lambda ip: docker(ip, 2376, True),
    6443: lambda ip: kubernetes(ip),
    10250: lambda ip: kubelet(ip),
}


async def gather(ip: str, open_ports: set[int]) -> list[dict[str, Any]]:
    wanted = [(p, PROBES[p]) for p in sorted(open_ports) if p in PROBES]
    if not wanted:
        return []
    results = await asyncio.gather(*(fn(ip) for _, fn in wanted), return_exceptions=True)
    out: list[dict[str, Any]] = []
    for (port, _), res in zip(wanted, results):
        if isinstance(res, Exception) or not res:
            continue
        out.append({"port": port, **res})
    return out
