"""TFTP server: downloads, options, uploads, and names that try to leave the folder."""

from __future__ import annotations

import asyncio
import socket
import struct

import pytest

from networktools import tftp


def _client_read(port: int, name: str, opts: dict[str, str] | None = None, mode: str = "octet") -> tuple[bytes, dict]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    req = struct.pack("!H", tftp.RRQ) + name.encode() + b"\0" + mode.encode() + b"\0"
    for k, v in (opts or {}).items():
        req += k.encode() + b"\0" + v.encode() + b"\0"
    s.sendto(req, ("127.0.0.1", port))
    data, blksize, got_opts, expected = b"", 512, {}, 1
    while True:
        pkt, addr = s.recvfrom(70000)
        op = struct.unpack("!H", pkt[:2])[0]
        if op == tftp.ERROR:
            s.close()
            raise tftp.TftpError(struct.unpack("!H", pkt[2:4])[0], pkt[4:-1].decode())
        if op == tftp.OACK:
            parts = pkt[2:].split(b"\0")
            got_opts = {parts[i].decode(): parts[i + 1].decode() for i in range(0, len(parts) - 1, 2)}
            blksize = int(got_opts.get("blksize", 512))
            s.sendto(struct.pack("!HH", tftp.ACK, 0), addr)
            continue
        block = struct.unpack("!H", pkt[2:4])[0]
        assert block == expected
        data += pkt[4:]
        s.sendto(struct.pack("!HH", tftp.ACK, block), addr)
        expected += 1
        if len(pkt) - 4 < blksize:
            break
    s.close()
    return data, got_opts


def _client_write(port: int, name: str, payload: bytes, blksize: int = 512) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    req = struct.pack("!H", tftp.WRQ) + name.encode() + b"\0octet\0"
    if blksize != 512:
        req += b"blksize\0" + str(blksize).encode() + b"\0"
    s.sendto(req, ("127.0.0.1", port))
    pkt, addr = s.recvfrom(1000)
    if struct.unpack("!H", pkt[:2])[0] == tftp.ERROR:
        s.close()
        raise tftp.TftpError(struct.unpack("!H", pkt[2:4])[0], pkt[4:-1].decode())
    block = 1
    pos = 0
    while True:
        chunk = payload[pos:pos + blksize]
        s.sendto(struct.pack("!HH", tftp.DATA, block) + chunk, addr)
        ack, _ = s.recvfrom(100)
        assert struct.unpack("!HH", ack[:4]) == (tftp.ACK, block)
        pos += blksize
        block += 1
        if len(chunk) < blksize:
            break
    s.close()


async def _with_server(tmp_path, fn, **kw):
    srv = tftp.TftpServer(tmp_path, host="127.0.0.1", port=0, retries=2, **kw)
    port = srv.open()
    task = asyncio.create_task(srv.serve())
    try:
        return await asyncio.get_running_loop().run_in_executor(None, fn, port), srv
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


def test_download_plain_and_with_options(tmp_path):
    body = bytes(range(256)) * 9 + b"end"  # 2307 bytes: 4 full blocks + a short one
    (tmp_path / "fw").mkdir()
    (tmp_path / "fw" / "image.bin").write_bytes(body)
    (data, _), srv = asyncio.run(_with_server(tmp_path, lambda p: _client_read(p, "fw/image.bin")))
    assert data == body
    assert srv.transfers[0].status == "OK" and srv.transfers[0].direction == "Download"
    (data, opts), _ = asyncio.run(_with_server(tmp_path, lambda p: _client_read(p, "/fw/image.bin", {"blksize": "1428", "tsize": "0"})))
    assert data == body and opts == {"blksize": "1428", "tsize": str(len(body))}


def test_exact_multiple_of_block_size_ends_with_empty_block(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"x" * 1024)
    (data, _), _ = asyncio.run(_with_server(tmp_path, lambda p: _client_read(p, "a.bin")))
    assert len(data) == 1024


def test_netascii_converts_line_ends(tmp_path):
    (tmp_path / "c.txt").write_bytes(b"a\nb\r\n")
    (data, _), _ = asyncio.run(_with_server(tmp_path, lambda p: _client_read(p, "c.txt", mode="netascii")))
    assert data == b"a\r\nb\r\n"


def test_missing_file_and_escape_refused(tmp_path):
    (tmp_path.parent / "secret.txt").write_text("no")
    with pytest.raises(tftp.TftpError) as e:
        asyncio.run(_with_server(tmp_path, lambda p: _client_read(p, "nothere.bin")))
    assert e.value.code == tftp.E_NOTFOUND
    for bad in ("../secret.txt", "a/../../secret.txt", "C:/Windows/win.ini"):
        with pytest.raises(tftp.TftpError) as e:
            asyncio.run(_with_server(tmp_path, lambda p, b=bad: _client_read(p, b)))
        assert e.value.code == tftp.E_ACCESS


def test_upload_off_by_default_then_allowed(tmp_path):
    payload = b"hostname sw1\n" * 100
    with pytest.raises(tftp.TftpError) as e:
        asyncio.run(_with_server(tmp_path, lambda p: _client_write(p, "sw1.cfg", payload)))
    assert e.value.code == tftp.E_ACCESS
    asyncio.run(_with_server(tmp_path, lambda p: _client_write(p, "backups/sw1.cfg", payload), allow_upload=True))
    assert (tmp_path / "backups" / "sw1.cfg").read_bytes() == payload
    # an existing file is kept unless overwrite is on
    with pytest.raises(tftp.TftpError) as e:
        asyncio.run(_with_server(tmp_path, lambda p: _client_write(p, "backups/sw1.cfg", b"new"), allow_upload=True))
    assert e.value.code == tftp.E_EXISTS
    asyncio.run(_with_server(tmp_path, lambda p: _client_write(p, "backups/sw1.cfg", b"new" * 400, 1024), allow_upload=True, overwrite=True))
    assert (tmp_path / "backups" / "sw1.cfg").read_bytes() == b"new" * 400
    assert not list(tmp_path.rglob("*.tftp-part"))


def test_listing_and_tool_registered(tmp_path):
    (tmp_path / "x").mkdir()
    (tmp_path / "x" / "f.bin").write_bytes(b"12")
    assert tftp.folder_listing(tmp_path) == [{"file": "x/f.bin", "size": "2 B"}]
    from networktools import plugins

    t = plugins.get("tftp_server")
    d = t.describe()
    assert d["section"] == "infrastructure" and d["stoppable"]
