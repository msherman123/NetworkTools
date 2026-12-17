"""Small secrets kept in the database (saved SNMP credentials). On Windows they are encrypted with DPAPI for the
current Windows user, so another account on the PC, or a copy of the database file on another PC, can't read
them. Elsewhere (tests, Linux) they are only base64-encoded, which the UI says."""

from __future__ import annotations

import base64

from . import config


def _blob(data: bytes):
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):  # noqa: N801
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    return DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), DATA_BLOB, buf


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes

    blob_in, DATA_BLOB, _keep = _blob(data)
    blob_out = DATA_BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData  # type: ignore[attr-defined]
    if not fn(ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)):  # CRYPTPROTECT_UI_FORBIDDEN
        raise ValueError("Windows could not " + ("encrypt" if protect else "decrypt") + " the saved secret")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)  # type: ignore[attr-defined]


def encrypted() -> bool:
    return config.IS_WINDOWS


def protect(text: str) -> str:
    if not text:
        return ""
    raw = text.encode("utf-8")
    if config.IS_WINDOWS:
        return "dpapi:" + base64.b64encode(_dpapi(raw, True)).decode()
    return "b64:" + base64.b64encode(raw).decode()


def unprotect(value: str) -> str:
    if not value:
        return ""
    kind, _, data = value.partition(":")
    raw = base64.b64decode(data)
    if kind == "dpapi":
        if not config.IS_WINDOWS:
            raise ValueError("This secret was saved on Windows and can only be read there")
        return _dpapi(raw, False).decode("utf-8")
    return raw.decode("utf-8")
