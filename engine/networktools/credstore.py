"""Saved connection passwords, kept only when the user ticks "Save password" on the Connect page.

On Windows they live in Windows Credential Manager (generic credentials, current Windows user, this PC only), under
target names that start with "NetworkTools/". They show up in Control Panel > Credential Manager > Windows
Credentials, where they can also be removed. The engine reads a saved password only at the moment it connects and
never sends it back to the UI: the UI only learns that one exists.

Away from Windows (tests, development on Linux) there is no Credential Manager, so passwords are kept in memory for
the life of the engine and are lost when it stops. `store_name()` says which one is in use so the UI can tell the user.
"""

from __future__ import annotations

import re
import threading
from typing import Any

from . import config

PREFIX = "NetworkTools/"
PROTOS = ("ssh", "smb")
_TARGET_RE = re.compile(r"^NetworkTools/(ssh|smb)/(.*)@([^@/:]+|\[[0-9a-fA-F:]+\]):(\d{1,5})$")

_mem: dict[str, str] = {}
_lock = threading.Lock()


class CredError(Exception):
    pass


def target(proto: str, host: str, port: int, user: str) -> str:
    if proto not in PROTOS:
        raise CredError("Passwords can only be saved for SSH and file shares")
    host = (host or "").strip().lower()
    if not host or "/" in host or "@" in host:
        raise CredError("That is not a valid host name or IP address")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"  # IPv6
    return f"{PREFIX}{proto}/{(user or '').strip()}@{host}:{int(port or 0)}"


def parse(t: str) -> dict[str, Any] | None:
    m = _TARGET_RE.match(t or "")
    if not m:
        return None
    host = m.group(3)
    return {"id": t, "proto": m.group(1), "user": m.group(2), "host": host.strip("[]"), "port": int(m.group(4))}


def store_name() -> str:
    return "Windows Credential Manager" if config.IS_WINDOWS else "engine memory (not Windows: lost when the app closes)"


# ---- Windows Credential Manager (advapi32 Cred* API via ctypes) ------------------------------------------------
CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2  # survives sign-out, this PC only, still private to the current Windows user
ERROR_NOT_FOUND = 1168


def _api():
    import ctypes
    from ctypes import wintypes

    class FILETIME(ctypes.Structure):  # noqa: N801
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class CREDENTIALW(ctypes.Structure):  # noqa: N801
        _fields_ = [("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR),
                    ("Comment", wintypes.LPWSTR), ("LastWritten", FILETIME), ("CredentialBlobSize", wintypes.DWORD),
                    ("CredentialBlob", ctypes.POINTER(ctypes.c_char)), ("Persist", wintypes.DWORD),
                    ("AttributeCount", wintypes.DWORD), ("Attributes", ctypes.c_void_p),
                    ("TargetAlias", wintypes.LPWSTR), ("UserName", wintypes.LPWSTR)]

    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIALW), wintypes.DWORD]
    adv.CredWriteW.restype = wintypes.BOOL
    adv.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(CREDENTIALW))]
    adv.CredReadW.restype = wintypes.BOOL
    adv.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    adv.CredDeleteW.restype = wintypes.BOOL
    adv.CredEnumerateW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                   ctypes.POINTER(ctypes.POINTER(ctypes.POINTER(CREDENTIALW)))]
    adv.CredEnumerateW.restype = wintypes.BOOL
    adv.CredFree.argtypes = [ctypes.c_void_p]
    adv.CredFree.restype = None
    return ctypes, wintypes, CREDENTIALW, adv


def _win_write(t: str, user: str, password: str) -> None:
    ctypes, _w, CREDENTIALW, adv = _api()
    blob = password.encode("utf-16-le")
    buf = ctypes.create_string_buffer(blob, len(blob))
    cred = CREDENTIALW()
    cred.Type = CRED_TYPE_GENERIC
    cred.TargetName = t
    cred.Comment = "Saved by NetworkTools (Connect page)"
    cred.CredentialBlobSize = len(blob)
    cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE
    cred.UserName = user or ""
    try:
        if not adv.CredWriteW(ctypes.byref(cred), 0):
            raise CredError(f"Windows could not save the password (error {ctypes.get_last_error()})")
    finally:
        ctypes.memset(buf, 0, len(blob))


def _win_read(t: str) -> str | None:
    ctypes, _w, CREDENTIALW, adv = _api()
    p = ctypes.POINTER(CREDENTIALW)()
    if not adv.CredReadW(t, CRED_TYPE_GENERIC, 0, ctypes.byref(p)):
        if ctypes.get_last_error() == ERROR_NOT_FOUND:
            return None
        raise CredError(f"Windows could not read the saved password (error {ctypes.get_last_error()})")
    try:
        c = p.contents
        return ctypes.string_at(c.CredentialBlob, c.CredentialBlobSize).decode("utf-16-le")
    finally:
        adv.CredFree(p)


def _win_delete(t: str) -> bool:
    ctypes, _w, _C, adv = _api()
    if adv.CredDeleteW(t, CRED_TYPE_GENERIC, 0):
        return True
    if ctypes.get_last_error() == ERROR_NOT_FOUND:
        return False
    raise CredError(f"Windows could not remove the saved password (error {ctypes.get_last_error()})")


def _win_list() -> list[str]:
    ctypes, wintypes, CREDENTIALW, adv = _api()
    count = wintypes.DWORD()
    arr = ctypes.POINTER(ctypes.POINTER(CREDENTIALW))()
    if not adv.CredEnumerateW(PREFIX + "*", 0, ctypes.byref(count), ctypes.byref(arr)):
        return []  # ERROR_NOT_FOUND when there are none
    try:
        return [arr[i].contents.TargetName for i in range(count.value)]
    finally:
        adv.CredFree(arr)


# ---- public API ------------------------------------------------------------------------------------------------
def save(proto: str, host: str, port: int, user: str, password: str) -> dict[str, Any]:
    if not password:
        raise CredError("There is no password to save")
    t = target(proto, host, port, user)
    if config.IS_WINDOWS:
        _win_write(t, user, password)
    else:
        with _lock:
            _mem[t] = password
    return parse(t) or {"id": t}


def get(proto: str, host: str, port: int, user: str) -> str | None:
    t = target(proto, host, port, user)
    if config.IS_WINDOWS:
        return _win_read(t)
    with _lock:
        return _mem.get(t)


def delete(t: str) -> bool:
    if not parse(t):
        raise CredError("That is not a NetworkTools saved password")
    if config.IS_WINDOWS:
        return _win_delete(t)
    with _lock:
        return _mem.pop(t, None) is not None


def list_saved() -> list[dict[str, Any]]:
    """Which connections have a saved password. Never includes the passwords themselves."""
    if config.IS_WINDOWS:
        names = _win_list()
    else:
        with _lock:
            names = list(_mem)
    return sorted((x for x in (parse(n) for n in names) if x), key=lambda x: (x["proto"], x["host"], x["user"]))
