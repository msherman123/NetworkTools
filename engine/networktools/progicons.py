"""Program icons for the Processes and Connections pages: the icon Windows shows for each program file.

Icons are read with .NET's Icon.ExtractAssociatedIcon in one PowerShell call per batch of new paths, turned into
32 x 32 PNGs and kept in memory for the life of the engine (a program file's icon does not change while it runs).
Paths are only ever read, never run, and they reach PowerShell inside a single-quoted here-string, so nothing in
a path can be executed. Off Windows, and for files Windows will not open, the answer is None and the page shows
its generic icon instead.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import threading
from typing import Any, Callable

from . import config

BATCH = 40          # paths per PowerShell call (keeps the encoded command well under the 32 KB command-line limit)
MAX_PATHS = 200     # per request

_cache: dict[str, str | None] = {}
_lock = threading.Lock()

_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Drawing
$paths = @'
__PATHS__
'@ | ConvertFrom-Json
$res = New-Object System.Collections.ArrayList
foreach ($p in @($paths)) {
  $b64 = $null
  try {
    $ico = [System.Drawing.Icon]::ExtractAssociatedIcon($p)
    if ($ico) {
      $bmp = $ico.ToBitmap()
      $ms = New-Object System.IO.MemoryStream
      $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
      $b64 = [Convert]::ToBase64String($ms.ToArray())
      $bmp.Dispose(); $ico.Dispose(); $ms.Dispose()
    }
  } catch {}
  [void]$res.Add($b64)
}
ConvertTo-Json -Compress -InputObject @($res.ToArray())
"""


def script_for(paths: list[str]) -> str:
    """The PowerShell for one batch. A path can't end the here-string: that needs a newline, which paths never hold."""
    return _SCRIPT.replace("__PATHS__", json.dumps(paths))


def _run_powershell(script: str) -> str:
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
                       capture_output=True, text=True, timeout=60, creationflags=flags)
    return r.stdout


def parse(out: str, count: int) -> list[str | None]:
    """PowerShell's JSON array of base64 PNGs (or nulls), one per path, padded to `count` if it came back short."""
    try:
        data = json.loads(out.strip() or "[]")
    except ValueError:
        data = []
    if not isinstance(data, list):
        data = [data]
    vals = [v if isinstance(v, str) and v else None for v in data][:count]
    return vals + [None] * (count - len(vals))


def _usable(path: str) -> bool:
    return bool(path) and "\n" not in path and "\r" not in path and os.path.isabs(path) and os.path.isfile(path)


def icons(paths: list[str], runner: Callable[[str], str] | None = None) -> dict[str, Any]:
    """{path: 'data:image/png;base64,...' or None} for each distinct path (at most MAX_PATHS)."""
    want = [p for p in dict.fromkeys(p.strip() for p in paths if isinstance(p, str)) if p][:MAX_PATHS]
    with _lock:
        todo = [p for p in want if p not in _cache]
        if todo and not config.IS_WINDOWS and runner is None:
            for p in todo:
                _cache[p] = None
            todo = []
        readable = [p for p in todo if _usable(p)] if runner is None else todo
        for p in todo:
            if p not in readable:
                _cache[p] = None
        run = runner or _run_powershell
        for i in range(0, len(readable), BATCH):
            chunk = readable[i:i + BATCH]
            try:
                out = run(script_for(chunk))
            except (OSError, subprocess.SubprocessError):
                out = ""
            for p, b64 in zip(chunk, parse(out, len(chunk))):
                _cache[p] = f"data:image/png;base64,{b64}" if b64 else None
        return {p: _cache.get(p) for p in want}
