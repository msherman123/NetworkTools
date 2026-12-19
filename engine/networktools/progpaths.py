"""Where the person told NetworkTools to find an external program (Settings > Add-ons > Browse).

Kept tiny and free of imports from the rest of the engine, so every program finder can check it first.
The paths are saved in the settings table under "program_paths" and loaded at startup.
"""

from __future__ import annotations

import os

_PATHS: dict[str, str] = {}


def load(paths: dict | None) -> None:
    _PATHS.clear()
    _PATHS.update({k: v for k, v in (paths or {}).items() if isinstance(k, str) and isinstance(v, str) and v})


def all_paths() -> dict[str, str]:
    return dict(_PATHS)


def get(program: str) -> str | None:
    return _PATHS.get(program)


def put(program: str, path: str) -> None:
    _PATHS[program] = path


def clear(program: str) -> None:
    _PATHS.pop(program, None)


def exe(program: str, name: str) -> str | None:
    """The program file `name` (for example dumpcap.exe) from the place the person chose for `program`.

    The chosen path can be the file itself, another file in the same folder (Wireshark.exe for dumpcap.exe,
    photorec_win.exe for testdisk_win.exe) or the folder. Returns None when nothing usable is there."""
    chosen = _PATHS.get(program)
    if not chosen:
        return None
    if os.path.isdir(chosen):
        folder = chosen
    elif os.path.basename(chosen).lower() in (name.lower(), _bare(name).lower()):
        return chosen if os.path.isfile(chosen) else None
    else:
        folder = os.path.dirname(chosen)
    for candidate in (os.path.join(folder, name), os.path.join(folder, _bare(name))):
        if os.path.isfile(candidate):
            return candidate
    return None


def _bare(name: str) -> str:
    return name[:-4] if name.lower().endswith(".exe") else name
