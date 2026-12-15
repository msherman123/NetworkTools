"""Paths and settings for the engine."""

from __future__ import annotations

import os
import platform
from pathlib import Path

IS_WINDOWS = platform.system() == "Windows"

HOST = "127.0.0.1"
PORT = int(os.environ.get("NETWORKTOOLS_PORT", "8765"))


def data_dir() -> Path:
    """Folder for the database and downloaded data (vendor list, etc.)."""
    override = os.environ.get("NETWORKTOOLS_DATA")
    if override:
        path = Path(override)
    elif IS_WINDOWS:
        path = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "NetworkTools"
    else:
        path = Path.home() / ".local" / "share" / "networktools"
    path.mkdir(parents=True, exist_ok=True)
    return path


def ui_dist_dir() -> Path:
    """Built UI files (ui/dist), served by the engine."""
    override = os.environ.get("NETWORKTOOLS_UI")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2] / "ui" / "dist"


def is_admin() -> bool:
    try:
        if IS_WINDOWS:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0
    except Exception:
        return False
