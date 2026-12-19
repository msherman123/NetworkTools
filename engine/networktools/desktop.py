"""Run the engine inside the NetworkTools desktop app (the Tauri shell in desktop/).

The shell starts this as a child process with its stdin and stdout as pipes, and talks to it with one-line messages:

  engine -> shell (stdout)   NT-READY <port> <token>   the API is listening; the window can load http://127.0.0.1:<port>/
                             NT-QUIT                   close the app (an administrator copy has started)
  shell -> engine (stdin)    closing stdin, or the line "quit", stops the engine cleanly

Clean stops matter: they end the per-app bandwidth trace, close SSH sessions and close the database. If the shell
dies without closing stdin, the pipe breaks and the engine stops the same way.

Other output goes to stderr, which the shell writes to the log in the data folder.
"""

from __future__ import annotations

import os
import secrets
import sys
import threading
import time
from pathlib import Path

SHELL_ENV = "NETWORKTOOLS_SHELL"  # set by the shell; the engine then knows it runs inside the desktop app


def in_shell() -> bool:
    return os.environ.get(SHELL_ENV) == "1"


def shell_exe() -> str:
    """The desktop app's own .exe (for shortcuts and for restarting it as administrator)."""
    return os.environ.get("NETWORKTOOLS_SHELL_EXE", "")


def _say(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def request_quit() -> None:
    """Ask the shell to close the whole app (used after an administrator copy was started)."""
    _say("NT-QUIT")


def _frozen_ui_dir() -> Path | None:
    """In the packaged engine (PyInstaller), the built UI is bundled as ui/ in the engine's data folder (_internal)."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent)) / "ui"
    return None


def main() -> None:
    os.environ[SHELL_ENV] = "1"
    os.environ["NETWORKTOOLS_NO_BROWSER"] = "1"
    ui = _frozen_ui_dir()
    if ui and not os.environ.get("NETWORKTOOLS_UI"):
        os.environ["NETWORKTOOLS_UI"] = str(ui)
    # stdout is the message channel. Move it to a private, non-inheritable descriptor and point descriptor 1 at
    # stderr (the log), so prints and programs the engine starts (PowerShell, netsh...) can't write into it.
    sys.stdout.flush()
    channel = os.fdopen(os.dup(1), "w", encoding="utf-8", buffering=1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr

    import uvicorn

    from . import config
    from . import main as engine

    token = secrets.token_urlsafe(24)
    os.environ["NETWORKTOOLS_TOKEN"] = token
    port = engine._free_port(config.PORT)
    config.PORT = port
    app = engine.create_app(token=token)
    # open WebSockets (the page's live updates) never end by themselves: give them 3 s, then stop anyway
    server = uvicorn.Server(uvicorn.Config(app, host=config.HOST, port=port, log_level="warning", lifespan="on",
                                          timeout_graceful_shutdown=3))

    def say(line: str) -> None:
        channel.write(line + "\n")
        channel.flush()

    global _say
    _say = say  # request_quit() writes to the real stdout

    def announce() -> None:
        for _ in range(600):  # up to 60 s for the database and first start
            if server.started:
                say(f"NT-READY {port} {token}")
                return
            if server.should_exit:
                return
            time.sleep(0.1)
        print("The engine did not start within 60 seconds.", file=sys.stderr)

    def watch_parent() -> None:
        try:
            for line in sys.stdin:
                if line.strip() == "quit":
                    break
        except (OSError, ValueError):
            pass
        server.should_exit = True  # stdin closed or "quit": the shell is going away

    threading.Thread(target=announce, name="nt-announce", daemon=True).start()
    if sys.stdin is not None:
        threading.Thread(target=watch_parent, name="nt-parent", daemon=True).start()
    print(f"NetworkTools engine {engine.__version__} on 127.0.0.1:{port}", file=sys.stderr)
    server.run()


if __name__ == "__main__":
    main()
