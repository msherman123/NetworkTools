"""Windows actions the app performs for you: open RDP, SSH and web sessions, list and mount SMB shares,
install optional components and create a desktop shortcut. Nothing here goes through a shell."""

from __future__ import annotations

import json
import os
import re
import string
import subprocess
import threading
import webbrowser
from pathlib import Path
from typing import Any

from . import config

HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-.:]{0,252})$")
USER_RE = re.compile(r"^[A-Za-z0-9._@\\ -]{1,104}$")
SHARE_RE = re.compile(r"^[^\\/:*?\"<>|\x00-\x1f]{1,80}$")


class ActionError(Exception):
    pass


def _host(h: str) -> str:
    h = (h or "").strip()
    if not HOST_RE.match(h):
        raise ActionError(f"'{h}' is not a valid host name or IP address")
    return h


def _user(u: str) -> str:
    u = (u or "").strip()
    if u and not USER_RE.match(u):
        raise ActionError("User names may contain letters, digits, dot, dash, underscore, @ and \\ only")
    return u


def _run(argv: list[str], timeout: float = 30) -> tuple[int, str]:
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, **kwargs)
    except FileNotFoundError:
        raise ActionError(f"Could not find the program '{argv[0]}'") from None
    except subprocess.TimeoutExpired:
        raise ActionError(f"'{argv[0]}' did not finish in {int(timeout)} seconds") from None
    enc = "oem" if config.IS_WINDOWS else "utf-8"
    out = (p.stdout + p.stderr).decode(enc, errors="replace")
    return p.returncode, out


def _need_windows(what: str) -> None:
    if not config.IS_WINDOWS:
        raise ActionError(f"{what} is only available on Windows")


def _start(argv: list[str]) -> None:
    """Start a program in its own window and don't wait for it."""
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NEW_CONSOLE | subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
    subprocess.Popen(argv, **kwargs)


# ---- connections -----------------------------------------------------------------
def open_web(host: str, port: int, scheme: str) -> str:
    host = _host(host)
    if scheme not in ("http", "https"):
        raise ActionError("Scheme must be http or https")
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    shown = f"[{host}]" if ":" in host else host
    url = f"{scheme}://{shown}{'' if default else f':{port}'}/"
    webbrowser.open(url)
    return url


def open_ssh_window(host: str, port: int, user: str, key_path: str | None, ciphers: list[str] | None,
                    kex: list[str] | None) -> str:
    _need_windows("Opening an SSH window")
    host, user = _host(host), _user(user)
    argv = ["ssh", "-p", str(port)]
    if key_path:
        argv += ["-i", key_path]
    if ciphers:
        argv += ["-c", ",".join(c for c in ciphers if re.match(r"^[a-z0-9@.\-]+$", c))]
    if kex:
        argv += ["-o", "KexAlgorithms=" + ",".join(k for k in kex if re.match(r"^[a-z0-9@.\-]+$", k))]
    argv.append(f"{user}@{host}" if user else host)
    _start(argv)
    return subprocess.list2cmdline(argv)


def open_rdp(host: str, port: int, user: str, password: str, fullscreen: bool, admin: bool, remember: bool) -> str:
    _need_windows("Remote Desktop")
    host, user = _host(host), _user(user)
    target = f"TERMSRV/{host}"
    if user and password:
        code, out = _run(["cmdkey", f"/generic:{target}", f"/user:{user}", f"/pass:{password}"])
        if code != 0:
            raise ActionError(f"Could not store the credentials for Remote Desktop: {out.strip()}")
    argv = ["mstsc", f"/v:{host}:{port}" if port != 3389 else f"/v:{host}"]
    if fullscreen:
        argv.append("/f")
    if admin:
        argv.append("/admin")
    _start(argv)
    if user and password and not remember:
        # mstsc reads the saved credential as it starts; remove it shortly after
        threading.Timer(20, lambda: _run(["cmdkey", f"/delete:{target}"])).start()
    return subprocess.list2cmdline(argv)


def open_explorer(path: str) -> None:
    _need_windows("Opening File Explorer")
    subprocess.Popen(["explorer.exe", path])


def open_capture(path: str, how: str = "folder") -> None:
    """Show a saved capture in File Explorer, or open it in Wireshark."""
    _need_windows("Opening a capture")
    if how == "wireshark":
        from .capture import find_wireshark

        ws = find_wireshark()
        if not ws:
            raise ActionError("Wireshark is not installed. Install it from Settings > Add-ons.")
        subprocess.Popen([ws, path])
    else:
        subprocess.Popen(["explorer.exe", "/select,", path])


def reveal(path: str) -> None:
    """Show a file in File Explorer, selected."""
    _need_windows("Showing a file")
    if not os.path.exists(path):
        raise ActionError(f"{path} doesn't exist (any more).")
    subprocess.Popen(["explorer.exe", "/select,", path])


# ---- SMB -------------------------------------------------------------------------
def _ipc_login(host: str, user: str, password: str) -> bool:
    if not user:
        return False
    code, out = _run(["net", "use", f"\\\\{host}\\IPC$", password, f"/user:{user}"], timeout=30)
    if code != 0:
        raise ActionError(f"Windows refused the sign-in to {host}: {_net_error(out)}")
    return True


def _net_error(out: str) -> str:
    m = re.search(r"System error \d+ has occurred\.\s*(.+)", out, re.S)
    text = (m.group(1) if m else out).strip().splitlines()
    return text[0] if text else "unknown error"


def parse_net_view(out: str) -> list[dict[str, str]]:
    shares = []
    started = False
    for line in out.splitlines():
        if re.match(r"^-{10,}", line.strip()):
            started = True
            continue
        if not started or not line.strip():
            continue
        if line.lower().startswith("the command completed"):
            break
        m = re.match(r"^(.+?)\s{2,}(Disk|Print|IPC|Device)\b\s*(.*)$", line.rstrip())
        if m:
            rest = m.group(3).strip()
            used = ""
            um = re.match(r"^([A-Z]:)\s{2,}(.*)$", rest) or re.match(r"^([A-Z]:)$", rest)
            if um:
                used = um.group(1)
                rest = um.group(2) if um.lastindex and um.lastindex > 1 else ""
            shares.append({"name": m.group(1).strip(), "type": m.group(2), "mounted_as": used, "comment": rest.strip()})
    return shares


def list_shares(host: str, user: str = "", password: str = "") -> list[dict[str, str]]:
    _need_windows("Listing shares")
    host, user = _host(host), _user(user)
    logged_in = _ipc_login(host, user, password)
    try:
        code, out = _run(["net", "view", f"\\\\{host}", "/all"], timeout=45)
    finally:
        if logged_in:
            _run(["net", "use", f"\\\\{host}\\IPC$", "/delete", "/y"])
    if code != 0:
        err = _net_error(out)
        if "5" in re.findall(r"System error (\d+)", out):
            err = "Access is denied. Enter a user name and password for this device and try again."
        raise ActionError(f"Could not list shares on {host}: {err}")
    return parse_net_view(out)


# ---- null-session enumeration (anonymous IPC$) -----------------------------------
def parse_rpc_users(out: str) -> list[str]:
    return re.findall(r"user:\[([^\]]+)\]", out)


def parse_rpc_groups(out: str) -> list[str]:
    return re.findall(r"group:\[([^\]]+)\]", out)


def parse_rpc_pwinfo(out: str) -> dict[str, Any]:
    info: dict[str, Any] = {}
    m = re.search(r"min_password_length:\s*(\d+)", out)
    if m:
        info["min_password_length"] = int(m.group(1))
    m = re.search(r"password_properties:\s*(.+)", out)
    if m:
        info["password_properties"] = m.group(1).strip()
    return info


def parse_rpc_dominfo(out: str) -> dict[str, Any]:
    info: dict[str, Any] = {}
    for key, label in (("Domain", "domain"), ("Server", "server"), ("Total Users", "total_users"),
                       ("Total Groups", "total_groups")):
        m = re.search(fr"{key}:\s*(.+)", out)
        if m:
            info[label] = m.group(1).strip()
    return info


# rpcclient's NT_STATUS codes, said plainly. Anything else is shown as rpcclient printed it.
RPC_STATUS = {
    "NT_STATUS_ACCESS_DENIED": "the host refused anonymous RPC (access denied)",
    "NT_STATUS_LOGON_FAILURE": "the host refused the anonymous sign-in",
    "NT_STATUS_ACCOUNT_DISABLED": "the host's anonymous (guest) account is disabled",
    "NT_STATUS_CONNECTION_REFUSED": "the host refused the connection on port 445",
    "NT_STATUS_IO_TIMEOUT": "the host did not answer in time",
    "NT_STATUS_HOST_UNREACHABLE": "the host could not be reached from WSL",
    "NT_STATUS_NETWORK_UNREACHABLE": "the host's network could not be reached from WSL",
    "NT_STATUS_CONNECTION_RESET": "the host closed the connection",
    "NT_STATUS_NOT_SUPPORTED": "the host does not support this request",
    "NT_STATUS_INVALID_PARAMETER": "the host rejected the request",
}


def rpc_error(code: int, out: str) -> str:
    """The reason an rpcclient run failed, in plain words, or '' when it worked."""
    m = re.search(r"\b(NT_STATUS_[A-Z_]+)", out)
    if m and m.group(1) != "NT_STATUS_OK":
        return RPC_STATUS.get(m.group(1), m.group(1))
    if code == 0:
        return ""
    lines = [ln.strip() for ln in out.splitlines() if ln.strip() and "smb.conf" not in ln]
    if code in (126, 127) or any("not found" in ln for ln in lines):
        return "rpcclient could not be started (" + (lines[0] if lines else f"exit code {code}") + ")"
    return lines[0] if lines else f"rpcclient stopped with exit code {code}"


def _rpc_run(argv: list[str], timeout: float) -> tuple[int, str]:
    """Like _run, but rpcclient through WSL prints UTF-8 (and wsl.exe's own errors are UTF-16)."""
    kwargs: dict[str, Any] = {}
    if config.IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, **kwargs)
    except FileNotFoundError:
        return 127, f"Could not find the program '{argv[0]}'"
    except subprocess.TimeoutExpired:
        return 124, f"rpcclient did not finish in {int(timeout)} seconds"
    out = (p.stdout + p.stderr).decode("utf-8", errors="replace").replace("\x00", "")
    return p.returncode, out


def null_session_enum(host: str) -> dict[str, Any]:
    """Anonymously enumerate what a host leaks over a null IPC$ session: shares, and (if rpcclient is present)
    users, groups and the password policy. A locked-down host simply returns little or refuses.

    Every step says what happened: `anonymous_error`, `shares_error` and `rpc_error` carry the reason a step
    got nothing, and `summary` is one line to show first, so the dossier never shows an empty card."""
    _need_windows("Null-session enumeration")
    host = _host(host)
    out: dict[str, Any] = {}
    # anonymous IPC$ session for share listing
    code, msg = _run(["net", "use", f"\\\\{host}\\IPC$", "", "/user:"], timeout=30)
    anon = code == 0
    if not anon:
        out["anonymous_error"] = _net_error(msg)
    try:
        code, text = _run(["net", "view", f"\\\\{host}", "/all"], timeout=45)
        if code == 0:
            out["shares"] = parse_net_view(text)
        else:
            out["shares_error"] = _net_error(text)
    except ActionError as e:
        out["shares_error"] = str(e)
    finally:
        if anon:
            _run(["net", "use", f"\\\\{host}\\IPC$", "/delete", "/y"])
    out["anonymous"] = anon

    from .programs import rpcclient_argv

    rpcclient = rpcclient_argv()
    if not rpcclient:
        out["note"] = ("Install Samba's rpcclient to enumerate users, groups and the password policy over a null session. "
                       "Settings > Add-ons shows how (WSL with Ubuntu is the easiest way).")
        out["needs"] = "rpcclient"
        out["summary"] = _null_summary(out)
        return out
    out["rpcclient"] = " ".join(rpcclient)
    base = rpcclient + ["-U", "%", "-N", host, "-c"]
    errors: dict[str, str] = {}
    texts: dict[str, str] = {}
    for cmd in ("enumdomusers", "enumdomgroups", "getdompwinfo", "querydominfo"):
        rc, text = _rpc_run(base + [cmd], timeout=30)
        texts[cmd] = text
        err = rpc_error(rc, text)
        if err:
            errors[cmd] = err
            # no connection at all: the other commands would fail the same way, so don't wait for them
            if cmd == "enumdomusers" and (rc in (124, 126, 127) or "Cannot connect to server" in text
                                          or "could not be started" in err):
                break
    out["users"] = parse_rpc_users(texts.get("enumdomusers", ""))
    out["groups"] = parse_rpc_groups(texts.get("enumdomgroups", ""))
    out["password_policy"] = parse_rpc_pwinfo(texts.get("getdompwinfo", ""))
    out["domain_info"] = parse_rpc_dominfo(texts.get("querydominfo", ""))
    if errors:
        out["rpc_errors"] = errors
        reasons = list(dict.fromkeys(errors.values()))
        got = out["users"] or out["groups"] or out["password_policy"] or out["domain_info"]
        if not got:
            out["rpc_error"] = reasons[0]
    if out["users"] or out["groups"] or out["password_policy"] or out["domain_info"]:
        out["anonymous"] = True  # rpcclient got answers without signing in
    out["summary"] = _null_summary(out)
    return out


def _null_summary(r: dict[str, Any]) -> str:
    """One line for the top of the dossier card: what the host leaked, or why nothing came back."""
    leaked = []
    if r.get("shares"):
        leaked.append(f"{len(r['shares'])} share{'s' if len(r['shares']) != 1 else ''}")
    if r.get("users"):
        leaked.append(f"{len(r['users'])} user{'s' if len(r['users']) != 1 else ''}")
    if r.get("groups"):
        leaked.append(f"{len(r['groups'])} group{'s' if len(r['groups']) != 1 else ''}")
    if r.get("password_policy"):
        leaked.append("the password policy")
    if r.get("domain_info"):
        leaked.append("domain details")
    if leaked:
        return "Without signing in, the host revealed " + ", ".join(leaked[:-1]) + (" and " if len(leaked) > 1 else "") + leaked[-1] + "."
    if r.get("anonymous"):
        return "The host accepted an anonymous connection but revealed nothing further."
    return "The host refused anonymous access, so nothing was revealed."


def free_letter() -> str:
    for letter in reversed(string.ascii_uppercase[3:]):  # Z down to D
        if not os.path.exists(f"{letter}:\\"):
            return letter
    raise ActionError("No free drive letter")


def mount(host: str, share: str, user: str, password: str, letter: str | None, open_after: bool) -> dict[str, str]:
    _need_windows("Mounting shares")
    host, user = _host(host), _user(user)
    if not SHARE_RE.match(share or ""):
        raise ActionError("That share name is not valid")
    letter = (letter or free_letter()).rstrip(":").upper()
    if letter not in string.ascii_uppercase:
        raise ActionError("Pick a drive letter")
    argv = ["net", "use", f"{letter}:", f"\\\\{host}\\{share}"]
    if user:
        argv += [password, f"/user:{user}"]
    argv.append("/persistent:no")
    code, out = _run(argv, timeout=45)
    if code != 0:
        raise ActionError(f"Could not mount \\\\{host}\\{share}: {_net_error(out)}")
    if open_after:
        open_explorer(f"{letter}:\\")
    return {"letter": f"{letter}:", "remote": f"\\\\{host}\\{share}"}


def unmount(letter: str) -> None:
    _need_windows("Unmounting shares")
    letter = letter.rstrip(":").upper()
    if letter not in string.ascii_uppercase:
        raise ActionError("Not a drive letter")
    code, out = _run(["net", "use", f"{letter}:", "/delete", "/y"])
    if code != 0:
        raise ActionError(f"Could not disconnect {letter}: {_net_error(out)}")


def mounts() -> list[dict[str, str]]:
    if not config.IS_WINDOWS:
        return []
    code, out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                      "Get-SmbMapping | Select-Object LocalPath,RemotePath,Status | ConvertTo-Json -Compress"])
    if code != 0 or not out.strip():
        return []
    try:
        data = json.loads(out)
    except ValueError:
        return []
    rows = data if isinstance(data, list) else [data]
    return [{"letter": r.get("LocalPath") or "", "remote": r.get("RemotePath") or "",
             "status": {0: "OK", 1: "Paused", 2: "Disconnected", 7: "Unavailable"}.get(r.get("Status"), str(r.get("Status")))}
            for r in rows]


# ---- setup helpers ---------------------------------------------------------------
# Checked against microsoft/winget-pkgs in December 2026. Npcap is not in winget (its free licence forbids
# repackaging); the Wireshark and Nmap installers include it.
WINGET_IDS = {"nmap": "Insecure.Nmap", "wireshark": "WiresharkFoundation.Wireshark",
              "testdisk": "CGSecurity.TestDisk", "winfr": "9N26S50LN705", "chrome": "Google.Chrome"}


def winget_install_argv(item: str) -> list[str]:
    if item not in WINGET_IDS:
        raise ActionError("Unknown component")
    if item == "winfr":  # Windows File Recovery comes from the Microsoft Store
        return ["winget", "install", "--id", WINGET_IDS[item], "--source", "msstore", "--accept-package-agreements",
                "--accept-source-agreements"]
    if item == "testdisk":  # a zip that winget unpacks; no setup window
        return ["winget", "install", "--id", WINGET_IDS[item], "--exact", "--source", "winget", "--accept-package-agreements",
                "--accept-source-agreements"]
    if item == "chrome":  # Chrome's installer runs without questions
        return ["winget", "install", "--id", WINGET_IDS[item], "--exact", "--source", "winget", "--accept-package-agreements",
                "--accept-source-agreements"]
    # --interactive: these installers show their own setup window (Nmap's free installer has no silent mode)
    return ["winget", "install", "--id", WINGET_IDS[item], "--exact", "--interactive", "--accept-package-agreements",
            "--accept-source-agreements"]


def create_shortcut() -> str:
    """A desktop shortcut that starts NetworkTools (the desktop app, or start.ps1 in the project folder)."""
    _need_windows("Creating a shortcut")
    from . import desktop

    exe = desktop.shell_exe()
    if desktop.in_shell() and exe and os.path.isfile(exe):
        q = exe.replace("'", "''")
        code, out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                          "$d=[Environment]::GetFolderPath('Desktop'); $s=(New-Object -ComObject WScript.Shell)"
                          ".CreateShortcut((Join-Path $d 'NetworkTools.lnk'));"
                          f"$s.TargetPath='{q}'; $s.WorkingDirectory='{os.path.dirname(q)}'; $s.IconLocation='{q},0'; $s.Save(); $d"])
        if code != 0:
            raise ActionError(f"Could not create the shortcut: {out.strip()[:300]}")
        return str(Path(out.strip().splitlines()[-1]) / "NetworkTools.lnk")
    root = Path(__file__).resolve().parents[2]
    script = root / "start.ps1"
    if not script.exists():
        raise ActionError(f"Could not find {script}")
    desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop"
    code, out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                      "$d=[Environment]::GetFolderPath('Desktop'); $s=(New-Object -ComObject WScript.Shell)"
                      ".CreateShortcut((Join-Path $d 'NetworkTools.lnk'));"
                      "$s.TargetPath='powershell.exe';"
                      f"$s.Arguments='-NoProfile -ExecutionPolicy Bypass -File \"{script}\"';"
                      f"$s.WorkingDirectory='{root}'; $s.IconLocation='shell32.dll,18'; $s.Save(); $d"])
    if code != 0:
        raise ActionError(f"Could not create the shortcut: {out.strip()[:300]}")
    return str(Path(out.strip().splitlines()[-1] if out.strip() else desktop) / "NetworkTools.lnk")



def relaunch_elevated() -> bool:
    """Start this engine again with administrator rights through the Windows consent prompt.

    The new copy waits two seconds so this one can close and free its port, then opens the app in the browser.
    Returns False when the prompt is declined or Windows refuses."""
    import ctypes
    import sys

    code = "import time; time.sleep(2); from networktools.main import run; run()"
    params = f'-c "{code}"'
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, os.getcwd(), 1)  # type: ignore[attr-defined]
    return int(rc) > 32


def relaunch_app_elevated(exe: str) -> bool:
    """Start the desktop app again with administrator rights through the Windows consent prompt.

    The new copy gets --wait-for <this app's process id>, so it waits for this copy to close before it starts
    (otherwise it would find this copy running and only bring its window forward). False when declined or refused."""
    import ctypes

    if not exe or not os.path.isfile(exe):
        return False
    shell_pid = os.environ.get("NETWORKTOOLS_SHELL_PID") or str(os.getppid())
    params = f"--wait-for {int(shell_pid)}"
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, os.path.dirname(exe), 1)  # type: ignore[attr-defined]
    return int(rc) > 32


# ---- choosing folders and opening recovery programs ------------------------------------------
def pick_folder(title: str = "", initial: str = "") -> str:
    """Show Windows' folder picker on this PC and return the chosen folder ('' when cancelled)."""
    _need_windows("Choosing a folder")
    q = lambda s: (s or "").replace("'", "''")[:300]  # noqa: E731  PowerShell single-quoted string
    script = ("Add-Type -AssemblyName System.Windows.Forms; "
              "$f = New-Object System.Windows.Forms.FolderBrowserDialog; "
              f"$f.Description = '{q(title) or 'Choose a folder'}'; $f.ShowNewFolderButton = $true; "
              + (f"if (Test-Path -LiteralPath '{q(initial)}') {{ $f.SelectedPath = '{q(initial)}' }}; " if initial else "")
              + "$owner = New-Object System.Windows.Forms.Form -Property @{TopMost=$true; ShowInTaskbar=$false}; "
              "if ($f.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($f.SelectedPath) }")
    code, out = _run(["powershell", "-NoProfile", "-STA", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], timeout=900)
    lines = [ln for ln in out.strip().splitlines() if ln.strip()]
    path = lines[-1].strip() if lines else ""
    return path if re.match(r"^([A-Za-z]:\\|\\\\)", path) else ""


def pick_file(title: str, names: list[str], initial: str = "") -> str:
    """Show Windows' Open dialog on this PC, limited to the given file names (rpcclient.exe ...). '' when cancelled."""
    _need_windows("Choosing a file")
    q = lambda s: (s or "").replace("'", "''")[:300]  # noqa: E731  PowerShell single-quoted string
    safe = [n for n in names if re.fullmatch(r"[A-Za-z0-9_.\-]+", n)]
    pattern = ";".join(safe) or "*.exe"
    start = os.path.dirname(initial) if initial and os.path.isfile(initial) else ""
    script = ("Add-Type -AssemblyName System.Windows.Forms; "
              "$f = New-Object System.Windows.Forms.OpenFileDialog; "
              f"$f.Title = '{q(title) or 'Choose a file'}'; $f.Filter = '{q(' or '.join(safe))}|{q(pattern)}|All programs|*.exe'; "
              "$f.CheckFileExists = $true; "
              + (f"$f.InitialDirectory = '{q(start)}'; " if start else "")
              + "$owner = New-Object System.Windows.Forms.Form -Property @{TopMost=$true; ShowInTaskbar=$false}; "
              "if ($f.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($f.FileName) }")
    code, out = _run(["powershell", "-NoProfile", "-STA", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], timeout=900)
    lines = [ln for ln in out.strip().splitlines() if ln.strip()]
    path = lines[-1].strip() if lines else ""
    return path if re.match(r"^([A-Za-z]:\\|\\\\)", path) else ""


def open_console_program(argv: list[str], cwd: str) -> None:
    """Start an interactive console program (TestDisk, PhotoRec) in its own window."""
    _need_windows("Opening this program")
    kwargs: dict[str, Any] = {"creationflags": subprocess.CREATE_NEW_CONSOLE}  # type: ignore[attr-defined]
    subprocess.Popen(argv, cwd=cwd, **kwargs)
