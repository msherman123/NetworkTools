"""In-app SSH sessions (paramiko), streamed to the UI's terminal over a WebSocket, plus SSH key management."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import config

ENCRYPTION_PRESETS = {
    "modern": {
        "label": "Modern (recommended)",
        "ciphers": ["aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr"],
        "macs": ["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256"],
        "kex": ["mlkem768x25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp521", "ecdh-sha2-nistp384",
                "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512", "diffie-hellman-group-exchange-sha256",
                "diffie-hellman-group14-sha256"],
    },
    "strict": {
        "label": "Strict (AES-256-GCM, post-quantum or Curve25519 only)",
        "ciphers": ["aes256-gcm@openssh.com"],
        "macs": ["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"],
        "kex": ["mlkem768x25519-sha256", "curve25519-sha256@libssh.org"],
    },
    "legacy": {
        "label": "Compatible with older devices (adds CBC, SHA-1, group14-sha1)",
        "ciphers": None, "macs": None, "kex": None,  # everything the library supports
    },
}


def _prefer_gcm() -> None:
    """Offer AES-GCM before CTR and CBC, so servers that support it pick it."""
    import paramiko

    t = paramiko.Transport
    order = list(t._preferred_ciphers)
    gcm = [c for c in order if "gcm" in c][::-1]  # aes256-gcm first
    t._preferred_ciphers = tuple(gcm + [c for c in order if c not in gcm])


def algorithms() -> dict[str, Any]:
    import paramiko

    t = paramiko.Transport
    return {
        "ciphers": list(t._preferred_ciphers), "macs": list(t._preferred_macs), "kex": list(t._preferred_kex),
        "keys": list(t._preferred_keys),
        "presets": {k: {"label": v["label"], "ciphers": v["ciphers"], "macs": v["macs"], "kex": v["kex"]}
                    for k, v in ENCRYPTION_PRESETS.items()},
    }


def _disabled(kind: str, allowed: list[str] | None) -> list[str]:
    if not allowed:
        return []
    import paramiko

    supported = {"ciphers": paramiko.Transport._preferred_ciphers, "macs": paramiko.Transport._preferred_macs,
                 "kex": paramiko.Transport._preferred_kex}[kind]
    return [a for a in supported if a not in allowed]


# ---- keys --------------------------------------------------------------------
KEY_TYPES = {"ed25519": "Ed25519 (recommended)", "ecdsa-521": "ECDSA P-521", "ecdsa-384": "ECDSA P-384",
             "ecdsa-256": "ECDSA P-256", "rsa-4096": "RSA 4096", "rsa-3072": "RSA 3072"}
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def keys_dir() -> Path:
    path = config.data_dir() / "keys"
    path.mkdir(exist_ok=True)
    return path


def _fingerprint(pub_line: str) -> str:
    try:
        blob = base64.b64decode(pub_line.split()[1])
    except Exception:
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def list_keys() -> list[dict[str, Any]]:
    out = []
    folders = [("app", keys_dir())]
    user_ssh = Path.home() / ".ssh"
    if user_ssh.is_dir():
        folders.append(("windows", user_ssh))
    for source, folder in folders:
        for pub in sorted(folder.glob("*.pub")):
            priv = pub.with_suffix("")
            if not priv.exists():
                continue
            line = pub.read_text(encoding="utf-8", errors="replace").strip()
            out.append({"id": f"{source}:{priv.name}", "name": priv.name, "source": source, "path": str(priv),
                        "type": line.split()[0] if line else "", "fingerprint": _fingerprint(line), "public": line,
                        "comment": " ".join(line.split()[2:])})
    return out


def key_path(key_id: str) -> Path:
    for k in list_keys():
        if k["id"] == key_id:
            return Path(k["path"])
    raise ValueError("That key no longer exists")


def generate_key(name: str, kind: str, passphrase: str, comment: str) -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    if not NAME_RE.match(name):
        raise ValueError("Key names may use letters, digits, dot, dash and underscore")
    if kind not in KEY_TYPES:
        raise ValueError("Unknown key type")
    path = keys_dir() / name
    if path.exists():
        raise ValueError(f"A key named {name} already exists")
    if kind == "ed25519":
        key = ed25519.Ed25519PrivateKey.generate()
    elif kind.startswith("ecdsa"):
        curve = {"256": ec.SECP256R1(), "384": ec.SECP384R1(), "521": ec.SECP521R1()}[kind.split("-")[1]]
        key = ec.generate_private_key(curve)
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=int(kind.split("-")[1]))
    enc = (serialization.BestAvailableEncryption(passphrase.encode()) if passphrase else serialization.NoEncryption())
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, enc)
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    public = f"{public} {comment or name}"
    path.write_bytes(private)
    path.with_suffix(".pub").write_text(public + "\n", encoding="utf-8")
    return next(k for k in list_keys() if k["id"] == f"app:{name}")


def _load_key(path: Path, passphrase: str | None):
    import paramiko

    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key_file(str(path), password=passphrase or None)
        except paramiko.PasswordRequiredException:
            raise ValueError("This key is protected by a passphrase. Enter it and try again.") from None
        except Exception:
            continue
    raise ValueError("Could not read that key (wrong passphrase, or an unsupported format)")


# ---- known hosts ---------------------------------------------------------------
def _known_hosts_path() -> Path:
    return config.data_dir() / "known_hosts"


class HostKeyUnknown(Exception):
    def __init__(self, host: str, key_type: str, fingerprint: str, changed: bool):
        super().__init__("unknown host key")
        self.info = {"host": host, "key_type": key_type, "fingerprint": fingerprint, "changed": changed}


def connect_client(p: dict[str, Any]):
    """Blocking: sign in to an SSH server with Connect's settings (encryption preset, host-key trust, password, key or
    agent). Returns the paramiko client. Shared by the terminal and SFTP. Wipes p["password"] once signed in."""
    import paramiko

    _prefer_gcm()
    host, port, user = p["host"], int(p.get("port") or 22), p.get("username") or ""
    preset = ENCRYPTION_PRESETS.get(p.get("encryption") or "modern", ENCRYPTION_PRESETS["modern"])
    ciphers = p.get("ciphers") or preset["ciphers"]
    macs = p.get("macs") or preset["macs"]
    kex = p.get("kex") or preset["kex"]
    disabled = {"ciphers": _disabled("ciphers", ciphers), "macs": _disabled("macs", macs), "kex": _disabled("kex", kex)}
    if p.get("encryption") == "legacy":
        disabled = {}

    client = paramiko.SSHClient()
    kh = _known_hosts_path()
    kh.touch(exist_ok=True)
    client.load_host_keys(str(kh))
    trust = p.get("trust") or "ask"

    class Policy(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, cl, hostname, key):
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            if trust == "accept" and (p.get("fingerprint") in (None, "", fp)):
                cl.get_host_keys().add(hostname, key.get_name(), key)
                cl.save_host_keys(str(kh))
                return
            raise HostKeyUnknown(host, key.get_name(), fp, False)

    client.set_missing_host_key_policy(Policy())
    kwargs: dict[str, Any] = {"hostname": host, "port": port, "username": user or None, "timeout": 12,
                              "banner_timeout": 15, "auth_timeout": 20, "disabled_algorithms": disabled,
                              "look_for_keys": False, "allow_agent": False}
    auth = p.get("auth") or "password"
    if auth == "password":
        kwargs["password"] = p.get("password") or ""
    elif auth == "key":
        kwargs["pkey"] = _load_key(key_path(p["key_id"]), p.get("passphrase"))
    elif auth == "agent":
        kwargs["allow_agent"] = True
        kwargs["look_for_keys"] = True
    try:
        client.connect(**kwargs)
    except paramiko.BadHostKeyException as e:
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(e.key.asbytes()).digest()).decode().rstrip("=")
        raise HostKeyUnknown(host, e.key.get_name(), fp, True) from None
    except paramiko.AuthenticationException:
        raise ValueError("Authentication failed: check the user name, password or key") from None
    except paramiko.SSHException as e:
        msg = str(e)
        if "Incompatible" in msg or "no acceptable" in msg.lower():
            msg += ". Try the 'Compatible with older devices' encryption setting."
        raise ValueError(f"SSH error: {msg}") from None
    except OSError as e:
        raise ValueError(f"Could not reach {host}:{port}: {e.strerror or e}") from None
    tr = client.get_transport()
    if tr is not None:
        tr.set_keepalive(30)
        # paramiko keeps the password on the auth handler after signing in; it isn't needed again
        if getattr(tr, "auth_handler", None) is not None:
            tr.auth_handler.password = None
    kwargs.pop("password", None)
    p["password"] = ""
    return client


# ---- sessions ------------------------------------------------------------------
class Session:
    def __init__(self, sid: str, title: str, client, channel):
        self.id = sid
        self.title = title
        self.client = client
        self.channel = channel
        self.started = time.time()
        self.backlog = bytearray()  # recent output, replayed when the terminal reconnects
        self.listeners: set[asyncio.Queue] = set()
        self.closed = False
        self.loop: asyncio.AbstractEventLoop | None = None
        self.detail = ""
        self.serial = ""  # COM port name for serial sessions
        self.kind = "ssh"  # ssh | serial | telnet

    def info(self) -> dict[str, Any]:
        return {"id": self.id, "title": self.title, "started": self.started, "closed": self.closed, "detail": self.detail,
                "kind": "serial" if self.serial else self.kind}


class SessionManager:
    def __init__(self) -> None:
        self.sessions: dict[str, Session] = {}

    def open(self, p: dict[str, Any], loop: asyncio.AbstractEventLoop) -> Session:
        """Blocking: run in a worker thread."""
        client = connect_client(p)
        host, port, user = p["host"], int(p.get("port") or 22), p.get("username") or ""
        tr = client.get_transport()
        channel = client.invoke_shell(term="xterm-256color", width=int(p.get("cols") or 120), height=int(p.get("rows") or 32))
        sid = uuid.uuid4().hex[:10]
        sess = Session(sid, f"{user + '@' if user else ''}{host}" + (f":{port}" if port != 22 else ""), client, channel)
        sess.loop = loop
        if tr is not None:
            sess.detail = ", ".join(str(x) for x in (getattr(tr, "remote_cipher", ""), getattr(tr, "remote_mac", ""),
                                                      getattr(tr, "host_key_type", "")) if x)
        self.sessions[sid] = sess
        threading.Thread(target=self._pump, args=(sess,), daemon=True).start()
        return sess

    def open_serial(self, p: dict[str, Any], loop: asyncio.AbstractEventLoop) -> Session:
        """Blocking: open a COM port as a terminal session (same terminal and WebSocket as SSH)."""
        from . import serialterm

        s = serialterm.check_settings(p)
        if any(x.serial == s["port"] and not x.closed for x in self.sessions.values()):
            raise serialterm.SerialError(f"{s['port']} is already open in another tab")
        port = serialterm.open_port(s)
        channel = serialterm.SerialChannel(port, s["newline"])
        if s["break_on_open"]:
            channel.send_break()
        sid = uuid.uuid4().hex[:10]
        sess = Session(sid, s["port"], serialterm._Client(channel), channel)
        sess.serial = s["port"]
        sess.detail = serialterm.label(s)
        sess.loop = loop
        self.sessions[sid] = sess
        threading.Thread(target=self._pump, args=(sess,), daemon=True).start()
        channel.send(b"\r")  # wake the console so a prompt shows
        return sess

    def open_telnet(self, p: dict[str, Any], loop: asyncio.AbstractEventLoop) -> Session:
        """Blocking: open a Telnet (or raw TCP) connection as a terminal session (same terminal and WebSocket as SSH).
        The sign-in happens in the terminal itself, so the app never handles the device's password."""
        from . import telnetterm

        s = telnetterm.check_settings(p)
        channel = telnetterm.connect(s)
        sid = uuid.uuid4().hex[:10]
        sess = Session(sid, s["host"] + (f":{s['port']}" if s["port"] != 23 else ""), telnetterm.Client(channel), channel)
        sess.kind = "telnet"
        sess.detail = telnetterm.label(s)
        sess.loop = loop
        self.sessions[sid] = sess
        threading.Thread(target=self._pump, args=(sess,), daemon=True).start()
        return sess

    def send_break(self, sid: str) -> None:
        sess = self.sessions.get(sid)
        if not sess or sess.closed or not (sess.serial or sess.kind == "telnet"):
            raise ValueError("Break only applies to an open serial or Telnet session")
        sess.channel.send_break()

    def _pump(self, sess: Session) -> None:
        ch = sess.channel
        while True:
            try:
                data = ch.recv(32768)
            except Exception:
                data = b""
            if not data:
                break
            sess.backlog += data
            if len(sess.backlog) > 200_000:
                del sess.backlog[:-200_000]
            self._fan_out(sess, {"type": "data", "data": base64.b64encode(data).decode()})
        sess.closed = True
        self._fan_out(sess, {"type": "closed"})
        try:
            sess.client.close()
        except Exception:
            pass

    @staticmethod
    def _fan_out(sess: Session, msg: dict[str, Any]) -> None:
        if sess.loop is None:
            return
        for q in list(sess.listeners):
            sess.loop.call_soon_threadsafe(q.put_nowait, msg)

    def write(self, sid: str, data: str) -> None:
        sess = self.sessions.get(sid)
        if sess and not sess.closed:
            sess.channel.send(data.encode("utf-8"))

    def resize(self, sid: str, cols: int, rows: int) -> None:
        sess = self.sessions.get(sid)
        if sess and not sess.closed:
            sess.channel.resize_pty(width=max(20, min(cols, 500)), height=max(5, min(rows, 200)))

    def close(self, sid: str) -> None:
        sess = self.sessions.pop(sid, None)
        if sess:
            try:
                sess.client.close()
            except Exception:
                pass

    def install_key(self, sid: str, key_id: str) -> str:
        """Append one of our public keys to ~/.ssh/authorized_keys on the device of an open session."""
        sess = self.sessions.get(sid)
        if not sess or sess.closed:
            raise ValueError("That session is closed")
        pub = key_path(key_id).with_suffix(".pub").read_text(encoding="utf-8").strip()
        if not re.match(r"^[a-z0-9-]+ [A-Za-z0-9+/=]+( [^'\n]*)?$", pub):
            raise ValueError("The public key file looks malformed")
        cmd = ("umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
               f"(grep -qxF '{pub}' ~/.ssh/authorized_keys || echo '{pub}' >> ~/.ssh/authorized_keys) && echo NT_KEY_OK")
        _, stdout, stderr = sess.client.exec_command(cmd, timeout=15)
        out = stdout.read().decode(errors="replace") + stderr.read().decode(errors="replace")
        if "NT_KEY_OK" not in out:
            raise ValueError(f"The device did not accept the key: {out.strip()[:300]}")
        return "Key installed. Next time, connect with this key instead of a password."

    def close_all(self) -> None:
        for sid in list(self.sessions):
            self.close(sid)

