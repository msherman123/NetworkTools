"""Smoke test for the packaged engine, run by the Windows build (and by hand): start it the way the desktop app
does, check the handshake, the API, the page and both ways of stopping it.

    python desktop/engine/smoke_test.py desktop/engine-dist/networktools-engine/networktools-engine.exe
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

exe = sys.argv[1:]
data = tempfile.mkdtemp(prefix="nt-smoke-")
env = dict(os.environ, NETWORKTOOLS_SHELL="1", NETWORKTOOLS_SHELL_PID=str(os.getpid()), NETWORKTOOLS_DATA=data,
           PYTHONUNBUFFERED="1")
flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW, as the app starts it


def start():
    log = open(os.path.join(data, "engine.log"), "ab")
    p = subprocess.Popen(exe, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, env=env, creationflags=flags)
    t0 = time.time()
    line = p.stdout.readline().decode().strip()
    assert line.startswith("NT-READY "), f"no handshake, got {line!r}; see {data}"
    _, port, token = line.split()
    print(f"started in {time.time() - t0:.1f}s on port {port}")
    return p, port, token


def get(port, path, token):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"X-NT-Token": token} if token else {})
    try:
        with urllib.request.urlopen(req, timeout=30) as f:
            return f.status, f.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def stops(p, how):
    t = time.time()
    try:
        rc = p.wait(15)
    except subprocess.TimeoutExpired:
        p.kill()
        raise SystemExit(f"FAIL: engine did not stop after {how}")
    print(f"stopped after {how} in {time.time() - t:.1f}s (exit {rc})")


p, port, token = start()
status, body = get(port, "/api/status", token)
info = json.loads(body)
assert status == 200 and info["desktop"] is True, (status, body[:200])
print("status:", info["version"], info["platform"], "admin" if info["admin"] else "standard user")
assert get(port, "/api/status", "wrong")[0] == 401
status, body = get(port, "/api/shell/state", token)
assert status == 200, body
print("shell state:", body.decode())
status, page = get(port, "/", None)
assert status == 200 and b'name="nt-desktop"' in page and b'name="nt-token"' in page, "UI page missing (ui/ not bundled?)"
status, body = get(port, "/api/tools", token)
print("tools:", len(json.loads(body)))
for path in ["/api/overview", "/api/pulse/listening", "/api/pulse/health", "/api/processes", "/api/connections"]:
    status, body = get(port, path, token)
    print(f"{path}: {status}")
    assert status < 500, body[:300]
p.stdin.write(b"quit\n")
p.stdin.flush()
stops(p, '"quit"')

# the app crashing closes the pipe without a word: the engine must stop on its own, even with a live WebSocket open
p, port, token = start()
try:
    from websockets.sync.client import connect
    ws = connect(f"ws://127.0.0.1:{port}/api/ws?token={token}")
except Exception as e:  # websockets is part of uvicorn[standard]; don't fail the test on the client side
    ws = None
    print("(no WebSocket client:", e, ")")
p.stdin.close()
stops(p, "stdin closed")
print("OK")
