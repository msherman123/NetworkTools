# PyInstaller recipe for the packaged engine: a folder (not one file, which unpacks itself on every start and
# trips antivirus tools) with networktools-engine.exe, its Python runtime and the built UI in ui/.
# Build:  pyinstaller desktop/engine/networktools-engine.spec --noconfirm --distpath desktop/engine-dist
#         (run from the repository root, with the engine installed: pip install ./engine pyinstaller)
import os
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))
UI = os.path.join(ROOT, "ui", "dist")
if not os.path.isfile(os.path.join(UI, "index.html")):
    raise SystemExit("Build the UI first (cd ui; npm ci; npm run build)")

datas, binaries, hidden = [], [], []
hidden += collect_submodules("networktools")  # tools are imported by name when first used
hidden += collect_submodules("uvicorn")       # uvicorn picks its loop, HTTP and WebSocket modules at run time
hidden += collect_submodules("dns")           # dnspython loads record types on demand
for pkg in ("bleak", "pysnmp", "zeroconf", "certifi", "pyftpdlib"):
    d, b, h = collect_all(pkg)
    datas += d; binaries += b; hidden += h
try:  # bleak's Windows backend (WinRT projections); only present on Windows
    for pkg in ("winrt", "bleak_winrt"):
        d, b, h = collect_all(pkg)
        datas += d; binaries += b; hidden += h
except Exception:
    pass
datas.append((UI, "ui"))

a = Analysis(
    [os.path.join(SPECPATH, "entry.py")],
    pathex=[os.path.join(ROOT, "engine")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden,
    excludes=["tkinter", "pytest", "IPython", "matplotlib"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="networktools-engine",
    console=True,  # keeps stdin/stdout working; the app starts it with no console window
    icon=os.path.join(ROOT, "desktop", "src-tauri", "icons", "icon.ico"),
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="networktools-engine")
