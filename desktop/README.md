# NetworkTools desktop app (Windows)

The desktop app puts NetworkTools in its own window with a tray icon, a Start menu entry and an installer. It is a
thin [Tauri 2](https://tauri.app) shell around the same engine and UI that `start.ps1` runs in the browser:

- **Window.** Opens with a short start page, starts the bundled engine (no console window), then loads the UI the
  engine serves on `127.0.0.1`. Size, position and maximised state are remembered; minimum size is 1024 × 680. A
  second start of the app brings the open window forward.
- **Engine.** `engine\networktools-engine.exe` (Python packaged with PyInstaller, UI inside) runs as a child of the
  app. It reports `NT-READY <port> <token>` on its stdout; closing the app closes its stdin, which stops it cleanly
  (bandwidth trace, SSH sessions, database). If the app crashes the pipe breaks and the engine stops the same way.
  Its log is `%LOCALAPPDATA%\NetworkTools\logs\engine.log`. The database stays in `%LOCALAPPDATA%\NetworkTools`, so
  the app and `start.ps1` share devices, settings and history.
- **Administrator rights.** The app starts as a standard user. "Restart as administrator" (status bar, page banners
  or the tray) starts an elevated copy through the Windows consent prompt and closes this one; the new copy waits
  for the old one to exit first.
- **Tray.** Left-click opens the window. Right-click: Open, Scan network, Show alerts, Restart as administrator, Open
  data folder, Open engine log, Check for updates, Quit. The icon gets an amber dot while alerts are unread, and the
  tooltip says whether Monitor or Network watch is on. While either is on, closing the window keeps the app running
  in the tray (it says so the first time); otherwise closing the window quits.
- **Links.** Links to other sites open in your browser. "Open in new window" on an app page opens a second app
  window (for a second monitor).
- **Installer.** NSIS, installs for all users in Program Files (so the files an elevated app runs can't be changed
  without admin rights), with a Start menu entry and an optional desktop shortcut. Uninstall from Windows Settings;
  your data in `%LOCALAPPDATA%\NetworkTools` is left in place.
- **Updates.** Off until an updater key is set up (below). Then the app checks GitHub releases 20 seconds after it
  starts and from the tray, shows the release notes, and installs on request.

## Build

On GitHub: every pull request and push to `main` or `combined` that touches `desktop/`, `engine/` or `ui/` runs
`.github/workflows/desktop.yml` on Windows: engine tests, packaged engine and its smoke test, app and installer. The
installer is attached to the run as **NetworkTools-installer**.

On this PC (needs Python 3.11+, Node.js 20+, Rust with the MSVC toolchain and the Visual Studio C++ build tools):

```powershell
.\desktop\build.ps1          # installer in desktop\src-tauri\target\release\bundle\nsis\
.\desktop\build.ps1 -Dev     # run the app from source, engine from the source tree
```

## Releases and updates

1. Once: `npx tauri signer generate -w networktools-updater.key` (in `desktop\`). Keep the private key and its
   password safe and out of the repository. In the GitHub repository settings add the secrets
   `TAURI_SIGNING_PRIVATE_KEY` (the key file's contents) and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, and the variable
   `TAURI_UPDATER_PUBKEY` (the `.pub` file's contents).
2. Bump the version in `desktop/src-tauri/tauri.conf.json`, `desktop/src-tauri/Cargo.toml` and `engine/pyproject.toml`.
3. Push a tag such as `v0.11.0`. The workflow builds a draft release with the installer, its signature and
   `latest.json`. Publish the draft and installed apps offer the update.

Installers are not code-signed yet, so Windows SmartScreen warns on first run ("More info" > "Run anyway"). A code
signing certificate removes that; Tauri signs with it through `bundle.windows.certificateThumbprint` or a sign
command.

## Security notes

- The page loaded in the window gets no Tauri permissions (`app.security.capabilities` is empty): it talks only to
  the engine API, with the per-session token, exactly as in the browser.
- The tray reaches the engine over `127.0.0.1` with the same token, which the engine hands over on its private pipe.
- Navigation in the window is limited to the start page and the engine's own address and port.
