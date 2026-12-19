<#
  Builds the NetworkTools Windows installer (desktop\src-tauri\target\release\bundle\nsis\NetworkTools_<version>_x64-setup.exe).

  Needs: Python 3.11+, Node.js 20+, Rust (https://rustup.rs, the MSVC toolchain) and the
  "Desktop development with C++" build tools. The GitHub Actions build (.github\workflows\desktop.yml) does the
  same steps on a clean Windows machine, so this script is only needed to build on this PC.

  Usage:  .\desktop\build.ps1              build the installer
          .\desktop\build.ps1 -SkipUi      reuse ui\dist as it is
          .\desktop\build.ps1 -Dev         run the app from source instead (engine from engine\.venv, no installer)

  Updates: when the environment has TAURI_SIGNING_PRIVATE_KEY (and TAURI_SIGNING_PRIVATE_KEY_PASSWORD) and
  TAURI_UPDATER_PUBKEY, the build also makes the signed update files and turns on update checks in the app.
#>
param([switch]$SkipUi, [switch]$Dev)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$desktop = $PSScriptRoot

function Need($cmd, $hint) { if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "$cmd was not found. $hint" } }
Need python "Install Python 3.11 or newer from https://www.python.org/downloads/windows/"
Need npm "Install Node.js from https://nodejs.org/"
Need cargo "Install Rust from https://rustup.rs (choose the default MSVC toolchain)"

# 1. The UI
if (-not $SkipUi -or -not (Test-Path "$root\ui\dist\index.html")) {
    Push-Location "$root\ui"; npm ci; if ($LASTEXITCODE) { throw "npm ci failed" }; npm run build; if ($LASTEXITCODE) { throw "UI build failed" }; Pop-Location
}

# 2. A build environment for the engine, kept apart from engine\.venv (which start.ps1 uses)
$venv = "$desktop\.build-venv"
$py = "$venv\Scripts\python.exe"
if (-not (Test-Path $py)) { python -m venv $venv }
& $py -m pip install --upgrade pip | Out-Null
& $py -m pip install "$root\engine" pyinstaller
if ($LASTEXITCODE) { throw "Installing the engine failed" }

Push-Location "$desktop"; npm ci; if ($LASTEXITCODE) { throw "npm ci failed (desktop)" }; Pop-Location

if ($Dev) {
    New-Item -ItemType Directory -Force "$desktop\engine-dist\networktools-engine" | Out-Null  # resources folder must exist
    & $py -m pip install -e "$root\engine" | Out-Null  # run the engine from the source tree
    $env:NETWORKTOOLS_PYTHON = $py
    Push-Location "$desktop"; npx tauri dev; Pop-Location
    exit $LASTEXITCODE
}

# 3. The packaged engine, then a quick test of it
& $py -m PyInstaller "$desktop\engine\networktools-engine.spec" --noconfirm --distpath "$desktop\engine-dist" --workpath "$desktop\.build-work"
if ($LASTEXITCODE) { throw "Packaging the engine failed" }
& $py "$desktop\engine\smoke_test.py" "$desktop\engine-dist\networktools-engine\networktools-engine.exe"
if ($LASTEXITCODE) { throw "The packaged engine failed its smoke test" }

# 4. The app and its installer
$tauriArgs = @("tauri", "build")
if ($env:TAURI_SIGNING_PRIVATE_KEY -and $env:TAURI_UPDATER_PUBKEY) {
    $conf = Get-Content "$desktop\src-tauri\tauri.updater.conf.json" -Raw | ConvertFrom-Json
    $conf.plugins.updater.pubkey = $env:TAURI_UPDATER_PUBKEY
    $conf | ConvertTo-Json -Depth 8 | Set-Content "$desktop\.updater.conf.json" -Encoding utf8
    $tauriArgs += @("--config", "$desktop\.updater.conf.json")
    Write-Host "Update files will be signed; update checks are on in this build."
}
Push-Location "$desktop"; npx @args; $rc = $LASTEXITCODE; Pop-Location
if ($rc) { throw "The app build failed" }
Get-ChildItem "$desktop\src-tauri\target\release\bundle\nsis\*.exe" | ForEach-Object { Write-Host "Installer: $($_.FullName)" }
