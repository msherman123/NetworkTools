<#
  NetworkTools launcher.
  First run: creates engine\.venv and installs the engine. Builds the UI only if ui\dist is missing (needs Node.js).
  Usage:  .\start.ps1            start the app
          .\start.ps1 -Test      run the engine's automated tests
          .\start.ps1 -BuildUi   rebuild the UI first (needs Node.js)
#>
param([switch]$Test, [switch]$BuildUi)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$venv = Join-Path $root "engine\.venv"
$py = Join-Path $venv "Scripts\python.exe"

if (-not (Test-Path $py)) {
    Write-Host "Creating the engine environment..."
    if (Get-Command py -ErrorAction SilentlyContinue) { & py -3 -m venv $venv }
    elseif (Get-Command python -ErrorAction SilentlyContinue) { & python -m venv $venv }
    else { throw "Python 3.11 or newer is required. Install it from https://www.python.org/downloads/windows/ and run this again." }
    if (-not (Test-Path $py)) { throw "Could not create the Python environment in $venv" }
}

# Install, or update when engine\pyproject.toml changed (new version or new dependencies)
$marker = Join-Path $venv ".installed"
$hash = (Get-FileHash "$root\engine\pyproject.toml").Hash
if (-not (Test-Path $marker) -or (Get-Content $marker) -ne $hash) {
    Write-Host "Installing the engine and its dependencies..."
    & $py -m pip install --upgrade pip | Out-Null
    & $py -m pip install -e "$root\engine[dev]"
    if ($LASTEXITCODE -ne 0) { throw "Installing the engine failed. See the messages above." }
    Set-Content $marker $hash
}

if ($Test) { Push-Location "$root\engine"; & $py -m pytest -q; Pop-Location; exit $LASTEXITCODE }

if ($BuildUi -or -not (Test-Path "$root\ui\dist\index.html")) {
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw "The UI needs building and Node.js is not installed. Get it from https://nodejs.org/" }
    Push-Location "$root\ui"; npm install; npm run build; Pop-Location
}

# From here on, what the engine writes to stderr (harmless asyncio notes on Windows, for example) must not stop the
# app: with "Stop", PowerShell treats any stderr line as fatal when output is redirected to a log or a task.
$ErrorActionPreference = "Continue"
& (Join-Path $venv "Scripts\networktools.exe")
exit $LASTEXITCODE
