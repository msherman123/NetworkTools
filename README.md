# NetworkTools

A local network toolkit for Windows: discover devices on your LAN, Wi-Fi and Bluetooth, see every connection on this PC and the process behind it, investigate any address, and connect to devices over SSH (built-in terminal), Remote Desktop, web and file shares.

## Run it

```powershell
cd D:\Projects\NetworkTools
.\start.ps1
```

The first run creates `engine\.venv` and installs the engine (needs Python 3.11+); later runs update it when dependencies change. The app opens in your browser, normally at http://127.0.0.1:8765. If another program uses that port, it picks the next free one and says so. Stop it with Ctrl+C. Settings has a button that puts a NetworkTools shortcut on your desktop.

Run as administrator to see every process on the Connections and Processes pages and to allow Nmap SYN scans and OS detection.

**Processes** lists everything running on this PC (Task Manager style: CPU, memory, user, services, network use) with the same End and Restart as Connections. Core Windows processes, processes that host a core Windows service, and the engine itself are refused. Anything you end from the app is listed under **Recently ended** until the engine stops, so you can start it again with the same command line (or start its services again).

Optional extras, installed from inside the app (Settings, or the Install add-ons tool, which uses winget):
- **Nmap** for full port and service scans. Without it a built-in scanner checks about 50 common ports.
- **Npcap** and **Wireshark** for packet capture features.
- **Vendor lists**: the MAC vendor lookup tool downloads the IEEE and Bluetooth SIG lists that name devices.

Tests: `.\start.ps1 -Test`. Rebuild the UI after changing it: `.\start.ps1 -BuildUi` (needs Node.js).

## Safety model

The engine listens on 127.0.0.1 only and requires a per-session token. Every tool (scans, sweeps, Investigate, Connect) works against any host or network you enter; there is no ownership check. **My networks** holds optional labels and saved subnets for convenience only. Passwords are used once and never saved; job history masks them. SSH host keys are checked and kept in `known_hosts` in the data folder; keys you create live in its `keys` folder.

## Layout

- `engine/` Python engine (FastAPI, SQLite). Tools are plugins in `engine/networktools/plugins/`.
- `ui/` React + TypeScript UI, served by the engine from `ui/dist`.
- Data lives in `%LOCALAPPDATA%\NetworkTools`.

## Not built yet

Bluetooth Classic, router client import, GATT explorer, serial console, process signature checks, firewall block, GeoIP, Tauri desktop packaging.
