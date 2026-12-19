# NetworkTools

A local network toolkit for Windows: discover devices on your LAN, Wi-Fi and Bluetooth, see every connection on this PC and the process behind it, investigate any address, and connect to devices over SSH (built-in terminal), Remote Desktop, web and file shares.

## Desktop app

NetworkTools can also be installed as a Windows app with its own window, tray icon, Start menu entry and installer.
See [desktop/README.md](desktop/README.md) for what it does and how to build it.

## Run it

```powershell
cd D:\Projects\NetworkTools
.\start.ps1
```

The first run creates `engine\.venv` and installs the engine (needs Python 3.11+); later runs update it when dependencies change. The app opens in your browser, normally at http://127.0.0.1:8765. If another program uses that port, it picks the next free one and says so. Stop it with Ctrl+C. Settings has a button that puts a NetworkTools shortcut on your desktop.

Run as administrator to see every process on the Connections and Processes pages and to allow Nmap SYN scans and OS detection.

**Processes** lists everything running on this PC (Task Manager style: CPU, memory, user, services, network use) with the same End and Restart as Connections. Core Windows processes, processes that host a core Windows service, and the engine itself are refused. Anything you end from the app is listed under **Recently ended** until the engine stops, so you can start it again with the same command line (or start its services again).

Optional programs. **Settings > Add-ons > Required programs** lists every one with its status, what it unlocks and which tools use it, plus an Install button (winget, or WSL for rpcclient), the official download page, manual steps, and Browse… to point at a copy in an unusual folder. Any tool page that is missing one shows the same panel.
- **Nmap** for full port and service scans and TCP traceroute. Without it a built-in scanner checks about 50 common ports. winget only has Nmap 7.80, so the panel recommends nmap.org.
- **Wireshark** and **Npcap** for packet capture and rogue-DHCP listening. Npcap is not in winget; the Wireshark and Nmap installers include it.
- **TestDisk and PhotoRec** and **Windows File Recovery** for Recover files.
- **Chrome or Edge** for web page screenshots in the Host dossier.
- **rpcclient** (Samba) for users, groups and the password policy in the Host dossier's null-session check. Samba has no Windows build and Cygwin has no Samba package, so the app installs Ubuntu's `smbclient` inside WSL and runs rpcclient through WSL. An `rpcclient.exe` you already have is found in `C:\cygwin64\bin`, `C:\msys64\usr\bin`, `C:\Tools\samba` and similar, or with Browse….
- **Vendor lists**: the MAC vendor lookup tool downloads the IEEE and Bluetooth SIG lists that name devices.

Tests: `.\start.ps1 -Test`. Rebuild the UI after changing it: `.\start.ps1 -BuildUi` (needs Node.js).

## Host dossier

The Host dossier (formerly Investigate) builds a single-pane report on a host, or an overview table for a range, filling in live. A **Risk summary** at the top ranks everything found; a section index jumps to Identity, Services, Web and TLS, Exposure, **This PC** (live connections from this PC to the host, Monitor checks and scheduled re-checks) and **More tools** (full port scan, traceroute, ping and SNMP walk run on the host, with their latest results kept with the dossier). Checks that found nothing collapse into one line. Export the whole dossier as HTML, JSON or PDF (the PDF option opens the print dialog; choose Save as PDF).

It runs these checks:

- **Reputation and exposure** (public IPs): DNS blocklists, Shodan InternetDB, GreyNoise, certificate transparency and passive DNS need no key. AbuseIPDB, VirusTotal and Censys run only when a key is saved in Settings > Integrations.
- **Services**: MySQL, PostgreSQL, Redis, Memcached, MongoDB, Elasticsearch, CouchDB, MQTT, Docker, Kubernetes; SMTP banner and open-relay test, SPF/DKIM/DMARC; SNMP community sweep, NTP, TFTP, LDAP.
- **Web depth**: favicon hash, technology stack, CORS, cookie flags, HTTP methods, exposed `.git`/`.env`/backups, and a screenshot when Chrome or Edge is installed.
- **TLS and identity**: certificate chain and expiry, self-signed and name-mismatch flags, JA3S fingerprint, reverse-vs-forward DNS.
- **Network position**: TTL OS guess and distance, path MTU, path from this PC, shared MAC or name, MAC randomization.
- **Watch for changes**: rebuilds the dossier on a schedule while the app is open (listed under Monitor > Re-checks) and raises an alert under Monitor > Alerts when something changed.

## Newer tools

- **New network check** (Troubleshoot): run when you join a network. Public address and ISP, captive portal, DNS that invents answers or is intercepted, proxy and WPAD, IPv6 and rogue IPv6 routers, path MTU, clock drift (NTP) and which outbound ports are open (tested against portquiz.net).
- **Web request** (Troubleshoot): curl-like request with a timing breakdown, every redirect, response headers and the start of the body.
- **Spoofing detector** (Discover): bait queries for LLMNR, NBT-NS and mDNS that only a poisoning tool answers, gateway MAC changes or sharing (ARP spoofing), duplicate addresses.
- **Capture file viewer** (Capture): opens any pcap or pcapng in the capture analyzer. Captures now flag **logins sent in clear text** (HTTP Basic and forms, FTP, POP3, IMAP, SMTP AUTH, Telnet, SNMP communities); secrets are masked.
- **Network settings** (This PC): adapters, addresses, gateways, routes, DNS servers and cache, ARP table, hosts file, proxy and saved Wi-Fi profiles, with Flush DNS, Renew DHCP, Restart adapter and Clear ARP cache.
- **Hardening check** (This PC): firewall, LLMNR, NetBIOS, SMBv1 and signing, Remote Desktop NLA, Guest account, UAC, AutoRun, Remote Registry, WDigest, Defender and BitLocker. Each problem has a Fix (run as administrator) that saves an undo in Settings > Data > Backups and undo.
- **Serial console** (Connect > Serial): open a COM port in the built-in terminal, with line settings, Find the speed and Send break. **Serial ports** (Utilities) lists ports and the cable chip behind each.
- **Bluetooth devices** (Wireless): devices paired with this PC load as soon as the page opens, with Rescan, Connect and Disconnect; Scan nearby finds Bluetooth LE devices. **Bluetooth GATT explorer**: a read-only walk of an LE device's services and characteristics, with a note on what GATT is.
- **Wi-Fi scanner** (Wireless): shows what this PC is connected to, and Connect or Disconnect on every network (asks for the password only when Windows has none saved; the password goes to Windows' own profile store, never to this app's logs or history).
- **Signal colours**: Wi-Fi and Bluetooth signal values have a green (strong), yellow (fair) or red (weak) dot. Wi-Fi: 66% and up / 40 to 65% / under 40%. Bluetooth LE: -70 dBm and up / -71 to -85 / under -85.
- **TFTP server** (Utilities): serves a folder for firmware, configs and PXE until you press Stop; uploads are off unless you allow them, names can never leave the folder, existing files are kept unless you allow replacing them. Supports the blksize, tsize and timeout options.
- **SFTP / SCP transfer** (Utilities): signs in like Connect > SSH (password, key or agent, encryption presets, trusted host keys, optional saved password), browses the device's folders, and uploads (button or drag and drop), downloads (files or whole folders, never overwriting), renames and deletes. Devices that offer SCP only get path boxes for single files.
- **File server** (Utilities): shares a folder until you press Stop over **SFTP and SCP** (SSH, default port 22; `copy scp://user@pc/file flash:` works from Cisco gear), **HTTPS** (8443) and optionally **FTPS** (explicit TLS). Plain FTP and HTTP stay off unless you turn them on, with a warning. The SSH host key and a self-signed certificate are made on first start in the data folder (`fileserver/`), and their fingerprints are listed under Connect with. One user name and password (memory only) for SFTP, SCP and FTP; HTTPS can require it too. Read-only unless uploads are allowed; nothing is ever deleted or renamed from the network. Passive FTP uses ports 60000-60099.
- **DHCP tester** (Utilities): broadcasts a DHCP discover from a chosen interface with a random MAC and lists every server that offers, with address, gateway, DNS, lease and all options. Flags more than one server, unexpected servers and conflicting gateways. It never takes an address.
- **Telnet** (Connect > Telnet): Telnet or raw TCP in the built-in terminal, with window size, terminal type and Send break (IAC BRK) for console servers. Sign-in happens in the terminal, so the app never sees the password.
- Tool tweaks: custom and UDP ports, ranges and vuln scripts in Port scan; continuous Ping with a chart; TCP traceroute and route comparison; evil-twin and randomized-MAC flags in Wi-Fi analyzer; program signatures, VirusTotal and firewall blocks in Connections and Processes; web page and certificate checks in Monitor; saved SNMP profiles; domain lookups in Host dossier.

## Recover files

A sidebar section for getting deleted files back from drives, **memory cards** (SD, microSD, CF in a reader) and USB sticks. It wraps proven programs rather than carving files itself: Microsoft's **Windows File Recovery** (`winfr`, from the Microsoft Store) and CGSecurity's free **PhotoRec** and **TestDisk** (winget `CGSecurity.TestDisk`). Install either from Settings > Add-ons. Scans read drives directly, so start NetworkTools as administrator.

- **Drives and cards**: every drive, card and USB stick with its chance of recovery (SSD with TRIM = low; a card nothing was saved to since = good; RAW = damaged file system) and the best method. Cards with no drive letter are listed too.
- **Recycle Bin**: every item with where it came from and when, read straight from `$Recycle.Bin`. Put back where it was (never replaces an existing file) or copy to a folder.
- **Previous versions**: older and deleted copies of a file or folder in shadow copies (System Protection), copied out to a folder or put back if gone.
- **Deleted files**: asks for the source and where to save. The destination **must be on a different drive**: the same drive, or another partition on the same card or disk, is refused, because writing there can overwrite what you're recovering. Options: file types (photos, videos, audio, documents, archives or listed extensions), arrange by type or as found, its own dated folder, a CSV report with SHA-256 hashes, open the folder when done, Windows File Recovery Regular or Extensive mode and name filters, PhotoRec free-space or whole-drive search. Stop keeps what was found so far.
- **Lost partitions**: TestDisk analyses a disk or card read-only and lists the partitions it finds. Writing one back is done in TestDisk itself (Open TestDisk), after copying files off.

## Safety model

The engine listens on 127.0.0.1 only and requires a per-session token. Every tool (scans, sweeps, Host dossier, Connect) works against any host or network you enter; there is no ownership check. **My networks** holds optional labels and saved subnets for convenience only. Passwords are used once and never saved; job history masks them. SSH host keys are checked and kept in `known_hosts` in the data folder; keys you create live in its `keys` folder.

## Layout

- `engine/` Python engine (FastAPI, SQLite). Tools are plugins in `engine/networktools/plugins/`; each names its sidebar section (Discover, Troubleshoot, Capture, DNS, Wireless, This PC, Recover files, Utilities, listed in `plugins/sections.py`).
- `ui/` React + TypeScript UI, served by the engine from `ui/dist`.
- Data lives in `%LOCALAPPDATA%\NetworkTools`.

## Not built yet

Router client import, Tauri desktop packaging.
