# MyTorrentDld-Shield (v2.0.0)

[![Python 3.10-3.13](https://img.shields.io/badge/Python-3.10%20--%203.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Engine: libtorrent](https://img.shields.io/badge/Engine-libtorrent-2E7D32)](https://www.libtorrent.org/)
[![Security: Quarantine + YARA + Defender](https://img.shields.io/badge/Security-Quarantine%20%2B%20YARA%20%2B%20Defender-B91C1C)](https://virustotal.github.io/yara/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An open-source, ad-free desktop **BitTorrent & Magnet torrent client** for Windows built with Python, `libtorrent`, and Tkinter. **v2.0.0** introduces a quarantine-first download pipeline, strict path-traversal rejection, metadata-only pre-approval gating, hardened peer networking, and multi-engine local file scanning.

> **Security Disclaimer:** Built-in checks provide heuristic hints and local AV scans—not a guarantee or a full real-time antivirus replacement. Always exercise caution when downloading files from public swarms.

---

## What's New in v2.0.0 (Security & Architecture Hardening)

* **Strict Path-Traversal Blocking (`torrent_core/paths.py`):** Validates every torrent root name and file entry before any bytes are written. Any `../`, absolute path, drive prefix, or Alternate Data Stream (`:`) causes the torrent to be immediately refused and deleted.
* **Metadata-First Gating (Zero Premature Bytes):** Magnets fetch only metadata first with file priorities zeroed out. File names and trackers are audited before you approve downloading into Quarantine.
* **Real Quarantine Isolation & No Unverified Seeding:** New downloads save to an isolated Quarantine directory with seeding disabled (`upload_mode`). Only torrents that pass **YARA + Archive Deep Inspection + Windows Defender / ClamAV** are moved into your verified `Downloads` folder and permitted to seed.
* **Updated Windows Defender Platform Discovery:** Automatically locates the newest `MpCmdRun.exe` under `C:\ProgramData\Microsoft\Windows Defender\Platform\*` and scales scan timeouts dynamically for large files.
* **Large-File Head & Tail YARA Scanning:** Files over 200 MB (including large videos/ISOs) are never skipped—their first 16 MB header and last 16 MB trailer are scanned with YARA in addition to full-folder Windows Defender scanning.
* **Deep Archive Inspection:** Inspects `.zip`, `.tar*`, `.7z`, and `.rar` archives for Zip-Slip (`../`) escapes, hidden executables/scripts, and encrypted headers.
* **Safe File Launch & Resume Guards:** Blocks launching `.exe`, `.bat`, `.ps1`, `.vbs`, `.js`, `.lnk`, `.msi`, and disk images from inside the app, and requires explicit confirmation before resuming any flagged torrent.
* **Hardened Network Defaults:** Disables UPnP/NAT-PMP by default, uses an ephemeral port, prefers encrypted peers, applies a bogon/CIDR IP blocklist, and caps upload bandwidth.
* **Modular Architecture & Unit Tests:** Split into `torrent_core/` (single-threaded session manager, security auditor, path validator, branding) and `ui/`, backed by `unittest` tests in `tests/`.

---

## Project Structure

```text
MyTorrentDld-Shield/
├── main.py                        # Primary application entry point
├── MyTorrentDld-Shield.py         # Backwards-compatible launcher wrapper
├── torrent_core/
│   ├── paths.py                   # System-folder blocking, path-escape checks, quarantine paths
│   ├── security.py                # Metadata auditor, YARA head/tail scanner, Defender & archive inspector
│   ├── session_manager.py         # Single-threaded libtorrent session & quarantine state machine
│   └── branding.py                # Built-in Win32 DIB .ico & vector logo renderer
├── ui/
│   ├── main_window.py             # Main desktop window, Quarantine/Verified views, Security tab
│   └── create_dialog.py           # .torrent creator dialog
├── tests/
│   └── test_security_and_paths.py # Unit tests for path traversal, magnet audit, archives & Defender lookup
├── rules/
│   └── default_threats.yar        # Default YARA threat detection rules
├── build_exe.bat                  # One-click Windows PyInstaller build & ZIP packaging script
├── requirements.txt
└── LICENSE
```

---

## Quick Start

### Option A: Windows Standalone Executable (End-Users)
1. Download **`MyTorrentDld-Shield-v2.0-Windows-EXE.zip`** from **[Releases](../../releases)**.
2. Extract the archive and double-click **`MyTorrentDld-Shield.exe`** (no Python installation required).

### Option B: Run from Source (Developers)
1. Clone the repository:
   ```bash
   git clone https://github.com/itsTurbo74/MyTorrentDld-Shield.git
   cd MyTorrentDld-Shield
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the test suite:
   ```bash
   python -m unittest discover -s tests -v
   ```
4. Launch the application:
   ```bash
   python main.py
   ```
