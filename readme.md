<div align="center">

<!-- Replace assets/screenshot.png with the actual path where you upload your app screenshot in the repo -->
<img src="assets/screenshot.png" alt="MyTorrentDld-Shield Desktop Interface" width="100%" />

# MyTorrentDld-Shield

**A fast, zero-ad desktop BitTorrent & Magnet client in Python with built-in YARA, ClamAV, and Windows Defender security auditing.**

[![Python](https://img.shields.io/badge/Python-3.10%20--%203.13-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![libtorrent](https://img.shields.io/badge/Engine-libtorrent-2E7D32?style=for-the-badge)](https://www.libtorrent.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/itsTurbo74/MyTorrentDld-Shield/releases)
[![Security](https://img.shields.io/badge/Security-YARA%20%7C%20ClamAV%20%7C%20Defender-6D28D9?style=for-the-badge)](#3-built-in-security--vulnerability-scanner)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

[Download Latest Release](https://github.com/itsTurbo74/MyTorrentDld-Shield/releases) • [Key Features](#-key-features) • [Quick Start](#-quick-start) • [How to Use](#-how-to-use) • [Security Architecture](#3-built-in-security--vulnerability-scanner)

</div>

---

## 📖 Introduction

**MyTorrentDld-Shield** is a lightweight, open-source BitTorrent and Magnet link client built for users and developers who want the familiar power of classic **µTorrent** without bloated installers, background telemetry, or bundled advertisements—paired with proactive **pre-download and post-download malware auditing**.

Powered by **Rasterbar `libtorrent`** and a responsive **Tkinter** desktop UI, it automatically detects partial files on disk to resume interrupted downloads seamlessly, supports selective file prioritization and sequential media streaming, and scans incoming magnet metadata, trackers, and downloaded payloads using **YARA**, **ClamAV**, and **Windows Defender**.

---

## ✨ Key Features

### 1. Classic µTorrent-Style Interface & Live Telemetry
* **Real-Time Swarm Metrics:** Monitor connected vs. swarm **Seeds**, **Peers**, **Down Speed**, **Up Speed**, visual progress bars, **ETA**, and live **DHT node** counts.
* **Organized Sidebar & Live Search:** Filter downloads instantaneously by status (`All`, `Downloading`, `Seeding`, `Completed`, `Active`, `Paused`), custom user labels (`Movies`, `Software`, `Games`), or keyword search.
* **Flexible Storage Management:** Defaults to your Windows **Downloads** folder (`%USERPROFILE%\Downloads`), lets you pick a custom save directory before adding magnets, and supports live storage relocation (**Change Download Location...**) for active torrents.

### 2. Smart Partial-File Resume & Granular File Control
* **Automatic Disk Scanning & Crash/Restart Resume:** If the app is closed mid-download (e.g., at 20%), reopening **MyTorrentDld-Shield** automatically scans existing file chunks on disk (`Checking`), verifies completed pieces, and resumes from the exact percentage where it stopped.
* **Selective File Downloading (`Files` Tab):** Toggle individual files (`Get` ☑/☐) inside multi-file torrents or assign download priorities (`High`, `Normal`, `Low`, `Skip`).
* **Sequential Download Mode (`⏩ Sequential`):** Download pieces in sequential order from first to last so video and audio files can be previewed while still downloading.
* **Built-In `.torrent` Creator & Tracker Editor:** Package any local file or directory into a `.torrent` file with custom trackers and piece sizes, or add/remove trackers and force tracker/DHT re-announces on running torrents.

### 3. Built-In Security & Vulnerability Scanner (`🛡 Security` Tab)
* **Pre-Download Magnet & Tracker Audit:** Inspects magnet URIs, tracker URLs, and web seeds before downloading begins—flagging unencrypted `http://` trackers, raw IP endpoints lacking domain TLS, spoofed double extensions (`movie.mp4.exe`), and high-abuse TLDs.
* **Metadata & File-Tree Vulnerability Check:** Automatically runs when magnet metadata resolves—detecting path-traversal escapes (`../`), disguised executables/scripts, and `.zip`/`.rar` + `password.txt` malware traps, with **Auto-Pause** quarantine for `HIGH`-risk torrents.
* **Multi-Engine Binary Scanning:** Scans completed files on disk using **YARA** rules (`yara-python` with built-in + custom `.yar` rule support), **ClamAV** (`clamd`), and **Windows Defender CLI** (`MpCmdRun.exe`).

---

## 📦 Download & Edition Comparison

Choose the release package that matches your workflow from the **[Releases](https://github.com/itsTurbo74/MyTorrentDld-Shield/releases)** page:

| Package | Target Audience | Prerequisites | How It Runs |
| :--- | :--- | :--- | :--- |
| **`MyTorrentDld-Shield-v1.0-Windows-EXE.zip`** | **Everyday Windows Users** | **None** | Extract and double-click `MyTorrentDld-Shield.exe`. Python, `libtorrent`, and `YARA` are bundled inside. |
| **`MyTorrentDld-Shield-v1.0-Dev-Source.zip`** | **Developers (VS Code / CLI)** | Python `3.10 – 3.13` | Extract, run `pip install -r requirements.txt`, and launch `python MyTorrentDld-Shield.py`. |

---

## 🚀 Quick Start

### Option A: Windows Standalone Executable (Recommended for End-Users)
1. Go to the **[Releases](https://github.com/itsTurbo74/MyTorrentDld-Shield/releases)** page and download **`MyTorrentDld-Shield-v1.0-Windows-EXE.zip`**.
2. Extract the ZIP archive and double-click **`MyTorrentDld-Shield.exe`**.
   > *Note: Because the executable is self-signed/unsigned, Windows SmartScreen may appear on first launch—click **More info → Run anyway**, and allow network access when prompted by Windows Firewall.*

### Option B: Run from Source (For Developers)
1. Clone the repository:
   ```bash
   git clone https://github.com/itsTurbo74/MyTorrentDld-Shield.git
   cd MyTorrentDld-Shield
   ```
2. *(Optional)* Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate
   ```
3. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Start the client:
   ```bash
   python MyTorrentDld-Shield.py
   ```

---

## 🧭 How to Use

1. **Add a Magnet Link or File:**
   * Paste one or more `magnet:?xt=urn:btih:...` links into the **Magnet URI(s)** bar and click **`⬇ Add Magnet`** (or press `Ctrl + Enter`).
   * Or click **`📄 Add .torrent / .txt`** in the toolbar to load `.torrent` files or a `.txt` batch list of magnet links.
2. **Choose Where Files Are Saved:**
   * Downloads save to your Windows **`Downloads`** folder by default. Click **`Browse...`** next to **Save To** to change the destination folder, or **`Reset`** to revert back to `Downloads`.
3. **Select Specific Files or Stream Sequentially:**
   * Select any torrent in the main table, open the **`Files`** tab at the bottom, and **double-click** any file row to toggle downloading on (`☑`) or off (`☐`), or assign `High` / `Normal` / `Low` / `Skip` priorities.
   * Click **`⏩ Sequential: OFF`** in the toolbar to switch to sequential piece ordering (`ON`) for media playback.
4. **Inspect Security & Vulnerability Reports:**
   * Check the **`Security`** column (`✅ Clean`, `⚠ Caution`, `🚨 High Risk`) or click the **`🛡 Security`** tab at the bottom for detailed findings.
   * Click **`🛡 Security Scan`** anytime to run an on-demand YARA + ClamAV + Windows Defender scan, or click **`📜 Load Custom .yar Rules`** to load your own YARA signatures.
5. **Create & Seed Your Own `.torrent`:**
   * Click **`🛠 Create .torrent`**, select any local file or folder, customize your tracker list, and save—the generated magnet link is automatically copied to your clipboard and begins seeding immediately.

---

## 🛠️ Building the `.exe` Yourself

If you modify `MyTorrentDld-Shield.py` and want to rebuild the single-file Windows executable with its embedded icon:

```powershell
pip install pyinstaller
python MyTorrentDld-Shield.py --make-icon
pyinstaller --noconfirm --onefile --windowed --name MyTorrentDld-Shield --icon=app_icon.ico --add-data "app_icon.ico;." --collect-all libtorrent --collect-all yara --hidden-import clamd MyTorrentDld-Shield.py
```

The compiled executable will be generated at `dist\MyTorrentDld-Shield.exe`.

---

## ⚖️ Disclaimer & License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

**MyTorrentDld-Shield** is intended solely for downloading and sharing legal, open-source, or authorized content. Users are responsible for complying with all applicable copyright laws in their jurisdiction.