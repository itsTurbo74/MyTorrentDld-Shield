# MyTorrentDld-Shield (v2.0.0)

[![Python 3.10-3.13](https://img.shields.io/badge/Python-3.10%20--%203.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Engine: libtorrent](https://img.shields.io/badge/Engine-libtorrent-2E7D32)](https://www.libtorrent.org/)
[![Security: Quarantine + YARA + Defender](https://img.shields.io/badge/Security-Quarantine%20%2B%20YARA%20%2B%20Defender-B91C1C)](https://virustotal.github.io/yara/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An open-source, ad-free desktop **BitTorrent & Magnet torrent client** for Windows built with Python, `libtorrent`, and Tkinter. **v2.0.0** introduces a quarantine-first download pipeline, strict path-traversal rejection, metadata-only pre-approval gating, hardened peer networking, and multi-engine local file scanning.

> **Security Disclaimer:** Built-in checks provide heuristic hints and local AV scans—not a guarantee or a full real-time antivirus replacement. Always exercise caution when downloading files from public swarms.
