import ctypes
import json
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from urllib.parse import unquote, urlparse
import zipfile
import zlib
import libtorrent as lt

try:
    import yara
    HAS_YARA = True
except ImportError:
    yara = None
    HAS_YARA = False

try:
    import clamd
    HAS_CLAMD = True
except ImportError:
    clamd = None
    HAS_CLAMD = False

APP_NAME = "MyTorrentDld-Shield"
APP_VERSION = "1.0.0"
APP_USER_MODEL_ID = "CodeLogic.MyTorrentDldShield.1.0.0"

# Must be called BEFORE tk.Tk() is instantiated so the Windows 11 taskbar
# does not group this window under the default blue-feather Python/Tk icon.
if sys.platform.startswith("win"):
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
    except Exception:
        pass

SYSTEM_DOWNLOADS_DIR = str(Path.home() / "Downloads")
APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR))
LOCAL_RULES_FILE = APP_DIR / "rules" / "default_threats.yar"

LEGACY_STATE_DIR = Path.home() / ".utorrent_python_state"
STATE_DIR = LEGACY_STATE_DIR if LEGACY_STATE_DIR.exists() else (Path.home() / ".mytorrentdld_shield_state")
STATE_INDEX_FILE = STATE_DIR / "torrents.json"
CONFIG_FILE = STATE_DIR / "config.json"
CACHED_ICON_ICO = STATE_DIR / "mytorrentdld_shield_v2.ico"

os.makedirs(SYSTEM_DOWNLOADS_DIR, exist_ok=True)
os.makedirs(STATE_DIR, exist_ok=True)


# ======================================================================
# Built-In Win32 DIB Icon & Vector Logo Renderer
# ======================================================================
def _dist_to_segment(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    dx, dy = x2 - x1, y2 - y1
    l2 = dx * dx + dy * dy
    if l2 == 0.0:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / l2))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def render_logo_rgba(size: int) -> bytes:
    """Render anti-aliased purple-to-blue interlocking logo onto a transparent RGBA buffer."""
    segments = [
        # Two main parallel '/' diagonals
        (0.74, 0.14, 0.24, 0.56),
        (0.76, 0.44, 0.26, 0.86),
        # Four interlocking '\' segments
        (0.26, 0.14, 0.41, 0.266),
        (0.24, 0.56, 0.39, 0.686),
        (0.61, 0.314, 0.76, 0.44),
        (0.61, 0.734, 0.74, 0.86),
    ]
    radius = 0.058
    aa = 1.25 / max(1, size)
    c_top = (139, 44, 245)   # Vivid Purple (#8B2CF5)
    c_bot = (37, 99, 235)    # Royal Blue (#2563EB)

    out = bytearray(size * size * 4)
    idx = 0
    for y in range(size):
        ny = (y + 0.5) / size
        gt = max(0.0, min(1.0, (ny - 0.12) / 0.76))
        r = int(c_top[0] + (c_bot[0] - c_top[0]) * gt)
        g = int(c_top[1] + (c_bot[1] - c_top[1]) * gt)
        b = int(c_top[2] + (c_bot[2] - c_top[2]) * gt)
        for x in range(size):
            nx = (x + 0.5) / size
            min_d = 999.0
            for x1, y1, x2, y2 in segments:
                d = _dist_to_segment(nx, ny, x1, y1, x2, y2)
                if d < min_d:
                    min_d = d
            if min_d <= radius - aa:
                alpha = 255
            elif min_d >= radius + aa:
                alpha = 0
            else:
                alpha = int(255 * (1.0 - (min_d - (radius - aa)) / (2.0 * aa)))
            out[idx] = r
            out[idx + 1] = g
            out[idx + 2] = b
            out[idx + 3] = alpha
            idx += 4
    return bytes(out)


def rgba_to_png(size: int, rgba: bytes) -> bytes:
    raw_rows = bytearray()
    stride = size * 4
    for y in range(size):
        raw_rows.append(0)
        raw_rows.extend(rgba[y * stride:(y + 1) * stride])

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw_rows), 9)) + chunk(b"IEND", b"")


def rgba_to_dib_ico_entry(size: int, rgba: bytes) -> bytes:
    """Build standard uncompressed 32-bit BGRA + AND mask DIB frame for Win32 .ico."""
    bih = struct.pack(
        "<IiiHHIIiiII",
        40,              # biSize
        size,            # biWidth
        size * 2,        # biHeight (XOR + AND masks)
        1,               # biPlanes
        32,              # biBitCount
        0,               # biCompression = BI_RGB
        size * size * 4, # biSizeImage
        0, 0, 0, 0
    )
    xor_rows = bytearray()
    and_row_stride = ((size + 31) // 32) * 4
    and_rows = bytearray()

    for y in range(size - 1, -1, -1):  # Bottom-up row order required by Win32 DIB
        row_start = y * size * 4
        and_row = bytearray(and_row_stride)
        for x in range(size):
            p = row_start + x * 4
            r, g, b, a = rgba[p], rgba[p + 1], rgba[p + 2], rgba[p + 3]
            xor_rows.extend((b, g, r, a))
            if a < 128:
                and_row[x >> 3] |= (0x80 >> (x & 7))
        and_rows.extend(and_row)

    return bih + bytes(xor_rows) + bytes(and_rows)


def build_multi_ico(sizes=(16, 24, 32, 48, 64, 128)) -> bytes:
    dib_blobs = [rgba_to_dib_ico_entry(s, render_logo_rgba(s)) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = bytearray()
    for s, blob in zip(sizes, dib_blobs):
        w_byte = 0 if s >= 256 else s
        entries.extend(struct.pack("<BBBBHHII", w_byte, w_byte, 0, 0, 1, 32, len(blob), offset))
        offset += len(blob)
    return header + bytes(entries) + b"".join(dib_blobs)


def ensure_icon_file(target_path: Path = CACHED_ICON_ICO) -> Path:
    bundled = BUNDLE_DIR / "app_icon.ico"
    if bundled.is_file() and bundled.stat().st_size > 20000:
        return bundled
    if not target_path.exists() or target_path.stat().st_size < 20000:
        target_path.write_bytes(build_multi_ico())
    return target_path


def create_tk_logo_image(size: int) -> tk.PhotoImage:
    png_data = rgba_to_png(size, render_logo_rgba(size))
    return tk.PhotoImage(data=png_data, format="png")


# Export app_icon.ico on demand for PyInstaller: python MyTorrentDld-Shield.py --make-icon
if "--make-icon" in sys.argv:
    out_ico = APP_DIR / "app_icon.ico"
    out_ico.write_bytes(build_multi_ico())
    print(f"Icon exported to: {out_ico}")
    sys.exit(0)


def load_app_config() -> dict:
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    default_yar = str(LOCAL_RULES_FILE) if LOCAL_RULES_FILE.is_file() else ""
    return {"default_save_dir": SYSTEM_DOWNLOADS_DIR, "custom_yara_path": default_yar}


def save_app_config(cfg: dict):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception:
        pass


APP_CONFIG = load_app_config()
if not os.path.isdir(APP_CONFIG.get("default_save_dir", "")):
    APP_CONFIG["default_save_dir"] = SYSTEM_DOWNLOADS_DIR

# Initialize BitTorrent session with DHT, LSD, UPnP, and NAT-PMP
ses = lt.session({
    "listen_interfaces": "0.0.0.0:6881,[::]:6881",
    "enable_dht": True,
    "enable_lsd": True,
    "enable_upnp": True,
    "enable_natpmp": True,
})

handles = {}           # info_hash_str -> lt.torrent_handle
torrent_meta = {}      # info_hash_str -> dict
security_reports = {}  # info_hash_str -> {"level": str, "badge": str, "findings": list, "scanned_at": str}

STATE_LABELS = [
    "Queued",
    "Checking",
    "Fetching metadata",
    "Downloading",
    "Finished",
    "Seeding",
    "Allocating",
    "Checking resume",
]

PRIORITY_MAP = {
    0: "Skip",
    1: "Low",
    4: "Normal",
    7: "High",
}


# ======================================================================
# Open-Source Security Module (Metadata, Tracker/Site & YARA/AV Scanner)
# ======================================================================
BUILTIN_YARA_RULES = r"""
rule EICAR_Test_Signature {
    meta:
        description = "Standard EICAR antivirus test string"
        severity = "HIGH"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Suspicious_Windows_PE_Injection_APIs {
    meta:
        description = "Windows executable imports process-injection or memory-allocation APIs"
        severity = "MEDIUM"
    strings:
        $api1 = "CreateRemoteThread" ascii wide
        $api2 = "VirtualAllocEx" ascii wide
        $api3 = "WriteProcessMemory" ascii wide
        $api4 = "NtUnmapViewOfSection" ascii wide
        $api5 = "SetWindowsHookEx" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($api*))
}

rule Obfuscated_PowerShell_Or_Script_Dropper {
    meta:
        description = "Obfuscated PowerShell or script download-and-execute payload"
        severity = "HIGH"
    strings:
        $ps1 = "-EncodedCommand" nocase ascii wide
        $ps2 = "Invoke-Expression" nocase ascii wide
        $ps3 = "DownloadString" nocase ascii wide
        $ps4 = "FromBase64String" nocase ascii wide
        $vbs = "WScript.Shell" nocase ascii wide
        $hta = "mshta.exe" nocase ascii wide
    condition:
        2 of them
}

rule Malicious_LNK_Or_Shortcut_Command {
    meta:
        description = "Windows Shortcut (.lnk) invoking cmd, powershell, or mshta"
        severity = "HIGH"
    strings:
        $lnk_magic = { 4C 00 00 00 01 14 02 00 }
        $c1 = "powershell" nocase ascii wide
        $c2 = "cmd.exe" nocase ascii wide
        $c3 = "mshta" nocase ascii wide
        $c4 = "bitsadmin" nocase ascii wide
    condition:
        $lnk_magic at 0 and (1 of ($c*))
}
"""


class SecurityAuditor:
    HIGH_RISK_EXTS = {
        ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".com", ".pif", ".lnk"
    }
    MEDIUM_RISK_EXTS = {".dll", ".sys", ".iso", ".img", ".jar", ".apk", ".reg"}
    MEDIA_OR_DOC_EXTS = {
        ".mp4", ".mkv", ".avi", ".mov", ".mp3", ".flac",
        ".pdf", ".docx", ".xlsx", ".txt", ".jpg", ".png", ".zip", ".rar"
    }
    SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".zip"}

    def __init__(self):
        self.yara_rules = None
        custom_path = APP_CONFIG.get("custom_yara_path", "")
        if not custom_path and LOCAL_RULES_FILE.is_file():
            custom_path = str(LOCAL_RULES_FILE)
        self.reload_yara_rules(custom_path)

    def reload_yara_rules(self, custom_path: str = "") -> tuple[bool, str]:
        if not HAS_YARA:
            self.yara_rules = None
            return False, "yara-python not installed (pip install yara-python)"
        try:
            sources = {"builtin": BUILTIN_YARA_RULES}
            if custom_path and os.path.isfile(custom_path):
                with open(custom_path, "r", encoding="utf-8", errors="ignore") as f:
                    sources["custom"] = f.read()
            self.yara_rules = yara.compile(sources=sources)
            return True, "YARA engine ready"
        except Exception as e:
            self.yara_rules = yara.compile(source=BUILTIN_YARA_RULES)
            return False, f"Custom YARA rule error (using built-in): {e}"

    def active_engines_summary(self) -> str:
        engines = ["Metadata/Tracker Auditor"]
        if HAS_YARA and self.yara_rules is not None:
            engines.append("YARA")
        if HAS_CLAMD:
            engines.append("ClamAV")
        if sys.platform.startswith("win") and self._find_defender_cli():
            engines.append("Windows Defender CLI")
        return " + ".join(engines)

    @staticmethod
    def _find_defender_cli() -> str | None:
        candidates = [
            r"C:\Program Files\Windows Defender\MpCmdRun.exe",
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe"),
        ]
        for c in candidates:
            if os.path.isfile(c):
                return c
        return None

    def audit_magnet_uri(self, uri: str) -> list[tuple[str, str, str]]:
        findings = []
        if "xt=urn:btih:" not in uri.lower() and "xt=urn:btmh:" not in uri.lower():
            findings.append(("HIGH", "Magnet URI", "Missing valid BitTorrent v1/v2 info-hash (xt=urn:btih/btmh)."))

        dn_match = re.search(r"[?&]dn=([^&]+)", uri)
        if dn_match:
            dn_val = unquote(dn_match.group(1))
            if self._has_double_extension(dn_val):
                findings.append(("HIGH", "Magnet Name", f"Spoofed double extension detected in display name: {dn_val}"))

        trackers = re.findall(r"[?&]tr=([^&]+)", uri)
        webseeds = re.findall(r"[?&]ws=([^&]+)", uri)
        if not trackers:
            findings.append(("INFO", "Trackers", "No explicit trackers in magnet URI (relying on DHT/PEX only)."))

        for raw_tr in trackers:
            findings.extend(self._audit_url(unquote(raw_tr), kind="Tracker"))

        for raw_ws in webseeds:
            findings.extend(self._audit_url(unquote(raw_ws), kind="Web Seed"))

        return findings

    def _audit_url(self, url: str, kind: str = "Tracker") -> list[tuple[str, str, str]]:
        issues = []
        try:
            parsed = urlparse(url)
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower()

            if scheme == "http":
                issues.append(("LOW", f"{kind} Security", f"Unencrypted HTTP {kind.lower()} exposes metadata in plaintext: {url}"))
            elif scheme not in ("https", "udp", "wss"):
                issues.append(("MEDIUM", f"{kind} Security", f"Unusual protocol '{scheme}' in {url}"))

            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
                issues.append(("MEDIUM", f"{kind} Host", f"{kind} connects directly to raw IP ({host}) without domain TLS verification."))

            for tld in self.SUSPICIOUS_TLDS:
                if host.endswith(tld):
                    issues.append(("MEDIUM", f"{kind} Domain", f"{kind} uses high-abuse TLD ({tld}): {host}"))
        except Exception:
            issues.append(("LOW", f"{kind} URL", f"Malformed {kind.lower()} URL: {url}"))
        return issues

    def _has_double_extension(self, filename: str) -> bool:
        base = os.path.basename(filename).lower()
        parts = base.split(".")
        if len(parts) < 3:
            return False
        ext_final = "." + parts[-1]
        ext_prev = "." + parts[-2]
        return (ext_prev in self.MEDIA_OR_DOC_EXTS) and (ext_final in self.HIGH_RISK_EXTS)

    def audit_torrent_metadata(self, ti, trackers_list=None) -> list[tuple[str, str, str]]:
        findings = []
        if trackers_list:
            for tr in trackers_list:
                url = tr["url"] if isinstance(tr, dict) else tr.url
                findings.extend(self._audit_url(url, kind="Tracker"))

        if not ti:
            return findings

        fs = ti.files()
        exe_count = 0
        has_archive = False
        has_password_note = False

        for i in range(fs.num_files()):
            rel_path = fs.file_path(i)
            norm = rel_path.replace("\\", "/")
            fname = os.path.basename(norm)
            lower_name = fname.lower()
            _, ext = os.path.splitext(lower_name)

            if norm.startswith("/") or ".." in norm.split("/"):
                findings.append(("HIGH", "Path Traversal", f"Malicious relative path escape attempt in torrent: {rel_path}"))

            if self._has_double_extension(fname):
                findings.append(("HIGH", "Spoofed Extension", f"Disguised executable (double extension): {rel_path}"))

            if ext in self.HIGH_RISK_EXTS:
                exe_count += 1
                findings.append(("MEDIUM", "Executable/Script", f"Contains executable/script file ({ext}): {rel_path}"))
            elif ext in self.MEDIUM_RISK_EXTS:
                findings.append(("LOW", "Binary/Image File", f"Contains binary/disk image ({ext}): {rel_path}"))

            if ext in (".zip", ".rar", ".7z"):
                has_archive = True
            if "password" in lower_name or "pass.txt" in lower_name or "readme_pass" in lower_name:
                has_password_note = True

        if has_archive and has_password_note:
            findings.append((
                "HIGH",
                "Archive Trap Pattern",
                "Torrent pairs an archive (.zip/.rar/.7z) with a password text file—a common malware distribution pattern."
            ))

        if exe_count == 0 and not findings:
            findings.append(("CLEAN", "Metadata Audit", "No executable payloads, path traversal, or spoofed extensions found."))

        return findings

    def scan_downloaded_files(self, save_dir: str, ti) -> list[tuple[str, str, str]]:
        findings = []
        if not ti:
            return findings

        fs = ti.files()
        existing_paths = []
        for i in range(fs.num_files()):
            fp = os.path.join(save_dir, fs.file_path(i))
            if os.path.isfile(fp) and os.path.getsize(fp) > 0:
                existing_paths.append(fp)

        if not existing_paths:
            findings.append(("INFO", "Disk Scan", "No completed file bytes on disk yet to scan."))
            return findings

        if HAS_YARA and self.yara_rules is not None:
            yara_hits = 0
            for fp in existing_paths:
                try:
                    size = os.path.getsize(fp)
                    _, ext = os.path.splitext(fp.lower())
                    if size > 200 * 1024 * 1024 and ext in (".mp4", ".mkv", ".avi", ".mov", ".iso", ".bin"):
                        continue
                    matches = self.yara_rules.match(filepath=fp, timeout=15)
                    for m in matches:
                        yara_hits += 1
                        sev = m.meta.get("severity", "HIGH")
                        desc = m.meta.get("description", m.rule)
                        findings.append((sev, f"YARA: {m.rule}", f"{os.path.basename(fp)} — {desc}"))
                except Exception as e:
                    findings.append(("INFO", "YARA Notice", f"Skipped {os.path.basename(fp)}: {e}"))
            if yara_hits == 0:
                findings.append(("CLEAN", "YARA Engine", f"Scanned {len(existing_paths)} file(s) with YARA rules — 0 threat signatures matched."))
        else:
            findings.append(("INFO", "YARA Engine", "Install 'yara-python' (pip install yara-python) to enable YARA binary signature scanning."))

        for fp in existing_paths:
            if fp.lower().endswith(".zip"):
                try:
                    with zipfile.ZipFile(fp, "r") as zf:
                        for info in zf.infolist():
                            inner_name = info.filename
                            _, iext = os.path.splitext(inner_name.lower())
                            if info.flag_bits & 0x1:
                                findings.append(("HIGH", "Encrypted ZIP", f"{os.path.basename(fp)} contains encrypted entry '{inner_name}'."))
                            if iext in self.HIGH_RISK_EXTS or self._has_double_extension(inner_name):
                                findings.append(("HIGH", "Archive Payload", f"{os.path.basename(fp)} contains hidden executable/script: {inner_name}"))
                except Exception:
                    pass

        if HAS_CLAMD:
            try:
                cd = clamd.ClamdNetworkSocket()
                cd.ping()
                clam_hits = 0
                for fp in existing_paths:
                    res = cd.scan(fp)
                    if res:
                        for scanned_fp, (status, sig) in res.items():
                            if status == "FOUND":
                                clam_hits += 1
                                findings.append(("HIGH", "ClamAV Antivirus", f"{os.path.basename(scanned_fp)} infected: {sig}"))
                if clam_hits == 0:
                    findings.append(("CLEAN", "ClamAV Engine", "ClamAV daemon scan clean."))
            except Exception:
                findings.append(("INFO", "ClamAV Engine", "clamd Python package installed, but ClamAV daemon is not running."))

        if sys.platform.startswith("win"):
            mp_cmd = self._find_defender_cli()
            if mp_cmd and ti.name():
                target = os.path.join(save_dir, ti.name())
                if os.path.exists(target):
                    try:
                        proc = subprocess.run(
                            [mp_cmd, "-Scan", "-ScanType", "3", "-File", target, "-DisableRemediation"],
                            capture_output=True,
                            text=True,
                            timeout=45,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                        )
                        if proc.returncode == 0:
                            findings.append(("CLEAN", "Windows Defender", "Windows Defender signature scan passed (0 threats)."))
                        elif proc.returncode == 2:
                            findings.append(("HIGH", "Windows Defender", f"Threat detected by Windows Defender!\n{proc.stdout.strip()}"))
                    except Exception as e:
                        findings.append(("INFO", "Windows Defender", f"Defender CLI scan skipped: {e}"))

        return findings


SECURITY_AUDITOR = SecurityAuditor()


def summarize_findings(findings: list[tuple[str, str, str]]) -> tuple[str, str]:
    severities = {f[0] for f in findings}
    if "HIGH" in severities:
        return "HIGH", "🚨 High Risk"
    if "MEDIUM" in severities:
        return "MEDIUM", "⚠ Caution"
    if "LOW" in severities:
        return "LOW", "⚠ Low Risk"
    return "CLEAN", "✅ Clean"


# ======================================================================
# General Helper Functions
# ======================================================================
def get_info_hash(handle) -> str:
    if hasattr(handle, "info_hashes"):
        return str(handle.info_hashes().get_best()).lower()
    return str(handle.info_hash()).lower()


def is_paused(status) -> bool:
    if hasattr(lt, "torrent_flags"):
        return bool(status.flags & lt.torrent_flags.paused)
    return getattr(status, "paused", False)


def is_sequential(handle, status=None) -> bool:
    s = status or handle.status()
    if hasattr(lt, "torrent_flags") and hasattr(s, "flags"):
        return bool(s.flags & lt.torrent_flags.sequential_download)
    return getattr(s, "sequential_download", False)


def set_sequential_flag(handle, enabled: bool):
    if hasattr(lt, "torrent_flags"):
        if enabled:
            handle.set_flags(lt.torrent_flags.sequential_download)
        else:
            handle.unset_flags(lt.torrent_flags.sequential_download)
    elif hasattr(handle, "set_sequential_download"):
        handle.set_sequential_download(enabled)


def fmt_bytes(num: float) -> str:
    if not num or num <= 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    i = 0
    while num >= 1024 and i < len(units) - 1:
        num /= 1024.0
        i += 1
    return f"{num:.1f} {units[i]}"


def fmt_speed(rate: float) -> str:
    if not rate or rate <= 0:
        return ""
    return f"{fmt_bytes(rate)}/s"


def fmt_eta(remaining_bytes: int, rate: float, progress: float) -> str:
    if progress >= 1.0:
        return "Done"
    if rate <= 0 or remaining_bytes <= 0:
        return "∞"
    secs = int(remaining_bytes / rate)
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h"
    if hours > 0:
        return f"{hours}h {mins}m"
    if mins > 0:
        return f"{mins}m {secs}s"
    return f"{secs}s"


def make_progress_bar(progress: float, width: int = 10) -> str:
    pct = max(0.0, min(100.0, progress * 100.0))
    filled = int(round((pct / 100.0) * width))
    bar = "█" * filled + "░" * (width - filled)
    return f"{bar} {pct:5.1f}%"


def open_path(path: str):
    if not os.path.exists(path):
        messagebox.showinfo("Not Found", f"Path does not exist yet:\n{path}")
        return
    if sys.platform.startswith("win"):
        os.startfile(path)
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])


def inspect_existing_disk_data(ti, save_dir: str) -> tuple[int, int]:
    if not ti:
        return 0, 0
    fs = ti.files()
    existing = 0
    total = 0
    for i in range(fs.num_files()):
        fsize = fs.file_size(i)
        total += fsize
        fpath = os.path.join(save_dir, fs.file_path(i))
        if os.path.exists(fpath):
            try:
                existing += min(fsize, os.path.getsize(fpath))
            except OSError:
                pass
    return existing, total


def save_torrent_metadata_file(ih: str, ti) -> str:
    out_path = STATE_DIR / f"{ih}.torrent"
    ct = lt.create_torrent(ti)
    raw = lt.bencode(ct.generate())
    with open(out_path, "wb") as f:
        f.write(raw)
    return str(out_path)


# ======================================================================
# Create .torrent File Dialog
# ======================================================================
class CreateTorrentDialog(tk.Toplevel):
    DEFAULT_TRACKERS = (
        "udp://tracker.opentrackr.org:1337/announce\n"
        "udp://open.tracker.cl:1337/announce\n"
        "udp://tracker.torrent.eu.org:451/announce\n"
        "udp://open.stealth.si:80/announce"
    )

    PIECE_SIZES = {
        "Auto": 0,
        "256 KB": 256 * 1024,
        "512 KB": 512 * 1024,
        "1 MB": 1024 * 1024,
        "2 MB": 2 * 1024 * 1024,
        "4 MB": 4 * 1024 * 1024,
    }

    def __init__(self, parent, default_dir: str, on_created_callback):
        super().__init__(parent)
        self.title(f"Create New .torrent File - {APP_NAME}")
        self.geometry("540x430")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self.default_dir = default_dir
        self.on_created_callback = on_created_callback

        try:
            self.iconbitmap(str(ensure_icon_file()))
        except Exception:
            pass

        frm = ttk.Frame(self, padding=12)
        frm.pack(fill="both", expand=True)

        ttk.Label(frm, text="Select Source File or Folder:", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        src_row = ttk.Frame(frm)
        src_row.pack(fill="x", pady=(4, 10))
        self.src_var = tk.StringVar()
        ttk.Entry(src_row, textvariable=self.src_var).pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(src_row, text="File...", width=8, command=self._pick_file).pack(side="left", padx=2)
        ttk.Button(src_row, text="Folder...", width=8, command=self._pick_folder).pack(side="left")

        ttk.Label(frm, text="Trackers (one URL per line):", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.trackers_txt = tk.Text(frm, height=6, font=("Consolas", 9), relief="solid", borderwidth=1)
        self.trackers_txt.pack(fill="x", pady=(4, 10))
        self.trackers_txt.insert("1.0", self.DEFAULT_TRACKERS)

        opt_row = ttk.Frame(frm)
        opt_row.pack(fill="x", pady=(0, 10))
        ttk.Label(opt_row, text="Piece Size:").pack(side="left")
        self.piece_var = tk.StringVar(value="Auto")
        ttk.Combobox(opt_row, textvariable=self.piece_var, values=list(self.PIECE_SIZES.keys()), state="readonly", width=10).pack(side="left", padx=(6, 16))

        self.private_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(opt_row, text="Private torrent (disable DHT)", variable=self.private_var).pack(side="left")

        self.seed_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(frm, text="Start seeding immediately after creating", variable=self.seed_var).pack(anchor="w", pady=(0, 10))

        self.status_var = tk.StringVar(value="Ready to generate .torrent")
        ttk.Label(frm, textvariable=self.status_var, foreground="#4b5563").pack(anchor="w")
        self.pbar = ttk.Progressbar(frm, mode="determinate", maximum=100)
        self.pbar.pack(fill="x", pady=(4, 12))

        btn_row = ttk.Frame(frm)
        btn_row.pack(fill="x")
        self.create_btn = ttk.Button(btn_row, text="Create and Save As...", command=self._start_create)
        self.create_btn.pack(side="right")
        ttk.Button(btn_row, text="Cancel", command=self.destroy).pack(side="right", padx=6)

    def _pick_file(self):
        p = filedialog.askopenfilename(title="Select File to Share")
        if p:
            self.src_var.set(p)

    def _pick_folder(self):
        p = filedialog.askdirectory(title="Select Folder to Share")
        if p:
            self.src_var.set(p)

    def _start_create(self):
        src = self.src_var.get().strip()
        if not src or not os.path.exists(src):
            messagebox.showwarning("Missing Source", "Please select a valid file or folder first.", parent=self)
            return

        default_name = os.path.basename(os.path.normpath(src)) + ".torrent"
        out_path = filedialog.asksaveasfilename(
            title="Save .torrent File",
            initialdir=self.default_dir,
            initialfile=default_name,
            defaultextension=".torrent",
            filetypes=[("Torrent File", "*.torrent")],
            parent=self,
        )
        if not out_path:
            return

        self.create_btn.config(state="disabled")
        trackers = [line.strip() for line in self.trackers_txt.get("1.0", "end").splitlines() if line.strip()]
        piece_size = self.PIECE_SIZES.get(self.piece_var.get(), 0)
        private = self.private_var.get()
        start_seed = self.seed_var.get()

        threading.Thread(
            target=self._worker,
            args=(src, out_path, trackers, piece_size, private, start_seed),
            daemon=True,
        ).start()

    def _worker(self, src: str, out_path: str, trackers: list[str], piece_size: int, private: bool, start_seed: bool):
        try:
            fs = lt.file_storage()
            lt.add_files(fs, src)
            if fs.num_files() == 0:
                raise RuntimeError("Selected folder contains no files.")

            t = lt.create_torrent(fs, piece_size) if piece_size > 0 else lt.create_torrent(fs)
            t.set_creator(f"{APP_NAME} {APP_VERSION}")
            t.set_priv(private)
            for tier, url in enumerate(trackers):
                t.add_tracker(url, tier)

            num_pieces = t.num_pieces()
            parent_dir = os.path.dirname(os.path.abspath(os.path.normpath(src)))

            def on_progress(piece_idx):
                pct = ((piece_idx + 1) / max(1, num_pieces)) * 100.0
                self.after(0, lambda: self._update_progress(pct))

            lt.set_piece_hashes(t, parent_dir, on_progress)
            raw_bytes = lt.bencode(t.generate())
            with open(out_path, "wb") as f:
                f.write(raw_bytes)

            ti = lt.torrent_info(lt.bdecode(raw_bytes))
            magnet_uri = lt.make_magnet_uri(ti)
            self.after(0, lambda: self._on_done(out_path, parent_dir, magnet_uri, start_seed))
        except Exception as e:
            self.after(0, lambda: self._on_error(str(e)))

    def _update_progress(self, pct: float):
        self.pbar["value"] = pct
        self.status_var.set(f"Hashing pieces... {pct:.0f}%")

    def _on_done(self, out_path: str, parent_dir: str, magnet_uri: str, start_seed: bool):
        self.clipboard_clear()
        self.clipboard_append(magnet_uri)
        if start_seed and self.on_created_callback:
            self.on_created_callback(out_path, parent_dir)
        messagebox.showinfo(
            "Torrent Created",
            f"Saved:\n{out_path}\n\nMagnet link copied to clipboard!",
            parent=self,
        )
        self.destroy()

    def _on_error(self, err: str):
        self.create_btn.config(state="normal")
        self.status_var.set("Error creating torrent")
        messagebox.showerror("Creation Failed", err, parent=self)


# ======================================================================
# Main Application Window
# ======================================================================
class MyTorrentDldShieldApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"{APP_NAME} v{APP_VERSION}")
        self.root.geometry("1240x690")
        self.root.minsize(980, 540)

        self._apply_window_logo()

        self._last_state_save = 0.0
        self._active_filter = "all"
        self._current_files_ih = None
        self._current_trackers_ih = None
        self._current_security_ih = None

        self.next_save_dir = tk.StringVar(value=APP_CONFIG.get("default_save_dir", SYSTEM_DOWNLOADS_DIR))
        self.auto_quarantine_var = tk.BooleanVar(value=True)
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh_ui(reschedule=False))

        self._setup_style()
        self._build_toolbar()
        self._build_input_bar()
        self._build_workspace()
        self._build_status_bar()
        self._build_context_menu()

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        # Re-assert Win32 taskbar & titlebar icon once mapped by Windows DWM
        self.root.after(120, self._force_win32_icons)

        self.restore_saved_torrents()
        self.refresh_ui()

    def _apply_window_logo(self):
        """Replace the default Tk blue feather icon in title bar, Windows taskbar, and toolbar."""
        self._ico_path = ensure_icon_file()
        try:
            self.root.iconbitmap(default=str(self._ico_path))
            self.root.wm_iconbitmap(str(self._ico_path))
        except Exception:
            pass

        try:
            self._icon_128 = create_tk_logo_image(128)
            self._icon_64 = create_tk_logo_image(64)
            self._icon_32 = create_tk_logo_image(32)
            self._icon_16 = create_tk_logo_image(16)
            self._toolbar_logo = create_tk_logo_image(26)
            self.root.iconphoto(True, self._icon_128, self._icon_64, self._icon_32, self._icon_16)
        except Exception:
            self._toolbar_logo = None

        self._force_win32_icons()

    def _force_win32_icons(self):
        """Directly bind Win32 HICON handles to the top-level HWND for Windows 11 taskbar & title bar."""
        if not sys.platform.startswith("win"):
            return
        try:
            self.root.update_idletasks()
            user32 = ctypes.windll.user32
            hwnd = user32.GetParent(self.root.winfo_id()) or self.root.winfo_id()
            IMAGE_ICON = 1
            LR_LOADFROMFILE = 0x00000010
            WM_SETICON = 0x0080
            GCLP_HICON = -14
            GCLP_HICONSM = -34

            hicon_small = user32.LoadImageW(None, str(self._ico_path), IMAGE_ICON, 16, 16, LR_LOADFROMFILE)
            hicon_big = user32.LoadImageW(None, str(self._ico_path), IMAGE_ICON, 48, 48, LR_LOADFROMFILE)

            if hicon_small:
                user32.SendMessageW(hwnd, WM_SETICON, 0, hicon_small)
                if hasattr(user32, "SetClassLongPtrW"):
                    user32.SetClassLongPtrW(hwnd, GCLP_HICONSM, hicon_small)
            if hicon_big:
                user32.SendMessageW(hwnd, WM_SETICON, 1, hicon_big)
                if hasattr(user32, "SetClassLongPtrW"):
                    user32.SetClassLongPtrW(hwnd, GCLP_HICON, hicon_big)
        except Exception:
            pass

    def _setup_style(self):
        style = ttk.Style(self.root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        elif "clam" in style.theme_names():
            style.theme_use("clam")

        style.configure("Toolbar.TFrame", background="#f3f4f6")
        style.configure("Tool.TButton", padding=(8, 4), font=("Segoe UI", 9))
        style.configure("Green.TButton", padding=(9, 4), font=("Segoe UI", 9, "bold"), foreground="#1b5e20")
        style.configure("Treeview", font=("Segoe UI", 9), rowheight=22, background="#ffffff", fieldbackground="#ffffff")
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"), background="#e5e7eb")
        style.map("Treeview", background=[("selected", "#cce8ff")], foreground=[("selected", "#000000")])
        style.configure("Sidebar.Treeview", font=("Segoe UI", 9), rowheight=24, background="#f8fafc", fieldbackground="#f8fafc")
        style.configure("Status.TLabel", font=("Segoe UI", 8), background="#f0f0f0", padding=(6, 2))

    def _build_toolbar(self):
        tb = ttk.Frame(self.root, style="Toolbar.TFrame", padding=(6, 4))
        tb.pack(fill="x")

        if self._toolbar_logo is not None:
            brand_lbl = ttk.Label(
                tb,
                image=self._toolbar_logo,
                text=f" {APP_NAME}",
                compound="left",
                background="#f3f4f6",
                foreground="#312e81",
                font=("Segoe UI", 10, "bold"),
            )
            brand_lbl.pack(side="left", padx=(2, 8))
            ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=4, pady=2)

        ttk.Button(tb, text="📄 Add .torrent / .txt", style="Tool.TButton", command=self.upload_files).pack(side="left", padx=(0, 3))
        ttk.Button(tb, text="🛠 Create .torrent", style="Tool.TButton", command=self.open_create_torrent).pack(side="left", padx=3)
        ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=4, pady=2)

        ttk.Button(tb, text="▶ Start", style="Green.TButton", command=lambda: self.set_paused_selected(False)).pack(side="left", padx=2)
        ttk.Button(tb, text="⏸ Pause", style="Tool.TButton", command=lambda: self.set_paused_selected(True)).pack(side="left", padx=2)
        ttk.Button(tb, text="✖ Remove", style="Tool.TButton", command=lambda: self.remove_selected(delete_files=False)).pack(side="left", padx=2)
        ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=4, pady=2)

        self.seq_btn = ttk.Button(tb, text="⏩ Sequential: OFF", style="Tool.TButton", command=self.toggle_sequential_selected)
        self.seq_btn.pack(side="left", padx=2)
        ttk.Button(tb, text="🏷 Label", style="Tool.TButton", command=self.set_label_selected).pack(side="left", padx=2)
        ttk.Button(tb, text="🔍 Re-check", style="Tool.TButton", command=self.recheck_selected).pack(side="left", padx=2)
        ttk.Button(tb, text="🛡 Security Scan", style="Tool.TButton", command=self.run_manual_security_scan).pack(side="left", padx=2)
        ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=4, pady=2)

        ttk.Button(tb, text="📂 Change Save Folder", style="Tool.TButton", command=self.choose_next_save_dir).pack(side="left", padx=2)
        ttk.Button(tb, text="📁 Open Folder", style="Tool.TButton", command=self.open_selected_folder).pack(side="left", padx=2)

    def _build_input_bar(self):
        bar = ttk.Frame(self.root, padding=(6, 4))
        bar.pack(fill="x")

        ttk.Label(bar, text="Magnet URI(s):", font=("Segoe UI", 9, "bold"), foreground="#2e7d32").pack(side="left", padx=(2, 6))
        self.magnet_box = tk.Text(bar, height=2, width=40, wrap="none", font=("Consolas", 9), relief="solid", borderwidth=1)
        self.magnet_box.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.magnet_box.bind("<Control-Return>", lambda e: self.add_from_textbox())

        ttk.Button(bar, text="⬇ Add Magnet", style="Green.TButton", command=self.add_from_textbox).pack(side="left", padx=(0, 10))

        save_box = ttk.Frame(bar)
        save_box.pack(side="left", padx=(0, 10))
        hdr_row = ttk.Frame(save_box)
        hdr_row.pack(fill="x")
        ttk.Label(hdr_row, text="Save To (Default: Downloads):", font=("Segoe UI", 8, "bold"), foreground="#4b5563").pack(side="left")
        ttk.Button(hdr_row, text="Reset", width=5, command=self.reset_save_dir_to_downloads).pack(side="right")

        dest_row = ttk.Frame(save_box)
        dest_row.pack(fill="x")
        ttk.Entry(dest_row, textvariable=self.next_save_dir, width=28, font=("Segoe UI", 8)).pack(side="left")
        ttk.Button(dest_row, text="Browse...", width=8, command=self.choose_next_save_dir).pack(side="left", padx=(3, 0))

        search_box = ttk.Frame(bar)
        search_box.pack(side="right")
        ttk.Label(search_box, text="Filter / Search:", font=("Segoe UI", 8, "bold"), foreground="#4b5563").pack(anchor="w")
        s_row = ttk.Frame(search_box)
        s_row.pack(fill="x")
        ttk.Entry(s_row, textvariable=self.search_var, width=18, font=("Segoe UI", 9)).pack(side="left")
        ttk.Button(s_row, text="✕", width=2, command=lambda: self.search_var.set("")).pack(side="left", padx=(2, 0))

    def _build_workspace(self):
        outer_paned = ttk.PanedWindow(self.root, orient="horizontal")
        outer_paned.pack(fill="both", expand=True, padx=4, pady=(2, 0))

        sidebar_frame = ttk.Frame(outer_paned, width=185)
        outer_paned.add(sidebar_frame, weight=0)

        self.sidebar = ttk.Treeview(sidebar_frame, show="tree", style="Sidebar.Treeview", selectmode="browse")
        self.sidebar.pack(fill="both", expand=True)

        self.sidebar.insert("", "end", iid="cat_header", text="Torrents", open=True)
        for key, label in [
            ("all", "All (0)"),
            ("downloading", "Downloading (0)"),
            ("seeding", "Seeding (0)"),
            ("completed", "Completed (0)"),
            ("active", "Active (0)"),
            ("paused", "Paused (0)"),
        ]:
            self.sidebar.insert("cat_header", "end", iid=key, text=label)

        self.sidebar.insert("", "end", iid="lbl_header", text="Labels", open=True)
        self.sidebar.insert("lbl_header", "end", iid="label:", text="Unlabeled (0)")
        self.sidebar.selection_set("all")
        self.sidebar.bind("<<TreeviewSelect>>", self._on_sidebar_select)

        right_paned = ttk.PanedWindow(outer_paned, orient="vertical")
        outer_paned.add(right_paned, weight=1)

        top_frame = ttk.Frame(right_paned)
        right_paned.add(top_frame, weight=3)

        cols = ("idx", "name", "label", "security", "size", "done", "status", "seeds", "peers", "down", "up", "eta")
        self.tree = ttk.Treeview(top_frame, columns=cols, show="headings", selectmode="browse")

        headers = {
            "idx": ("#", 32, "center"),
            "name": ("Name", 220, "w"),
            "label": ("Label", 72, "w"),
            "security": ("Security", 92, "center"),
            "size": ("Size", 72, "e"),
            "done": ("Done", 125, "w"),
            "status": ("Status", 102, "w"),
            "seeds": ("Seeds", 66, "center"),
            "peers": ("Peers", 66, "center"),
            "down": ("Down Speed", 82, "e"),
            "up": ("Up Speed", 78, "e"),
            "eta": ("ETA", 60, "e"),
        }
        for col, (label, width, anchor) in headers.items():
            self.tree.heading(col, text=label)
            self.tree.column(col, width=width, anchor=anchor, minwidth=30)

        self.tree.tag_configure("downloading", foreground="#1b5e20")
        self.tree.tag_configure("seeding", foreground="#0d47a1")
        self.tree.tag_configure("paused", foreground="#6b7280")
        self.tree.tag_configure("metadata", foreground="#b45309")
        self.tree.tag_configure("checking", foreground="#6d28d9")
        self.tree.tag_configure("high_risk", foreground="#b91c1c")

        vsb = ttk.Scrollbar(top_frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(top_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        top_frame.rowconfigure(0, weight=1)
        top_frame.columnconfigure(0, weight=1)

        self.tree.bind("<<TreeviewSelect>>", lambda e: self._on_torrent_select())
        self.tree.bind("<Double-1>", lambda e: self.open_selected_folder())
        self.tree.bind("<Button-3>", self._show_context_menu)

        bottom_frame = ttk.Frame(right_paned)
        right_paned.add(bottom_frame, weight=2)

        self.notebook = ttk.Notebook(bottom_frame)
        self.notebook.pack(fill="both", expand=True)

        self.tab_general = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.tab_general, text="General")
        self._build_general_tab()

        self.tab_files = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_files, text="Files")
        self._build_files_tab()

        self.tab_peers = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_peers, text="Peers")
        self.peers_tree = ttk.Treeview(self.tab_peers, columns=("ip", "client", "pct", "down", "up"), show="headings")
        for col, lbl, w, anc in [
            ("ip", "IP:Port", 165, "w"),
            ("client", "Client", 180, "w"),
            ("pct", "%", 65, "e"),
            ("down", "Down Speed", 95, "e"),
            ("up", "Up Speed", 95, "e"),
        ]:
            self.peers_tree.heading(col, text=lbl)
            self.peers_tree.column(col, width=w, anchor=anc)
        p_vsb = ttk.Scrollbar(self.tab_peers, orient="vertical", command=self.peers_tree.yview)
        self.peers_tree.configure(yscrollcommand=p_vsb.set)
        self.peers_tree.pack(side="left", fill="both", expand=True)
        p_vsb.pack(side="right", fill="y")

        self.tab_trackers = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_trackers, text="Trackers")
        self._build_trackers_tab()

        self.tab_security = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_security, text="🛡 Security")
        self._build_security_tab()

        self.notebook.bind("<<NotebookTabChanged>>", lambda e: self.update_details_pane(force_rebuild=True))

    def _build_general_tab(self):
        self.gen_vars = {
            k: tk.StringVar(value="-")
            for k in (
                "downloaded", "uploaded", "ratio", "down_speed", "up_speed",
                "seeds", "peers", "eta", "save_as", "hash", "status", "disk_status", "order_mode"
            )
        }

        ttk.Label(self.tab_general, text="Transfer", font=("Segoe UI", 9, "bold"), foreground="#2e7d32").grid(row=0, column=0, columnspan=6, sticky="w", pady=(0, 4))

        grid_items = [
            (1, 0, "Downloaded:", "downloaded"),
            (1, 2, "Down Speed:", "down_speed"),
            (1, 4, "Seeds:", "seeds"),
            (2, 0, "Uploaded:", "uploaded"),
            (2, 2, "Up Speed:", "up_speed"),
            (2, 4, "Peers:", "peers"),
            (3, 0, "Share Ratio:", "ratio"),
            (3, 2, "Remaining ETA:", "eta"),
            (3, 4, "Download Order:", "order_mode"),
        ]
        for r, c, label, key in grid_items:
            ttk.Label(self.tab_general, text=label, foreground="#4b5563").grid(row=r, column=c, sticky="w", padx=(0, 6), pady=2)
            ttk.Label(self.tab_general, textvariable=self.gen_vars[key], width=22).grid(row=r, column=c + 1, sticky="w", padx=(0, 14), pady=2)

        ttk.Separator(self.tab_general, orient="horizontal").grid(row=4, column=0, columnspan=6, sticky="ew", pady=6)

        ttk.Label(self.tab_general, text="Save As:", foreground="#4b5563").grid(row=5, column=0, sticky="w", pady=2)
        ttk.Label(self.tab_general, textvariable=self.gen_vars["save_as"]).grid(row=5, column=1, columnspan=5, sticky="w", pady=2)

        ttk.Label(self.tab_general, text="Disk Files:", foreground="#4b5563").grid(row=6, column=0, sticky="w", pady=2)
        ttk.Label(self.tab_general, textvariable=self.gen_vars["disk_status"], foreground="#6d28d9").grid(row=6, column=1, columnspan=5, sticky="w", pady=2)

        ttk.Label(self.tab_general, text="Hash:", foreground="#4b5563").grid(row=7, column=0, sticky="w", pady=2)
        ttk.Label(self.tab_general, textvariable=self.gen_vars["hash"], font=("Consolas", 9)).grid(row=7, column=1, columnspan=5, sticky="w", pady=2)

    def _build_files_tab(self):
        ftb = ttk.Frame(self.tab_files, padding=(4, 3))
        ftb.pack(fill="x")

        ttk.Button(ftb, text="☑ Select All", command=lambda: self.set_all_files_priority(4)).pack(side="left", padx=2)
        ttk.Button(ftb, text="☐ Deselect All", command=lambda: self.set_all_files_priority(0)).pack(side="left", padx=2)
        ttk.Separator(ftb, orient="vertical").pack(side="left", fill="y", padx=5, pady=2)

        ttk.Label(ftb, text="Set Priority:").pack(side="left", padx=(2, 4))
        for prio_val, prio_lbl in [(7, "High"), (4, "Normal"), (1, "Low"), (0, "Skip")]:
            ttk.Button(ftb, text=prio_lbl, width=7, command=lambda p=prio_val: self.set_selected_files_priority(p)).pack(side="left", padx=1)

        ttk.Separator(ftb, orient="vertical").pack(side="left", fill="y", padx=5, pady=2)
        ttk.Button(ftb, text="▶ Open / Play File", command=self.open_selected_subfile).pack(side="left", padx=2)
        ttk.Label(ftb, text="Tip: Double-click any file row to toggle download on/off", foreground="#6b7280", font=("Segoe UI", 8)).pack(side="right", padx=6)

        tree_wrap = ttk.Frame(self.tab_files)
        tree_wrap.pack(fill="both", expand=True)

        self.files_tree = ttk.Treeview(
            tree_wrap,
            columns=("want", "path", "size", "done", "priority"),
            show="headings",
            selectmode="extended",
        )
        self.files_tree.heading("want", text="Get")
        self.files_tree.heading("path", text="Path")
        self.files_tree.heading("size", text="Size")
        self.files_tree.heading("done", text="Done")
        self.files_tree.heading("priority", text="Priority")

        self.files_tree.column("want", width=44, anchor="center")
        self.files_tree.column("path", width=430, anchor="w")
        self.files_tree.column("size", width=85, anchor="e")
        self.files_tree.column("done", width=120, anchor="w")
        self.files_tree.column("priority", width=75, anchor="center")

        self.files_tree.tag_configure("skipped", foreground="#9ca3af")

        f_vsb = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.files_tree.yview)
        self.files_tree.configure(yscrollcommand=f_vsb.set)
        self.files_tree.pack(side="left", fill="both", expand=True)
        f_vsb.pack(side="right", fill="y")

        self.files_tree.bind("<Double-1>", self._toggle_clicked_file)

    def _build_trackers_tab(self):
        ttb = ttk.Frame(self.tab_trackers, padding=(4, 3))
        ttb.pack(fill="x")

        ttk.Button(ttb, text="➕ Add Tracker(s)", command=self.add_trackers_dialog).pack(side="left", padx=2)
        ttk.Button(ttb, text="✖ Remove Tracker", command=self.remove_selected_tracker).pack(side="left", padx=2)
        ttk.Button(ttb, text="📡 Force Re-announce", command=self.force_reannounce_selected).pack(side="left", padx=4)

        tree_wrap = ttk.Frame(self.tab_trackers)
        tree_wrap.pack(fill="both", expand=True)

        self.trackers_tree = ttk.Treeview(tree_wrap, columns=("url", "tier", "status"), show="headings", selectmode="browse")
        self.trackers_tree.heading("url", text="Tracker URL")
        self.trackers_tree.heading("tier", text="Tier")
        self.trackers_tree.heading("status", text="Status")
        self.trackers_tree.column("url", width=480, anchor="w")
        self.trackers_tree.column("tier", width=55, anchor="center")
        self.trackers_tree.column("status", width=210, anchor="w")

        t_vsb = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.trackers_tree.yview)
        self.trackers_tree.configure(yscrollcommand=t_vsb.set)
        self.trackers_tree.pack(side="left", fill="both", expand=True)
        t_vsb.pack(side="right", fill="y")

    def _build_security_tab(self):
        stb = ttk.Frame(self.tab_security, padding=(4, 3))
        stb.pack(fill="x")

        ttk.Button(stb, text="🛡 Scan Now (Metadata + Files)", command=self.run_manual_security_scan).pack(side="left", padx=2)
        ttk.Button(stb, text="📜 Load Custom .yar Rules", command=self.load_custom_yara_file).pack(side="left", padx=2)
        ttk.Checkbutton(
            stb,
            text="Auto-pause High-Risk torrents on detection",
            variable=self.auto_quarantine_var,
        ).pack(side="left", padx=8)

        self.sec_engine_lbl = ttk.Label(
            stb,
            text=f"Engines: {SECURITY_AUDITOR.active_engines_summary()}",
            foreground="#1b5e20",
            font=("Segoe UI", 8, "bold"),
        )
        self.sec_engine_lbl.pack(side="right", padx=6)

        tree_wrap = ttk.Frame(self.tab_security)
        tree_wrap.pack(fill="both", expand=True)

        self.security_tree = ttk.Treeview(
            tree_wrap,
            columns=("severity", "category", "detail"),
            show="headings",
            selectmode="browse",
        )
        self.security_tree.heading("severity", text="Severity")
        self.security_tree.heading("category", text="Check / Engine")
        self.security_tree.heading("detail", text="Security Finding")

        self.security_tree.column("severity", width=85, anchor="center")
        self.security_tree.column("category", width=165, anchor="w")
        self.security_tree.column("detail", width=560, anchor="w")

        self.security_tree.tag_configure("HIGH", foreground="#b91c1c")
        self.security_tree.tag_configure("MEDIUM", foreground="#b45309")
        self.security_tree.tag_configure("LOW", foreground="#0369a1")
        self.security_tree.tag_configure("CLEAN", foreground="#15803d")
        self.security_tree.tag_configure("INFO", foreground="#4b5563")

        s_vsb = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.security_tree.yview)
        self.security_tree.configure(yscrollcommand=s_vsb.set)
        self.security_tree.pack(side="left", fill="both", expand=True)
        s_vsb.pack(side="right", fill="y")

    def _build_status_bar(self):
        sb = ttk.Frame(self.root, relief="sunken", padding=(2, 1))
        sb.pack(fill="x", side="bottom")

        self.dht_var = tk.StringVar(value="DHT: Starting...")
        self.activity_var = tk.StringVar(value=f"Ready — Security: {SECURITY_AUDITOR.active_engines_summary()}")
        self.total_down_var = tk.StringVar(value="D: 0.0 B/s")
        self.total_up_var = tk.StringVar(value="U: 0.0 B/s")

        ttk.Label(sb, textvariable=self.dht_var, style="Status.TLabel", width=20).pack(side="left")
        ttk.Separator(sb, orient="vertical").pack(side="left", fill="y", padx=2)
        ttk.Label(sb, textvariable=self.activity_var, style="Status.TLabel").pack(side="left", fill="x", expand=True)

        ttk.Label(sb, textvariable=self.total_up_var, style="Status.TLabel", foreground="#0d47a1", width=18, anchor="e").pack(side="right")
        ttk.Separator(sb, orient="vertical").pack(side="right", fill="y", padx=2)
        ttk.Label(sb, textvariable=self.total_down_var, style="Status.TLabel", foreground="#1b5e20", width=18, anchor="e").pack(side="right")

    def _build_context_menu(self):
        self.menu = tk.Menu(self.root, tearoff=0)
        self.menu.add_command(label="▶ Start / Resume", command=lambda: self.set_paused_selected(False))
        self.menu.add_command(label="⏸ Pause", command=lambda: self.set_paused_selected(True))
        self.menu.add_command(label="⏩ Toggle Sequential Download", command=self.toggle_sequential_selected)
        self.menu.add_separator()
        self.menu.add_command(label="🛡 Run Security & Vulnerability Scan", command=self.run_manual_security_scan)
        self.menu.add_command(label="🏷 Set Label...", command=self.set_label_selected)
        self.menu.add_command(label="📂 Change Download Location...", command=self.move_storage_selected)
        self.menu.add_command(label="📡 Force Re-announce", command=self.force_reannounce_selected)
        self.menu.add_command(label="🔍 Force Re-check Files", command=self.recheck_selected)
        self.menu.add_separator()
        self.menu.add_command(label="📁 Open Containing Folder", command=self.open_selected_folder)
        self.menu.add_command(label="📋 Copy Info Hash", command=self.copy_selected_hash)
        self.menu.add_separator()
        self.menu.add_command(label="✖ Remove", command=lambda: self.remove_selected(delete_files=False))
        self.menu.add_command(label="🗑 Remove and Delete Data", command=lambda: self.remove_selected(delete_files=True))

    def _show_context_menu(self, event):
        row = self.tree.identify_row(event.y)
        if row:
            self.tree.selection_set(row)
            self._on_torrent_select()
            self.menu.tk_popup(event.x_root, event.y_root)

    # ------------------------------------------------------------------
    # Security Scanning Workflows
    # ------------------------------------------------------------------
    def _record_security_findings(self, ih: str, new_findings: list[tuple[str, str, str]], replace: bool = False):
        existing = [] if replace else list(security_reports.get(ih, {}).get("findings", []))
        seen = {(f[0], f[1], f[2]) for f in existing}
        for item in new_findings:
            if item not in seen:
                existing.append(item)
                seen.add(item)

        if any(f[0] in ("HIGH", "MEDIUM", "LOW") for f in existing):
            existing = [f for f in existing if f[0] != "CLEAN"]

        level, badge = summarize_findings(existing)
        security_reports[ih] = {
            "level": level,
            "badge": badge,
            "findings": existing,
            "scanned_at": time.strftime("%H:%M:%S"),
        }

        if level == "HIGH" and self.auto_quarantine_var.get():
            h = handles.get(ih)
            if h and h.is_valid() and not is_paused(h.status()):
                if hasattr(lt, "torrent_flags"):
                    h.unset_flags(lt.torrent_flags.auto_managed)
                h.pause()
                if ih in torrent_meta:
                    torrent_meta[ih]["paused"] = True
                self.persist_state_index()
                self.activity_var.set(f"🚨 Auto-paused high-risk torrent '{h.status().name or ih}' — inspect Security tab!")

    def trigger_background_file_scan(self, ih: str):
        handle = handles.get(ih)
        if not handle or not handle.is_valid() or not handle.status().has_metadata:
            return
        ti = handle.torrent_file()
        save_dir = torrent_meta.get(ih, {}).get("save_path", self._get_target_save_dir())
        magnet_uri = torrent_meta.get(ih, {}).get("magnet", "")
        trackers_list = handle.trackers()

        security_reports.setdefault(ih, {})["badge"] = "🔍 Scanning..."

        def worker():
            findings = []
            if magnet_uri:
                findings.extend(SECURITY_AUDITOR.audit_magnet_uri(magnet_uri))
            findings.extend(SECURITY_AUDITOR.audit_torrent_metadata(ti, trackers_list))
            findings.extend(SECURITY_AUDITOR.scan_downloaded_files(save_dir, ti))
            self.root.after(0, lambda: self._on_scan_complete(ih, findings))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_complete(self, ih: str, findings: list[tuple[str, str, str]]):
        self._record_security_findings(ih, findings, replace=True)
        self._current_security_ih = None
        self.update_details_pane(force_rebuild=True)
        rep = security_reports.get(ih, {})
        self.activity_var.set(f"Security scan finished: {rep.get('badge', 'Done')} ({len(findings)} check item(s))")

    def run_manual_security_scan(self):
        ih, handle = self._get_selected_handle()
        if not ih or not handle:
            messagebox.showinfo("Select Torrent", "Select a torrent in the list first to run a security scan.")
            return
        self.notebook.select(self.tab_security)
        if not handle.status().has_metadata:
            uri = torrent_meta.get(ih, {}).get("magnet", "")
            findings = SECURITY_AUDITOR.audit_magnet_uri(uri) if uri else [("INFO", "Metadata", "Waiting for torrent metadata...")]
            self._record_security_findings(ih, findings, replace=True)
            self.update_details_pane(force_rebuild=True)
            return
        self.activity_var.set(f"Scanning '{handle.status().name}' with {SECURITY_AUDITOR.active_engines_summary()}...")
        self.trigger_background_file_scan(ih)

    def load_custom_yara_file(self):
        path = filedialog.askopenfilename(
            title="Select YARA Rules File (.yar / .yara)",
            filetypes=[("YARA Rules", "*.yar *.yara"), ("All Files", "*.*")],
        )
        if not path:
            return
        ok, msg = SECURITY_AUDITOR.reload_yara_rules(path)
        if ok:
            APP_CONFIG["custom_yara_path"] = path
            save_app_config(APP_CONFIG)
            self.sec_engine_lbl.config(text=f"Engines: {SECURITY_AUDITOR.active_engines_summary()} (+Custom YARA)")
            messagebox.showinfo("YARA Rules Loaded", f"Loaded custom rules:\n{path}")
        else:
            messagebox.showwarning("YARA Notice", msg)

    # ------------------------------------------------------------------
    # Selection, Filtering & Sidebar Helpers
    # ------------------------------------------------------------------
    def _get_selected_handle(self):
        sel = self.tree.selection()
        if not sel:
            return None, None
        ih = sel[0]
        h = handles.get(ih)
        if not h or not h.is_valid():
            return None, None
        return ih, h

    def _on_sidebar_select(self, _event=None):
        sel = self.sidebar.selection()
        if not sel:
            return
        item = sel[0]
        if item in ("cat_header", "lbl_header"):
            return
        self._active_filter = item
        self.refresh_ui(reschedule=False)

    def _on_torrent_select(self):
        ih, h = self._get_selected_handle()
        if h:
            seq = is_sequential(h)
            self.seq_btn.config(text=f"⏩ Sequential: {'ON' if seq else 'OFF'}")
        else:
            self.seq_btn.config(text="⏩ Sequential: OFF")
        self.update_details_pane(force_rebuild=True)

    def _update_sidebar_counts(self, counts: dict, label_counts: dict):
        labels_map = {
            "all": f"All ({counts['all']})",
            "downloading": f"Downloading ({counts['downloading']})",
            "seeding": f"Seeding ({counts['seeding']})",
            "completed": f"Completed ({counts['completed']})",
            "active": f"Active ({counts['active']})",
            "paused": f"Paused ({counts['paused']})",
        }
        for iid, text in labels_map.items():
            if self.sidebar.exists(iid):
                self.sidebar.item(iid, text=text)

        desired_iids = {"label:": f"Unlabeled ({label_counts.get('', 0)})"}
        for lbl_name in sorted(k for k in label_counts if k):
            desired_iids[f"label:{lbl_name}"] = f"{lbl_name} ({label_counts[lbl_name]})"

        for existing in list(self.sidebar.get_children("lbl_header")):
            if existing not in desired_iids:
                if self._active_filter == existing:
                    self._active_filter = "all"
                    self.sidebar.selection_set("all")
                self.sidebar.delete(existing)

        for iid, text in desired_iids.items():
            if self.sidebar.exists(iid):
                self.sidebar.item(iid, text=text)
            else:
                self.sidebar.insert("lbl_header", "end", iid=iid, text=text)

    # ------------------------------------------------------------------
    # State Persistence & Partial File Detection
    # ------------------------------------------------------------------
    def persist_state_index(self):
        snapshot = {}
        for ih, handle in list(handles.items()):
            if not handle.is_valid():
                continue
            s = handle.status()
            meta = torrent_meta.get(ih, {}).copy()
            meta["name"] = s.name or meta.get("name", "")
            meta["paused"] = is_paused(s)
            meta["sequential"] = is_sequential(handle, s)
            meta.setdefault("save_path", self._get_target_save_dir())
            meta.setdefault("label", "")
            snapshot[ih] = meta
        try:
            with open(STATE_INDEX_FILE, "w", encoding="utf-8") as f:
                json.dump(snapshot, f, indent=2)
        except Exception as e:
            print(f"Failed saving state index: {e}")

    def request_resume_data(self):
        for ih, handle in list(handles.items()):
            if handle.is_valid() and handle.status().has_metadata:
                try:
                    handle.save_resume_data()
                except Exception:
                    pass

    def process_alerts(self):
        for alert in ses.pop_alerts():
            if isinstance(alert, lt.metadata_received_alert):
                handle = alert.handle
                if handle.is_valid():
                    ih = get_info_hash(handle)
                    ti = handle.torrent_file()
                    if ti:
                        saved_torrent = save_torrent_metadata_file(ih, ti)
                        meta = torrent_meta.setdefault(ih, {})
                        meta["torrent_file"] = saved_torrent
                        meta["name"] = ti.name()
                        save_dir = meta.get("save_path", self._get_target_save_dir())
                        self.persist_state_index()

                        meta_findings = SECURITY_AUDITOR.audit_torrent_metadata(ti, handle.trackers())
                        self._record_security_findings(ih, meta_findings, replace=False)

                        existing, total = inspect_existing_disk_data(ti, save_dir)
                        if existing > 0:
                            self.activity_var.set(
                                f"Found {fmt_bytes(existing)} / {fmt_bytes(total)} on disk for '{ti.name()}' — verifying parts..."
                            )
                            handle.force_recheck()

                        if self._current_files_ih == ih or self._current_security_ih == ih:
                            self.update_details_pane(force_rebuild=True)

            elif isinstance(alert, lt.torrent_finished_alert):
                handle = alert.handle
                if handle.is_valid():
                    ih = get_info_hash(handle)
                    self.activity_var.set(f"Download finished for '{handle.status().name}' — running security scan...")
                    self.trigger_background_file_scan(ih)

            elif isinstance(alert, lt.torrent_checked_alert):
                handle = alert.handle
                if handle.is_valid():
                    s = handle.status()
                    pct = s.progress * 100.0
                    self.activity_var.set(
                        f"Scan complete for '{s.name}': {pct:.1f}% verified on disk — {'resuming download' if pct < 100 else 'complete'}."
                    )
                    self.persist_state_index()

            elif isinstance(alert, lt.storage_moved_alert):
                handle = alert.handle
                if handle.is_valid():
                    ih = get_info_hash(handle)
                    new_path = alert.storage_path() if callable(getattr(alert, "storage_path", None)) else getattr(alert, "path", "")
                    if new_path and ih in torrent_meta:
                        torrent_meta[ih]["save_path"] = new_path
                        self.persist_state_index()
                    self.activity_var.set(f"Moved files for '{handle.status().name}' to {new_path}")

            elif isinstance(alert, lt.save_resume_data_alert):
                handle = alert.handle
                if handle.is_valid():
                    ih = get_info_hash(handle)
                    resume_path = STATE_DIR / f"{ih}.fastresume"
                    try:
                        if hasattr(lt, "write_resume_data_buf"):
                            buf = lt.write_resume_data_buf(alert.params)
                        else:
                            buf = lt.bencode(alert.resume_data)
                        with open(resume_path, "wb") as f:
                            f.write(buf)
                    except Exception as e:
                        print(f"Failed writing fastresume for {ih}: {e}")

    def restore_saved_torrents(self):
        if not STATE_INDEX_FILE.exists():
            return
        try:
            with open(STATE_INDEX_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
        except Exception:
            return

        restored_count = 0
        for ih, meta in saved.items():
            torrent_path = meta.get("torrent_file", "")
            magnet_uri = meta.get("magnet", "")
            was_paused = bool(meta.get("paused", False))
            was_seq = bool(meta.get("sequential", False))
            save_dir = meta.get("save_path") or self._get_target_save_dir()
            os.makedirs(save_dir, exist_ok=True)

            try:
                if torrent_path and os.path.exists(torrent_path):
                    ti = lt.torrent_info(torrent_path)
                    resume_path = STATE_DIR / f"{ih}.fastresume"
                    params = None

                    if resume_path.exists():
                        try:
                            with open(resume_path, "rb") as rf:
                                rbuf = rf.read()
                            if hasattr(lt, "read_resume_data"):
                                params = lt.read_resume_data(rbuf)
                            else:
                                params = lt.add_torrent_params()
                                params.resume_data = rbuf
                        except Exception:
                            params = None

                    if params is None:
                        params = lt.add_torrent_params()

                    params.ti = ti
                    params.save_path = save_dir

                    if hasattr(lt, "torrent_flags"):
                        if was_paused:
                            params.flags |= lt.torrent_flags.paused
                            params.flags &= ~lt.torrent_flags.auto_managed
                        else:
                            params.flags &= ~lt.torrent_flags.paused
                            params.flags |= lt.torrent_flags.auto_managed
                        if was_seq:
                            params.flags |= lt.torrent_flags.sequential_download

                    handle = ses.add_torrent(params)
                    actual_ih = get_info_hash(handle)
                    handles[actual_ih] = handle
                    meta["save_path"] = save_dir
                    torrent_meta[actual_ih] = meta

                    findings = []
                    if magnet_uri:
                        findings.extend(SECURITY_AUDITOR.audit_magnet_uri(magnet_uri))
                    findings.extend(SECURITY_AUDITOR.audit_torrent_metadata(ti, handle.trackers()))
                    self._record_security_findings(actual_ih, findings, replace=True)

                    existing, total = inspect_existing_disk_data(ti, save_dir)
                    if existing > 0:
                        self.activity_var.set(
                            f"Scanning partial file '{ti.name()}' ({fmt_bytes(existing)} / {fmt_bytes(total)})..."
                        )
                        handle.force_recheck()

                    restored_count += 1

                elif magnet_uri:
                    self.add_magnet(magnet_uri, save_dir=save_dir, start_paused=was_paused, sequential=was_seq, label=meta.get("label", ""))
                    restored_count += 1

            except Exception as e:
                print(f"Failed restoring {ih}: {e}")

        if restored_count:
            self.activity_var.set(f"Restored {restored_count} download(s) — scanning existing file parts...")

    def on_close(self):
        self.activity_var.set("Saving progress and resume state...")
        self.root.update_idletasks()
        self.persist_state_index()
        self.request_resume_data()

        deadline = time.time() + 1.5
        while time.time() < deadline:
            self.process_alerts()
            time.sleep(0.05)

        self.root.destroy()

    # ------------------------------------------------------------------
    # Save Directory Controls & Adding Torrents
    # ------------------------------------------------------------------
    def choose_next_save_dir(self):
        chosen = filedialog.askdirectory(
            initialdir=self.next_save_dir.get() or SYSTEM_DOWNLOADS_DIR,
            title="Choose Download Directory",
        )
        if chosen:
            self.next_save_dir.set(chosen)
            APP_CONFIG["default_save_dir"] = chosen
            save_app_config(APP_CONFIG)
            self.activity_var.set(f"Default save folder changed to: {chosen}")

    def reset_save_dir_to_downloads(self):
        self.next_save_dir.set(SYSTEM_DOWNLOADS_DIR)
        APP_CONFIG["default_save_dir"] = SYSTEM_DOWNLOADS_DIR
        save_app_config(APP_CONFIG)
        self.activity_var.set(f"Save folder reset to Windows Downloads: {SYSTEM_DOWNLOADS_DIR}")

    def _get_target_save_dir(self) -> str:
        d = self.next_save_dir.get().strip() or SYSTEM_DOWNLOADS_DIR
        os.makedirs(d, exist_ok=True)
        return d

    def add_magnet(self, uri: str, save_dir: str = None, start_paused: bool = False, sequential: bool = False, label: str = "") -> bool:
        uri = uri.strip()
        if not uri.startswith("magnet:?"):
            return False

        target_dir = save_dir or self._get_target_save_dir()
        params = lt.parse_magnet_uri(uri)
        params.save_path = target_dir

        if hasattr(lt, "torrent_flags"):
            if start_paused:
                params.flags |= lt.torrent_flags.paused
                params.flags &= ~lt.torrent_flags.auto_managed
            else:
                params.flags &= ~lt.torrent_flags.paused
                params.flags |= lt.torrent_flags.auto_managed
            if sequential:
                params.flags |= lt.torrent_flags.sequential_download

        handle = ses.add_torrent(params)
        ih = get_info_hash(handle)

        if ih in handles and handles[ih].is_valid():
            self.activity_var.set("Magnet already in list — re-checking existing parts on disk...")
            handles[ih].force_recheck()
            return True

        handles[ih] = handle
        meta = torrent_meta.setdefault(ih, {})
        meta["magnet"] = uri
        meta["paused"] = start_paused
        meta["sequential"] = sequential
        meta["save_path"] = target_dir
        meta["label"] = label
        self.persist_state_index()

        uri_findings = SECURITY_AUDITOR.audit_magnet_uri(uri)
        if not uri_findings:
            uri_findings = [("CLEAN", "Magnet URI", "Magnet link format and trackers passed initial checks.")]
        self._record_security_findings(ih, uri_findings, replace=True)
        return True

    def add_torrent_file(self, path: str, save_dir: str = None):
        target_dir = save_dir or self._get_target_save_dir()
        ti = lt.torrent_info(path)
        params = lt.add_torrent_params()
        params.ti = ti
        params.save_path = target_dir

        if hasattr(lt, "torrent_flags"):
            params.flags &= ~lt.torrent_flags.paused
            params.flags |= lt.torrent_flags.auto_managed

        handle = ses.add_torrent(params)
        ih = get_info_hash(handle)
        handles[ih] = handle

        saved_torrent = save_torrent_metadata_file(ih, ti)
        torrent_meta[ih] = {
            "magnet": torrent_meta.get(ih, {}).get("magnet", ""),
            "torrent_file": saved_torrent,
            "name": ti.name(),
            "paused": False,
            "sequential": False,
            "save_path": target_dir,
            "label": torrent_meta.get(ih, {}).get("label", ""),
        }
        self.persist_state_index()

        meta_findings = SECURITY_AUDITOR.audit_torrent_metadata(ti, handle.trackers())
        self._record_security_findings(ih, meta_findings, replace=True)

        existing, total = inspect_existing_disk_data(ti, target_dir)
        if existing > 0:
            self.activity_var.set(
                f"Found {fmt_bytes(existing)} / {fmt_bytes(total)} in '{target_dir}' for '{ti.name()}' — checking parts..."
            )
            handle.force_recheck()

    def add_from_textbox(self):
        raw = self.magnet_box.get("1.0", "end").strip()
        if not raw:
            return
        added = 0
        for line in raw.splitlines():
            try:
                if self.add_magnet(line):
                    added += 1
            except Exception as e:
                messagebox.showerror("Invalid Magnet", f"Could not add magnet link:\n{e}")
        if added:
            self.magnet_box.delete("1.0", "end")
            self.refresh_ui(reschedule=False)

    def upload_files(self):
        paths = filedialog.askopenfilenames(
            title="Select .torrent or Magnet .txt File",
            filetypes=[("Torrent / Magnet List", "*.torrent *.txt"), ("All Files", "*.*")],
        )
        for path in paths:
            try:
                if path.lower().endswith(".torrent"):
                    self.add_torrent_file(path)
                else:
                    with open(path, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            self.add_magnet(line)
            except Exception as e:
                messagebox.showerror("File Error", f"Failed to load {os.path.basename(path)}:\n{e}")
        self.refresh_ui(reschedule=False)

    def open_create_torrent(self):
        CreateTorrentDialog(self.root, default_dir=self._get_target_save_dir(), on_created_callback=self.add_torrent_file)

    def set_paused_selected(self, pause: bool):
        ih, handle = self._get_selected_handle()
        if not handle:
            return
        if hasattr(lt, "torrent_flags"):
            handle.unset_flags(lt.torrent_flags.auto_managed)
        if pause:
            handle.pause()
        else:
            handle.resume()
        if ih in torrent_meta:
            torrent_meta[ih]["paused"] = pause
        self.persist_state_index()
        self.request_resume_data()
        self.refresh_ui(reschedule=False)

    def toggle_sequential_selected(self):
        ih, handle = self._get_selected_handle()
        if not handle:
            return
        new_state = not is_sequential(handle)
        set_sequential_flag(handle, new_state)
        if ih in torrent_meta:
            torrent_meta[ih]["sequential"] = new_state
        self.seq_btn.config(text=f"⏩ Sequential: {'ON' if new_state else 'OFF'}")
        self.activity_var.set(f"Sequential download {'enabled' if new_state else 'disabled'} for '{handle.status().name}'")
        self.persist_state_index()
        self.update_details_pane()

    def set_label_selected(self):
        ih, handle = self._get_selected_handle()
        if not handle:
            return
        current = torrent_meta.get(ih, {}).get("label", "")
        new_lbl = simpledialog.askstring(
            "Set Torrent Label",
            "Enter a label (e.g. Movies, Software, Games) or leave blank to clear:",
            initialvalue=current,
            parent=self.root,
        )
        if new_lbl is None:
            return
        torrent_meta.setdefault(ih, {})["label"] = new_lbl.strip()
        self.persist_state_index()
        self.refresh_ui(reschedule=False)

    def move_storage_selected(self):
        ih, handle = self._get_selected_handle()
        if not handle:
            return
        cur_dir = torrent_meta.get(ih, {}).get("save_path", self._get_target_save_dir())
        new_dir = filedialog.askdirectory(initialdir=cur_dir, title="Choose New Save Folder")
        if not new_dir or os.path.normpath(new_dir) == os.path.normpath(cur_dir):
            return
        handle.move_storage(new_dir)
        torrent_meta.setdefault(ih, {})["save_path"] = new_dir
        self.persist_state_index()
        self.activity_var.set(f"Moving storage to {new_dir}...")
        self.update_details_pane()

    def open_selected_folder(self):
        ih, handle = self._get_selected_handle()
        if not handle:
            open_path(self._get_target_save_dir())
            return
        save_dir = torrent_meta.get(ih, {}).get("save_path", self._get_target_save_dir())
        name = handle.status().name
        target = os.path.join(save_dir, name) if name else save_dir
        open_path(target if os.path.exists(target) else save_dir)

    def recheck_selected(self):
        ih, handle = self._get_selected_handle()
        if handle:
            handle.force_recheck()
            self.activity_var.set(f"Scanning disk parts for '{handle.status().name or ih}'...")
            self.refresh_ui(reschedule=False)

    def remove_selected(self, delete_files: bool = False):
        ih, handle = self._get_selected_handle()
        if not ih:
            return
        if delete_files and not messagebox.askyesno("Delete Data", "Remove torrent and permanently delete downloaded files?"):
            return
        handles.pop(ih, None)
        torrent_meta.pop(ih, None)
        security_reports.pop(ih, None)
        if handle and handle.is_valid():
            ses.remove_torrent(handle, 1 if delete_files else 0)

        for ext in (".torrent", ".fastresume"):
            p = STATE_DIR / f"{ih}{ext}"
            if p.exists():
                try:
                    p.unlink()
                except OSError:
                    pass

        self.persist_state_index()
        if self.tree.exists(ih):
            self.tree.delete(ih)
        self.update_details_pane(force_rebuild=True)

    def copy_selected_hash(self):
        ih, _ = self._get_selected_handle()
        if ih:
            self.root.clipboard_clear()
            self.root.clipboard_append(ih)

    # ------------------------------------------------------------------
    # Selective File Downloading & Trackers
    # ------------------------------------------------------------------
    def _toggle_clicked_file(self, event):
        row = self.files_tree.identify_row(event.y)
        if not row:
            return
        ih, handle = self._get_selected_handle()
        if not handle or not handle.status().has_metadata:
            return
        idx = int(row)
        cur_prio = handle.file_priority(idx)
        new_prio = 4 if cur_prio == 0 else 0
        handle.file_priority(idx, new_prio)
        self.request_resume_data()
        self.update_details_pane(force_rebuild=True)

    def set_selected_files_priority(self, prio: int):
        ih, handle = self._get_selected_handle()
        if not handle or not handle.status().has_metadata:
            return
        selected_rows = self.files_tree.selection()
        if not selected_rows:
            return
        for row in selected_rows:
            handle.file_priority(int(row), prio)
        self.request_resume_data()
        self.update_details_pane(force_rebuild=True)

    def set_all_files_priority(self, prio: int):
        ih, handle = self._get_selected_handle()
        if not handle or not handle.status().has_metadata:
            return
        ti = handle.torrent_file()
        if not ti:
            return
        num = ti.files().num_files()
        if hasattr(handle, "prioritize_files"):
            handle.prioritize_files([prio] * num)
        else:
            for i in range(num):
                handle.file_priority(i, prio)
        self.request_resume_data()
        self.update_details_pane(force_rebuild=True)

    def open_selected_subfile(self):
        ih, handle = self._get_selected_handle()
        if not handle or not handle.status().has_metadata:
            return
        sel = self.files_tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        ti = handle.torrent_file()
        save_dir = torrent_meta.get(ih, {}).get("save_path", self._get_target_save_dir())
        fpath = os.path.join(save_dir, ti.files().file_path(idx))
        open_path(fpath)

    def add_trackers_dialog(self):
        ih, handle = self._get_selected_handle()
        if not handle:
            return
        raw = simpledialog.askstring(
            "Add Trackers",
            "Enter tracker URL(s) separated by spaces or commas:",
            parent=self.root,
        )
        if not raw:
            return
        urls = [u.strip() for u in raw.replace(",", " ").split() if u.strip()]
        existing_count = len(handle.trackers())
        for offset, url in enumerate(urls):
            entry = lt.announce_entry(url)
            entry.tier = existing_count + offset
            handle.add_tracker(entry)
        handle.force_reannounce()
        self.activity_var.set(f"Added {len(urls)} tracker(s) and announced.")
        self.update_details_pane(force_rebuild=True)

    def remove_selected_tracker(self):
        ih, handle = self._get_selected_handle()
        if not handle:
            return
        sel = self.trackers_tree.selection()
        if not sel:
            return
        target_url = self.trackers_tree.item(sel[0], "values")[0]
        kept = []
        for tr in handle.trackers():
            url = tr["url"] if isinstance(tr, dict) else tr.url
            tier = tr["tier"] if isinstance(tr, dict) else tr.tier
            if url != target_url:
                ae = lt.announce_entry(url)
                ae.tier = tier
                kept.append(ae)
        handle.replace_trackers(kept)
        self.activity_var.set(f"Removed tracker: {target_url}")
        self.update_details_pane(force_rebuild=True)

    def force_reannounce_selected(self):
        ih, handle = self._get_selected_handle()
        if not handle:
            return
        handle.force_reannounce()
        if hasattr(handle, "force_dht_announce"):
            handle.force_dht_announce()
        self.activity_var.set(f"Forced tracker & DHT re-announce for '{handle.status().name or ih}'")
        self.update_details_pane(force_rebuild=True)

    # ------------------------------------------------------------------
    # Bottom Details Pane Refresh
    # ------------------------------------------------------------------
    def update_details_pane(self, force_rebuild: bool = False):
        ih, handle = self._get_selected_handle()
        if not handle:
            self._current_files_ih = None
            self._current_trackers_ih = None
            self._current_security_ih = None
            for v in self.gen_vars.values():
                v.set("-")
            for tree in (self.files_tree, self.peers_tree, self.trackers_tree, self.security_tree):
                tree.delete(*tree.get_children())
            return

        s = handle.status()
        save_dir = torrent_meta.get(ih, {}).get("save_path", self._get_target_save_dir())

        dl = s.all_time_download
        ul = s.all_time_upload
        ratio = f"{(ul / dl):.3f}" if dl > 0 else "0.000"
        leechers = max(0, s.num_peers - s.num_seeds)
        seeds_str = f"{s.num_seeds} of {s.num_complete} connected" if s.num_complete >= 0 else f"{s.num_seeds} connected"
        peers_str = f"{leechers} of {s.num_incomplete} connected" if s.num_incomplete >= 0 else f"{leechers} connected"

        self.gen_vars["downloaded"].set(fmt_bytes(dl))
        self.gen_vars["uploaded"].set(fmt_bytes(ul))
        self.gen_vars["ratio"].set(ratio)
        self.gen_vars["down_speed"].set(fmt_speed(s.download_rate) or "0.0 B/s")
        self.gen_vars["up_speed"].set(fmt_speed(s.upload_rate) or "0.0 B/s")
        self.gen_vars["seeds"].set(seeds_str)
        self.gen_vars["peers"].set(peers_str)
        self.gen_vars["eta"].set(fmt_eta(s.total_wanted - s.total_wanted_done, s.download_rate, s.progress))
        self.gen_vars["order_mode"].set("Sequential (First-to-Last)" if is_sequential(handle, s) else "Rarest-First (Standard)")
        self.gen_vars["save_as"].set(os.path.join(save_dir, s.name) if s.name else save_dir)
        self.gen_vars["hash"].set(ih.upper())

        ti = handle.torrent_file() if s.has_metadata else None
        if ti:
            existing, total = inspect_existing_disk_data(ti, save_dir)
            self.gen_vars["disk_status"].set(
                f"{fmt_bytes(existing)} / {fmt_bytes(total)} on disk ({s.progress * 100:.1f}% verified)"
            )
        else:
            self.gen_vars["disk_status"].set("Waiting for metadata...")

        current_tab = self.notebook.index(self.notebook.select())

        if current_tab == 1:
            if force_rebuild or self._current_files_ih != ih:
                self.files_tree.delete(*self.files_tree.get_children())
                self._current_files_ih = ih

            if ti:
                fs = ti.files()
                prog = handle.file_progress()
                priorities = handle.get_file_priorities() if hasattr(handle, "get_file_priorities") else [
                    handle.file_priority(i) for i in range(fs.num_files())
                ]
                for i in range(fs.num_files()):
                    fsize = fs.file_size(i)
                    fdone = prog[i] if i < len(prog) else 0
                    fpct = (fdone / fsize) if fsize > 0 else 1.0
                    prio = priorities[i] if i < len(priorities) else 4
                    want_mark = "☐" if prio == 0 else "☑"
                    prio_label = PRIORITY_MAP.get(prio, f"Custom ({prio})")
                    tag = ("skipped",) if prio == 0 else ()
                    vals = (want_mark, fs.file_path(i), fmt_bytes(fsize), make_progress_bar(fpct, width=8), prio_label)
                    iid = str(i)
                    if self.files_tree.exists(iid):
                        self.files_tree.item(iid, values=vals, tags=tag)
                    else:
                        self.files_tree.insert("", "end", iid=iid, values=vals, tags=tag)

        elif current_tab == 2:
            self.peers_tree.delete(*self.peers_tree.get_children())
            try:
                for p in handle.get_peer_info():
                    ip_str = f"{p.ip[0]}:{p.ip[1]}"
                    client = p.client.decode("utf-8", errors="ignore") if isinstance(p.client, bytes) else str(p.client)
                    self.peers_tree.insert("", "end", values=(
                        ip_str,
                        client or "Unknown",
                        f"{p.progress * 100:.1f}%",
                        fmt_speed(p.down_speed),
                        fmt_speed(p.up_speed),
                    ))
            except Exception:
                pass

        elif current_tab == 3:
            if force_rebuild or self._current_trackers_ih != ih:
                self.trackers_tree.delete(*self.trackers_tree.get_children())
                self._current_trackers_ih = ih
            try:
                tr_list = handle.trackers()
                if len(self.trackers_tree.get_children()) != len(tr_list):
                    self.trackers_tree.delete(*self.trackers_tree.get_children())
                for idx_t, tr in enumerate(tr_list):
                    url = tr["url"] if isinstance(tr, dict) else tr.url
                    tier = tr["tier"] if isinstance(tr, dict) else tr.tier
                    msg = tr.get("message", "") if isinstance(tr, dict) else getattr(tr, "message", "")
                    iid = f"tr_{idx_t}"
                    vals = (url, tier, msg or "Working")
                    if self.trackers_tree.exists(iid):
                        self.trackers_tree.item(iid, values=vals)
                    else:
                        self.trackers_tree.insert("", "end", iid=iid, values=vals)
            except Exception:
                pass

        elif current_tab == 4:
            if force_rebuild or self._current_security_ih != ih:
                self.security_tree.delete(*self.security_tree.get_children())
                self._current_security_ih = ih
                rep = security_reports.get(ih, {})
                for sev, cat, detail in rep.get("findings", []):
                    self.security_tree.insert("", "end", values=(sev, cat, detail), tags=(sev,))

    # ------------------------------------------------------------------
    # Main UI Loop
    # ------------------------------------------------------------------
    def _matches_filter(self, paused: bool, state_text: str, progress: float, down_rate: float, up_rate: float, label: str, name: str) -> bool:
        query = self.search_var.get().strip().lower()
        if query and query not in name.lower() and query not in label.lower():
            return False

        f = self._active_filter
        if f == "all":
            return True
        if f == "downloading":
            return (not paused) and progress < 1.0
        if f == "seeding":
            return (not paused) and (progress >= 1.0 or state_text in ("Seeding", "Finished"))
        if f == "completed":
            return progress >= 1.0
        if f == "active":
            return (not paused) and (down_rate > 0 or up_rate > 0)
        if f == "paused":
            return paused
        if f.startswith("label:"):
            return label == f[6:]
        return True

    def refresh_ui(self, reschedule: bool = True):
        self.process_alerts()

        now = time.time()
        if handles and (now - self._last_state_save) >= 15.0:
            self._last_state_save = now
            self.persist_state_index()
            self.request_resume_data()

        total_down = 0
        total_up = 0
        counts = {"all": 0, "downloading": 0, "seeding": 0, "completed": 0, "active": 0, "paused": 0}
        label_counts = {"": 0}
        visible_idx = 0

        for ih, handle in list(handles.items()):
            if not handle.is_valid():
                continue
            s = handle.status()
            paused = is_paused(s)
            idx = int(s.state)
            state_text = "Paused" if paused else (STATE_LABELS[idx] if 0 <= idx < len(STATE_LABELS) else "Active")
            label = torrent_meta.get(ih, {}).get("label", "")
            display_name = s.name or f"[Fetching metadata] {ih[:12]}..."
            sec_rep = security_reports.get(ih, {})
            sec_badge = sec_rep.get("badge", "⏳ Pending")
            sec_level = sec_rep.get("level", "CLEAN")

            total_down += s.download_rate
            total_up += s.upload_rate

            counts["all"] += 1
            if paused:
                counts["paused"] += 1
            elif s.progress < 1.0:
                counts["downloading"] += 1
            if (not paused) and (s.progress >= 1.0 or state_text in ("Seeding", "Finished")):
                counts["seeding"] += 1
            if s.progress >= 1.0:
                counts["completed"] += 1
            if (not paused) and (s.download_rate > 0 or s.upload_rate > 0):
                counts["active"] += 1
            label_counts[label] = label_counts.get(label, 0) + 1

            if not self._matches_filter(paused, state_text, s.progress, s.download_rate, s.upload_rate, label, display_name):
                if self.tree.exists(ih):
                    self.tree.detach(ih)
                continue

            visible_idx += 1
            leechers = max(0, s.num_peers - s.num_seeds)
            seeds_col = f"{s.num_seeds} ({s.num_complete})" if s.num_complete >= 0 else f"{s.num_seeds}"
            peers_col = f"{leechers} ({s.num_incomplete})" if s.num_incomplete >= 0 else f"{leechers}"

            values = (
                visible_idx,
                display_name,
                label,
                sec_badge,
                fmt_bytes(s.total_wanted) if s.total_wanted > 0 else "?",
                make_progress_bar(s.progress),
                state_text,
                seeds_col,
                peers_col,
                fmt_speed(s.download_rate),
                fmt_speed(s.upload_rate),
                fmt_eta(s.total_wanted - s.total_wanted_done, s.download_rate, s.progress),
            )

            if sec_level == "HIGH":
                tag = "high_risk"
            elif paused:
                tag = "paused"
            elif state_text in ("Checking", "Checking resume"):
                tag = "checking"
            elif state_text in ("Seeding", "Finished"):
                tag = "seeding"
            elif state_text == "Fetching metadata":
                tag = "metadata"
            else:
                tag = "downloading"

            if self.tree.exists(ih):
                self.tree.reattach(ih, "", visible_idx - 1)
                self.tree.item(ih, values=values, tags=(tag,))
            else:
                self.tree.insert("", visible_idx - 1, iid=ih, values=values, tags=(tag,))

        self._update_sidebar_counts(counts, label_counts)

        try:
            dht_nodes = ses.status().dht_nodes
            self.dht_var.set(f"DHT: {dht_nodes} nodes")
        except Exception:
            self.dht_var.set("DHT: Active")

        self.total_down_var.set(f"D: {fmt_bytes(total_down)}/s")
        self.total_up_var.set(f"U: {fmt_bytes(total_up)}/s")

        self.update_details_pane(force_rebuild=False)

        if reschedule:
            self.root.after(1000, self.refresh_ui)


if __name__ == "__main__":
    root = tk.Tk()
    MyTorrentDldShieldApp(root)
    root.mainloop()