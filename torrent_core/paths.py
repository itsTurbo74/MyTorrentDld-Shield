"""
Path safety, system-folder protection, and Quarantine directory management.
"""

import os
from pathlib import Path
import re
import sys

APP_NAME = "MyTorrentDld-Shield"
APP_VERSION = "2.0.0"
APP_USER_MODEL_ID = "CodeLogic.MyTorrentDldShield.2.0.0"

SYSTEM_DOWNLOADS_DIR = str(Path.home() / "Downloads")
LEGACY_STATE_DIR = Path.home() / ".utorrent_python_state"
STATE_DIR = LEGACY_STATE_DIR if LEGACY_STATE_DIR.exists() else (Path.home() / ".mytorrentdld_shield_state")
QUARANTINE_ROOT_DIR = STATE_DIR / "Quarantine"
STATE_INDEX_FILE = STATE_DIR / "torrents.json"
CONFIG_FILE = STATE_DIR / "config.json"
CACHED_ICON_ICO = STATE_DIR / "mytorrentdld_shield_v2.ico"

os.makedirs(SYSTEM_DOWNLOADS_DIR, exist_ok=True)
os.makedirs(STATE_DIR, exist_ok=True)
os.makedirs(QUARANTINE_ROOT_DIR, exist_ok=True)

# Executable, script, shortcut, and binary extensions blocked from direct launch
BLOCKED_LAUNCH_EXTS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".psm1", ".psd1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".msi", ".msp", ".com", ".pif", ".lnk", ".url", ".reg",
    ".dll", ".sys", ".drv", ".ocx", ".cpl",
    ".jar", ".apk", ".appimage", ".deb", ".rpm", ".sh", ".bash", ".zsh",
    ".iso", ".img", ".vhd", ".vhdx", ".vmdk",
}

HIGH_RISK_PROGRAM_EXTS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".psm1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".msi", ".msp", ".com", ".pif", ".lnk", ".reg",
    ".dll", ".sys", ".jar", ".apk", ".sh",
}

MEDIUM_RISK_CONTAINER_EXTS = {
    ".iso", ".img", ".vhd", ".vhdx", ".ovf", ".ova",
}


def get_quarantine_dir(info_hash: str) -> str:
    """Return an isolated quarantine folder for a given torrent info_hash."""
    safe_ih = re.sub(r"[^a-fA-F0-9]", "", info_hash.lower()) or "unknown"
    qdir = QUARANTINE_ROOT_DIR / safe_ih
    qdir.mkdir(parents=True, exist_ok=True)
    return str(qdir)


def _get_blocked_system_roots() -> list[Path]:
    """Build list of sensitive OS and application directories that cannot be used as save paths."""
    blocked: list[Path] = []
    home = Path.home().resolve()

    # Block state & quarantine directories from being chosen as user save destinations
    blocked.append(STATE_DIR.resolve())
    blocked.append(QUARANTINE_ROOT_DIR.resolve())

    if sys.platform.startswith("win"):
        sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
        win_dir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        pf86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        pdata = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        appdata = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
        localappdata = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))

        candidates = [
            Path(sys_drive),
            win_dir,
            pf,
            pf86,
            pdata,
            home.parent,  # C:\Users
            appdata,
            localappdata,
        ]
        for c in candidates:
            try:
                blocked.append(c.resolve())
            except OSError:
                pass
    else:
        for p in ("/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/sbin", "/sys", "/usr", "/var"):
            try:
                blocked.append(Path(p).resolve())
            except OSError:
                pass

    return blocked


def validate_save_directory(path_str: str) -> tuple[bool, str]:
    """
    Validate that a user-selected save directory is not a drive root or OS system directory.
    Returns (is_valid, error_or_normalized_path).
    """
    if not path_str or not str(path_str).strip():
        return False, "Save directory cannot be empty."

    try:
        target = Path(path_str).expanduser().resolve()
    except Exception as e:
        return False, f"Invalid directory path: {e}"

    # Block filesystem / drive roots (e.g., C:\, D:\, /)
    if target.parent == target:
        return False, f"Cannot save directly to drive root '{target}'. Choose a subfolder such as Downloads."

    blocked_roots = _get_blocked_system_roots()
    for root in blocked_roots:
        if root.parent == root:
            # Already checked drive roots above; don't block C:\Users\Name\Downloads just because C:\ is a root
            continue
        if target == root or root in target.parents:
            # Allow user's own home subdirectories (like Downloads/Desktop/Documents), while blocking C:\Users root & AppData
            if root == Path.home().resolve().parent and (target == Path.home().resolve() or Path.home().resolve() in target.parents):
                continue
            return False, f"Blocked system directory '{target}'. Choose a user folder such as Downloads."

    # Also block user profile root itself (e.g. C:\Users\Alice) — require a subfolder like Downloads
    if target == Path.home().resolve():
        return False, f"Cannot save directly to your user profile root '{target}'. Choose a subfolder like Downloads."

    return True, str(target)


def validate_relative_member_path(rel_path: str, base_dir: str) -> tuple[bool, str]:
    """
    Strictly validate a torrent entry or archive member relative path against path-traversal
    and Windows special-path attacks. Returns (is_safe, reason).
    """
    if not rel_path or "\x00" in rel_path:
        return False, "Empty or null-byte path entry."

    norm_slash = rel_path.replace("\\", "/")

    # Reject leading slashes or UNC paths
    if norm_slash.startswith("/") or rel_path.startswith("\\"):
        return False, f"Absolute or UNC path rejected: {rel_path}"

    # Reject Windows drive letters or Alternate Data Streams (e.g., C:foo or file.txt:Zone.Identifier)
    if ":" in norm_slash:
        return False, f"Drive prefix or colon stream rejected: {rel_path}"

    parts = [p for p in norm_slash.split("/") if p != ""]
    if not parts:
        return False, f"Empty path segments in: {rel_path}"

    for part in parts:
        if part in (".", ".."):
            return False, f"Path traversal segment ('{part}') rejected in: {rel_path}"

    try:
        base_resolved = Path(base_dir).resolve()
        candidate = (base_resolved / Path(*parts)).resolve()
        if candidate != base_resolved and base_resolved not in candidate.parents:
            return False, f"Path escapes destination folder: {rel_path}"
    except Exception as e:
        return False, f"Unresolvable path '{rel_path}': {e}"

    return True, "OK"


def validate_torrent_file_paths(file_paths: list[str], torrent_name: str, base_dir: str) -> tuple[bool, str]:
    """Validate torrent root name and every file entry before any bytes are written."""
    if torrent_name:
        ok, reason = validate_relative_member_path(torrent_name, base_dir)
        if not ok:
            return False, f"Malicious torrent name: {reason}"

    if not file_paths:
        return False, "Torrent contains zero files."

    for fp in file_paths:
        ok, reason = validate_relative_member_path(fp, base_dir)
        if not ok:
            return False, reason

    return True, "All torrent paths verified inside target directory."


def is_blocked_program_file(file_path: str) -> bool:
    """Return True if file extension is an executable, script, shortcut, or disk image."""
    _, ext = os.path.splitext(os.path.basename(file_path).lower())
    return ext in BLOCKED_LAUNCH_EXTS
