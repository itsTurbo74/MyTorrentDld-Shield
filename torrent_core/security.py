"""
Security & Vulnerability Auditing Module for MyTorrentDld-Shield v2.
- Pure-Python thread-safe data structures (never touches libtorrent objects on worker threads).
- Pre-download magnet & torrent metadata auditing (treats executables/scripts as HIGH risk).
- Deep archive inspection (.zip, .tar*, .7z, .rar) including Zip-Slip path traversal detection.
- Chunked head+tail YARA scanning for files > 200 MB (no silent big-video skips).
- Newest Windows Defender Platform MpCmdRun.exe discovery with dynamic size-based timeouts.
- Explicit SCAN_FAILED status whenever an antivirus engine fails or is unavailable.
"""

from dataclasses import dataclass, field
import glob
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import time
from urllib.parse import unquote, urlparse
import zipfile

from torrent_core.paths import (
    HIGH_RISK_PROGRAM_EXTS,
    MEDIUM_RISK_CONTAINER_EXTS,
    validate_relative_member_path,
)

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

SECURITY_DISCLAIMER = (
    "Security Notice: Built-in checks provide heuristic hints and local AV scans — "
    "not a guarantee or full real-time antivirus replacement."
)

# Tuned YARA rules avoiding noisy single-API false positives while catching real droppers/overlays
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
        description = "Windows Shortcut (.lnk) invoking cmd, powershell, mshta, or bitsadmin"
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

rule Embedded_PE_Header_In_Media_Or_Document {
    meta:
        description = "Windows PE executable header (MZ + PE\\0\\0) embedded inside non-executable file"
        severity = "HIGH"
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        uint16(0) != 0x5A4D and $mz and $pe in (@mz[1]..@mz[1] + 512)
}
"""


@dataclass(frozen=True)
class ScanJob:
    """Immutable, pure-Python snapshot passed to background scan worker thread."""
    info_hash: str
    torrent_name: str
    scan_dir: str
    final_save_dir: str
    magnet_uri: str
    file_rel_paths: tuple[str, ...]
    tracker_urls: tuple[str, ...]
    auto_promote_on_clean: bool = True


@dataclass
class ScanReport:
    """Result of metadata or deep disk file security audit."""
    info_hash: str
    stage: str               # "METADATA_ONLY" or "FULL_DISK"
    level: str               # "HIGH", "MEDIUM", "LOW", "SCAN_FAILED", "CLEAN", "PENDING"
    badge: str               # Short UI badge string
    findings: list[tuple[str, str, str]] = field(default_factory=list)
    scanned_at: str = ""
    auto_promote_on_clean: bool = False

    @property
    def is_verified_clean(self) -> bool:
        return self.stage == "FULL_DISK" and self.level == "CLEAN"

    @property
    def has_danger_or_failure(self) -> bool:
        return self.level in ("HIGH", "MEDIUM", "SCAN_FAILED")


def find_newest_defender_cli() -> str | None:
    """
    Locate the newest Windows Defender MpCmdRun.exe on Windows 10/11.
    Checks C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\*\\MpCmdRun.exe first,
    then falls back to Program Files.
    """
    if not sys.platform.startswith("win"):
        return None

    program_data = os.environ.get("ProgramData", r"C:\ProgramData")
    pattern = os.path.join(program_data, "Microsoft", "Windows Defender", "Platform", "*", "MpCmdRun.exe")
    platform_matches = [p for p in glob.glob(pattern) if os.path.isfile(p)]

    if platform_matches:
        def _version_key(exe_path: str):
            folder = os.path.basename(os.path.dirname(exe_path))
            nums = tuple(int(x) for x in re.findall(r"\d+", folder))
            try:
                mtime = os.path.getmtime(exe_path)
            except OSError:
                mtime = 0.0
            return (nums, mtime)

        platform_matches.sort(key=_version_key, reverse=True)
        return platform_matches[0]

    legacy_candidates = [
        r"C:\Program Files\Windows Defender\MpCmdRun.exe",
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe"),
    ]
    for c in legacy_candidates:
        if os.path.isfile(c):
            return c
    return None


def compute_defender_timeout(total_bytes: int) -> int:
    """Compute generous scan timeout: minimum 300s, plus 60s per GB (capped at 3600s)."""
    gb = max(0.0, total_bytes / (1024 ** 3))
    return min(3600, max(300, int(300 + gb * 60)))


def summarize_findings(findings: list[tuple[str, str, str]], stage: str) -> tuple[str, str]:
    severities = {f[0] for f in findings}
    if "HIGH" in severities:
        return "HIGH", "🚨 High Risk"
    if "SCAN_FAILED" in severities:
        return "SCAN_FAILED", "❗ Scan Failed"
    if "MEDIUM" in severities:
        return "MEDIUM", "⚠ Caution"
    if "LOW" in severities:
        return "LOW", "⚠ Low Risk"
    if stage == "METADATA_ONLY":
        return "PENDING", "🔍 Names Checked"
    return "CLEAN", "✅ Verified Clean"


class SecurityAuditor:
    MEDIA_OR_DOC_EXTS = {
        ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm",
        ".mp3", ".flac", ".wav", ".aac",
        ".pdf", ".docx", ".xlsx", ".pptx", ".txt", ".csv",
        ".jpg", ".jpeg", ".png", ".gif", ".zip", ".rar", ".7z",
    }
    LARGE_FILE_THRESHOLD = 200 * 1024 * 1024  # 200 MB
    LARGE_FILE_SLICE_BYTES = 16 * 1024 * 1024  # 16 MB head + 16 MB tail

    def __init__(self, custom_yara_path: str = ""):
        self.yara_rules = None
        self.yara_error = ""
        self.reload_yara_rules(custom_yara_path)

    def reload_yara_rules(self, custom_path: str = "") -> tuple[bool, str]:
        if not HAS_YARA:
            self.yara_rules = None
            self.yara_error = "yara-python is not installed (pip install yara-python)."
            return False, self.yara_error
        try:
            sources = {"builtin": BUILTIN_YARA_RULES}
            if custom_path and os.path.isfile(custom_path):
                with open(custom_path, "r", encoding="utf-8", errors="ignore") as f:
                    sources["custom"] = f.read()
            self.yara_rules = yara.compile(sources=sources)
            self.yara_error = ""
            return True, "YARA engine ready"
        except Exception as e:
            self.yara_error = f"YARA compilation error: {e}"
            try:
                self.yara_rules = yara.compile(source=BUILTIN_YARA_RULES)
            except Exception:
                self.yara_rules = None
            return False, self.yara_error

    def active_engines_summary(self) -> str:
        engines = ["Path/Metadata Guard"]
        if HAS_YARA and self.yara_rules is not None:
            engines.append("YARA (Head+Tail)")
        if HAS_CLAMD:
            engines.append("ClamAV")
        if sys.platform.startswith("win") and find_newest_defender_cli():
            engines.append("Windows Defender")
        return " + ".join(engines)

    def _has_double_extension(self, filename: str) -> bool:
        base = os.path.basename(filename).lower()
        parts = base.split(".")
        if len(parts) < 3:
            return False
        ext_final = "." + parts[-1]
        ext_prev = "." + parts[-2]
        return (ext_prev in self.MEDIA_OR_DOC_EXTS) and (ext_final in HIGH_RISK_PROGRAM_EXTS)

    def _audit_url(self, url: str, kind: str = "Tracker") -> list[tuple[str, str, str]]:
        issues = []
        try:
            parsed = urlparse(url)
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower()

            if scheme == "http":
                issues.append(("LOW", f"{kind} Transport", f"Unencrypted HTTP {kind.lower()} sends metadata in plaintext: {url}"))
            elif scheme not in ("https", "udp", "wss"):
                issues.append(("MEDIUM", f"{kind} Protocol", f"Unusual protocol '{scheme}' in {url}"))

            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
                issues.append(("MEDIUM", f"{kind} Host", f"{kind} connects to raw IP ({host}) without domain TLS."))
        except Exception as e:
            issues.append(("LOW", f"{kind} URL", f"Malformed {kind.lower()} URL '{url}': {e}"))
        return issues

    def audit_magnet_uri(self, uri: str) -> list[tuple[str, str, str]]:
        findings = []
        if "xt=urn:btih:" not in uri.lower() and "xt=urn:btmh:" not in uri.lower():
            findings.append(("HIGH", "Magnet URI", "Missing valid BitTorrent v1/v2 info-hash (xt=urn:btih/btmh)."))

        dn_match = re.search(r"[?&]dn=([^&]+)", uri)
        if dn_match:
            dn_val = unquote(dn_match.group(1))
            if self._has_double_extension(dn_val):
                findings.append(("HIGH", "Spoofed Name", f"Spoofed double extension in magnet display name: {dn_val}"))
            _, ext = os.path.splitext(dn_val.lower())
            if ext in HIGH_RISK_PROGRAM_EXTS:
                findings.append(("HIGH", "Program Payload", f"Magnet display name indicates an executable/script ({ext}): {dn_val}"))

        trackers = re.findall(r"[?&]tr=([^&]+)", uri)
        webseeds = re.findall(r"[?&]ws=([^&]+)", uri)
        if not trackers:
            findings.append(("INFO", "Trackers", "No explicit trackers in magnet URI (using DHT/PEX only)."))

        for raw_tr in trackers:
            findings.extend(self._audit_url(unquote(raw_tr), kind="Tracker"))
        for raw_ws in webseeds:
            findings.extend(self._audit_url(unquote(raw_ws), kind="Web Seed"))

        return findings

    def audit_metadata_entries(
        self,
        file_rel_paths: list[str] | tuple[str, ...],
        tracker_urls: list[str] | tuple[str, ...] = (),
        base_dir: str = "",
    ) -> list[tuple[str, str, str]]:
        """Audit file paths and trackers before downloading payload bytes."""
        findings = []
        for url in tracker_urls:
            findings.extend(self._audit_url(url, kind="Tracker"))

        program_count = 0
        has_archive = False
        has_password_note = False

        for rel_path in file_rel_paths:
            if base_dir:
                ok, reason = validate_relative_member_path(rel_path, base_dir)
                if not ok:
                    findings.append(("HIGH", "Path Traversal", reason))

            norm = rel_path.replace("\\", "/")
            fname = os.path.basename(norm)
            lower_name = fname.lower()
            _, ext = os.path.splitext(lower_name)

            if self._has_double_extension(fname):
                findings.append(("HIGH", "Spoofed Extension", f"Disguised executable (double extension): {rel_path}"))

            # Treat executable/script/program files as HIGH risk so auto-pause & strict warnings trigger
            if ext in HIGH_RISK_PROGRAM_EXTS:
                program_count += 1
                findings.append(("HIGH", "Executable/Program", f"Contains executable or script file ({ext}): {rel_path}"))
            elif ext in MEDIUM_RISK_CONTAINER_EXTS:
                findings.append(("MEDIUM", "Disk Image", f"Contains mountable disk image ({ext}): {rel_path}"))

            if ext in (".zip", ".rar", ".7z", ".tar", ".tgz"):
                has_archive = True
            if "password" in lower_name or "pass.txt" in lower_name or "readme_pass" in lower_name:
                has_password_note = True

        if has_archive and has_password_note:
            findings.append((
                "HIGH",
                "Archive Trap Pattern",
                "Pairs an archive (.zip/.rar/.7z) with a password text file — common malware distribution pattern.",
            ))

        if program_count == 0 and not any(f[0] in ("HIGH", "MEDIUM") for f in findings):
            findings.append(("INFO", "Metadata Check", "No executable extensions or path escapes in file list (disk AV scan still required after download)."))

        return findings

    def _inspect_archive_members(self, archive_path: str, quarantine_dir: str) -> list[tuple[str, str, str]]:
        """
        Inspect inside .zip, .tar*, .7z, and .rar archives for Zip-Slip (../),
        hidden executables/scripts, double extensions, and encrypted headers.
        """
        findings = []
        bname = os.path.basename(archive_path)
        lower = archive_path.lower()
        member_names: list[str] = []
        encrypted_entries: list[str] = []

        try:
            if lower.endswith(".zip"):
                with zipfile.ZipFile(archive_path, "r") as zf:
                    for info in zf.infolist():
                        member_names.append(info.filename)
                        if info.flag_bits & 0x1:
                            encrypted_entries.append(info.filename)

            elif lower.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")):
                with tarfile.open(archive_path, "r:*") as tf:
                    for m in tf.getmembers():
                        member_names.append(m.name)
                        if m.issym() or m.islnk():
                            findings.append(("HIGH", "Archive Symlink", f"{bname} contains symlink/hardlink entry: {m.name} -> {m.linkname}"))

            elif lower.endswith((".7z", ".rar")):
                # Use 7z CLI or Windows 10/11 built-in bsdtar (tar.exe) to list .7z and .rar contents
                lister = shutil.which("7z") or shutil.which("7za") or shutil.which("tar")
                if not lister:
                    findings.append((
                        "SCAN_FAILED",
                        "Archive Inspection",
                        f"Cannot inspect {bname}: no .7z/.rar extractor (tar/7z) available on system.",
                    ))
                    return findings

                if os.path.basename(lister).lower().startswith("7z"):
                    proc = subprocess.run(
                        [lister, "l", "-slt", archive_path],
                        capture_output=True,
                        text=True,
                        timeout=60,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                    if proc.returncode != 0:
                        err_txt = (proc.stderr or proc.stdout).strip()
                        if "wrong password" in err_txt.lower() or "encrypted" in err_txt.lower():
                            findings.append(("HIGH", "Encrypted Archive", f"{bname} has encrypted headers and cannot be inspected."))
                        else:
                            findings.append(("SCAN_FAILED", "Archive Inspection", f"7z failed listing {bname}: {err_txt[:180]}"))
                        return findings
                    for line in proc.stdout.splitlines():
                        if line.startswith("Path = "):
                            p = line[7:].strip()
                            if p and os.path.abspath(p) != os.path.abspath(archive_path):
                                member_names.append(p)
                        elif line.startswith("Encrypted = +"):
                            encrypted_entries.append("(encrypted entry)")
                else:
                    # bsdtar (built into Windows 10/11 as tar.exe) supports .7z and .rar listing
                    proc = subprocess.run(
                        [lister, "-tf", archive_path],
                        capture_output=True,
                        text=True,
                        timeout=60,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                    if proc.returncode != 0:
                        err_txt = (proc.stderr or proc.stdout).strip()
                        if "passphrase" in err_txt.lower() or "encrypted" in err_txt.lower():
                            findings.append(("HIGH", "Encrypted Archive", f"{bname} is password-encrypted and cannot be inspected."))
                        else:
                            findings.append(("SCAN_FAILED", "Archive Inspection", f"Archive listing failed for {bname}: {err_txt[:180]}"))
                        return findings
                    member_names = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

        except zipfile.BadZipFile:
            findings.append(("SCAN_FAILED", "Corrupt Archive", f"{bname} is not a valid or complete ZIP archive."))
            return findings
        except Exception as e:
            findings.append(("SCAN_FAILED", "Archive Inspection", f"Failed inspecting {bname}: {e}"))
            return findings

        if encrypted_entries:
            findings.append((
                "HIGH",
                "Encrypted Archive",
                f"{bname} contains password-encrypted entries ({len(encrypted_entries)}) that hide contents from scanning.",
            ))

        for inner in member_names:
            ok, reason = validate_relative_member_path(inner, quarantine_dir)
            if not ok:
                findings.append(("HIGH", "Archive Path Traversal", f"Zip-Slip attack inside {bname}: {reason}"))

            _, iext = os.path.splitext(os.path.basename(inner).lower())
            if iext in HIGH_RISK_PROGRAM_EXTS or self._has_double_extension(inner):
                findings.append(("HIGH", "Archive Payload", f"{bname} contains hidden executable/script: {inner}"))

        return findings

    def _scan_file_with_yara(self, fp: str) -> list[tuple[str, str, str]]:
        """
        Scan any file with YARA. For files > 200 MB (including large videos/ISOs),
        scan the first 16 MB + last 16 MB instead of skipping the file.
        """
        findings = []
        if not HAS_YARA or self.yara_rules is None:
            findings.append((
                "SCAN_FAILED",
                "YARA Engine",
                self.yara_error or "YARA engine unavailable — install 'yara-python' for signature scanning.",
            ))
            return findings

        bname = os.path.basename(fp)
        try:
            size = os.path.getsize(fp)
            if size <= self.LARGE_FILE_THRESHOLD:
                matches = self.yara_rules.match(filepath=fp, timeout=30)
                for m in matches:
                    sev = m.meta.get("severity", "HIGH")
                    desc = m.meta.get("description", m.rule)
                    findings.append((sev, f"YARA: {m.rule}", f"{bname} — {desc}"))
            else:
                # Scan head (first 16 MB) and tail (last 16 MB) + record SHA-256 prefix/size
                h = hashlib.sha256()
                with open(fp, "rb") as f:
                    head_chunk = f.read(self.LARGE_FILE_SLICE_BYTES)
                    h.update(head_chunk)
                    f.seek(max(0, size - self.LARGE_FILE_SLICE_BYTES))
                    tail_chunk = f.read(self.LARGE_FILE_SLICE_BYTES)
                    h.update(tail_chunk)

                seen_rules = set()
                for region_label, blob in (("header", head_chunk), ("trailer", tail_chunk)):
                    for m in self.yara_rules.match(data=blob, timeout=20):
                        if (m.rule, region_label) in seen_rules:
                            continue
                        seen_rules.add((m.rule, region_label))
                        sev = m.meta.get("severity", "HIGH")
                        desc = m.meta.get("description", m.rule)
                        findings.append((sev, f"YARA ({region_label}): {m.rule}", f"{bname} — {desc}"))

                findings.append((
                    "INFO",
                    "Large File YARA",
                    f"{bname} ({size / (1024**2):.1f} MB): scanned 16 MB head + 16 MB tail (partial-SHA256: {h.hexdigest()[:16]}...).",
                ))
        except Exception as e:
            findings.append(("SCAN_FAILED", "YARA Error", f"YARA failed scanning {bname}: {e}"))

        return findings

    def _scan_with_windows_defender(self, scan_dir: str, existing_paths: list[str], total_bytes: int) -> list[tuple[str, str, str]]:
        """Run newest Windows Defender MpCmdRun.exe on the real download/quarantine folder."""
        if not sys.platform.startswith("win"):
            return []

        mp_cmd = find_newest_defender_cli()
        if not mp_cmd:
            return [(
                "SCAN_FAILED",
                "Windows Defender",
                "MpCmdRun.exe not found under ProgramData\\Microsoft\\Windows Defender\\Platform.",
            )]

        timeout_sec = compute_defender_timeout(total_bytes)
        findings = []

        # Scan the actual folder containing the downloaded files
        try:
            proc = subprocess.run(
                [mp_cmd, "-Scan", "-ScanType", "3", "-File", scan_dir, "-DisableRemediation"],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if proc.returncode == 0:
                findings.append((
                    "CLEAN",
                    "Windows Defender",
                    f"Windows Defender ({os.path.basename(os.path.dirname(mp_cmd))}) scanned {len(existing_paths)} file(s) — 0 threats.",
                ))
            elif proc.returncode == 2:
                out_msg = (proc.stdout or proc.stderr or "").strip()
                findings.append((
                    "HIGH",
                    "Windows Defender",
                    f"THREAT DETECTED by Windows Defender!\n{out_msg[:400]}",
                ))
            else:
                err_msg = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
                findings.append((
                    "SCAN_FAILED",
                    "Windows Defender",
                    f"Defender returned unexpected exit code {proc.returncode}: {err_msg[:220]}",
                ))
        except subprocess.TimeoutExpired:
            findings.append((
                "SCAN_FAILED",
                "Windows Defender",
                f"Defender scan timed out after {timeout_sec}s on {scan_dir}.",
            ))
        except Exception as e:
            findings.append((
                "SCAN_FAILED",
                "Windows Defender",
                f"Defender execution failed: {e}",
            ))

        return findings

    def _scan_with_clamav(self, existing_paths: list[str]) -> list[tuple[str, str, str]]:
        if not HAS_CLAMD:
            return []
        try:
            cd = clamd.ClamdNetworkSocket()
            cd.ping()
        except Exception as e:
            return [("INFO", "ClamAV Daemon", f"clamd installed, daemon offline ({e}).")]

        findings = []
        hits = 0
        for fp in existing_paths:
            try:
                res = cd.scan(fp)
                if res:
                    for scanned_fp, (status, sig) in res.items():
                        if status == "FOUND":
                            hits += 1
                            findings.append(("HIGH", "ClamAV Antivirus", f"{os.path.basename(scanned_fp)} infected: {sig}"))
                        elif status == "ERROR":
                            findings.append(("SCAN_FAILED", "ClamAV Error", f"ClamAV error on {os.path.basename(scanned_fp)}: {sig}"))
            except Exception as e:
                findings.append(("SCAN_FAILED", "ClamAV Error", f"ClamAV scan failed on {os.path.basename(fp)}: {e}"))

        if hits == 0 and not any(f[0] == "SCAN_FAILED" for f in findings):
            findings.append(("CLEAN", "ClamAV Antivirus", f"ClamAV scanned {len(existing_paths)} file(s) — 0 threats."))
        return findings

    def execute_scan_job(self, job: ScanJob) -> ScanReport:
        """
        Execute full metadata + archive + YARA + Windows Defender + ClamAV audit
        using only pure-Python ScanJob fields. Safe to call from a worker thread.
        """
        findings: list[tuple[str, str, str]] = []

        if job.magnet_uri:
            findings.extend(self.audit_magnet_uri(job.magnet_uri))

        findings.extend(
            self.audit_metadata_entries(
                job.file_rel_paths,
                job.tracker_urls,
                base_dir=job.scan_dir,
            )
        )

        existing_paths: list[str] = []
        total_bytes = 0
        for rel in job.file_rel_paths:
            ok, _ = validate_relative_member_path(rel, job.scan_dir)
            if not ok:
                continue
            fp = os.path.join(job.scan_dir, rel)
            if os.path.isfile(fp) and os.path.getsize(fp) > 0:
                existing_paths.append(fp)
                total_bytes += os.path.getsize(fp)

        if not existing_paths:
            findings.append(("SCAN_FAILED", "Disk Scan", f"No downloaded file bytes found in '{job.scan_dir}' to scan."))
            level, badge = summarize_findings(findings, stage="FULL_DISK")
            return ScanReport(
                info_hash=job.info_hash,
                stage="FULL_DISK",
                level=level,
                badge=badge,
                findings=findings,
                scanned_at=time.strftime("%H:%M:%S"),
                auto_promote_on_clean=job.auto_promote_on_clean,
            )

        # 1. YARA scan (all files, including head+tail of >200 MB media)
        yara_threats_before = len([f for f in findings if f[0] == "HIGH"])
        for fp in existing_paths:
            findings.extend(self._scan_file_with_yara(fp))
        yara_threats_after = len([f for f in findings if f[0] == "HIGH"])
        if HAS_YARA and self.yara_rules is not None and yara_threats_after == yara_threats_before and not any(
            f[0] == "SCAN_FAILED" and "YARA" in f[1] for f in findings
        ):
            findings.append(("CLEAN", "YARA Engine", f"YARA scanned {len(existing_paths)} file(s) — 0 signatures matched."))

        # 2. Deep archive inspection (.zip, .tar*, .7z, .rar)
        for fp in existing_paths:
            if fp.lower().endswith((".zip", ".7z", ".rar", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
                findings.extend(self._inspect_archive_members(fp, job.scan_dir))

        # 3. Windows Defender CLI scan on the real folder
        findings.extend(self._scan_with_windows_defender(job.scan_dir, existing_paths, total_bytes))

        # 4. ClamAV daemon scan (if installed)
        findings.extend(self._scan_with_clamav(existing_paths))

        # Remove generic CLEAN messages if any risk or scan failure occurred
        if any(f[0] in ("HIGH", "MEDIUM", "LOW", "SCAN_FAILED") for f in findings):
            findings = [f for f in findings if f[0] != "CLEAN"]

        level, badge = summarize_findings(findings, stage="FULL_DISK")
        return ScanReport(
            info_hash=job.info_hash,
            stage="FULL_DISK",
            level=level,
            badge=badge,
            findings=findings,
            scanned_at=time.strftime("%H:%M:%S"),
            auto_promote_on_clean=job.auto_promote_on_clean,
        )
