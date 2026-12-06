"""
Unit tests for path-traversal rejection, system folder protection,
magnet/metadata auditing, archive Zip-Slip detection, big-file YARA scanning,
explicit SCAN_FAILED reporting, Quarantine download guard, and Defender lookup.
"""

import importlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import zipfile

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from torrent_core.paths import (
    SYSTEM_DOWNLOADS_DIR,
    is_blocked_program_file,
    validate_relative_member_path,
    validate_save_directory,
    validate_torrent_file_paths,
)
import torrent_core.security as sec_mod
from torrent_core.security import (
    SecurityAuditor,
    find_newest_defender_cli,
)


class TestPathSafety(unittest.TestCase):
    def test_rejects_parent_directory_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, reason = validate_relative_member_path("../evil.exe", tmp)
            self.assertFalse(ok)
            self.assertIn("traversal", reason.lower())

            ok2, _ = validate_relative_member_path("folder/../../Windows/System32/cmd.exe", tmp)
            self.assertFalse(ok2)

    def test_rejects_absolute_drive_and_ads_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(validate_relative_member_path("/etc/passwd", tmp)[0])
            self.assertFalse(validate_relative_member_path("\\Windows\\win.ini", tmp)[0])
            self.assertFalse(validate_relative_member_path("C:\\evil.exe", tmp)[0])
            self.assertFalse(validate_relative_member_path("movie.mp4:evil_stream", tmp)[0])

    def test_accepts_clean_nested_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, _ = validate_torrent_file_paths(
                ["Ubuntu-ISO/ubuntu-24.04.iso", "Ubuntu-ISO/SHA256SUMS"],
                "Ubuntu-ISO",
                tmp,
            )
            self.assertTrue(ok)

    def test_blocks_system_directories_and_roots(self):
        if sys.platform.startswith("win"):
            self.assertFalse(validate_save_directory("C:\\")[0])
            self.assertFalse(validate_save_directory("C:\\Windows")[0])
            self.assertFalse(validate_save_directory("C:\\Windows\\System32")[0])
            self.assertFalse(validate_save_directory("C:\\Program Files")[0])
        else:
            self.assertFalse(validate_save_directory("/")[0])
            self.assertFalse(validate_save_directory("/etc")[0])
            self.assertFalse(validate_save_directory("/usr/bin")[0])
        self.assertFalse(validate_save_directory(str(Path.home()))[0])
        self.assertTrue(validate_save_directory(SYSTEM_DOWNLOADS_DIR)[0])

    def test_blocks_program_launch_extensions(self):
        self.assertTrue(is_blocked_program_file("setup.exe"))
        self.assertTrue(is_blocked_program_file("payload.ps1"))
        self.assertTrue(is_blocked_program_file("invoice.pdf.lnk"))
        self.assertFalse(is_blocked_program_file("lecture.mp4"))
        self.assertFalse(is_blocked_program_file("manual.pdf"))


class TestSecurityAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = SecurityAuditor()

    def test_magnet_audit_flags_missing_hash_and_double_ext(self):
        bad_magnet = "magnet:?dn=Movie.mp4.exe&tr=http://192.168.1.50:8080/announce"
        findings = self.auditor.audit_magnet_uri(bad_magnet)
        severities = {f[0] for f in findings}
        self.assertIn("HIGH", severities)
        self.assertIn("MEDIUM", severities)

    def test_metadata_audit_treats_executables_as_high_risk(self):
        findings = self.auditor.audit_metadata_entries(
            ["Release/crack_setup.exe", "Release/readme.txt"],
            ["udp://tracker.opentrackr.org:1337/announce"],
        )
        self.assertTrue(any(f[0] == "HIGH" and "Executable" in f[1] for f in findings))

    def test_zip_slip_and_hidden_exe_detected_inside_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = os.path.join(tmp, "bundle.zip")
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("../escaped.txt", "evil")
                zf.writestr("sub/installer.bat", "@echo off")

            findings = self.auditor._inspect_archive_members(zip_path, tmp)
            categories = {f[1] for f in findings}
            self.assertIn("Archive Path Traversal", categories)
            self.assertIn("Archive Payload", categories)

    def test_missing_yara_reports_scan_failed_not_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = os.path.join(tmp, "test.txt")
            Path(sample).write_text("hello", encoding="utf-8")
            with patch.object(sec_mod, "HAS_YARA", False):
                aud = SecurityAuditor()
                findings = aud._scan_file_with_yara(sample)
                self.assertTrue(any(f[0] == "SCAN_FAILED" for f in findings))

    def test_large_file_over_200mb_is_scanned_head_and_tail(self):
        with tempfile.TemporaryDirectory() as tmp:
            big_mp4 = os.path.join(tmp, "big_video.mp4")
            eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            with open(big_mp4, "wb") as f:
                f.write(b"\x00\x00\x00\x18ftypmp42")
                f.seek(205 * 1024 * 1024)
                f.write(eicar)

            fake_match = MagicMock()
            fake_match.rule = "EICAR_Test_Signature"
            fake_match.meta = {"severity": "HIGH", "description": "Standard EICAR antivirus test string"}

            fake_rules = MagicMock()
            fake_rules.match.side_effect = lambda data=None, filepath=None, timeout=20: (
                [fake_match] if (data and eicar in data) else []
            )

            with patch.object(sec_mod, "HAS_YARA", True):
                self.auditor.yara_rules = fake_rules
                findings = self.auditor._scan_file_with_yara(big_mp4)
                self.assertEqual(fake_rules.match.call_count, 2)
                self.assertTrue(any(f[0] == "HIGH" and "EICAR" in f[1] for f in findings))

    def test_defender_platform_discovery_picks_newest_version(self):
        with patch("sys.platform", "win32"), \
             patch("glob.glob", return_value=[
                 r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24080.9-0\MpCmdRun.exe",
                 r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.2-0\MpCmdRun.exe",
             ]), \
             patch("os.path.isfile", return_value=True), \
             patch("os.path.getmtime", side_effect=[100.0, 200.0]):
            newest = find_newest_defender_cli()
            self.assertEqual(
                newest,
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.2-0\MpCmdRun.exe",
            )

    def test_quarantine_upload_guard_allows_download_and_sets_scalar_priorities(self):
        fake_lt = MagicMock()
        fake_lt.torrent_flags.upload_mode = 16
        fake_lt.torrent_flags.default_dont_download = 32
        with patch.dict(sys.modules, {"libtorrent": fake_lt}):
            sm = importlib.import_module("torrent_core.session_manager")
            importlib.reload(sm)

            mock_handle = MagicMock()
            sm.set_all_files_normal_priority(mock_handle, 3)
            self.assertEqual(mock_handle.file_priority.call_count, 3)

            sm.apply_quarantine_upload_guard(mock_handle, restrict_upload=True)
            mock_handle.unset_flags.assert_any_call(fake_lt.torrent_flags.upload_mode)
            mock_handle.set_upload_limit.assert_called_with(1)


if __name__ == "__main__":
    unittest.main()
