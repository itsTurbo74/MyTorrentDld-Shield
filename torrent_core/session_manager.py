"""
Single-threaded BitTorrent Session Manager.
All libtorrent session and torrent_handle operations execute strictly on the main/UI thread.
Background scan workers receive only pure-Python ScanJob snapshots via a thread-safe queue.
"""

from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import threading
import time
import libtorrent as lt

from torrent_core.paths import (
    CONFIG_FILE,
    STATE_DIR,
    STATE_INDEX_FILE,
    SYSTEM_DOWNLOADS_DIR,
    get_quarantine_dir,
    validate_save_directory,
    validate_torrent_file_paths,
)
from torrent_core.security import (
    ScanJob,
    ScanReport,
    SecurityAuditor,
    summarize_findings,
)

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


@dataclass
class TorrentRecord:
    info_hash: str
    magnet: str = ""
    torrent_file: str = ""
    name: str = ""
    paused: bool = True
    sequential: bool = False
    final_save_dir: str = SYSTEM_DOWNLOADS_DIR
    active_dir: str = ""
    in_quarantine: bool = True
    verified_clean: bool = False
    awaiting_user_approval: bool = False
    label: str = ""


def load_app_config() -> dict:
    defaults = {
        "default_save_dir": SYSTEM_DOWNLOADS_DIR,
        "custom_yara_path": "",
        "enable_upnp": False,
        "upload_limit_kbps": 50,
        "ipfilter_path": "",
    }
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                loaded = json.load(f)
                defaults.update(loaded)
        except Exception as e:
            print(f"Warning: could not read config.json: {e}")

    ok, _ = validate_save_directory(defaults["default_save_dir"])
    if not ok or not os.path.isdir(defaults["default_save_dir"]):
        defaults["default_save_dir"] = SYSTEM_DOWNLOADS_DIR
    return defaults


def save_app_config(cfg: dict):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception as e:
        print(f"Warning: could not write config.json: {e}")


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


def set_upload_only_mode(handle, enabled: bool):
    """Prevent seeding unverified/quarantined torrents."""
    if hasattr(lt, "torrent_flags"):
        if enabled:
            handle.set_flags(lt.torrent_flags.upload_mode)
        else:
            handle.unset_flags(lt.torrent_flags.upload_mode)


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


def build_ip_filter(custom_dat_path: str = "") -> tuple[lt.ip_filter, int]:
    """
    Build a libtorrent ip_filter blocking bogon/loopback/link-local ranges
    plus optional user-supplied PeerGuardian/eMule ipfilter.dat CIDR/range entries.
    """
    ipf = lt.ip_filter()
    blocked_cidrs = [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ]
    count = 0
    for cidr in blocked_cidrs:
        net = ipaddress.ip_network(cidr)
        ipf.add_rule(str(net.network_address), str(net.broadcast_address), 1)
        count += 1

    if custom_dat_path and os.path.isfile(custom_dat_path):
        try:
            with open(custom_dat_path, "r", encoding="utf-8", errors="ignore") as f:
                for raw_line in f:
                    line = raw_line.strip()
                    if not line or line.startswith("#") or line.startswith("//"):
                        continue
                    # Support "start_ip - end_ip , level , desc" or CIDR "1.2.3.0/24"
                    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})", line)
                    if m:
                        ipf.add_rule(m.group(1), m.group(2), 1)
                        count += 1
                    elif "/" in line.split(",")[0]:
                        cidr_part = line.split(",")[0].strip()
                        net = ipaddress.ip_network(cidr_part, strict=False)
                        ipf.add_rule(str(net.network_address), str(net.broadcast_address), 1)
                        count += 1
        except Exception as e:
            print(f"Warning: failed parsing ipfilter file '{custom_dat_path}': {e}")

    return ipf, count


class TorrentSessionManager:
    """
    Single-threaded controller for libtorrent session, quarantine lifecycle,
    and thread-safe security scanning.
    """

    def __init__(self, auditor: SecurityAuditor, config: dict):
        self.auditor = auditor
        self.config = config
        self.handles: dict[str, lt.torrent_handle] = {}
        self.records: dict[str, TorrentRecord] = {}
        self.reports: dict[str, ScanReport] = {}
        self.pending_approvals: list[str] = []
        self.blocked_events: list[str] = []
        self.status_message: str = "Ready (Quarantine & Encrypted Peers Active)"

        self._scan_results_q: queue.Queue[ScanReport] = queue.Queue()
        self._active_scans: set[str] = set()
        self._last_state_save = 0.0

        self.ses = self._create_hardened_session()
        self.apply_network_settings(
            enable_upnp=bool(config.get("enable_upnp", False)),
            upload_limit_kbps=int(config.get("upload_limit_kbps", 50)),
            ipfilter_path=config.get("ipfilter_path", ""),
        )

    def _create_hardened_session(self) -> lt.session:
        settings = {
            # Ephemeral port instead of fixed 6881; UPnP/NAT-PMP disabled by default
            "listen_interfaces": "0.0.0.0:0,[::]:0",
            "enable_dht": True,
            "enable_lsd": False,
            "enable_upnp": False,
            "enable_natpmp": False,
        }
        # Prefer/enforce peer encryption in libtorrent
        if hasattr(lt, "enc_policy"):
            settings["out_enc_policy"] = int(lt.enc_policy.pe_enabled)
            settings["in_enc_policy"] = int(lt.enc_policy.pe_enabled)
        if hasattr(lt, "enc_level"):
            settings["allowed_enc_level"] = int(lt.enc_level.pe_rc4)
            settings["prefer_rc4"] = True

        return lt.session(settings)

    def apply_network_settings(self, enable_upnp: bool, upload_limit_kbps: int, ipfilter_path: str = ""):
        settings = {
            "enable_upnp": bool(enable_upnp),
            "enable_natpmp": bool(enable_upnp),
            "upload_rate_limit": max(0, int(upload_limit_kbps)) * 1024,
        }
        self.ses.apply_settings(settings)
        ipf, rule_count = build_ip_filter(ipfilter_path)
        self.ses.set_ip_filter(ipf)
        self.config["enable_upnp"] = bool(enable_upnp)
        self.config["upload_limit_kbps"] = max(0, int(upload_limit_kbps))
        self.config["ipfilter_path"] = ipfilter_path
        save_app_config(self.config)
        self.status_message = (
            f"Network: UPnP={'ON' if enable_upnp else 'OFF'} | "
            f"Upload Cap={upload_limit_kbps} KB/s | Encrypted Peers | Blocklist={rule_count} rules"
        )

    # ------------------------------------------------------------------
    # Adding Magnets & .torrent Files (Quarantine-First + Path Validation)
    # ------------------------------------------------------------------
    def add_magnet(
        self,
        uri: str,
        final_save_dir: str,
        sequential: bool = False,
        label: str = "",
        auto_start_after_metadata: bool = False,
    ) -> tuple[bool, str]:
        uri = uri.strip()
        if not uri.startswith("magnet:?"):
            return False, "Invalid magnet URI (must start with 'magnet:?')."

        ok_dir, dir_msg = validate_save_directory(final_save_dir)
        if not ok_dir:
            return False, dir_msg

        params = lt.parse_magnet_uri(uri)
        # Extract info_hash early to assign isolated Quarantine directory
        if hasattr(params, "info_hashes"):
            ih = str(params.info_hashes.get_best()).lower()
        else:
            ih = str(params.info_hash).lower()

        if ih in self.handles and self.handles[ih].is_valid():
            self.status_message = "Magnet already present — re-checking existing parts..."
            self.handles[ih].force_recheck()
            return True, ih

        q_dir = get_quarantine_dir(ih)
        params.save_path = q_dir

        # Zero out initial file priorities so libtorrent fetches ONLY metadata
        # and does NOT allocate or write any payload files before path & security audit.
        params.file_priorities = [0] * 10000

        if hasattr(lt, "torrent_flags"):
            params.flags &= ~lt.torrent_flags.paused
            params.flags &= ~lt.torrent_flags.auto_managed
            params.flags |= lt.torrent_flags.upload_mode
            if sequential:
                params.flags |= lt.torrent_flags.sequential_download

        handle = self.ses.add_torrent(params)
        actual_ih = get_info_hash(handle)
        self.handles[actual_ih] = handle

        rec = TorrentRecord(
            info_hash=actual_ih,
            magnet=uri,
            name="",
            paused=not auto_start_after_metadata,
            sequential=sequential,
            final_save_dir=dir_msg,
            active_dir=q_dir,
            in_quarantine=True,
            verified_clean=False,
            awaiting_user_approval=not auto_start_after_metadata,
            label=label,
        )
        self.records[actual_ih] = rec

        # Pre-download magnet URI audit
        uri_findings = self.auditor.audit_magnet_uri(uri)
        if not uri_findings:
            uri_findings = [("INFO", "Magnet URI", "Magnet URI syntax checked — awaiting metadata before downloading files.")]
        level, badge = summarize_findings(uri_findings, stage="METADATA_ONLY")
        self.reports[actual_ih] = ScanReport(
            info_hash=actual_ih,
            stage="METADATA_ONLY",
            level=level,
            badge=badge,
            findings=uri_findings,
            scanned_at=time.strftime("%H:%M:%S"),
        )
        self.persist_state_index()
        self.status_message = f"Fetching metadata safely (0 payload bytes downloaded) for {actual_ih[:12]}..."
        return True, actual_ih

    def add_torrent_file(
        self,
        torrent_path: str,
        final_save_dir: str,
        start_paused: bool = True,
        label: str = "",
    ) -> tuple[bool, str]:
        ok_dir, dir_msg = validate_save_directory(final_save_dir)
        if not ok_dir:
            return False, dir_msg

        ti = lt.torrent_info(torrent_path)
        fs = ti.files()
        rel_paths = [fs.file_path(i) for i in range(fs.num_files())]

        # 1. Strict path-traversal check BEFORE adding to libtorrent session
        ok_paths, path_reason = validate_torrent_file_paths(rel_paths, ti.name(), dir_msg)
        if not ok_paths:
            msg = f"REFUSED torrent '{ti.name()}': {path_reason}"
            self.blocked_events.append(msg)
            self.status_message = f"🚨 {msg}"
            return False, msg

        ih = str(ti.info_hashes().get_best()).lower() if hasattr(ti, "info_hashes") else str(ti.info_hash()).lower()
        q_dir = get_quarantine_dir(ih)

        # Check if verified files already exist in final_save_dir for legitimate resume
        existing_final, total_bytes = inspect_existing_disk_data(ti, dir_msg)
        use_dir = dir_msg if existing_final > 0 else q_dir
        in_quarantine = (use_dir == q_dir)

        params = lt.add_torrent_params()
        params.ti = ti
        params.save_path = use_dir

        if hasattr(lt, "torrent_flags"):
            params.flags &= ~lt.torrent_flags.auto_managed
            if start_paused:
                params.flags |= lt.torrent_flags.paused
            else:
                params.flags &= ~lt.torrent_flags.paused
            if in_quarantine:
                params.flags |= lt.torrent_flags.upload_mode

        handle = self.ses.add_torrent(params)
        actual_ih = get_info_hash(handle)
        self.handles[actual_ih] = handle

        saved_torrent = save_torrent_metadata_file(actual_ih, ti)
        tracker_urls = [tr["url"] if isinstance(tr, dict) else tr.url for tr in handle.trackers()]
        meta_findings = self.auditor.audit_metadata_entries(rel_paths, tracker_urls, base_dir=use_dir)
        level, badge = summarize_findings(meta_findings, stage="METADATA_ONLY")

        self.records[actual_ih] = TorrentRecord(
            info_hash=actual_ih,
            torrent_file=saved_torrent,
            name=ti.name(),
            paused=start_paused,
            final_save_dir=dir_msg,
            active_dir=use_dir,
            in_quarantine=in_quarantine,
            verified_clean=False,
            awaiting_user_approval=start_paused,
            label=label,
        )
        self.reports[actual_ih] = ScanReport(
            info_hash=actual_ih,
            stage="METADATA_ONLY",
            level=level,
            badge=badge,
            findings=meta_findings,
            scanned_at=time.strftime("%H:%M:%S"),
        )
        self.persist_state_index()

        if existing_final > 0:
            self.status_message = f"Found {existing_final} / {total_bytes} bytes in '{dir_msg}' — verifying pieces..."
            handle.force_recheck()
        elif start_paused:
            self.pending_approvals.append(actual_ih)
            self.status_message = f"Metadata scanned for '{ti.name()}' ({badge}) — awaiting your approval to download."

        return True, actual_ih

    # ------------------------------------------------------------------
    # Single-Threaded Alert & Scan Result Pump
    # ------------------------------------------------------------------
    def poll(self):
        """Called periodically on the main/UI thread. Processes libtorrent alerts & finished scan reports."""
        self._process_libtorrent_alerts()
        self._drain_scan_results()

        now = time.time()
        if self.handles and (now - self._last_state_save) >= 15.0:
            self._last_state_save = now
            self.persist_state_index()
            self.request_resume_data()

    def _process_libtorrent_alerts(self):
        for alert in self.ses.pop_alerts():
            if isinstance(alert, lt.metadata_received_alert):
                handle = alert.handle
                if not handle.is_valid():
                    continue
                ih = get_info_hash(handle)
                ti = handle.torrent_file()
                if not ti:
                    continue

                rec = self.records.get(ih)
                final_dir = rec.final_save_dir if rec else self.config.get("default_save_dir", SYSTEM_DOWNLOADS_DIR)
                q_dir = rec.active_dir if rec else get_quarantine_dir(ih)

                fs = ti.files()
                num_files = fs.num_files()
                rel_paths = [fs.file_path(i) for i in range(num_files)]

                # 1. CRITICAL: Pause immediately & verify no file escapes destination directory
                handle.pause()
                ok_paths, path_reason = validate_torrent_file_paths(rel_paths, ti.name(), final_dir)
                if not ok_paths:
                    msg = f"REFUSED & DELETED malicious torrent '{ti.name()}': {path_reason}"
                    self.ses.remove_torrent(handle, 1)
                    self.handles.pop(ih, None)
                    self.records.pop(ih, None)
                    self.reports.pop(ih, None)
                    self.persist_state_index()
                    self.blocked_events.append(msg)
                    self.status_message = f"🚨 {msg}"
                    continue

                # 2. Restore normal file priorities now that paths are verified safe
                if hasattr(handle, "prioritize_files"):
                    handle.prioritize_files([4] * num_files)
                else:
                    for i in range(num_files):
                        handle.file_priority(i, 4)

                saved_torrent = save_torrent_metadata_file(ih, ti)
                if rec:
                    rec.torrent_file = saved_torrent
                    rec.name = ti.name()
                    rec.paused = True
                    rec.awaiting_user_approval = True

                # 3. Audit metadata file names & trackers BEFORE downloading payload bytes
                tracker_urls = [tr["url"] if isinstance(tr, dict) else tr.url for tr in handle.trackers()]
                findings = []
                if rec and rec.magnet:
                    findings.extend(self.auditor.audit_magnet_uri(rec.magnet))
                findings.extend(self.auditor.audit_metadata_entries(rel_paths, tracker_urls, base_dir=q_dir))

                level, badge = summarize_findings(findings, stage="METADATA_ONLY")
                self.reports[ih] = ScanReport(
                    info_hash=ih,
                    stage="METADATA_ONLY",
                    level=level,
                    badge=badge,
                    findings=findings,
                    scanned_at=time.strftime("%H:%M:%S"),
                )
                self.persist_state_index()
                self.pending_approvals.append(ih)
                self.status_message = f"Metadata scanned for '{ti.name()}' ({badge}) — paused until you approve download."

            elif isinstance(alert, lt.torrent_finished_alert):
                handle = alert.handle
                if not handle.is_valid():
                    continue
                ih = get_info_hash(handle)
                rec = self.records.get(ih)
                # Pause immediately upon download completion so unverified files are NOT seeded
                handle.pause()
                if rec:
                    rec.paused = True
                    set_upload_only_mode(handle, rec.in_quarantine or not rec.verified_clean)
                self.persist_state_index()
                self.status_message = f"Download complete in Quarantine for '{handle.status().name}' — scanning files..."
                self.enqueue_disk_scan(ih, auto_promote_on_clean=True)

            elif isinstance(alert, lt.torrent_checked_alert):
                handle = alert.handle
                if not handle.is_valid():
                    continue
                s = handle.status()
                pct = s.progress * 100.0
                self.status_message = f"Piece check complete for '{s.name}': {pct:.1f}% verified on disk."
                self.persist_state_index()

            elif isinstance(alert, lt.storage_moved_alert):
                handle = alert.handle
                if not handle.is_valid():
                    continue
                ih = get_info_hash(handle)
                new_path = alert.storage_path() if callable(getattr(alert, "storage_path", None)) else getattr(alert, "path", "")
                rec = self.records.get(ih)
                if rec and new_path:
                    rec.active_dir = new_path
                    if os.path.normpath(new_path) == os.path.normpath(rec.final_save_dir):
                        rec.in_quarantine = False
                    self.persist_state_index()
                self.status_message = f"Moved '{handle.status().name}' to {new_path}"

            elif isinstance(alert, lt.save_resume_data_alert):
                handle = alert.handle
                if not handle.is_valid():
                    continue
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
                    print(f"Warning: failed writing fastresume for {ih}: {e}")

    def enqueue_disk_scan(self, ih: str, auto_promote_on_clean: bool = False):
        """Build a pure-Python ScanJob snapshot on the main thread and run auditor in a worker thread."""
        if ih in self._active_scans:
            return
        handle = self.handles.get(ih)
        rec = self.records.get(ih)
        if not handle or not handle.is_valid() or not handle.status().has_metadata or not rec:
            return

        ti = handle.torrent_file()
        fs = ti.files()
        rel_paths = tuple(fs.file_path(i) for i in range(fs.num_files()))
        tracker_urls = tuple(tr["url"] if isinstance(tr, dict) else tr.url for tr in handle.trackers())

        job = ScanJob(
            info_hash=ih,
            torrent_name=ti.name(),
            scan_dir=rec.active_dir or rec.final_save_dir,
            final_save_dir=rec.final_save_dir,
            magnet_uri=rec.magnet,
            file_rel_paths=rel_paths,
            tracker_urls=tracker_urls,
            auto_promote_on_clean=auto_promote_on_clean,
        )

        self._active_scans.add(ih)
        prev = self.reports.get(ih)
        self.reports[ih] = ScanReport(
            info_hash=ih,
            stage="FULL_DISK",
            level=prev.level if prev else "PENDING",
            badge="🔍 Scanning...",
            findings=prev.findings if prev else [],
            scanned_at=time.strftime("%H:%M:%S"),
        )

        def _worker(scan_job: ScanJob):
            try:
                report = self.auditor.execute_scan_job(scan_job)
            except Exception as e:
                report = ScanReport(
                    info_hash=scan_job.info_hash,
                    stage="FULL_DISK",
                    level="SCAN_FAILED",
                    badge="❗ Scan Failed",
                    findings=[("SCAN_FAILED", "Scanner Crash", f"Unexpected scanner error: {e}")],
                    scanned_at=time.strftime("%H:%M:%S"),
                    auto_promote_on_clean=False,
                )
            self._scan_results_q.put(report)

        threading.Thread(target=_worker, args=(job,), daemon=True).start()

    def _drain_scan_results(self):
        while not self._scan_results_q.empty():
            try:
                report = self._scan_results_q.get_nowait()
            except queue.Empty:
                break

            ih = report.info_hash
            self._active_scans.discard(ih)
            self.reports[ih] = report

            handle = self.handles.get(ih)
            rec = self.records.get(ih)
            if not handle or not handle.is_valid() or not rec:
                continue

            if report.is_verified_clean:
                rec.verified_clean = True
                # Promote from Quarantine to final Downloads folder and enable seeding
                if rec.in_quarantine and os.path.normpath(rec.active_dir) != os.path.normpath(rec.final_save_dir):
                    os.makedirs(rec.final_save_dir, exist_ok=True)
                    handle.move_storage(rec.final_save_dir)
                    rec.in_quarantine = False
                    rec.active_dir = rec.final_save_dir
                set_upload_only_mode(handle, False)
                if report.auto_promote_on_clean:
                    handle.resume()
                    rec.paused = False
                self.status_message = f"✅ Verified Clean — moved '{rec.name}' to {rec.final_save_dir}"
            else:
                # Keep quarantined & paused on any threat or scan failure; never seed unverified files
                rec.verified_clean = False
                set_upload_only_mode(handle, True)
                handle.pause()
                rec.paused = True
                self.status_message = f"{report.badge} for '{rec.name}' — kept paused in Quarantine."

            self.persist_state_index()

    # ------------------------------------------------------------------
    # Torrent Actions (Always Executed on Main/Session Thread)
    # ------------------------------------------------------------------
    def approve_and_start(self, ih: str):
        handle = self.handles.get(ih)
        rec = self.records.get(ih)
        if not handle or not handle.is_valid() or not rec:
            return
        rec.awaiting_user_approval = False
        rec.paused = False
        # Keep upload_mode active while in quarantine so it downloads without seeding
        set_upload_only_mode(handle, rec.in_quarantine or not rec.verified_clean)
        if hasattr(lt, "torrent_flags"):
            handle.unset_flags(lt.torrent_flags.auto_managed)
        handle.resume()
        self.persist_state_index()
        self.status_message = f"Downloading '{rec.name or ih}' into Quarantine..."

    def set_paused(self, ih: str, pause: bool):
        handle = self.handles.get(ih)
        rec = self.records.get(ih)
        if not handle or not handle.is_valid() or not rec:
            return
        if hasattr(lt, "torrent_flags"):
            handle.unset_flags(lt.torrent_flags.auto_managed)
        if pause:
            handle.pause()
            rec.paused = True
        else:
            rec.awaiting_user_approval = False
            set_upload_only_mode(handle, rec.in_quarantine or not rec.verified_clean)
            handle.resume()
            rec.paused = False
        self.persist_state_index()
        self.request_resume_data()

    def remove_torrent(self, ih: str, delete_files: bool = False):
        handle = self.handles.pop(ih, None)
        self.records.pop(ih, None)
        self.reports.pop(ih, None)
        if handle and handle.is_valid():
            self.ses.remove_torrent(handle, 1 if delete_files else 0)

        for ext in (".torrent", ".fastresume"):
            p = STATE_DIR / f"{ih}{ext}"
            if p.exists():
                try:
                    p.unlink()
                except OSError as e:
                    print(f"Warning: could not remove state file {p}: {e}")

        self.persist_state_index()

    def move_storage(self, ih: str, new_dir: str) -> tuple[bool, str]:
        ok, norm_dir = validate_save_directory(new_dir)
        if not ok:
            return False, norm_dir
        handle = self.handles.get(ih)
        rec = self.records.get(ih)
        if not handle or not handle.is_valid() or not rec:
            return False, "Torrent handle is invalid."

        rec.final_save_dir = norm_dir
        if not rec.in_quarantine:
            os.makedirs(norm_dir, exist_ok=True)
            handle.move_storage(norm_dir)
            rec.active_dir = norm_dir
        self.persist_state_index()
        return True, norm_dir

    # ------------------------------------------------------------------
    # State Persistence & Crash/Restart Restore
    # ------------------------------------------------------------------
    def persist_state_index(self):
        snapshot = {}
        for ih, rec in list(self.records.items()):
            handle = self.handles.get(ih)
            if handle and handle.is_valid():
                s = handle.status()
                rec.name = s.name or rec.name
                rec.paused = is_paused(s)
                rec.sequential = is_sequential(handle, s)
            snapshot[ih] = {
                "magnet": rec.magnet,
                "torrent_file": rec.torrent_file,
                "name": rec.name,
                "paused": rec.paused,
                "sequential": rec.sequential,
                "final_save_dir": rec.final_save_dir,
                "active_dir": rec.active_dir,
                "in_quarantine": rec.in_quarantine,
                "verified_clean": rec.verified_clean,
                "awaiting_user_approval": rec.awaiting_user_approval,
                "label": rec.label,
            }
        try:
            with open(STATE_INDEX_FILE, "w", encoding="utf-8") as f:
                json.dump(snapshot, f, indent=2)
        except Exception as e:
            print(f"Warning: failed saving state index: {e}")

    def request_resume_data(self):
        for ih, handle in list(self.handles.items()):
            if handle.is_valid() and handle.status().has_metadata:
                try:
                    handle.save_resume_data()
                except Exception as e:
                    print(f"Warning: save_resume_data failed for {ih}: {e}")

    def restore_saved_torrents(self):
        if not STATE_INDEX_FILE.exists():
            return
        try:
            with open(STATE_INDEX_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
        except Exception as e:
            print(f"Warning: failed reading saved state: {e}")
            return

        restored = 0
        for ih, data in saved.items():
            torrent_path = data.get("torrent_file", "")
            magnet_uri = data.get("magnet", "")
            was_paused = bool(data.get("paused", True))
            was_seq = bool(data.get("sequential", False))
            final_dir = data.get("final_save_dir") or self.config.get("default_save_dir", SYSTEM_DOWNLOADS_DIR)
            in_quarantine = bool(data.get("in_quarantine", True))
            verified_clean = bool(data.get("verified_clean", False))
            active_dir = data.get("active_dir") or (get_quarantine_dir(ih) if in_quarantine else final_dir)

            ok_dir, clean_final = validate_save_directory(final_dir)
            if not ok_dir:
                clean_final = SYSTEM_DOWNLOADS_DIR

            try:
                if torrent_path and os.path.exists(torrent_path):
                    ti = lt.torrent_info(torrent_path)
                    fs = ti.files()
                    rel_paths = [fs.file_path(i) for i in range(fs.num_files())]
                    ok_paths, _ = validate_torrent_file_paths(rel_paths, ti.name(), clean_final)
                    if not ok_paths:
                        continue

                    os.makedirs(active_dir, exist_ok=True)
                    resume_path = STATE_DIR / f"{ih}.fastresume"
                    params = None
                    if resume_path.exists():
                        try:
                            rbuf = resume_path.read_bytes()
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
                    params.save_path = active_dir

                    if hasattr(lt, "torrent_flags"):
                        params.flags &= ~lt.torrent_flags.auto_managed
                        if was_paused:
                            params.flags |= lt.torrent_flags.paused
                        else:
                            params.flags &= ~lt.torrent_flags.paused
                        if was_seq:
                            params.flags |= lt.torrent_flags.sequential_download
                        if in_quarantine or not verified_clean:
                            params.flags |= lt.torrent_flags.upload_mode

                    handle = self.ses.add_torrent(params)
                    actual_ih = get_info_hash(handle)
                    self.handles[actual_ih] = handle

                    rec = TorrentRecord(
                        info_hash=actual_ih,
                        magnet=magnet_uri,
                        torrent_file=torrent_path,
                        name=ti.name(),
                        paused=was_paused,
                        sequential=was_seq,
                        final_save_dir=clean_final,
                        active_dir=active_dir,
                        in_quarantine=in_quarantine,
                        verified_clean=verified_clean,
                        awaiting_user_approval=bool(data.get("awaiting_user_approval", False)),
                        label=data.get("label", ""),
                    )
                    self.records[actual_ih] = rec

                    tracker_urls = [tr["url"] if isinstance(tr, dict) else tr.url for tr in handle.trackers()]
                    findings = []
                    if magnet_uri:
                        findings.extend(self.auditor.audit_magnet_uri(magnet_uri))
                    findings.extend(self.auditor.audit_metadata_entries(rel_paths, tracker_urls, base_dir=active_dir))
                    level, badge = summarize_findings(findings, stage="METADATA_ONLY")
                    self.reports[actual_ih] = ScanReport(
                        info_hash=actual_ih,
                        stage="METADATA_ONLY",
                        level=level,
                        badge=badge,
                        findings=findings,
                        scanned_at=time.strftime("%H:%M:%S"),
                    )

                    existing, _ = inspect_existing_disk_data(ti, active_dir)
                    if existing > 0:
                        handle.force_recheck()

                    restored += 1
                elif magnet_uri:
                    ok, _ = self.add_magnet(
                        magnet_uri,
                        final_save_dir=clean_final,
                        sequential=was_seq,
                        label=data.get("label", ""),
                    )
                    if ok:
                        restored += 1
            except Exception as e:
                print(f"Warning: failed restoring {ih}: {e}")

        if restored:
            self.status_message = f"Restored {restored} torrent(s) — scanning existing file parts..."

    def shutdown(self):
        self.persist_state_index()
        self.request_resume_data()
        deadline = time.time() + 1.5
        while time.time() < deadline:
            self._process_libtorrent_alerts()
            time.sleep(0.05)
