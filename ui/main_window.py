"""
Main uTorrent-style Tkinter GUI for MyTorrentDld-Shield v2.
"""

import ctypes
import os
from pathlib import Path
import subprocess
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
import libtorrent as lt

from torrent_core.branding import create_tk_logo_image, ensure_icon_file
from torrent_core.paths import (
    APP_NAME,
    APP_VERSION,
    QUARANTINE_ROOT_DIR,
    SYSTEM_DOWNLOADS_DIR,
    is_blocked_program_file,
    validate_save_directory,
)
from torrent_core.security import SECURITY_DISCLAIMER, SecurityAuditor
from torrent_core.session_manager import (
    STATE_LABELS,
    TorrentSessionManager,
    inspect_existing_disk_data,
    is_paused,
    is_sequential,
    save_app_config,
    set_sequential_flag,
)
from ui.create_dialog import CreateTorrentDialog

PRIORITY_MAP = {
    0: "Skip",
    1: "Low",
    4: "Normal",
    7: "High",
}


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


def open_folder_in_os(path: str):
    if not os.path.exists(path):
        messagebox.showinfo("Not Found", f"Folder does not exist yet:\n{path}")
        return
    if sys.platform.startswith("win"):
        os.startfile(path)
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])


class MyTorrentDldShieldApp:
    def __init__(self, root: tk.Tk, bundle_dir: Path, config: dict):
        self.root = root
        self.bundle_dir = bundle_dir
        self.config = config

        self.root.title(f"{APP_NAME} v{APP_VERSION}")
        self.root.geometry("1260x710")
        self.root.minsize(1000, 560)

        self.auditor = SecurityAuditor(custom_yara_path=config.get("custom_yara_path", ""))
        self.manager = TorrentSessionManager(auditor=self.auditor, config=config)

        self._apply_window_logo()

        self._active_filter = "all"
        self._current_files_ih = None
        self._current_trackers_ih = None
        self._current_security_ih = None

        self.next_save_dir = tk.StringVar(value=config.get("default_save_dir", SYSTEM_DOWNLOADS_DIR))
        self.upnp_var = tk.BooleanVar(value=bool(config.get("enable_upnp", False)))
        self.upload_cap_var = tk.StringVar(value=str(config.get("upload_limit_kbps", 50)))
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh_ui(reschedule=False))

        self._setup_style()
        self._build_toolbar()
        self._build_input_bar()
        self._build_workspace()
        self._build_status_bar()
        self._build_context_menu()

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(120, self._force_win32_icons)

        self.manager.restore_saved_torrents()
        self.refresh_ui()

    def _apply_window_logo(self):
        self._ico_path = ensure_icon_file(self.bundle_dir)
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
        style.configure("Tool.TButton", padding=(7, 4), font=("Segoe UI", 9))
        style.configure("Green.TButton", padding=(9, 4), font=("Segoe UI", 9, "bold"), foreground="#1b5e20")
        style.configure("Treeview", font=("Segoe UI", 9), rowheight=22, background="#ffffff", fieldbackground="#ffffff")
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"), background="#e5e7eb")
        style.map("Treeview", background=[("selected", "#cce8ff")], foreground=[("selected", "#000000")])
        style.configure("Sidebar.Treeview", font=("Segoe UI", 9), rowheight=24, background="#f8fafc", fieldbackground="#f8fafc")
        style.configure("Status.TLabel", font=("Segoe UI", 8), background="#f0f0f0", padding=(6, 2))

    # ------------------------------------------------------------------
    # Top Toolbar & Magnet / Save Folder / Network Controls
    # ------------------------------------------------------------------
    def _build_toolbar(self):
        tb = ttk.Frame(self.root, style="Toolbar.TFrame", padding=(6, 4))
        tb.pack(fill="x")

        if self._toolbar_logo is not None:
            ttk.Label(
                tb,
                image=self._toolbar_logo,
                text=f" {APP_NAME}",
                compound="left",
                background="#f3f4f6",
                foreground="#312e81",
                font=("Segoe UI", 10, "bold"),
            ).pack(side="left", padx=(2, 8))
            ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=4, pady=2)

        ttk.Button(tb, text="📄 Add .torrent / .txt", style="Tool.TButton", command=self.upload_files).pack(side="left", padx=(0, 3))
        ttk.Button(tb, text="🛠 Create .torrent", style="Tool.TButton", command=self.open_create_torrent).pack(side="left", padx=3)
        ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=4, pady=2)

        ttk.Button(tb, text="▶ Start / Approve", style="Green.TButton", command=self.start_selected_with_guard).pack(side="left", padx=2)
        ttk.Button(tb, text="⏸ Pause", style="Tool.TButton", command=self.pause_selected).pack(side="left", padx=2)
        ttk.Button(tb, text="✖ Remove", style="Tool.TButton", command=lambda: self.remove_selected(delete_files=False)).pack(side="left", padx=2)
        ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=4, pady=2)

        self.seq_btn = ttk.Button(tb, text="⏩ Sequential: OFF", style="Tool.TButton", command=self.toggle_sequential_selected)
        self.seq_btn.pack(side="left", padx=2)
        ttk.Button(tb, text="🏷 Label", style="Tool.TButton", command=self.set_label_selected).pack(side="left", padx=2)
        ttk.Button(tb, text="🛡 Deep Scan", style="Tool.TButton", command=self.run_manual_security_scan).pack(side="left", padx=2)
        ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=4, pady=2)

        ttk.Button(tb, text="🔒 Quarantine Folder", style="Tool.TButton", command=lambda: open_folder_in_os(str(QUARANTINE_ROOT_DIR))).pack(side="left", padx=2)
        ttk.Button(tb, text="📁 Open Folder", style="Tool.TButton", command=self.open_selected_folder).pack(side="left", padx=2)

    def _build_input_bar(self):
        bar = ttk.Frame(self.root, padding=(6, 4))
        bar.pack(fill="x")

        ttk.Label(bar, text="Magnet URI(s):", font=("Segoe UI", 9, "bold"), foreground="#2e7d32").pack(side="left", padx=(2, 6))
        self.magnet_box = tk.Text(bar, height=2, width=38, wrap="none", font=("Consolas", 9), relief="solid", borderwidth=1)
        self.magnet_box.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.magnet_box.bind("<Control-Return>", lambda e: self.add_from_textbox())

        ttk.Button(bar, text="⬇ Fetch Metadata", style="Green.TButton", command=self.add_from_textbox).pack(side="left", padx=(0, 10))

        # Destination folder (validated against OS system directories)
        save_box = ttk.Frame(bar)
        save_box.pack(side="left", padx=(0, 10))
        hdr_row = ttk.Frame(save_box)
        hdr_row.pack(fill="x")
        ttk.Label(hdr_row, text="Verified Save Folder (Default: Downloads):", font=("Segoe UI", 8, "bold"), foreground="#4b5563").pack(side="left")
        ttk.Button(hdr_row, text="Reset", width=5, command=self.reset_save_dir_to_downloads).pack(side="right")

        dest_row = ttk.Frame(save_box)
        dest_row.pack(fill="x")
        ttk.Entry(dest_row, textvariable=self.next_save_dir, width=26, font=("Segoe UI", 8), state="readonly").pack(side="left")
        ttk.Button(dest_row, text="Browse...", width=8, command=self.choose_next_save_dir).pack(side="left", padx=(3, 0))

        # Network Hardening Controls (UPnP opt-in + Upload Cap + Blocklist)
        net_box = ttk.Frame(bar)
        net_box.pack(side="left", padx=(0, 10))
        ttk.Label(net_box, text="Network Guard:", font=("Segoe UI", 8, "bold"), foreground="#4b5563").pack(anchor="w")
        net_row = ttk.Frame(net_box)
        net_row.pack(fill="x")
        ttk.Checkbutton(net_row, text="UPnP", variable=self.upnp_var, command=self._apply_network_controls).pack(side="left")
        ttk.Label(net_row, text="Up Cap (KB/s):", font=("Segoe UI", 8)).pack(side="left", padx=(4, 2))
        cap_entry = ttk.Entry(net_row, textvariable=self.upload_cap_var, width=5, font=("Segoe UI", 8))
        cap_entry.pack(side="left")
        cap_entry.bind("<Return>", lambda e: self._apply_network_controls())
        ttk.Button(net_row, text="Set", width=4, command=self._apply_network_controls).pack(side="left", padx=(2, 0))
        ttk.Button(net_row, text="IP Filter", width=7, command=self._load_ipfilter_file).pack(side="left", padx=(3, 0))

        # Live Search
        search_box = ttk.Frame(bar)
        search_box.pack(side="right")
        ttk.Label(search_box, text="Filter:", font=("Segoe UI", 8, "bold"), foreground="#4b5563").pack(anchor="w")
        s_row = ttk.Frame(search_box)
        s_row.pack(fill="x")
        ttk.Entry(s_row, textvariable=self.search_var, width=15, font=("Segoe UI", 9)).pack(side="left")
        ttk.Button(s_row, text="✕", width=2, command=lambda: self.search_var.set("")).pack(side="left", padx=(2, 0))

    # ------------------------------------------------------------------
    # Workspace (Sidebar + Torrent Table + Inspector Tabs)
    # ------------------------------------------------------------------
    def _build_workspace(self):
        outer_paned = ttk.PanedWindow(self.root, orient="horizontal")
        outer_paned.pack(fill="both", expand=True, padx=4, pady=(2, 0))

        sidebar_frame = ttk.Frame(outer_paned, width=190)
        outer_paned.add(sidebar_frame, weight=0)

        self.sidebar = ttk.Treeview(sidebar_frame, show="tree", style="Sidebar.Treeview", selectmode="browse")
        self.sidebar.pack(fill="both", expand=True)

        self.sidebar.insert("", "end", iid="cat_header", text="Torrents", open=True)
        for key, label in [
            ("all", "All (0)"),
            ("quarantine", "🔒 Quarantined (0)"),
            ("verified", "✅ Verified Clean (0)"),
            ("downloading", "Downloading (0)"),
            ("seeding", "Seeding (0)"),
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

        cols = ("idx", "name", "location", "security", "size", "done", "status", "seeds", "peers", "down", "up", "eta")
        self.tree = ttk.Treeview(top_frame, columns=cols, show="headings", selectmode="browse")

        headers = {
            "idx": ("#", 30, "center"),
            "name": ("Name", 215, "w"),
            "location": ("Zone", 90, "center"),
            "security": ("Security", 112, "center"),
            "size": ("Size", 70, "e"),
            "done": ("Done", 122, "w"),
            "status": ("Status", 112, "w"),
            "seeds": ("Seeds", 64, "center"),
            "peers": ("Peers", 64, "center"),
            "down": ("Down Speed", 80, "e"),
            "up": ("Up Speed", 76, "e"),
            "eta": ("ETA", 58, "e"),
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
                "seeds", "peers", "eta", "active_path", "final_path", "hash", "disk_status", "order_mode"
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

        ttk.Label(self.tab_general, text="Active Path:", foreground="#4b5563").grid(row=5, column=0, sticky="w", pady=2)
        ttk.Label(self.tab_general, textvariable=self.gen_vars["active_path"]).grid(row=5, column=1, columnspan=5, sticky="w", pady=2)

        ttk.Label(self.tab_general, text="Verified Destination:", foreground="#4b5563").grid(row=6, column=0, sticky="w", pady=2)
        ttk.Label(self.tab_general, textvariable=self.gen_vars["final_path"]).grid(row=6, column=1, columnspan=5, sticky="w", pady=2)

        ttk.Label(self.tab_general, text="Disk Files:", foreground="#4b5563").grid(row=7, column=0, sticky="w", pady=2)
        ttk.Label(self.tab_general, textvariable=self.gen_vars["disk_status"], foreground="#6d28d9").grid(row=7, column=1, columnspan=5, sticky="w", pady=2)

        ttk.Label(self.tab_general, text="Hash:", foreground="#4b5563").grid(row=8, column=0, sticky="w", pady=2)
        ttk.Label(self.tab_general, textvariable=self.gen_vars["hash"], font=("Consolas", 9)).grid(row=8, column=1, columnspan=5, sticky="w", pady=2)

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
        ttk.Button(ftb, text="▶ Open Safe Media/Doc", command=self.open_selected_subfile).pack(side="left", padx=2)
        ttk.Label(ftb, text="Programs (.exe/.ps1/.js/.lnk) cannot be launched from app", foreground="#b91c1c", font=("Segoe UI", 8)).pack(side="right", padx=6)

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
        # Honest disclaimer banner
        banner = ttk.Frame(self.tab_security, padding=(6, 4))
        banner.pack(fill="x")
        ttk.Label(
            banner,
            text=f"ℹ {SECURITY_DISCLAIMER}",
            foreground="#92400e",
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w")

        stb = ttk.Frame(self.tab_security, padding=(4, 3))
        stb.pack(fill="x")

        ttk.Button(stb, text="🛡 Deep Scan Now (YARA + Defender + Archives)", command=self.run_manual_security_scan).pack(side="left", padx=2)
        ttk.Button(stb, text="📜 Load Custom .yar Rules", command=self.load_custom_yara_file).pack(side="left", padx=2)

        self.sec_engine_lbl = ttk.Label(
            stb,
            text=f"Engines: {self.auditor.active_engines_summary()}",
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

        self.security_tree.column("severity", width=95, anchor="center")
        self.security_tree.column("category", width=175, anchor="w")
        self.security_tree.column("detail", width=560, anchor="w")

        self.security_tree.tag_configure("HIGH", foreground="#b91c1c")
        self.security_tree.tag_configure("SCAN_FAILED", foreground="#b91c1c")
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
        self.activity_var = tk.StringVar(value=self.manager.status_message)
        self.total_down_var = tk.StringVar(value="D: 0.0 B/s")
        self.total_up_var = tk.StringVar(value="U: 0.0 B/s")

        ttk.Label(sb, textvariable=self.dht_var, style="Status.TLabel", width=18).pack(side="left")
        ttk.Separator(sb, orient="vertical").pack(side="left", fill="y", padx=2)
        ttk.Label(sb, textvariable=self.activity_var, style="Status.TLabel").pack(side="left", fill="x", expand=True)

        ttk.Label(sb, textvariable=self.total_up_var, style="Status.TLabel", foreground="#0d47a1", width=18, anchor="e").pack(side="right")
        ttk.Separator(sb, orient="vertical").pack(side="right", fill="y", padx=2)
        ttk.Label(sb, textvariable=self.total_down_var, style="Status.TLabel", foreground="#1b5e20", width=18, anchor="e").pack(side="right")

    def _build_context_menu(self):
        self.menu = tk.Menu(self.root, tearoff=0)
        self.menu.add_command(label="▶ Start / Approve Download", command=self.start_selected_with_guard)
        self.menu.add_command(label="⏸ Pause", command=self.pause_selected)
        self.menu.add_command(label="⏩ Toggle Sequential Download", command=self.toggle_sequential_selected)
        self.menu.add_separator()
        self.menu.add_command(label="🛡 Run Deep Security Scan", command=self.run_manual_security_scan)
        self.menu.add_command(label="🏷 Set Label...", command=self.set_label_selected)
        self.menu.add_command(label="📂 Change Verified Destination...", command=self.move_storage_selected)
        self.menu.add_command(label="📡 Force Re-announce", command=self.force_reannounce_selected)
        self.menu.add_command(label="🔍 Force Re-check Pieces", command=self.recheck_selected)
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
    # Save Directory, Network Hardening & Input Handlers
    # ------------------------------------------------------------------
    def choose_next_save_dir(self):
        chosen = filedialog.askdirectory(
            initialdir=self.next_save_dir.get() or SYSTEM_DOWNLOADS_DIR,
            title="Choose Verified Download Folder",
        )
        if not chosen:
            return
        ok, result = validate_save_directory(chosen)
        if not ok:
            messagebox.showerror("Blocked System Folder", result, parent=self.root)
            return
        self.next_save_dir.set(result)
        self.config["default_save_dir"] = result
        save_app_config(self.config)
        self.manager.status_message = f"Verified save folder set to: {result}"

    def reset_save_dir_to_downloads(self):
        self.next_save_dir.set(SYSTEM_DOWNLOADS_DIR)
        self.config["default_save_dir"] = SYSTEM_DOWNLOADS_DIR
        save_app_config(self.config)
        self.manager.status_message = f"Verified save folder reset to: {SYSTEM_DOWNLOADS_DIR}"

    def _apply_network_controls(self):
        try:
            cap = max(0, int(self.upload_cap_var.get().strip()))
        except ValueError:
            cap = 50
            self.upload_cap_var.set("50")
        self.manager.apply_network_settings(
            enable_upnp=self.upnp_var.get(),
            upload_limit_kbps=cap,
            ipfilter_path=self.config.get("ipfilter_path", ""),
        )

    def _load_ipfilter_file(self):
        path = filedialog.askopenfilename(
            title="Select IP Blocklist File (ipfilter.dat / .txt)",
            filetypes=[("IP Filter Files", "*.dat *.txt *.p2p"), ("All Files", "*.*")],
        )
        if not path:
            return
        self._apply_network_controls()
        self.manager.apply_network_settings(
            enable_upnp=self.upnp_var.get(),
            upload_limit_kbps=int(self.upload_cap_var.get()),
            ipfilter_path=path,
        )
        messagebox.showinfo("IP Blocklist Loaded", f"Applied IP filter rules from:\n{path}", parent=self.root)

    def add_from_textbox(self):
        raw = self.magnet_box.get("1.0", "end").strip()
        if not raw:
            return
        target_dir = self.next_save_dir.get().strip() or SYSTEM_DOWNLOADS_DIR
        added = 0
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                ok, msg = self.manager.add_magnet(line, final_save_dir=target_dir)
                if ok:
                    added += 1
                else:
                    messagebox.showerror("Invalid Magnet", msg, parent=self.root)
            except Exception as e:
                messagebox.showerror("Invalid Magnet", f"Could not parse magnet URI:\n{e}", parent=self.root)
        if added:
            self.magnet_box.delete("1.0", "end")
            self.refresh_ui(reschedule=False)

    def upload_files(self):
        paths = filedialog.askopenfilenames(
            title="Select .torrent or Magnet .txt File",
            filetypes=[("Torrent / Magnet List", "*.torrent *.txt"), ("All Files", "*.*")],
        )
        target_dir = self.next_save_dir.get().strip() or SYSTEM_DOWNLOADS_DIR
        for path in paths:
            try:
                if path.lower().endswith(".torrent"):
                    ok, msg = self.manager.add_torrent_file(path, final_save_dir=target_dir, start_paused=True)
                    if not ok:
                        messagebox.showerror("Security Block", msg, parent=self.root)
                else:
                    with open(path, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            if line.strip():
                                self.manager.add_magnet(line, final_save_dir=target_dir)
            except Exception as e:
                messagebox.showerror("File Error", f"Failed loading {os.path.basename(path)}:\n{e}", parent=self.root)
        self.refresh_ui(reschedule=False)

    def open_create_torrent(self):
        target_dir = self.next_save_dir.get().strip() or SYSTEM_DOWNLOADS_DIR
        CreateTorrentDialog(
            self.root,
            bundle_dir=self.bundle_dir,
            default_dir=target_dir,
            on_created_callback=lambda p, d: self.manager.add_torrent_file(p, final_save_dir=d, start_paused=True),
        )

    # ------------------------------------------------------------------
    # Approval & High-Risk Resume Guards
    # ------------------------------------------------------------------
    def _prompt_pending_approvals(self):
        while self.manager.pending_approvals:
            ih = self.manager.pending_approvals.pop(0)
            rec = self.manager.records.get(ih)
            rep = self.manager.reports.get(ih)
            handle = self.manager.handles.get(ih)
            if not rec or not handle or not handle.is_valid():
                continue

            ti = handle.torrent_file() if handle.status().has_metadata else None
            total_sz = fmt_bytes(ti.total_size()) if ti else "Unknown size"
            num_files = ti.files().num_files() if ti else 0
            verdict = rep.badge if rep else "Unscanned"

            risk_lines = [
                f"[{sev}] {cat}: {detail}"
                for sev, cat, detail in (rep.findings if rep else [])
                if sev in ("HIGH", "MEDIUM", "SCAN_FAILED")
            ]

            if risk_lines:
                risk_summary = "\n".join(risk_lines[:5])
                proceed = messagebox.askyesno(
                    "⚠ Security Warning — Approve Download to Quarantine?",
                    f"Torrent: {rec.name}\n"
                    f"Files: {num_files} ({total_sz})\n"
                    f"Pre-Download Audit: {verdict}\n\n"
                    f"Warnings detected:\n{risk_summary}\n\n"
                    "Files will download into an isolated Quarantine folder (no seeding) "
                    "and undergo YARA + Windows Defender scanning before moving to Downloads.\n\n"
                    "Do you want to download this torrent into Quarantine?",
                    icon="warning",
                    parent=self.root,
                )
            else:
                proceed = messagebox.askyesno(
                    "Metadata Ready — Start Download to Quarantine?",
                    f"Torrent: {rec.name}\n"
                    f"Files: {num_files} ({total_sz})\n"
                    f"Pre-Download Audit: {verdict}\n\n"
                    "Start downloading into Quarantine now?",
                    parent=self.root,
                )

            if proceed:
                self.manager.approve_and_start(ih)
            else:
                self.manager.status_message = f"Kept '{rec.name}' paused. Click 'Start / Approve' when ready."

    def _prompt_blocked_events(self):
        while self.manager.blocked_events:
            msg = self.manager.blocked_events.pop(0)
            messagebox.showerror("🚨 Malicious Torrent Blocked", msg, parent=self.root)

    def start_selected_with_guard(self):
        ih = self._get_selected_ih()
        if not ih:
            return
        rec = self.manager.records.get(ih)
        rep = self.manager.reports.get(ih)
        if not rec:
            return

        # Mandatory confirmation when resuming a High-Risk, Medium-Risk, or Scan-Failed torrent
        if rep and rep.has_danger_or_failure:
            warnings = "\n".join(
                f"• [{sev}] {cat}: {detail}"
                for sev, cat, detail in rep.findings
                if sev in ("HIGH", "MEDIUM", "SCAN_FAILED")
            )
            confirmed = messagebox.askyesno(
                "🚨 Confirm Resuming Flagged Torrent",
                f"'{rec.name or ih}' was flagged by the security scanner ({rep.badge}):\n\n"
                f"{warnings}\n\n"
                "Are you sure you want to resume this torrent inside Quarantine?",
                icon="warning",
                parent=self.root,
            )
            if not confirmed:
                return

        self.manager.set_paused(ih, pause=False)
        self.refresh_ui(reschedule=False)

    def pause_selected(self):
        ih = self._get_selected_ih()
        if ih:
            self.manager.set_paused(ih, pause=True)
            self.refresh_ui(reschedule=False)

    def toggle_sequential_selected(self):
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        if not handle or not handle.is_valid():
            return
        new_state = not is_sequential(handle)
        set_sequential_flag(handle, new_state)
        self.seq_btn.config(text=f"⏩ Sequential: {'ON' if new_state else 'OFF'}")
        self.manager.persist_state_index()
        self.update_details_pane()

    def set_label_selected(self):
        ih = self._get_selected_ih()
        rec = self.manager.records.get(ih) if ih else None
        if not rec:
            return
        new_lbl = simpledialog.askstring(
            "Set Torrent Label",
            "Enter a label (e.g. Linux, Media, Work) or leave blank to clear:",
            initialvalue=rec.label,
            parent=self.root,
        )
        if new_lbl is None:
            return
        rec.label = new_lbl.strip()
        self.manager.persist_state_index()
        self.refresh_ui(reschedule=False)

    def move_storage_selected(self):
        ih = self._get_selected_ih()
        rec = self.manager.records.get(ih) if ih else None
        if not rec:
            return
        chosen = filedialog.askdirectory(initialdir=rec.final_save_dir, title="Choose Verified Destination Folder")
        if not chosen:
            return
        ok, msg = self.manager.move_storage(ih, chosen)
        if not ok:
            messagebox.showerror("Blocked Directory", msg, parent=self.root)
        else:
            self.update_details_pane()

    def open_selected_folder(self):
        ih = self._get_selected_ih()
        rec = self.manager.records.get(ih) if ih else None
        if not rec:
            open_folder_in_os(self.next_save_dir.get() or SYSTEM_DOWNLOADS_DIR)
            return
        base = rec.active_dir or rec.final_save_dir
        target = os.path.join(base, rec.name) if rec.name else base
        open_folder_in_os(target if os.path.exists(target) else base)

    def recheck_selected(self):
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        if handle and handle.is_valid():
            handle.force_recheck()
            self.refresh_ui(reschedule=False)

    def remove_selected(self, delete_files: bool = False):
        ih = self._get_selected_ih()
        if not ih:
            return
        if delete_files and not messagebox.askyesno("Delete Data", "Remove torrent and permanently delete its files on disk?", parent=self.root):
            return
        self.manager.remove_torrent(ih, delete_files=delete_files)
        if self.tree.exists(ih):
            self.tree.delete(ih)
        self.update_details_pane(force_rebuild=True)

    def copy_selected_hash(self):
        ih = self._get_selected_ih()
        if ih:
            self.root.clipboard_clear()
            self.root.clipboard_append(ih)

    # ------------------------------------------------------------------
    # Security Scan & Safe File Launch Controls
    # ------------------------------------------------------------------
    def run_manual_security_scan(self):
        ih = self._get_selected_ih()
        if not ih:
            messagebox.showinfo("Select Torrent", "Select a torrent first to run a deep security scan.", parent=self.root)
            return
        self.notebook.select(self.tab_security)
        self.manager.enqueue_disk_scan(ih, auto_promote_on_clean=False)
        self.refresh_ui(reschedule=False)

    def load_custom_yara_file(self):
        path = filedialog.askopenfilename(
            title="Select YARA Rules File (.yar / .yara)",
            filetypes=[("YARA Rules", "*.yar *.yara"), ("All Files", "*.*")],
        )
        if not path:
            return
        ok, msg = self.auditor.reload_yara_rules(path)
        if ok:
            self.config["custom_yara_path"] = path
            save_app_config(self.config)
            self.sec_engine_lbl.config(text=f"Engines: {self.auditor.active_engines_summary()} (+Custom YARA)")
            messagebox.showinfo("YARA Rules Loaded", f"Loaded custom rules:\n{path}", parent=self.root)
        else:
            messagebox.showwarning("YARA Notice", msg, parent=self.root)

    def open_selected_subfile(self):
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        rec = self.manager.records.get(ih) if ih else None
        rep = self.manager.reports.get(ih) if ih else None
        if not handle or not handle.is_valid() or not handle.status().has_metadata or not rec:
            return

        sel = self.files_tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        ti = handle.torrent_file()
        rel_path = ti.files().file_path(idx)
        full_path = os.path.join(rec.active_dir or rec.final_save_dir, rel_path)

        if not os.path.exists(full_path):
            messagebox.showinfo("Not Downloaded", f"File is not on disk yet:\n{full_path}", parent=self.root)
            return

        # Hard block: never execute programs, scripts, shortcuts, or disk images from the app
        if is_blocked_program_file(full_path):
            messagebox.showerror(
                "🚨 Execution Blocked",
                f"Opening program/script/shortcut files from {APP_NAME} is blocked for your safety:\n\n"
                f"{os.path.basename(full_path)}\n\n"
                "Inspect the containing folder manually only after verifying the file.",
                parent=self.root,
            )
            return

        # Warn strongly if file is still in Quarantine or failed/skipped verification
        if rec.in_quarantine or not rec.verified_clean or (rep and rep.has_danger_or_failure):
            ok = messagebox.askyesno(
                "⚠ Unverified / Quarantined File",
                f"This torrent is still in Quarantine or has not passed full verification ({rep.badge if rep else 'Unscanned'}).\n\n"
                f"File: {os.path.basename(full_path)}\n\n"
                "Open anyway?",
                icon="warning",
                parent=self.root,
            )
            if not ok:
                return

        if sys.platform.startswith("win"):
            os.startfile(full_path)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", full_path])
        else:
            subprocess.Popen(["xdg-open", full_path])

    # ------------------------------------------------------------------
    # Selective File Priority & Trackers
    # ------------------------------------------------------------------
    def _toggle_clicked_file(self, event):
        row = self.files_tree.identify_row(event.y)
        if not row:
            return
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        if not handle or not handle.is_valid() or not handle.status().has_metadata:
            return
        idx = int(row)
        cur_prio = handle.file_priority(idx)
        handle.file_priority(idx, 4 if cur_prio == 0 else 0)
        self.manager.request_resume_data()
        self.update_details_pane(force_rebuild=True)

    def set_selected_files_priority(self, prio: int):
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        if not handle or not handle.is_valid() or not handle.status().has_metadata:
            return
        for row in self.files_tree.selection():
            handle.file_priority(int(row), prio)
        self.manager.request_resume_data()
        self.update_details_pane(force_rebuild=True)

    def set_all_files_priority(self, prio: int):
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        if not handle or not handle.is_valid() or not handle.status().has_metadata:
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
        self.manager.request_resume_data()
        self.update_details_pane(force_rebuild=True)

    def add_trackers_dialog(self):
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        if not handle or not handle.is_valid():
            return
        raw = simpledialog.askstring("Add Trackers", "Enter tracker URL(s) separated by spaces or commas:", parent=self.root)
        if not raw:
            return
        urls = [u.strip() for u in raw.replace(",", " ").split() if u.strip()]
        existing_count = len(handle.trackers())
        for offset, url in enumerate(urls):
            entry = lt.announce_entry(url)
            entry.tier = existing_count + offset
            handle.add_tracker(entry)
        handle.force_reannounce()
        self.update_details_pane(force_rebuild=True)

    def remove_selected_tracker(self):
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        if not handle or not handle.is_valid():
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
        self.update_details_pane(force_rebuild=True)

    def force_reannounce_selected(self):
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        if not handle or not handle.is_valid():
            return
        handle.force_reannounce()
        if hasattr(handle, "force_dht_announce"):
            handle.force_dht_announce()
        self.update_details_pane(force_rebuild=True)

    # ------------------------------------------------------------------
    # Selection, Sidebar & UI Refresh
    # ------------------------------------------------------------------
    def _get_selected_ih(self) -> str | None:
        sel = self.tree.selection()
        return sel[0] if sel else None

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
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        if handle and handle.is_valid():
            self.seq_btn.config(text=f"⏩ Sequential: {'ON' if is_sequential(handle) else 'OFF'}")
        else:
            self.seq_btn.config(text="⏩ Sequential: OFF")
        self.update_details_pane(force_rebuild=True)

    def _update_sidebar_counts(self, counts: dict, label_counts: dict):
        labels_map = {
            "all": f"All ({counts['all']})",
            "quarantine": f"🔒 Quarantined ({counts['quarantine']})",
            "verified": f"✅ Verified Clean ({counts['verified']})",
            "downloading": f"Downloading ({counts['downloading']})",
            "seeding": f"Seeding ({counts['seeding']})",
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

    def update_details_pane(self, force_rebuild: bool = False):
        ih = self._get_selected_ih()
        handle = self.manager.handles.get(ih) if ih else None
        rec = self.manager.records.get(ih) if ih else None
        if not handle or not handle.is_valid() or not rec:
            self._current_files_ih = None
            self._current_trackers_ih = None
            self._current_security_ih = None
            for v in self.gen_vars.values():
                v.set("-")
            for tree in (self.files_tree, self.peers_tree, self.trackers_tree, self.security_tree):
                tree.delete(*tree.get_children())
            return

        s = handle.status()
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
        self.gen_vars["active_path"].set(rec.active_dir)
        self.gen_vars["final_path"].set(rec.final_save_dir)
        self.gen_vars["hash"].set(ih.upper())

        ti = handle.torrent_file() if s.has_metadata else None
        if ti:
            existing, total = inspect_existing_disk_data(ti, rec.active_dir or rec.final_save_dir)
            self.gen_vars["disk_status"].set(
                f"{fmt_bytes(existing)} / {fmt_bytes(total)} on disk ({s.progress * 100:.1f}% verified)"
            )
        else:
            self.gen_vars["disk_status"].set("Fetching metadata only (0 payload bytes on disk)...")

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
            except Exception as e:
                print(f"Peer info read error: {e}")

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
            except Exception as e:
                print(f"Tracker info read error: {e}")

        elif current_tab == 4:
            if force_rebuild or self._current_security_ih != ih:
                self.security_tree.delete(*self.security_tree.get_children())
                self._current_security_ih = ih
                rep = self.manager.reports.get(ih)
                if rep:
                    for sev, cat, detail in rep.findings:
                        self.security_tree.insert("", "end", values=(sev, cat, detail), tags=(sev,))

    def _matches_filter(self, paused: bool, state_text: str, progress: float, rec) -> bool:
        query = self.search_var.get().strip().lower()
        if query and query not in rec.name.lower() and query not in rec.label.lower():
            return False

        f = self._active_filter
        if f == "all":
            return True
        if f == "quarantine":
            return rec.in_quarantine
        if f == "verified":
            return rec.verified_clean and not rec.in_quarantine
        if f == "downloading":
            return (not paused) and progress < 1.0
        if f == "seeding":
            return (not paused) and (progress >= 1.0 or state_text in ("Seeding", "Finished"))
        if f == "paused":
            return paused
        if f.startswith("label:"):
            return rec.label == f[6:]
        return True

    def refresh_ui(self, reschedule: bool = True):
        self.manager.poll()
        self._prompt_blocked_events()
        self._prompt_pending_approvals()

        total_down = 0
        total_up = 0
        counts = {"all": 0, "quarantine": 0, "verified": 0, "downloading": 0, "seeding": 0, "paused": 0}
        label_counts = {"": 0}
        visible_idx = 0

        for ih, handle in list(self.manager.handles.items()):
            if not handle.is_valid():
                continue
            rec = self.manager.records.get(ih)
            if not rec:
                continue

            s = handle.status()
            paused = is_paused(s)
            idx = int(s.state)

            if not s.has_metadata:
                state_text = "Fetching metadata"
            elif rec.awaiting_user_approval and paused:
                state_text = "Awaiting Approval"
            elif paused:
                state_text = "Paused"
            else:
                state_text = STATE_LABELS[idx] if 0 <= idx < len(STATE_LABELS) else "Active"

            display_name = s.name or rec.name or f"[Metadata only] {ih[:12]}..."
            rep = self.manager.reports.get(ih)
            sec_badge = rep.badge if rep else "⏳ Pending"
            sec_level = rep.level if rep else "PENDING"
            zone_label = "🔒 Quarantine" if rec.in_quarantine else "✅ Verified"

            total_down += s.download_rate
            total_up += s.upload_rate

            counts["all"] += 1
            if rec.in_quarantine:
                counts["quarantine"] += 1
            if rec.verified_clean and not rec.in_quarantine:
                counts["verified"] += 1
            if paused:
                counts["paused"] += 1
            elif s.progress < 1.0 and s.has_metadata:
                counts["downloading"] += 1
            if (not paused) and (s.progress >= 1.0 or state_text in ("Seeding", "Finished")):
                counts["seeding"] += 1
            label_counts[rec.label] = label_counts.get(rec.label, 0) + 1

            if not self._matches_filter(paused, state_text, s.progress, rec):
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
                zone_label,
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

            if sec_level in ("HIGH", "SCAN_FAILED"):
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
            dht_nodes = self.manager.ses.status().dht_nodes
            self.dht_var.set(f"DHT: {dht_nodes} nodes")
        except Exception:
            self.dht_var.set("DHT: Active")

        self.activity_var.set(self.manager.status_message)
        self.total_down_var.set(f"D: {fmt_bytes(total_down)}/s")
        self.total_up_var.set(f"U: {fmt_bytes(total_up)}/s")

        self.update_details_pane(force_rebuild=False)

        if reschedule:
            self.root.after(1000, self.refresh_ui)

    def on_close(self):
        self.activity_var.set("Saving progress and resume state...")
        self.root.update_idletasks()
        self.manager.shutdown()
        self.root.destroy()
