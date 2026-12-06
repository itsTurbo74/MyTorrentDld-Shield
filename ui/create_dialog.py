"""
Dialog for creating new .torrent files with custom trackers and piece sizes.
"""

import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import libtorrent as lt

from torrent_core.branding import ensure_icon_file
from torrent_core.paths import APP_NAME, APP_VERSION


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

    def __init__(self, parent, bundle_dir, default_dir: str, on_created_callback):
        super().__init__(parent)
        self.title(f"Create New .torrent File - {APP_NAME}")
        self.geometry("540x430")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self.default_dir = default_dir
        self.on_created_callback = on_created_callback

        try:
            self.iconbitmap(str(ensure_icon_file(bundle_dir)))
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
        ttk.Checkbutton(frm, text="Load into client after creating", variable=self.seed_var).pack(anchor="w", pady=(0, 10))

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
