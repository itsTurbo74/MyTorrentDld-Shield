"""
Entry point for MyTorrentDld-Shield v2.0.0.
"""

import ctypes
from pathlib import Path
import sys
import tkinter as tk

from torrent_core.branding import build_multi_ico
from torrent_core.paths import APP_USER_MODEL_ID
from torrent_core.session_manager import load_app_config
from ui.main_window import MyTorrentDldShieldApp


def main():
    app_dir = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
    bundle_dir = Path(getattr(sys, "_MEIPASS", app_dir))

    if "--make-icon" in sys.argv:
        out_ico = app_dir / "app_icon.ico"
        out_ico.write_bytes(build_multi_ico())
        print(f"Icon exported to: {out_ico}")
        return

    if sys.platform.startswith("win"):
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
        except Exception:
            pass

    config = load_app_config()
    root = tk.Tk()
    MyTorrentDldShieldApp(root=root, bundle_dir=bundle_dir, config=config)
    root.mainloop()


if __name__ == "__main__":
    main()
