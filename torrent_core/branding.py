"""
Built-in Win32 DIB multi-resolution icon & vector logo renderer for MyTorrentDld-Shield.
"""

import math
from pathlib import Path
import struct
import tkinter as tk
import zlib

from torrent_core.paths import CACHED_ICON_ICO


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
        (0.74, 0.14, 0.24, 0.56),
        (0.76, 0.44, 0.26, 0.86),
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
        40,
        size,
        size * 2,
        1,
        32,
        0,
        size * size * 4,
        0, 0, 0, 0,
    )
    xor_rows = bytearray()
    and_row_stride = ((size + 31) // 32) * 4
    and_rows = bytearray()

    for y in range(size - 1, -1, -1):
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


def ensure_icon_file(bundle_dir: Path, target_path: Path = CACHED_ICON_ICO) -> Path:
    bundled = bundle_dir / "app_icon.ico"
    if bundled.is_file() and bundled.stat().st_size > 20000:
        return bundled
    if not target_path.exists() or target_path.stat().st_size < 20000:
        target_path.write_bytes(build_multi_ico())
    return target_path


def create_tk_logo_image(size: int) -> tk.PhotoImage:
    png_data = rgba_to_png(size, render_logo_rgba(size))
    return tk.PhotoImage(data=png_data, format="png")
