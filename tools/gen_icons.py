"""Draw the Gatekeeper shield icon (16/32/48/128 px PNG) with the standard library only. No network, no PIL.

    python -I tools/gen_icons.py

Output: extension/icons/icon{16,32,48,128}.png (committed). A rounded shield with a vertical gradient and a check
mark, rendered 4x supersampled and box-filtered for clean edges at 16 px.
"""

from __future__ import annotations

import os
import struct
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "extension", "icons")
SIZES = (16, 32, 48, 128)
SS = 4  # supersampling factor

TOP = (46, 160, 140)      # teal
BOTTOM = (22, 92, 122)    # deep blue
RIM = (12, 52, 72)


def shield_polygon(n: int) -> list[tuple[float, float]]:
    """Shield outline in a unit square, approximated by many points (curved bottom)."""
    pts = [(0.50, 0.04), (0.88, 0.17), (0.88, 0.50)]
    # right side curving to the tip at (0.5, 0.97)
    for i in range(1, 13):
        t = i / 12
        x = 0.88 - 0.38 * (t ** 1.6)
        y = 0.50 + 0.47 * (t ** 0.75)
        pts.append((x, y))
    for i in range(11, 0, -1):
        t = i / 12
        x = 0.12 + 0.38 * (t ** 1.6)
        y = 0.50 + 0.47 * (t ** 0.75)
        pts.append((x, y))
    pts += [(0.12, 0.50), (0.12, 0.17)]
    return pts


def inside(poly: list[tuple[float, float]], x: float, y: float) -> bool:
    c = False
    j = len(poly) - 1
    for i in range(len(poly)):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            c = not c
        j = i
    return c


def dist_to_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return ((px - (ax + t * dx)) ** 2 + (py - (ay + t * dy)) ** 2) ** 0.5


def render(size: int) -> bytes:
    big = size * SS
    poly = shield_polygon(size)
    inner = [(0.5 + (x - 0.5) * 0.84, 0.52 + (y - 0.52) * 0.84) for x, y in poly]  # inset for the rim
    check = [((0.30, 0.50), (0.45, 0.65)), ((0.45, 0.65), (0.71, 0.34))]
    width = 0.075
    rows = []
    for py in range(size):
        row = bytearray()
        for px in range(size):
            r = g = b = a = 0
            for sy in range(SS):
                for sx in range(SS):
                    x = (px * SS + sx + 0.5) / big
                    y = (py * SS + sy + 0.5) / big
                    if not inside(poly, x, y):
                        continue
                    if any(dist_to_segment(x, y, *p, *q) <= width for p, q in check):
                        cr, cg, cb = 255, 255, 255
                    elif inside(inner, x, y):
                        t = min(1.0, max(0.0, y))
                        cr, cg, cb = (int(TOP[i] + (BOTTOM[i] - TOP[i]) * t) for i in range(3))
                    else:
                        cr, cg, cb = RIM
                    r += cr; g += cg; b += cb; a += 255
            n = SS * SS
            cov = a // n
            if cov:
                cnt = a // 255
                row += bytes((r // cnt, g // cnt, b // cnt, cov))
            else:
                row += b"\x00\x00\x00\x00"
        rows.append(b"\x00" + bytes(row))
    raw = b"".join(rows)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    for s in SIZES:
        path = os.path.join(OUT, f"icon{s}.png")
        with open(path, "wb") as f:
            f.write(render(s))
        print("wrote", os.path.relpath(path, ROOT), os.path.getsize(path), "bytes")


if __name__ == "__main__":
    main()
