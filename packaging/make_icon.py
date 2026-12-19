#!/usr/bin/env python3
"""Generate the 512x512 app icon (pure stdlib PNG writer, no deps).

Usage: python3 packaging/make_icon.py OUT.png
"""
import math
import struct
import sys
import zlib


def png_chunk(kind, data):
    chunk = kind + data
    return struct.pack(">I", len(data)) + chunk + struct.pack(">I", zlib.crc32(chunk) & 0xFFFFFFFF)


def write_png(path, width, height, rows):
    raw = b"".join(b"\x00" + bytes(row) for row in rows)
    png = b"\x89PNG\r\n\x1a\n"
    png += png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    png += png_chunk(b"IDAT", zlib.compress(raw, 9))
    png += png_chunk(b"IEND", b"")
    with open(path, "wb") as f:
        f.write(png)


def clamp(v):
    return 0 if v < 0 else 255 if v > 255 else int(v)


def mix(a, b, t):
    return tuple(a[i] + (b[i] - a[i]) * t for i in range(3))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "icon.png"
    N = 512
    BG = (11, 14, 20)
    BG2 = (22, 38, 63)
    BLUE = (74, 168, 255)
    GREEN = (61, 220, 151)
    rows = []
    cx = cy = (N - 1) / 2
    for y in range(N):
        row = bytearray()
        for x in range(N):
            # rounded-square background with a diagonal subtle gradient
            dx = abs(x - cx) - (N / 2 - 64)
            dy = abs(y - cy) - (N / 2 - 64)
            ox = max(dx, 0)
            oy = max(dy, 0)
            outside = math.hypot(ox, oy) - 44
            if outside > 0.7:
                row += bytes((0, 0, 0))
                continue
            edge = max(0.0, min(1.0, 0.7 - outside))
            t = (x + y) / (2.0 * (N - 1))
            col = mix(BG, BG2, t * 0.85)
            # soft radial glow
            glow = max(0.0, 1.0 - math.hypot(x - cx, y - cy) / 300.0)
            col = tuple(col[i] + (40 if i == 2 else 20) * glow for i in range(3))

            # central circle badge, blue -> green gradient
            dist = math.hypot(x - cx, y - cy)
            R = 168.0
            if dist < R + 2:
                a = max(0.0, min(1.0, R + 1 - dist))
                tc = max(0.0, min(1.0, (x - (cx - R)) / (2 * R)))
                bcol = mix(BLUE, GREEN, 0.65 * tc + 0.35 * ((y + x) / (2.0 * N)))
                col = mix(col, bcol, a)

            # white check mark (two thick segments)
            def seg_dist(px, py, ax, ay, bx, by):
                vx, vy = bx - ax, by - ay
                wx, wy = px - ax, py - ay
                ll = vx * vx + vy * vy
                tt = 0.0 if ll == 0 else max(0.0, min(1.0, (wx * vx + wy * vy) / ll))
                return math.hypot(px - (ax + tt * vx), py - (ay + tt * vy))

            d1 = seg_dist(x, y, cx - 76, cy + 2, cx - 22, cy + 58)
            d2 = seg_dist(x, y, cx - 22, cy + 58, cx + 86, cy - 62)
            d = min(d1, d2)
            stroke = 27.0
            if d < stroke + 1.5:
                a = max(0.0, min(1.0, stroke + 1 - d))
                col = mix(col, (247, 251, 255), a)

            # combine edge alpha with background color on black
            col = tuple(c * edge for c in col)
            row += bytes(clamp(c) for c in col)
        rows.append(row)
    write_png(out, N, N, rows)


if __name__ == "__main__":
    main()
