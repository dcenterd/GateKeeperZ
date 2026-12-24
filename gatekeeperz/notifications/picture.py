"""Draws simple pictures (rectangles, lines, text) and saves them as PNG, with the standard library only:
the usual image libraries have no ready-made build for the 32-bit Raspberry Pi.

font.bin holds the letters: ASCII of DejaVu Sans (free licence) at two sizes, one byte of opacity per pixel."""
import json
import math
import struct
import zlib
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def _fonts():
    raw = zlib.decompress(Path(__file__).with_name("font.bin").read_bytes())
    n = int.from_bytes(raw[:4], "big")
    return json.loads(raw[4:4 + n]), raw[4 + n:]


def rgb(color):
    return bytes.fromhex(color.lstrip("#"))


class Picture:
    def __init__(self, width, height, color="#ffffff"):
        self.w, self.h = width, height
        self.px = bytearray(rgb(color) * (width * height))

    def _blend(self, x, y, color, alpha):
        if 0 <= x < self.w and 0 <= y < self.h:
            i = (y * self.w + x) * 3
            for k in range(3):
                self.px[i + k] = round(self.px[i + k] + (color[k] - self.px[i + k]) * alpha)

    def rect(self, x0, y0, x1, y1, color, alpha=1.0):
        """Filled rectangle; x1 and y1 are not included."""
        x0, y0, x1, y1 = max(0, round(x0)), max(0, round(y0)), min(self.w, round(x1)), min(self.h, round(y1))
        c = rgb(color)
        if x1 <= x0:
            return
        if alpha >= 1:
            for y in range(y0, y1):
                i = (y * self.w + x0) * 3
                self.px[i:i + (x1 - x0) * 3] = c * (x1 - x0)
        else:
            for y in range(y0, y1):
                for x in range(x0, x1):
                    self._blend(x, y, c, alpha)

    def line(self, points, color, width=3.0):
        """Smooth line through the points; a single point becomes a dot."""
        cover, r = {}, width / 2
        for (ax, ay), (bx, by) in zip(points, points[1:] or points):
            dx, dy = bx - ax, by - ay
            length2 = dx * dx + dy * dy
            for y in range(math.floor(min(ay, by) - r - 1), math.ceil(max(ay, by) + r + 1) + 1):
                for x in range(math.floor(min(ax, bx) - r - 1), math.ceil(max(ax, bx) + r + 1) + 1):
                    t = max(0.0, min(1.0, ((x - ax) * dx + (y - ay) * dy) / length2)) if length2 else 0.0
                    a = r + .5 - math.hypot(x - ax - t * dx, y - ay - t * dy)
                    if a > 0:
                        cover[x, y] = max(cover.get((x, y), 0), min(1.0, a))
        c = rgb(color)
        for (x, y), a in cover.items():
            self._blend(x, y, c, a)

    def text(self, x, y, text, color="#000000", font="text", align="left"):
        """Text with its top at y. Letters the font does not have become "?"."""
        meta, data = _fonts()
        f, c = meta[font], rgb(color)
        glyphs = [f["glyphs"].get(ch) or f["glyphs"]["?"] for ch in text]
        total = sum(g[0] for g in glyphs)
        x = round(x - (total if align == "right" else total / 2 if align == "center" else 0))
        for w, at in glyphs:
            for i, a in enumerate(data[at:at + w * f["height"]]):
                if a:
                    self._blend(x + i % w, round(y) + i // w, c, a / 255)
            x += w

    def png(self):
        def chunk(kind, body):
            return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
        row = self.w * 3
        lines = b"".join(b"\0" + self.px[y * row:(y + 1) * row] for y in range(self.h))
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", self.w, self.h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(lines, 6)) + chunk(b"IEND", b""))
