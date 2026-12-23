"""Generate multi-resolution Windows app.ico from the official Fluent shield SVG (zero extra deps)."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QRectF, Qt
from PySide6.QtGui import QColor, QGuiApplication, QImage, QPainter
from PySide6.QtSvg import QSvgRenderer


def build_ico(svg_path: Path, out_path: Path, sizes: tuple[int, ...] = (16, 24, 32, 48, 64, 256)) -> Path:
    raw_svg = svg_path.read_text(encoding="utf-8")
    tinted = raw_svg.replace("#212121", "#E6EAF0").replace("currentColor", "#E6EAF0")
    renderer = QSvgRenderer(QByteArray(tinted.encode("utf-8")))
    if not renderer.isValid():
        raise RuntimeError(f"Invalid SVG: {svg_path}")

    png_blobs: list[tuple[int, bytes]] = []
    for sz in sizes:
        img = QImage(sz, sz, QImage.Format.Format_ARGB32_Premultiplied)
        img.fill(Qt.GlobalColor.transparent)
        p = QPainter(img)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)

        # Restrained dark slate rounded square with thin teal border
        margin = max(1.0, sz * 0.04)
        rect = QRectF(margin, margin, sz - margin * 2, sz - margin * 2)
        radius = sz * 0.18
        p.setBrush(QColor("#1A1E26"))
        p.setPen(QColor("#2B8A78"))
        pen = p.pen()
        pen.setWidthF(max(1.0, sz * 0.04))
        p.setPen(pen)
        p.drawRoundedRect(rect, radius, radius)

        pad = sz * 0.20
        renderer.render(p, QRectF(pad, pad, sz - pad * 2, sz - pad * 2))
        p.end()

        ba = QByteArray()
        buf = QBuffer(ba)
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        img.save(buf, "PNG")
        buf.close()
        png_blobs.append((sz, bytes(ba)))

    # Standard ICO header + PNG-encoded frames (supported since Windows Vista)
    header = struct.pack("<HHH", 0, 1, len(png_blobs))
    offset = 6 + 16 * len(png_blobs)
    entries = bytearray()
    payload = bytearray()
    for sz, blob in png_blobs:
        w = 0 if sz >= 256 else sz
        h = 0 if sz >= 256 else sz
        entries += struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(blob), offset)
        payload += blob
        offset += len(blob)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(header + bytes(entries) + bytes(payload))
    return out_path


def main() -> int:
    app = QGuiApplication.instance() or QGuiApplication(sys.argv)
    _ = app
    root = Path(__file__).resolve().parents[1]
    svg = root / "src" / "vpn_bypass_manager" / "ui" / "assets" / "icons" / "shield.svg"
    out = root / "src" / "vpn_bypass_manager" / "ui" / "assets" / "app.ico"
    build_ico(svg, out)
    print(f"Generated {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
