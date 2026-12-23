"""Official Microsoft Fluent System Icons (MIT License) SVG renderer with HiDPI crispness."""

from __future__ import annotations

import sys
from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer


def _assets_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidate = Path(sys._MEIPASS) / "vpn_bypass_manager" / "ui" / "assets" / "icons"
        if candidate.is_dir():
            return candidate
    return Path(__file__).resolve().parent.parent / "assets" / "icons"


def app_icon_path() -> Path | None:
    """Return bundled multi-resolution Windows app.ico path if available."""
    base = _assets_dir().parent
    ico = base / "app.ico"
    return ico if ico.is_file() else None


def _resolve_svg_file(name: str, filled: bool = False) -> Path | None:
    d = _assets_dir()
    if filled:
        p = d / f"{name}_filled.svg"
        if p.is_file():
            return p
    for cand in (f"{name}_regular.svg", f"{name}.svg", f"{name}_filled.svg"):
        p = d / cand
        if p.is_file():
            return p
    return None


@lru_cache(maxsize=64)
def _load_svg_source(path_str: str) -> str:
    return Path(path_str).read_text(encoding="utf-8")


def _render_svg_pixmap(name: str, color: str, size: int = 18, filled: bool = False) -> QPixmap:
    dpr = 2
    pm = QPixmap(size * dpr, size * dpr)
    pm.setDevicePixelRatio(dpr)
    pm.fill(Qt.GlobalColor.transparent)

    svg_path = _resolve_svg_file(name, filled=filled)
    if svg_path is None:
        return pm

    raw = _load_svg_source(str(svg_path))
    # Microsoft Fluent SVGs ship with fill="#212121" or currentColor
    tinted = (
        raw.replace("#212121", color)
        .replace("#212121".upper(), color)
        .replace("currentColor", color)
    )
    renderer = QSvgRenderer(QByteArray(tinted.encode("utf-8")))
    if not renderer.isValid():
        return pm

    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    renderer.render(p, QRectF(0.0, 0.0, float(size), float(size)))
    p.end()
    return pm


def make_nav_icon(name: str, color: str, size: int = 17, filled: bool = False) -> QIcon:
    """Render an official Fluent System Icon SVG into a crisp HiDPI QIcon."""
    pm = _render_svg_pixmap(name, color=color, size=size, filled=filled)
    return QIcon(pm)


def make_brand_pixmap(color: str, bg_color: str, size: int = 30) -> QPixmap:
    """Render restrained monochrome Fluent shield mark on a subtle neutral rounded square."""
    dpr = 2
    pm = QPixmap(size * dpr, size * dpr)
    pm.setDevicePixelRatio(dpr)
    pm.fill(Qt.GlobalColor.transparent)

    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(bg_color))
    p.drawRoundedRect(0, 0, size, size, 5.0, 5.0)

    inner_size = int(round(size * 0.68))
    inner = _render_svg_pixmap("shield", color=color, size=inner_size, filled=False)
    off = (size - inner_size) // 2
    p.drawPixmap(off, off, inner)
    p.end()
    return pm
