"""Fast, purposeful Qt animations and native RTL custom controls (zero external dependencies)."""

from __future__ import annotations

import math
from PySide6.QtCore import (
    QEasingCurve,
    QPointF,
    QPropertyAnimation,
    QRectF,
    QSize,
    Qt,
    QTimer,
    QVariantAnimation,
)
from PySide6.QtGui import QColor, QIcon, QPainter, QPen
from PySide6.QtWidgets import (
    QAbstractButton,
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QWidget,
)

from vpn_bypass_manager.ui.widgets.icons import make_nav_icon


class NavItem(QAbstractButton):
    """Native RTL sidebar navigation button with explicit layout (icon start, text beside, stretch end).

    Avoids Qt6 QStyleSheetStyle bugs where QPushButton 'text-align: right' pins icon+text to the left edge.
    """

    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setText(text)
        self.setCheckable(False)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setFixedHeight(38)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        self._active = False
        self._hovered = False
        self._pressed = False
        self._hover_t = 0.0

        # Theme colors updated via apply_palette()
        self._accent = QColor("#2DA68E")
        self._active_bg = QColor("#122B27")
        self._active_border = QColor("#224C44")
        self._hover_bg = QColor("#1B2331")
        self._text_active = QColor("#ECF0F6")
        self._text_inactive = QColor("#B4C0D2")
        self._text_hover = QColor("#ECF0F6")
        self._focus_color = QColor("#3BB89F")

        # Fluent 2 ControlFasterAnimationDuration (83ms) hover tint transition
        self._hover_anim = QVariantAnimation(self)
        self._hover_anim.setDuration(83)
        self._hover_anim.setEasingCurve(QEasingCurve.Type.OutQuart)
        self._hover_anim.valueChanged.connect(self._on_hover_val)

        # Rely on app-level RightToLeft layout mirroring (do NOT double-flip with Direction.RightToLeft)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 0, 14, 0)
        lay.setSpacing(10)

        self._icon_lbl = QLabel()
        self._icon_lbl.setFixedSize(18, 18)
        self._icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._icon_lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._icon_lbl.setStyleSheet("background: transparent;")

        self._text_lbl = QLabel(text)
        self._text_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
        self._text_lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._text_lbl.setStyleSheet("background: transparent;")

        self._badge_lbl = QLabel("")
        self._badge_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._badge_lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._badge_lbl.hide()

        lay.addWidget(self._icon_lbl, 0, Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(self._text_lbl, 0, Qt.AlignmentFlag.AlignVCenter)
        lay.addStretch(1)
        lay.addWidget(self._badge_lbl, 0, Qt.AlignmentFlag.AlignVCenter)

        self.setAccessibleName(text)
        self._sync_text_style()

    def apply_palette(self, p: dict[str, str]) -> None:
        self._accent = QColor(p["accent"])
        self._active_bg = QColor(p["accent_soft"])
        self._active_border = QColor(p["accent_border"])
        self._active_border.setAlpha(115)
        self._hover_bg = QColor(p["surface_alt"])
        self._text_active = QColor(p["text"])
        self._text_inactive = QColor(p["text_secondary"])
        self._text_hover = QColor(p["text"])
        self._focus_color = QColor(p["focus"])
        self._sync_text_style()
        self.update()

    def set_icon(self, icon: QIcon, size: int = 16) -> None:
        self._icon_lbl.setPixmap(icon.pixmap(size, size))

    def set_active(self, active: bool) -> None:
        active = bool(active)
        if self._active == active:
            return
        self._active = active
        self._sync_text_style()
        self.update()

    def is_active(self) -> bool:
        return self._active

    def set_badge(self, text: str, bg: str = "", fg: str = "", border: str = "") -> None:
        if not text:
            self._badge_lbl.hide()
            return
        self._badge_lbl.setText(text)
        if bg and fg:
            b_css = f"border: 1px solid {border};" if border else "border: none;"
            self._badge_lbl.setStyleSheet(
                f"background-color: {bg}; color: {fg}; {b_css} "
                "border-radius: 5px; padding: 1px 6px; font-size: 10px; font-weight: 700;"
            )
        self._badge_lbl.show()

    def _sync_text_style(self) -> None:
        if self._active:
            color = self._text_active.name()
            weight = "700"
        elif self._hovered:
            color = self._text_hover.name()
            weight = "600"
        else:
            color = self._text_inactive.name()
            weight = "500"
        self._text_lbl.setStyleSheet(
            f"background: transparent; color: {color}; font-size: 12px; font-weight: {weight};"
        )

    def _on_hover_val(self, val: object) -> None:
        self._hover_t = float(val)
        self.update()

    def enterEvent(self, event) -> None:  # type: ignore[override]
        self._hovered = True
        self._sync_text_style()
        self._hover_anim.stop()
        self._hover_anim.setStartValue(self._hover_t)
        self._hover_anim.setEndValue(1.0)
        self._hover_anim.start()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # type: ignore[override]
        self._hovered = False
        self._sync_text_style()
        self._hover_anim.stop()
        self._hover_anim.setStartValue(self._hover_t)
        self._hover_anim.setEndValue(0.0)
        self._hover_anim.start()
        super().leaveEvent(event)

    def mousePressEvent(self, event) -> None:  # type: ignore[override]
        if event.button() == Qt.MouseButton.LeftButton:
            self._pressed = True
            self.update()
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # type: ignore[override]
        self._pressed = False
        self.update()
        super().mouseReleaseEvent(event)

    def paintEvent(self, _event) -> None:  # type: ignore[override]
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(0.5, 0.5, self.width() - 1.0, self.height() - 1.0)

        if self._active:
            bg = self._hover_bg.darker(114) if self._pressed else self._hover_bg
            p.setBrush(bg)
            p.setPen(QPen(self._focus_color, 1.0) if self.hasFocus() else Qt.PenStyle.NoPen)
            p.drawRoundedRect(rect, 4.0, 4.0)

            # Restrained 2px vertical accent rail on the RIGHT edge (RTL start edge)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(self._accent)
            pill_h = 18.0
            pill_y = (self.height() - pill_h) / 2.0
            p.drawRect(QRectF(self.width() - 2.5, pill_y, 2.5, pill_h))
        elif self._pressed or self._hover_t > 0.01 or self.hasFocus():
            bg = QColor(self._hover_bg)
            base_t = max(self._hover_t, 0.85 if self._pressed else (0.45 if self.hasFocus() else 0.0))
            bg.setAlpha(int(180 * base_t))
            if self._pressed:
                bg = bg.darker(110)
            p.setBrush(bg)
            p.setPen(QPen(self._focus_color, 1.0) if self.hasFocus() else Qt.PenStyle.NoPen)
            p.drawRoundedRect(rect, 4.0, 4.0)
        p.end()


class ToggleSwitch(QAbstractButton):
    """Snappy animated pill switch replacing square checkboxes for boolean ON/OFF settings.

    Fluent 2 micro-interaction: the thumb gently stretches toward its travel direction
    while pressed (bounded 90ms animation, zero idle overhead).
    """

    def __init__(
        self,
        checked: bool = False,
        on_color: str = "#2DA68E",
        off_color: str = "#4E586A",
        thumb_color: str = "#F5F7FA",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._on_color = QColor(on_color)
        self._off_color = QColor(off_color)
        self._thumb_color = QColor(thumb_color)
        self._pos = 1.0 if checked else 0.0
        self._hovered = False
        self._pressed = False
        self._press_t = 0.0

        # Fluent 2 decelerate toggle feel (120ms OutQuart)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(120)
        self._anim.setEasingCurve(QEasingCurve.Type.OutQuart)
        self._anim.valueChanged.connect(self._on_anim_val)

        # Press-stretch micro-interaction (90ms OutCubic, reused animation object)
        self._press_anim = QVariantAnimation(self)
        self._press_anim.setDuration(90)
        self._press_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._press_anim.valueChanged.connect(self._on_press_val)

        self.setCheckable(True)
        self.setChecked(checked)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedSize(38, 21)
        self.toggled.connect(self._on_toggled)

    def set_palette_colors(self, on_color: str, off_color: str, thumb_color: str = "#FFFFFF") -> None:
        self._on_color = QColor(on_color)
        self._off_color = QColor(off_color)
        self._thumb_color = QColor(thumb_color)
        self.update()

    def sizeHint(self) -> QSize:
        return QSize(38, 21)

    def _on_anim_val(self, val: object) -> None:
        self._pos = float(val)
        self.update()

    def _on_press_val(self, val: object) -> None:
        self._press_t = float(val)
        self.update()

    def _on_toggled(self, checked: bool) -> None:
        target = 1.0 if checked else 0.0
        if not self.isVisible():
            self._anim.stop()
            self._pos = target
            self.update()
            return
        self._anim.stop()
        self._anim.setStartValue(self._pos)
        self._anim.setEndValue(target)
        self._anim.start()

    def setChecked(self, checked: bool) -> None:  # type: ignore[override]
        super().setChecked(checked)
        if not self.isVisible():
            self._anim.stop()
            self._pos = 1.0 if checked else 0.0
            self.update()

    def enterEvent(self, event) -> None:  # type: ignore[override]
        self._hovered = True
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # type: ignore[override]
        self._hovered = False
        self.update()
        super().leaveEvent(event)

    def mousePressEvent(self, event) -> None:  # type: ignore[override]
        if self.isEnabled() and event.button() == Qt.MouseButton.LeftButton:
            self._pressed = True
            if self.isVisible():
                self._press_anim.stop()
                self._press_anim.setStartValue(self._press_t)
                self._press_anim.setEndValue(1.0)
                self._press_anim.start()
            else:
                self._press_t = 1.0
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # type: ignore[override]
        super().mouseReleaseEvent(event)
        self._pressed = False
        if self.isVisible():
            self._press_anim.stop()
            self._press_anim.setStartValue(self._press_t)
            self._press_anim.setEndValue(0.0)
            self._press_anim.start()
        else:
            self._press_t = 0.0
            self.update()

    def _blend_color(self, a: QColor, b: QColor, t: float) -> QColor:
        return QColor(
            int(a.red() + (b.red() - a.red()) * t),
            int(a.green() + (b.green() - a.green()) * t),
            int(a.blue() + (b.blue() - a.blue()) * t),
        )

    def paintEvent(self, _event) -> None:  # type: ignore[override]
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w, h = float(self.width()), float(self.height())
        track = self._blend_color(self._off_color, self._on_color, self._pos)
        if not self.isEnabled():
            track.setAlpha(110)

        p.setBrush(track)
        if self.hasFocus():
            p.setPen(QPen(self._on_color.lighter(135), 1.4))
        elif self._hovered and self.isEnabled():
            p.setPen(QPen(track.lighter(120), 1.0))
        else:
            # Crisp 1px ring keeps the off-track readable on light surfaces too.
            ring = track.darker(128)
            if not self.isEnabled():
                ring.setAlpha(110)
            p.setPen(QPen(ring, 1.0))
        p.drawRoundedRect(QRectF(1.0, 1.0, w - 2.0, h - 2.0), (h - 2.0) / 2.0, (h - 2.0) / 2.0)

        pad = 3.2
        d = h - pad * 2.0
        travel = w - pad * 2.0 - d
        stretch = 5.0 * self._press_t
        thumb_w = d + stretch
        x = pad + travel * self._pos
        if self._pos >= 0.5:
            x -= stretch
        x = max(pad, x)
        p.setPen(Qt.PenStyle.NoPen)
        thumb = QColor(self._thumb_color)
        if not self.isEnabled():
            thumb.setAlpha(180)
        p.setBrush(thumb)
        p.drawRoundedRect(QRectF(x, pad, thumb_w, d), d / 2.0, d / 2.0)
        p.end()


class PulseDot(QWidget):
    """Low-CPU breathing live-status dot (cached colors, pauses cleanly when hidden or idle)."""

    def __init__(self, color: str = "#5AD4B0", size: int = 16, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._color = QColor(color)
        self._halo_color = QColor(color)
        self._pulsing = False
        self._phase = 0.0
        self.setFixedSize(size, size)

        self._timer = QTimer(self)
        self._timer.setInterval(80)
        self._timer.timeout.connect(self._tick)

    def set_state(self, color: str, pulsing: bool) -> None:
        self._color = QColor(color)
        self._halo_color = QColor(color)
        # Keep status indicators calm and static for zero idle CPU overhead
        self._pulsing = False
        if self._timer.isActive():
            self._timer.stop()
        self.update()

    def _tick(self) -> None:
        self._phase = (self._phase + 0.14) % (math.pi * 2.0)
        self.update()

    def hideEvent(self, event) -> None:  # type: ignore[override]
        if self._timer.isActive():
            self._timer.stop()
        super().hideEvent(event)

    def showEvent(self, event) -> None:  # type: ignore[override]
        if self._pulsing and not self._timer.isActive():
            self._timer.start()
        super().showEvent(event)

    def paintEvent(self, _event) -> None:  # type: ignore[override]
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        cx, cy = self.width() / 2.0, self.height() / 2.0
        if self._pulsing:
            wave = (math.sin(self._phase) + 1.0) / 2.0
            halo_r = 4.2 + wave * 3.0
            self._halo_color.setAlpha(int(90 * (1.0 - wave * 0.65)))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(self._halo_color)
            p.drawEllipse(QPointF(cx, cy), halo_r, halo_r)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(self._color)
        p.drawEllipse(QPointF(cx, cy), 3.8, 3.8)
        p.end()


class ToastNotification(QFrame):
    """Snappy floating toast; detaches QGraphicsOpacityEffect when settled for crisp ClearType text."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setObjectName("ToastCard")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setMaximumWidth(460)
        self.setMinimumWidth(260)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 10, 12, 10)
        lay.setSpacing(10)

        self._accent_bar = QFrame()
        self._accent_bar.setFixedWidth(3)
        self._accent_bar.setMinimumHeight(20)
        lay.addWidget(self._accent_bar)

        self._icon_lbl = QLabel()
        self._icon_lbl.setFixedSize(16, 16)
        self._icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._icon_lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._icon_lbl.setStyleSheet("background: transparent;")
        lay.addWidget(self._icon_lbl, 0, Qt.AlignmentFlag.AlignVCenter)

        self._msg = QLabel("")
        self._msg.setWordWrap(True)
        self._msg.setObjectName("ToastText")
        self._msg.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(self._msg, 1)

        close_btn = QPushButton("×")
        close_btn.setObjectName("ToastClose")
        close_btn.setFixedSize(24, 24)
        close_btn.setStyleSheet("padding: 0px; font-size: 15px; line-height: 1;")
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.setAccessibleName("بستن اعلان")
        close_btn.clicked.connect(self.dismiss)
        lay.addWidget(close_btn, 0, Qt.AlignmentFlag.AlignVCenter)

        self._effect: QGraphicsOpacityEffect | None = None
        self._fade_anim: QPropertyAnimation | None = None

        self._auto_timer = QTimer(self)
        self._auto_timer.setSingleShot(True)
        self._auto_timer.timeout.connect(self.dismiss)

        self._hiding = False
        self.hide()

    def _start_fade(self, start: float, end: float, duration_ms: int, easing: QEasingCurve.Type) -> None:
        if self._fade_anim is not None:
            self._fade_anim.stop()
        effect = QGraphicsOpacityEffect(self)
        effect.setOpacity(start)
        self.setGraphicsEffect(effect)
        anim = QPropertyAnimation(effect, b"opacity", self)
        anim.setDuration(duration_ms)
        anim.setEasingCurve(easing)
        anim.setStartValue(start)
        anim.setEndValue(end)
        anim.finished.connect(self._on_fade_done)
        self._effect = effect
        self._fade_anim = anim
        anim.start()

    def show_message(self, text: str, kind: str = "ok", duration_ms: int = 3200) -> None:
        colors = {
            "ok": "#2DA68E",
            "info": "#4D94F0",
            "warn": "#E0A444",
            "err": "#DC5F5F",
        }
        icons = {
            "ok": "check",
            "info": "shield",
            "warn": "alert",
            "err": "alert",
        }
        accent = colors.get(kind, colors["info"])
        self._accent_bar.setStyleSheet(f"background-color: {accent}; border-radius: 2px;")
        self._icon_lbl.setPixmap(
            make_nav_icon(icons.get(kind, "shield"), accent, 16, filled=False).pixmap(16, 16)
        )
        self._msg.setText(text)
        self.adjustSize()
        self.reposition()
        self._hiding = False
        self.show()
        self.raise_()
        # Fluent 2 ControlFastAnimationDuration (167ms) enter, crisp 100ms exit
        self._start_fade(0.0, 1.0, 167, QEasingCurve.Type.OutQuart)
        self._auto_timer.start(duration_ms)

    def reposition(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        self.adjustSize()
        margin = 18
        x = margin
        y = max(margin, parent.height() - self.height() - margin)
        self.move(x, y)

    def enterEvent(self, event) -> None:  # type: ignore[override]
        self._auto_timer.stop()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # type: ignore[override]
        if not self._hiding and self.isVisible():
            self._auto_timer.start(1600)
        super().leaveEvent(event)

    def dismiss(self) -> None:
        self._auto_timer.stop()
        if not self.isVisible() or self._hiding:
            return
        self._hiding = True
        self._start_fade(1.0, 0.0, 95, QEasingCurve.Type.OutCubic)

    def _on_fade_done(self) -> None:
        # Always detach graphics effect once settled for zero idle overhead & crisp ClearType text
        self.setGraphicsEffect(None)
        self._effect = None
        if self._hiding:
            self.hide()
            self._hiding = False


def animate_page_fade(_widget: QWidget, _duration_ms: int = 0) -> None:
    """Kept for compatibility; full-page QGraphicsOpacityEffect is intentionally disabled for 0ms instant switches.

    On Windows raster Qt6 widgets, fading an entire page subtree allocates a multi-MB offscreen bitmap
    and re-rasterizes every frame, which feels sluggish and snaps ClearType subpixels. Navigation
    feedback is now provided by the lightweight NavItem hover/active transition instead.
    """
    return
