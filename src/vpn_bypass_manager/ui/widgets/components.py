"""Reusable polished UI building blocks: PageHeader, MetricTile, EmptyState, and RTL helpers."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.ui.widgets.icons import make_nav_icon


ABS_RIGHT = (
    Qt.AlignmentFlag.AlignRight
    | Qt.AlignmentFlag.AlignAbsolute
    | Qt.AlignmentFlag.AlignVCenter
)
ABS_LEFT = (
    Qt.AlignmentFlag.AlignLeft
    | Qt.AlignmentFlag.AlignAbsolute
    | Qt.AlignmentFlag.AlignVCenter
)


def align_rtl(lbl: QLabel, word_wrap: bool = False) -> QLabel:
    """Enforce RightToLeft text direction and true visual right-edge alignment in Qt6."""
    lbl.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
    lbl.setAlignment(ABS_RIGHT)
    if word_wrap:
        lbl.setWordWrap(True)
    return lbl


def make_rtl_label(text: str, object_name: str = "", word_wrap: bool = False) -> QLabel:
    """Create a Persian QLabel explicitly aligned to the true visual right edge."""
    lbl = QLabel(text)
    if object_name:
        lbl.setObjectName(object_name)
    return align_rtl(lbl, word_wrap=word_wrap)


def set_table_headers(table: QTableWidget, specs: list[tuple[str, Qt.AlignmentFlag]]) -> None:
    """Set horizontal header labels and un-mirrored visual alignment for clean RTL tables."""
    table.setHorizontalHeaderLabels([title for title, _ in specs])
    for col, (_title, align) in enumerate(specs):
        item = table.horizontalHeaderItem(col)
        if item is not None:
            if align in (Qt.AlignmentFlag.AlignRight, Qt.AlignmentFlag.AlignLeft):
                align = align | Qt.AlignmentFlag.AlignAbsolute
            item.setTextAlignment(align | Qt.AlignmentFlag.AlignVCenter)


def make_badge(text: str, level: str = "neutral", tooltip: str = "") -> QLabel:
    """Clean pill badge with 1px semantic border (no emojis)."""
    lbl = QLabel(text)
    lbl.setProperty("badge", level)
    lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lbl.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
    if tooltip:
        lbl.setToolTip(tooltip)
    return lbl


def make_status_dot(level: str = "neutral", diameter: int = 8) -> QLabel:
    """Small circular semantic status dot."""
    dot = QLabel("")
    dot.setProperty("dot", level)
    dot.setFixedSize(diameter, diameter)
    return dot


def make_mono_label(text: str, align_start: bool = True, align_right: bool = False) -> QLabel:
    """LTR-isolated monospace label for IPs, domains, file paths, ports, and exe names."""
    lbl = QLabel(text)
    lbl.setObjectName("MonoLabel")
    lbl.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
    if align_right:
        lbl.setAlignment(ABS_RIGHT)
    elif align_start:
        lbl.setAlignment(ABS_LEFT)
    lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lbl


class PageHeader(QWidget):
    """Consistent Fluent 2 + Linear page header: RTL title, muted subtitle, actions, and hairline rule."""

    def __init__(
        self,
        title: str,
        subtitle: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(10)

        self._row = QHBoxLayout()
        self._row.setContentsMargins(0, 0, 0, 0)
        self._row.setSpacing(16)

        tbox = QVBoxLayout()
        tbox.setSpacing(3)
        self.title_lbl = make_rtl_label(title, "PageTitle")
        tbox.addWidget(self.title_lbl)

        self.sub_lbl = make_rtl_label(subtitle, "Muted", word_wrap=True)
        if not subtitle:
            self.sub_lbl.hide()
        tbox.addWidget(self.sub_lbl)

        self._row.addLayout(tbox, 1)
        self._actions = QHBoxLayout()
        self._actions.setSpacing(8)
        self._row.addLayout(self._actions, 0)

        outer.addLayout(self._row)
        outer.addWidget(make_divider())

    def add_action(self, widget: QWidget) -> None:
        self._actions.addWidget(widget)


class MetricTile(QFrame):
    """Refined compact KPI tile: top label, crisp value, and a real inset semantic accent bar.

    Zero Layout Shift: the status dot is always visible (neutral when idle) and the
    accent bar is an absolutely-positioned child, so value/level changes never move text.
    """

    def __init__(
        self,
        label: str,
        initial: str = "—",
        hint: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("MetricTile")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(4)

        top = QHBoxLayout()
        top.setSpacing(6)
        self.dot = make_status_dot("neutral", 7)
        self.lbl = make_rtl_label(label, "MetricLabel")
        top.addWidget(self.dot, 0, Qt.AlignmentFlag.AlignVCenter)
        top.addWidget(self.lbl, 1)
        lay.addLayout(top)

        self.val = make_rtl_label(initial, "MetricValue")
        lay.addWidget(self.val)

        self.hint_lbl = make_rtl_label(hint, "Muted", word_wrap=True)
        if not hint:
            self.hint_lbl.hide()
        lay.addWidget(self.hint_lbl)

        # Inset semantic accent bar (Linear-style top hairline), positioned outside the layout.
        self._accent_bar = QFrame(self)
        self._accent_bar.setObjectName("MetricAccent")
        self._accent_bar.setProperty("level", "")
        self._accent_bar.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._accent_bar.setFixedHeight(2)
        self._accent_bar.hide()

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        self._accent_bar.setGeometry(12, 1, max(0, self.width() - 24), 2)

    def set_value(self, value: str, level: str = "", hint: str | None = None) -> None:
        self.val.setText(value)
        dot_lvl = level if level in ("ok", "info", "warn", "err") else "neutral"
        if self.dot.property("dot") != dot_lvl:
            self.dot.setProperty("dot", dot_lvl)
            self.dot.style().unpolish(self.dot)
            self.dot.style().polish(self.dot)
        accent = level if level in ("ok", "info", "warn") else ""
        if self.property("accent") != accent:
            self.setProperty("accent", accent)
            self.style().unpolish(self)
            self.style().polish(self)
        if self._accent_bar.property("level") != accent:
            self._accent_bar.setProperty("level", accent)
            self._accent_bar.style().unpolish(self._accent_bar)
            self._accent_bar.style().polish(self._accent_bar)
        self._accent_bar.setVisible(bool(accent))
        if hint is not None:
            self.hint_lbl.setText(hint)
            self.hint_lbl.setVisible(bool(hint))


class EmptyState(QFrame):
    """Helpful clean empty state for tables/lists with no rows (calm Fluent icon + copy)."""

    def __init__(
        self,
        title: str,
        description: str,
        parent: QWidget | None = None,
        icon: str = "search",
    ) -> None:
        super().__init__(parent)
        self.setObjectName("EmptyState")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 24)
        lay.setSpacing(6)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

        icon_lbl = QLabel()
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setPixmap(make_nav_icon(icon, "#7C889C", 22, filled=False).pixmap(22, 22))
        lay.addWidget(icon_lbl)

        self._title_lbl = QLabel(title)
        self._title_lbl.setObjectName("SectionTitle")
        self._title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._desc_lbl = QLabel(description)
        self._desc_lbl.setObjectName("Muted")
        self._desc_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._desc_lbl.setWordWrap(True)

        lay.addWidget(self._title_lbl)
        lay.addWidget(self._desc_lbl)

    def set_text(self, title: str, description: str) -> None:
        """Update empty-state copy in place (e.g. 'no rules yet' vs 'filtered out')."""
        self._title_lbl.setText(title)
        self._desc_lbl.setText(description)


def make_divider() -> QFrame:
    line = QFrame()
    line.setObjectName("Divider")
    line.setFrameShape(QFrame.Shape.HLine)
    line.setFixedHeight(1)
    return line


def clear_table_clean(table) -> None:
    """Safely detach and schedule deletion of all QTableWidget cellWidgets before clearing."""
    for r in range(table.rowCount()):
        for c in range(table.columnCount()):
            w = table.cellWidget(r, c)
            if w is not None:
                table.removeCellWidget(r, c)
                w.setParent(None)
                w.deleteLater()
    table.clearContents()
