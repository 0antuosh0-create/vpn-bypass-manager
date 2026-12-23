"""Reusable polished UI building blocks: PageHeader, StatusPill, MetricTile, EmptyState."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)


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


def make_mono_label(text: str, align_start: bool = True) -> QLabel:
    """LTR-isolated monospace label for IPs, domains, file paths, ports, and exe names."""
    lbl = QLabel(text)
    lbl.setObjectName("MonoLabel")
    lbl.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
    if align_start:
        lbl.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lbl


class PageHeader(QWidget):
    """Consistent page header with title, concise subtitle, and action slot."""

    def __init__(
        self,
        title: str,
        subtitle: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._row = QHBoxLayout(self)
        self._row.setContentsMargins(0, 0, 0, 0)
        self._row.setSpacing(12)

        tbox = QVBoxLayout()
        tbox.setSpacing(2)
        self.title_lbl = QLabel(title)
        self.title_lbl.setObjectName("PageTitle")
        tbox.addWidget(self.title_lbl)

        self.sub_lbl = QLabel(subtitle)
        self.sub_lbl.setObjectName("Muted")
        self.sub_lbl.setWordWrap(True)
        if not subtitle:
            self.sub_lbl.hide()
        tbox.addWidget(self.sub_lbl)

        self._row.addLayout(tbox, 1)
        self._actions = QHBoxLayout()
        self._actions.setSpacing(8)
        self._row.addLayout(self._actions)

    def add_action(self, widget: QWidget) -> None:
        self._actions.addWidget(widget)


class MetricTile(QFrame):
    """Refined compact KPI tile with subtle top label, crisp value, and optional footnote."""

    def __init__(
        self,
        label: str,
        initial: str = "—",
        hint: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("MetricTile")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(15, 12, 15, 12)
        lay.setSpacing(4)

        top = QHBoxLayout()
        top.setSpacing(6)
        self.dot = make_status_dot("neutral", 7)
        self.dot.hide()
        self.lbl = QLabel(label)
        self.lbl.setObjectName("MetricLabel")
        self.lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        top.addWidget(self.dot, 0, Qt.AlignmentFlag.AlignVCenter)
        top.addWidget(self.lbl, 1)
        lay.addLayout(top)

        self.val = QLabel(initial)
        self.val.setObjectName("MetricValue")
        self.val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(self.val)

        self.hint_lbl = QLabel(hint)
        self.hint_lbl.setObjectName("Muted")
        self.hint_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.hint_lbl.setWordWrap(True)
        if not hint:
            self.hint_lbl.hide()
        lay.addWidget(self.hint_lbl)

    def set_value(self, value: str, level: str = "", hint: str | None = None) -> None:
        self.val.setText(value)
        if level:
            if self.dot.property("dot") != level:
                self.dot.setProperty("dot", level)
                self.dot.style().unpolish(self.dot)
                self.dot.style().polish(self.dot)
            self.dot.show()
            accent = level if level in ("ok", "info", "warn") else ""
            if self.property("accent") != accent:
                self.setProperty("accent", accent)
                self.style().unpolish(self)
                self.style().polish(self)
        else:
            self.dot.hide()
        if hint is not None:
            self.hint_lbl.setText(hint)
            self.hint_lbl.setVisible(bool(hint))


class EmptyState(QFrame):
    """Helpful clean empty state for tables/lists with no rows."""

    def __init__(
        self,
        title: str,
        description: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("EmptyState")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 28, 24, 28)
        lay.setSpacing(6)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

        t = QLabel(title)
        t.setObjectName("SectionTitle")
        t.setAlignment(Qt.AlignmentFlag.AlignCenter)
        d = QLabel(description)
        d.setObjectName("Muted")
        d.setAlignment(Qt.AlignmentFlag.AlignCenter)
        d.setWordWrap(True)

        lay.addWidget(t)
        lay.addWidget(d)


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
