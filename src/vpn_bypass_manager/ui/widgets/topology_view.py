"""Balanced, cached, Fluent 2-inspired interactive Network Topology view with zero-lag rendering."""

from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QPointF, QRectF, Qt, QVariantAnimation, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPainterPath, QPen, QPixmap, QTextOption
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.topology import TopologyEdge, TopologyNode, TopologySnapshot
from vpn_bypass_manager.ui.theme import get_palette
from vpn_bypass_manager.ui.widgets.components import make_badge, make_divider
from vpn_bypass_manager.ui.widgets.icons import make_nav_icon

_STATUS_META: dict[str, tuple[str, str]] = {
    "connected": ("متصل", "ok"),
    "active": ("فعال", "info"),
    "disconnected": ("متوقف", "neutral"),
    "warning": ("نیاز به بررسی", "warn"),
    "unknown": ("نامشخص", "neutral"),
}

_CONF_META: dict[str, tuple[str, str]] = {
    "confirmed": ("تأییدشده", "ok"),
    "inferred": ("استنباط‌شده", "info"),
    "unknown": ("نامشخص", "neutral"),
}

_SECONDARY_NODE_KINDS = {"download_apps", "gateway", "dns"}


class _CachedEdge:
    __slots__ = ("edge", "path", "dest_pt")

    def __init__(self, edge: TopologyEdge, path: QPainterPath, dest_pt: QPointF) -> None:
        self.edge = edge
        self.path = path
        self.dest_pt = dest_pt


class _CachedNodeText:
    __slots__ = ("title", "sub", "metric", "is_ascii_title", "is_ascii_sub", "is_ascii_m")

    def __init__(
        self,
        title: str,
        sub: str,
        metric: str,
        is_ascii_title: bool,
        is_ascii_sub: bool,
        is_ascii_m: bool,
    ) -> None:
        self.title = title
        self.sub = sub
        self.metric = metric
        self.is_ascii_title = is_ascii_title
        self.is_ascii_sub = is_ascii_sub
        self.is_ascii_m = is_ascii_m


class _TopologyCanvas(QWidget):
    """High-FPS interactive hybrid node graph with cached dot-grid pixmap, edge paths & text."""

    node_selected = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMouseTracking(True)
        self.setMinimumHeight(274)
        self.setMinimumWidth(420)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        self._snapshot = TopologySnapshot()
        self._render_key: tuple = ()
        self._node_rects: dict[str, QRectF] = {}
        self._visible_nodes: list[TopologyNode] = []
        self._cached_edges: list[_CachedEdge] = []
        self._cached_text: dict[str, _CachedNodeText] = {}
        self._col_headers: list[tuple[QRectF, str]] = []
        self._hovered_id: str = ""
        self._selected_id: str = ""
        self._show_secondary: bool = True
        self._dim_factor: float = 0.0
        self._palette: dict[str, str] = get_palette("dark")
        self._icon_pm_cache: dict[tuple[str, str, int], QPixmap] = {}
        self._bg_cache: QPixmap | None = None
        self._bg_cache_key: tuple = ()

        # Pre-built font objects (avoid allocating QFont on every paintEvent)
        self._f_col = QFont()
        self._f_col.setPointSize(7)
        self._f_title = QFont()
        self._f_title.setPointSize(9)
        self._f_title.setBold(True)
        self._f_sub = QFont()
        self._f_sub.setPointSize(7)
        self._f_mono = QFont("Cascadia Mono", 7)

        # Reusable text options
        self._opt_rtl_r = QTextOption(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self._opt_rtl_r.setTextDirection(Qt.LayoutDirection.RightToLeft)
        self._opt_ltr_r = QTextOption(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self._opt_ltr_r.setTextDirection(Qt.LayoutDirection.LeftToRight)
        self._opt_ltr_l = QTextOption(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self._opt_ltr_l.setTextDirection(Qt.LayoutDirection.LeftToRight)

        # Snappy Fluent 2 120ms focus highlight transition
        self._focus_anim = QVariantAnimation(self)
        self._focus_anim.setDuration(120)
        self._focus_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._focus_anim.valueChanged.connect(self._on_anim_value)

    def _sync_fonts(self) -> None:
        fam = self.font().family()
        for f in (self._f_col, self._f_title, self._f_sub):
            f.setFamily(fam)

    def _on_anim_value(self, val: object) -> None:
        try:
            self._dim_factor = float(val)
        except (TypeError, ValueError):
            self._dim_factor = 0.0
        self.update()

    def apply_palette(self, p: dict[str, str]) -> None:
        self._palette = dict(p)
        self._icon_pm_cache.clear()
        self._bg_cache = None
        self._bg_cache_key = ()
        self._sync_fonts()
        self.update()

    def set_show_secondary(self, show: bool) -> None:
        show = bool(show)
        if self._show_secondary == show:
            return
        self._show_secondary = show
        self._recompute_layout()
        if self._selected_id and self._selected_id not in self._node_rects:
            self._set_selected("")
        self.update()

    def set_snapshot(self, snap: TopologySnapshot) -> None:
        render_key = (
            snap.structural_key,
            tuple((n.id, n.subtitle, n.metric) for n in snap.nodes),
        )
        if render_key == self._render_key and self._node_rects:
            return  # Skip redundant paint/layout entirely when nothing visually changed!
        old_struct = self._snapshot.structural_key
        self._snapshot = snap
        self._render_key = render_key
        if snap.structural_key != old_struct or not self._node_rects:
            self._recompute_layout()
        else:
            nmap = snap.node_map()
            self._visible_nodes = [nmap[n.id] for n in self._visible_nodes if n.id in nmap]
            self._rebuild_text_cache()
        if self._selected_id and self._selected_id not in self._node_rects:
            self._set_selected("")
        self.update()

    def _set_selected(self, node_id: str) -> None:
        if self._selected_id == node_id:
            return
        self._selected_id = node_id
        self._focus_anim.stop()
        self._focus_anim.setStartValue(self._dim_factor)
        self._focus_anim.setEndValue(1.0 if node_id else 0.0)
        self._focus_anim.start()
        self.node_selected.emit(node_id)

    def selected_node_id(self) -> str:
        return self._selected_id

    def _get_icon_pm(self, name: str, color: str, size: int = 14) -> QPixmap:
        key = (name, color, size)
        pm = self._icon_pm_cache.get(key)
        if pm is None:
            pm = make_nav_icon(name, color, size, filled=False).pixmap(size, size)
            self._icon_pm_cache[key] = pm
        return pm

    def _ensure_bg_cache(self) -> QPixmap:
        w, h = max(1, self.width()), max(1, self.height())
        pal = self._palette
        key = (w, h, pal["bg"], pal["border"])
        if self._bg_cache is not None and self._bg_cache_key == key:
            return self._bg_cache
        pm = QPixmap(w, h)
        bg_c = QColor(pal["bg"])
        pm.fill(bg_c)
        dot_c = QColor(pal["border"])
        dot_c.setAlpha(105)
        bp = QPainter(pm)
        bp.setPen(Qt.PenStyle.NoPen)
        bp.setBrush(dot_c)
        step = 22
        for gx in range(11, w, step):
            for gy in range(11, h, step):
                bp.drawRect(gx, gy, 2, 2)  # crisp integer pixel dots (much faster than ellipses!)
        bp.end()
        self._bg_cache = pm
        self._bg_cache_key = key
        return pm

    def _status_color(self, status: str) -> QColor:
        p = self._palette
        if status == "connected":
            return QColor(p["ok_fg"])
        if status == "active":
            return QColor(p["info_fg"])
        if status == "warning":
            return QColor(p["warn_fg"])
        return QColor(p["muted"])

    def _edge_color(self, role: str) -> QColor:
        p = self._palette
        if role == "vpn":
            return QColor(p["vpn"])
        if role == "direct":
            return QColor(p["accent"])
        if role == "dns":
            return QColor(p["info_fg"])
        if role == "gateway":
            return QColor(p["warn_fg"])
        return QColor(p.get("physical", p["muted"]))

    def _rebuild_text_cache(self) -> None:
        fm_sub = QFontMetrics(self._f_sub)
        fm_mono = QFontMetrics(self._f_mono)
        cache: dict[str, _CachedNodeText] = {}
        for n in self._visible_nodes:
            rect = self._node_rects.get(n.id)
            avail = int(max(40.0, (rect.width() if rect else 150.0) - 22.0))
            is_a_t = all(ord(ch) < 128 for ch in n.title)
            is_a_s = bool(n.subtitle) and all(ord(ch) < 128 for ch in n.subtitle)
            is_a_m = bool(n.metric) and all(ord(ch) < 128 or ch in "↓↑≈~" for ch in n.metric)
            el_s = (fm_mono if is_a_s else fm_sub).elidedText(n.subtitle, Qt.TextElideMode.ElideRight, avail)
            el_m = (fm_mono if is_a_m else fm_sub).elidedText(n.metric, Qt.TextElideMode.ElideRight, avail) if n.metric else ""
            cache[n.id] = _CachedNodeText(n.title, el_s, el_m, is_a_t, is_a_s, is_a_m)
        self._cached_text = cache

    def _recompute_layout(self) -> None:
        self._sync_fonts()
        w = max(420.0, float(self.width()))
        h = max(274.0, float(self.height()))
        self._visible_nodes = [
            n for n in self._snapshot.nodes
            if self._show_secondary or n.kind not in _SECONDARY_NODE_KINDS
        ]
        vis_ids = {n.id for n in self._visible_nodes}
        vis_edges = [
            e for e in self._snapshot.edges
            if e.source_id in vis_ids and e.target_id in vis_ids
        ]

        cols: dict[int, list[TopologyNode]] = {0: [], 1: [], 2: [], 3: []}
        for n in self._visible_nodes:
            cols.setdefault(n.column, []).append(n)

        # Generous Fluent breathing room without clipping dual-rate adapter metrics
        pad_x = 14.0
        pad_y = 22.0
        col_gap = max(20.0, min(38.0, w * 0.04))
        usable_w = max(320.0, w - pad_x * 2.0 - col_gap * 3.0)
        node_w = max(124.0, min(214.0, usable_w / 4.0))
        total_span = node_w * 4.0 + col_gap * 3.0
        start_x = (w - total_span) / 2.0

        self._node_rects = {}
        col_x_sample: dict[int, QRectF] = {}
        for col_idx in range(4):
            items = cols.get(col_idx, [])
            if not items:
                continue
            count = len(items)
            v_gap = 14.0 if count <= 3 else 10.0
            avail_h = max(120.0, h - pad_y * 2.0 - v_gap * (count - 1))
            node_h = max(48.0, min(62.0, avail_h / count))
            group_h = count * node_h + (count - 1) * v_gap
            y0 = pad_y + max(0.0, (h - pad_y * 2.0 - group_h) / 2.0)
            x = start_x + col_idx * (node_w + col_gap)
            for row_idx, node in enumerate(items):
                y = y0 + row_idx * (node_h + v_gap)
                rect = QRectF(x, y, node_w, node_h)
                self._node_rects[node.id] = rect
                if col_idx not in col_x_sample:
                    col_x_sample[col_idx] = rect

        col_titles = ("خروجی / سرویس", "آداپتورها", "کلاینت VPN", "سیستم محلی")
        self._col_headers = [
            (QRectF(r.left(), 4.0, r.width(), 14.0), col_titles[c_idx])
            for c_idx, r in col_x_sample.items()
        ]

        # Precompute cubic Bézier paths once per layout change
        cached_edges: list[_CachedEdge] = []
        for e in vis_edges:
            sr = self._node_rects.get(e.source_id)
            tr = self._node_rects.get(e.target_id)
            if sr is None or tr is None:
                continue
            if abs(sr.center().x() - tr.center().x()) < 10.0:
                if tr.top() >= sr.bottom():
                    p1 = QPointF(sr.center().x(), sr.bottom())
                    p2 = QPointF(tr.center().x(), tr.top())
                else:
                    p1 = QPointF(sr.center().x(), sr.top())
                    p2 = QPointF(tr.center().x(), tr.bottom())
                c1 = QPointF(p1.x(), (p1.y() + p2.y()) * 0.5)
                c2 = QPointF(p2.x(), (p1.y() + p2.y()) * 0.5)
            elif e.source_id == "policy" and e.target_id.startswith("phys:") and sr.center().x() > tr.center().x():
                p1 = QPointF(sr.left(), sr.center().y())
                p2 = QPointF(tr.right(), tr.bottom() - 10.0)
                channel_y = max(sr.bottom(), tr.bottom()) + 10.0
                c1 = QPointF(p1.x() - 30.0, channel_y)
                c2 = QPointF(p2.x() + 30.0, channel_y)
            elif sr.center().x() > tr.center().x():
                p1 = QPointF(sr.left(), sr.center().y())
                p2 = QPointF(tr.right(), tr.center().y())
                dx = abs(p1.x() - p2.x()) * 0.48
                c1 = QPointF(p1.x() - dx, p1.y())
                c2 = QPointF(p2.x() + dx, p2.y())
            else:
                p1 = QPointF(sr.right(), sr.center().y())
                p2 = QPointF(tr.left(), tr.center().y())
                dx = abs(p2.x() - p1.x()) * 0.48
                c1 = QPointF(p1.x() + dx, p1.y())
                c2 = QPointF(p2.x() - dx, p2.y())
            path = QPainterPath(p1)
            path.cubicTo(c1, c2, p2)
            cached_edges.append(_CachedEdge(e, path, p2))
        self._cached_edges = cached_edges
        self._rebuild_text_cache()

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        self._recompute_layout()

    def _hit_test(self, pos: QPointF) -> str:
        for node in reversed(self._visible_nodes):
            rect = self._node_rects.get(node.id)
            if rect is not None and rect.contains(pos):
                return node.id
        return ""

    def mouseMoveEvent(self, event) -> None:  # type: ignore[override]
        hit = self._hit_test(event.position())
        if hit != self._hovered_id:
            self._hovered_id = hit
            self.setCursor(Qt.CursorShape.PointingHandCursor if hit else Qt.CursorShape.ArrowCursor)
            if hit:
                n = self._snapshot.node_map().get(hit)
                if n is not None:
                    self.setToolTip(f"{n.title}\n{n.subtitle}" + (f"\n{n.metric}" if n.metric else ""))
            else:
                self.setToolTip("")
            self.update()

    def leaveEvent(self, event) -> None:  # type: ignore[override]
        if self._hovered_id:
            self._hovered_id = ""
            self.setCursor(Qt.CursorShape.ArrowCursor)
            self.update()
        super().leaveEvent(event)

    def mousePressEvent(self, event) -> None:  # type: ignore[override]
        if event.button() == Qt.MouseButton.LeftButton:
            hit = self._hit_test(event.position())
            self._set_selected(hit if hit != self._selected_id else "")

    def _related_sets(self) -> tuple[set[str], set[tuple[str, str]]]:
        if not self._selected_id:
            return set(), set()
        rel_nodes = {self._selected_id}
        rel_edges: set[tuple[str, str]] = set()
        for ce in self._cached_edges:
            e = ce.edge
            if e.source_id == self._selected_id or e.target_id == self._selected_id:
                rel_nodes.add(e.source_id)
                rel_nodes.add(e.target_id)
                rel_edges.add((e.source_id, e.target_id))
        return rel_nodes, rel_edges

    def paintEvent(self, _event) -> None:  # type: ignore[override]
        p = QPainter(self)
        p.drawPixmap(0, 0, self._ensure_bg_cache())
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        pal = self._palette
        rel_nodes, rel_edges = self._related_sets()

        # Column role headers
        p.setFont(self._f_col)
        col_hdr_color = QColor(pal["muted"])
        col_hdr_color.setAlpha(175)
        p.setPen(col_hdr_color)
        for rect, title in self._col_headers:
            p.drawText(rect, Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter, title)

        # Cached Bézier edges
        for ce in self._cached_edges:
            e = ce.edge
            is_rel = (e.source_id, e.target_id) in rel_edges
            alpha = 1.0
            if self._selected_id and not is_rel:
                alpha = 1.0 - 0.72 * self._dim_factor
            elif not e.active:
                alpha *= 0.45

            col = self._edge_color(e.role)
            col.setAlphaF(max(0.15, min(1.0, alpha * (0.95 if is_rel else 0.78))))
            width = 2.0 if is_rel else (1.45 if e.active else 1.1)
            pen = QPen(col, width)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            if e.confidence == "inferred":
                pen.setDashPattern([5.0, 4.0])
            elif e.confidence == "unknown":
                pen.setDashPattern([2.0, 3.5])

            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(ce.path)

            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(col)
            p.drawEllipse(ce.dest_pt, 2.4 if is_rel else 1.9, 2.4 if is_rel else 1.9)

        # Balanced Fluent 2 node cards (primary surface vs calmer secondary branch surface)
        for n in self._visible_nodes:
            rect = self._node_rects.get(n.id)
            txt = self._cached_text.get(n.id)
            if rect is None or txt is None:
                continue

            is_sel = n.id == self._selected_id
            is_hov = n.id == self._hovered_id
            is_rel = n.id in rel_nodes
            is_sec = n.kind in _SECONDARY_NODE_KINDS
            alpha = 1.0
            if self._selected_id and not is_rel:
                alpha = max(0.30, 1.0 - 0.62 * self._dim_factor)

            def _ac(hex_or_col: str | QColor, a: float = alpha) -> QColor:
                c = QColor(hex_or_col) if isinstance(hex_or_col, str) else QColor(hex_or_col)
                c.setAlphaF(a)
                return c

            st_color = self._status_color(n.status)
            bg_hex = pal["surface_alt"] if (is_hov or is_sel or is_sec) else pal["surface"]
            border_col = _ac(
                pal["accent"] if is_sel else (pal["border_strong"] if is_hov else pal["border"])
            )
            p.setPen(QPen(border_col, 1.6 if is_sel else 1.0))
            p.setBrush(_ac(bg_hex))
            p.drawRoundedRect(rect, 7.0, 7.0)

            # Subtle Fluent semantic edge bar on primary active nodes
            if not is_sec and n.status in ("connected", "active", "warning"):
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(_ac(st_color))
                p.drawRoundedRect(QRectF(rect.right() - 3.0, rect.top() + 8.0, 2.5, rect.height() - 16.0), 1.0, 1.0)

            # Clean icon slot
            ic_box = QRectF(rect.right() - 32.0, rect.top() + 9.0, 22.0, 22.0)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(_ac(pal["neutral_bg"]))
            p.drawRoundedRect(ic_box, 5.0, 5.0)
            ic_pm = self._get_icon_pm(
                n.icon, st_color.name() if n.status != "unknown" else pal["icon_muted"], 14
            )
            if alpha < 0.99:
                p.setOpacity(alpha)
                p.drawPixmap(int(ic_box.left() + 4), int(ic_box.top() + 4), ic_pm)
                p.setOpacity(1.0)
            else:
                p.drawPixmap(int(ic_box.left() + 4), int(ic_box.top() + 4), ic_pm)

            # Status dot
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(_ac(st_color))
            p.drawEllipse(QPointF(rect.left() + 10.0, rect.top() + 15.0), 3.0, 3.0)

            # Cached title, subtitle & metric (zero fontMetrics overhead & zero full-card layer alloc)
            p.setFont(self._f_title)
            p.setPen(_ac(pal["text"]))
            p.drawText(
                QRectF(rect.left() + 18.0, rect.top() + 7.0, rect.width() - 55.0, 17.0),
                txt.title,
                self._opt_ltr_r if txt.is_ascii_title else self._opt_rtl_r,
            )

            p.setFont(self._f_mono if txt.is_ascii_sub else self._f_sub)
            p.setPen(_ac(pal["muted"]))
            p.drawText(
                QRectF(rect.left() + 10.0, rect.top() + 25.0, rect.width() - 20.0, 14.0),
                txt.sub,
                self._opt_ltr_r if txt.is_ascii_sub else self._opt_rtl_r,
            )

            if txt.metric and rect.height() >= 48.0:
                p.setFont(self._f_mono if txt.is_ascii_m else self._f_sub)
                p.setPen(_ac(pal["text_secondary"] if n.status != "warning" else pal["warn_fg"]))
                p.drawText(
                    QRectF(rect.left() + 10.0, rect.bottom() - 18.0, rect.width() - 20.0, 14.0),
                    txt.metric,
                    self._opt_ltr_l if txt.is_ascii_m else self._opt_rtl_r,
                )
        p.end()


class NetworkTopologyView(QFrame):
    """Balanced Fluent 2 interactive topology card combining legend, cached canvas & inspector."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Panel")
        self.setMinimumWidth(0)
        self._snapshot = TopologySnapshot()
        self._compact = False
        self._last_insp_key: tuple | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 12, 16, 12)
        root.setSpacing(10)

        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        t_lbl = QLabel("توپولوژی زنده شبکه")
        t_lbl.setObjectName("SectionTitle")
        self._summary_lbl = QLabel("در حال گردآوری…")
        self._summary_lbl.setObjectName("Muted")
        hdr.addWidget(t_lbl)
        hdr.addWidget(self._summary_lbl)
        hdr.addStretch(1)

        legend = QLabel("─── تأییدشده   ╌╌╌ استنباط‌شده   ··· نامشخص")
        legend.setObjectName("Muted")
        hdr.addWidget(legend)

        self._btn_toggle_branches = QPushButton("نمای هسته")
        self._btn_toggle_branches.setObjectName("GhostButton")
        self._btn_toggle_branches.setCheckable(True)
        self._btn_toggle_branches.setChecked(True)
        self._btn_toggle_branches.setToolTip("جابه‌جایی بین نمای کامل (شامل Gateway، DNS و دانلود منیجرها) و نمای فشرده هسته")
        self._btn_toggle_branches.clicked.connect(self._on_toggle_branches)
        hdr.addWidget(self._btn_toggle_branches)
        root.addLayout(hdr)
        root.addWidget(make_divider())

        self._body_frame = QWidget()
        self._body_lay = QGridLayout(self._body_frame)
        self._body_lay.setContentsMargins(0, 0, 0, 0)
        self._body_lay.setSpacing(12)

        self._canvas = _TopologyCanvas(self)
        self._canvas.node_selected.connect(self._on_node_selected)

        self._inspector = QFrame()
        self._inspector.setObjectName("SubPanel")
        self._inspector.setMinimumWidth(220)
        self._inspector.setMaximumWidth(264)
        insp_lay = QVBoxLayout(self._inspector)
        insp_lay.setContentsMargins(14, 12, 14, 12)
        insp_lay.setSpacing(6)

        itop = QHBoxLayout()
        itop.setSpacing(6)
        self._insp_title = QLabel("بازرس گره")
        self._insp_title.setObjectName("SectionTitle")
        self._insp_badge = make_badge("انتخاب کنید", "neutral")
        itop.addWidget(self._insp_title, 1)
        itop.addWidget(self._insp_badge)
        insp_lay.addLayout(itop)

        self._insp_conf = QLabel("روی هر گره کلیک کنید تا ارتباطات و جزئیات واقعی آن نمایش داده شود.")
        self._insp_conf.setObjectName("Muted")
        self._insp_conf.setWordWrap(True)
        insp_lay.addWidget(self._insp_conf)
        insp_lay.addWidget(make_divider())

        self._insp_details_lay = QVBoxLayout()
        self._insp_details_lay.setSpacing(4)
        insp_lay.addLayout(self._insp_details_lay)
        insp_lay.addStretch(1)

        self._body_lay.addWidget(self._canvas, 0, 0)
        self._body_lay.addWidget(self._inspector, 0, 1)
        self._body_lay.setColumnStretch(0, 1)
        self._body_lay.setColumnStretch(1, 0)
        root.addWidget(self._body_frame)

    def _on_toggle_branches(self) -> None:
        show = self._btn_toggle_branches.isChecked()
        self._btn_toggle_branches.setText("نمای هسته" if show else "نمای کامل")
        self._canvas.set_show_secondary(show)

    def apply_palette(self, p: dict[str, str]) -> None:
        self._canvas.apply_palette(p)

    def set_snapshot(self, snap: TopologySnapshot) -> None:
        if self._summary_lbl.text() != snap.summary_text:
            self._summary_lbl.setText(snap.summary_text)
        self._snapshot = snap
        self._canvas.set_snapshot(snap)
        sel = self._canvas.selected_node_id()
        if sel:
            self._on_node_selected(sel)

    def _clear_inspector_rows(self) -> None:
        while self._insp_details_lay.count():
            item = self._insp_details_lay.takeAt(0)
            w = item.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()

    def _on_node_selected(self, node_id: str) -> None:
        if not node_id:
            if self._last_insp_key == ("",):
                return
            self._last_insp_key = ("",)
            self._clear_inspector_rows()
            self._insp_title.setText("بازرس گره")
            self._insp_badge.setText("انتخاب کنید")
            self._insp_badge.setProperty("badge", "neutral")
            self._insp_badge.style().unpolish(self._insp_badge)
            self._insp_badge.style().polish(self._insp_badge)
            self._insp_conf.setText("روی هر گره کلیک کنید تا ارتباطات و جزئیات واقعی آن نمایش داده شود.")
            return

        node: TopologyNode | None = self._snapshot.node_map().get(node_id)
        if node is None:
            return
        insp_key = (node.id, node.title, node.subtitle, node.status, node.confidence, tuple(node.details))
        if insp_key == self._last_insp_key:
            return
        self._last_insp_key = insp_key
        self._clear_inspector_rows()

        self._insp_title.setText(node.title)
        st_txt, st_lvl = _STATUS_META.get(node.status, ("نامشخص", "neutral"))
        self._insp_badge.setText(st_txt)
        self._insp_badge.setProperty("badge", st_lvl)
        self._insp_badge.style().unpolish(self._insp_badge)
        self._insp_badge.style().polish(self._insp_badge)
        conf_txt, _ = _CONF_META.get(node.confidence, ("نامشخص", "neutral"))
        self._insp_conf.setText(f"اطمینان داده: {conf_txt}  •  \u2066{node.subtitle}\u2069")

        for key, val in node.details[:8]:
            lbl = QLabel(f"{key}:")
            lbl.setObjectName("Muted")
            lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            is_tech = all(ord(ch) < 128 or ch in "↓↑≈~•/" for ch in val)
            display_val = f"\u2066{val}\u2069" if is_tech else val
            v_lbl = QLabel(display_val)
            v_lbl.setObjectName("MonoLabel" if (":" in val and "\\" in val) else "SecondaryText")
            v_lbl.setWordWrap(not ("\\" in val))
            if is_tech:
                v_lbl.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
                v_lbl.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
                v_lbl.setToolTip(val)
            else:
                v_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            v_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self._insp_details_lay.addWidget(lbl)
            self._insp_details_lay.addWidget(v_lbl)

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        compact = self.width() < 780
        if compact != self._compact:
            self._compact = compact
            self._body_lay.removeWidget(self._canvas)
            self._body_lay.removeWidget(self._inspector)
            if compact:
                self._body_lay.addWidget(self._canvas, 0, 0)
                self._body_lay.addWidget(self._inspector, 1, 0)
                self._body_lay.setColumnStretch(0, 1)
                self._body_lay.setColumnStretch(1, 0)
                self._inspector.setMaximumWidth(16777215)
            else:
                self._body_lay.addWidget(self._canvas, 0, 0)
                self._body_lay.addWidget(self._inspector, 0, 1)
                self._body_lay.setColumnStretch(0, 1)
                self._body_lay.setColumnStretch(1, 0)
                self._inspector.setMaximumWidth(264)
