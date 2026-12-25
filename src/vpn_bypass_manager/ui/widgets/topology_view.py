"""UniFi / Linear / Fluent 2-inspired interactive Network Topology view with zero-overlap 3-row cards."""

from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QPointF, QRectF, Qt, QTimer, QVariantAnimation, Signal
from PySide6.QtGui import (
    QColor,
    QFont,
    QFontMetrics,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QTextOption,
)
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.topology import TopologyEdge, TopologyNode, TopologySnapshot
from vpn_bypass_manager.ui import fa_num
from vpn_bypass_manager.ui.theme import get_palette
from vpn_bypass_manager.ui.widgets.components import (
    ABS_RIGHT,
    make_badge,
    make_divider,
    make_rtl_label,
)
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
_MAX_ICON_CACHE = 48

_NODE_HINTS_FA: dict[str, str] = {
    "host": "مرکز کنترل و قوانین شبکه در سیستم ویندوز شما.",
    "policy": "تعیین می‌کند چه دامنه‌ها یا برنامه‌هایی مستقیم باز شوند و بقیه از VPN عبور کنند.",
    "download_apps": "برنامه‌هایی که هنگام فعال بودن «دانلود مستقیم» از VPN عبور نمی‌کنند (بدون شمارش پروسه‌ای).",
    "client": "کلاینت VPN نصب‌شده؛ وضعیت همگام‌سازی و دسترسی آن در بازرس نمایش داده می‌شود.",
    "tun": "رابط مجازی تونل VPN؛ شمارنده این کارت شامل ترافیک عبوری از VPN است.",
    "physical": "کارت شبکه اصلی (Wi-Fi / Ethernet)؛ کل ترافیک (مستقیم + VPN رمزگذاری‌شده) از آن می‌گذرد.",
    "path_vpn": "مسیری که ترافیک عادی از طریق تونل رمزنگاری‌شده VPN عبور می‌کند.",
    "path_direct": "تخمین ترافیک مستقیم (فیزیکی − تونل)؛ هنگام فعال بودن چند آداپتور نامشخص گزارش می‌شود.",
    "path_policy": "ترافیک دامنه یا برنامه‌هایی که به یک سرور VPN ثانویه (OutboundTag) در v2rayN/PattN هدایت می‌شوند.",
    "gateway": "دروازه پیش‌فرض IPv4 خوانده‌شده از جدول مسیریابی ویندوز (route print -4).",
    "dns": "سرورهای DNS فعال خوانده‌شده از ipconfig /all روی هر رابط شبکه.",
}

# Strict 3-row card geometry (mathematically prevents text overlap at every size)
_CARD_MIN_H = 74.0
_CARD_MAX_H = 82.0
_PAD_TOP = 36.0
_PAD_BOTTOM = 30.0  # dedicated lower gutter for skip-column split-tunnel routing curve
_VIEW_LOCKED_H = 408
_INSP_LOCKED_W = 264
_INSP_COMPACT_H = 260


class _CachedEdge:
    __slots__ = ("edge", "path", "src_pt", "dst_pt")

    def __init__(
        self,
        edge: TopologyEdge,
        path: QPainterPath,
        src_pt: QPointF,
        dst_pt: QPointF,
    ) -> None:
        self.edge = edge
        self.path = path
        self.src_pt = src_pt
        self.dst_pt = dst_pt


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
    """Cached, zero-overlap hybrid graph canvas with column lanes, port anchors & hover/click focus."""

    node_selected = Signal(str)
    refresh_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setFixedHeight(_VIEW_LOCKED_H)
        self.setMinimumWidth(460)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        self._snapshot = TopologySnapshot()
        self._nmap: dict[str, TopologyNode] = {}
        self._render_key: tuple = ()
        self._error_message: str = ""
        self._loading: bool = False
        self._node_rects: dict[str, QRectF] = {}
        self._col_lanes: list[tuple[QRectF, str]] = []
        self._visible_nodes: list[TopologyNode] = []
        self._cached_edges: list[_CachedEdge] = []
        self._cached_text: dict[str, _CachedNodeText] = {}
        self._hovered_id: str = ""
        self._selected_id: str = ""
        self._show_secondary: bool = True
        self._dim_factor: float = 0.0
        self._palette: dict[str, str] = get_palette("dark")
        self._icon_pm_cache: dict[tuple[str, str, int], QPixmap] = {}
        self._bg_cache: QPixmap | None = None
        self._bg_cache_key: tuple = ()

        # Debounced resize timer prevents bg pixmap + path thrashing while dragging window edge
        self._resize_timer = QTimer(self)
        self._resize_timer.setSingleShot(True)
        self._resize_timer.setInterval(60)
        self._resize_timer.timeout.connect(self._on_debounced_resize)

        # Pre-built font objects (tabular-nums monospace prevents live 2s jitter)
        self._f_col = QFont()
        self._f_col.setPointSize(7)
        self._f_col.setBold(True)
        self._f_title = QFont()
        self._f_title.setPointSize(9)
        self._f_title.setBold(True)
        self._f_sub = QFont()
        self._f_sub.setPointSize(7)
        self._f_mono = QFont("Cascadia Mono", 7)
        self._f_mono.setStyleHint(QFont.StyleHint.Monospace)

        self._opt_rtl_r = QTextOption(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self._opt_rtl_r.setTextDirection(Qt.LayoutDirection.RightToLeft)
        self._opt_ltr_r = QTextOption(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self._opt_ltr_r.setTextDirection(Qt.LayoutDirection.LeftToRight)
        self._opt_ltr_l = QTextOption(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self._opt_ltr_l.setTextDirection(Qt.LayoutDirection.LeftToRight)
        self._opt_center = QTextOption(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter)

        # Single lightweight 120ms focus highlight animation (zero idle overhead)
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
        self._bg_cache = None
        self.update()

    def set_snapshot(self, snap: TopologySnapshot) -> None:
        render_key = (
            snap.structural_key,
            tuple((n.id, n.subtitle, n.metric) for n in snap.nodes),
        )
        if render_key == self._render_key and self._node_rects:
            return  # Phase 12 guard: skip redundant repaints on identical 2s ticks
        old_struct = self._snapshot.structural_key
        self._snapshot = snap
        self._nmap = snap.node_map()
        self._render_key = render_key
        if snap.structural_key != old_struct or not self._node_rects:
            self._recompute_layout()
            self._bg_cache = None
        else:
            nmap = self._nmap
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
        self._focus_anim.setEndValue(1.0 if (node_id or self._hovered_id) else 0.0)
        self._focus_anim.start()
        self.node_selected.emit(node_id)

    def selected_node_id(self) -> str:
        return self._selected_id

    def _get_icon_pm(self, name: str, color: str, size: int = 13) -> QPixmap:
        key = (name, color, size)
        pm = self._icon_pm_cache.get(key)
        if pm is None:
            if len(self._icon_pm_cache) >= _MAX_ICON_CACHE:
                self._icon_pm_cache.clear()
            pm = make_nav_icon(name, color, size, filled=False).pixmap(size, size)
            self._icon_pm_cache[key] = pm
        return pm

    def _ensure_bg_cache(self) -> QPixmap:
        w, h = max(1, self.width()), max(1, self.height())
        pal = self._palette
        lanes_key = tuple((round(r.left()), round(r.width()), t) for r, t in self._col_lanes)
        key = (w, h, pal["bg"], pal.get("lane", pal["bg"]), pal["muted"], lanes_key)
        if self._bg_cache is not None and self._bg_cache_key == key:
            return self._bg_cache

        pm = QPixmap(w, h)
        pm.fill(QColor(pal["bg"]))
        bp = QPainter(pm)
        bp.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        # Quiet borderless column lanes (pure whitespace + subtle tonal shift, zero visual noise)
        lane_bg = QColor(pal.get("lane", pal["bg"]))
        bp.setPen(Qt.PenStyle.NoPen)
        bp.setBrush(lane_bg)
        for lane_rect, _title in self._col_lanes:
            bp.drawRoundedRect(lane_rect, 8.0, 8.0)

        # Plain typographic column headers (no pill borders)
        bp.setFont(self._f_col)
        bp.setPen(QColor(pal["muted"]))
        for lane_rect, title in self._col_lanes:
            hdr_rect = QRectF(lane_rect.left() + 8.0, lane_rect.top() + 7.0, lane_rect.width() - 16.0, 18.0)
            bp.drawText(hdr_rect, title, self._opt_center)

        bp.end()
        self._bg_cache = pm
        self._bg_cache_key = key
        return pm

    def _status_color(self, status: str) -> QColor:
        p = self._palette
        if status == "connected":
            return QColor(p["ok_fg"])
        if status == "active":
            return QColor(p["vpn"])
        if status == "warning":
            return QColor(p["warn_fg"])
        return QColor(p["muted"])

    def _edge_color(self, edge: TopologyEdge) -> QColor:
        p = self._palette
        if edge.confidence == "inferred":
            return QColor(p.get("inferred", p["warn_fg"]))
        if edge.role == "vpn":
            return QColor(p["accent"] if edge.active else p["muted"])
        if edge.role == "direct":
            return QColor(p["vpn"] if edge.active else p["muted"])
        if edge.role in ("dns", "gateway"):
            return QColor(p.get("physical", p["muted"]))
        return QColor(p.get("physical", p["muted"]))

    def _rebuild_text_cache(self) -> None:
        fm_title = QFontMetrics(self._f_title)
        fm_sub = QFontMetrics(self._f_sub)
        fm_mono = QFontMetrics(self._f_mono)
        cache: dict[str, _CachedNodeText] = {}
        for n in self._visible_nodes:
            rect = self._node_rects.get(n.id)
            nw = rect.width() if rect else 170.0
            avail_t = int(max(40.0, nw - 54.0))
            avail_s = int(max(40.0, nw - 20.0))
            is_a_t = all(ord(ch) < 128 for ch in n.title)
            is_a_s = bool(n.subtitle) and all(ord(ch) < 128 for ch in n.subtitle)
            is_a_m = bool(n.metric) and all(ord(ch) < 128 or ch in "↓↑≈~" for ch in n.metric)
            el_t = fm_title.elidedText(n.title, Qt.TextElideMode.ElideRight, avail_t)
            el_s = (fm_mono if is_a_s else fm_sub).elidedText(n.subtitle, Qt.TextElideMode.ElideRight, avail_s)
            el_m = (fm_mono if is_a_m else fm_sub).elidedText(n.metric, Qt.TextElideMode.ElideRight, avail_s) if n.metric else ""
            cache[n.id] = _CachedNodeText(el_t, el_s, el_m, is_a_t, is_a_s, is_a_m)
        self._cached_text = cache

    def _recompute_layout(self) -> None:
        self._sync_fonts()
        w = max(460.0, float(self.width()))
        h = max(376.0, float(self.height()))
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

        # Generous horizontal breathing room (8px grid)
        pad_x = 12.0
        col_gap = max(24.0, min(44.0, w * 0.044))
        usable_w = max(360.0, w - pad_x * 2.0 - col_gap * 3.0)
        node_w = max(124.0, min(216.0, usable_w / 4.0))
        total_span = node_w * 4.0 + col_gap * 3.0
        start_x = (w - total_span) / 2.0

        self._node_rects = {}
        self._col_lanes = []
        col_titles = ("خروجی / سرویس", "آداپتورها", "کلاینت VPN", "سیستم محلی")
        max_bottom = 0.0

        for col_idx in range(4):
            x = start_x + col_idx * (node_w + col_gap)
            lane_rect = QRectF(x - 6.0, 6.0, node_w + 12.0, h - 12.0)
            self._col_lanes.append((lane_rect, col_titles[col_idx]))

            items = cols.get(col_idx, [])
            if not items:
                continue
            count = len(items)
            v_gap = 14.0 if count <= 3 else (10.0 if count == 4 else 7.0)
            min_card_h = _CARD_MIN_H if count <= 4 else 58.0
            avail_h = max(min_card_h * count, h - _PAD_TOP - _PAD_BOTTOM - v_gap * (count - 1))
            node_h = max(min_card_h, min(_CARD_MAX_H, avail_h / count))
            group_h = count * node_h + (count - 1) * v_gap
            y0 = _PAD_TOP + max(0.0, (h - _PAD_TOP - _PAD_BOTTOM - group_h) * 0.45)
            for row_idx, node in enumerate(items):
                y = y0 + row_idx * (node_h + v_gap)
                r = QRectF(x, y, node_w, node_h)
                self._node_rects[node.id] = r
                if r.bottom() > max_bottom:
                    max_bottom = r.bottom()

        # Precompute clean non-overlapping edge paths with dedicated port anchor points
        gutter_y = min(h - 14.0, max_bottom + 14.0)
        cached_edges: list[_CachedEdge] = []
        for e in vis_edges:
            sr = self._node_rects.get(e.source_id)
            tr = self._node_rects.get(e.target_id)
            if sr is None or tr is None:
                continue

            if abs(sr.center().x() - tr.center().x()) < 10.0:
                # Intra-column vertical connection
                if tr.top() >= sr.bottom():
                    p1 = QPointF(sr.center().x(), sr.bottom())
                    p2 = QPointF(tr.center().x(), tr.top())
                else:
                    p1 = QPointF(sr.center().x(), sr.top())
                    p2 = QPointF(tr.center().x(), tr.bottom())
                c1 = QPointF(p1.x(), (p1.y() + p2.y()) * 0.5)
                c2 = QPointF(p2.x(), (p1.y() + p2.y()) * 0.5)
                path = QPainterPath(p1)
                path.cubicTo(c1, c2, p2)
            elif e.source_id.startswith("client:") and e.target_id == "path:policy" and sr.center().x() > tr.center().x():
                # Dedicated upper routing gutter — NEVER clips behind col-1 adapter cards!
                top_gutter_y = _PAD_TOP - 8.0
                p1 = QPointF(sr.left(), sr.top() + 12.0)
                p2 = QPointF(tr.right(), tr.top() + 12.0)
                r_mid_x1 = p1.x() - 12.0
                r_mid_x2 = p2.x() + 12.0
                path = QPainterPath(p1)
                path.cubicTo(QPointF(r_mid_x1, p1.y()), QPointF(r_mid_x1, top_gutter_y), QPointF(r_mid_x1 - 12.0, top_gutter_y))
                path.lineTo(QPointF(r_mid_x2 + 12.0, top_gutter_y))
                path.cubicTo(QPointF(r_mid_x2, top_gutter_y), QPointF(r_mid_x2, p2.y()), p2)
            elif e.source_id == "policy" and e.target_id.startswith("phys:") and sr.center().x() > tr.center().x():
                # Dedicated lower routing gutter — NEVER clips behind col-2 client cards!
                p1 = QPointF(sr.left(), sr.bottom() - 12.0)
                p2 = QPointF(tr.right(), tr.bottom() - 12.0)
                r_mid_x1 = p1.x() - 12.0
                r_mid_x2 = p2.x() + 12.0
                path = QPainterPath(p1)
                path.cubicTo(QPointF(r_mid_x1, p1.y()), QPointF(r_mid_x1, gutter_y), QPointF(r_mid_x1 - 12.0, gutter_y))
                path.lineTo(QPointF(r_mid_x2 + 12.0, gutter_y))
                path.cubicTo(QPointF(r_mid_x2, gutter_y), QPointF(r_mid_x2, p2.y()), p2)
            elif sr.center().x() > tr.center().x():
                # Standard RTL horizontal flow (right -> left)
                p1 = QPointF(sr.left(), sr.center().y())
                p2 = QPointF(tr.right(), tr.center().y())
                dx = min(44.0, abs(p1.x() - p2.x()) * 0.46)
                path = QPainterPath(p1)
                path.cubicTo(QPointF(p1.x() - dx, p1.y()), QPointF(p2.x() + dx, p2.y()), p2)
            else:
                p1 = QPointF(sr.right(), sr.center().y())
                p2 = QPointF(tr.left(), tr.center().y())
                dx = min(44.0, abs(p2.x() - p1.x()) * 0.46)
                path = QPainterPath(p1)
                path.cubicTo(QPointF(p1.x() + dx, p1.y()), QPointF(p2.x() - dx, p2.y()), p2)

            cached_edges.append(_CachedEdge(e, path, p1, p2))

        self._cached_edges = cached_edges
        self._rebuild_text_cache()

    def set_state_flags(self, *, loading: bool = False, error_message: str = "") -> None:
        if self._loading == loading and self._error_message == error_message:
            return
        self._loading = bool(loading)
        self._error_message = error_message
        self.update()

    def _on_debounced_resize(self) -> None:
        self._bg_cache = None
        self._recompute_layout()
        self.update()

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        if not self._node_rects:
            self._recompute_layout()
        else:
            self._resize_timer.start()

    def keyPressEvent(self, event) -> None:  # type: ignore[override]
        key = event.key()
        if key == Qt.Key.Key_Escape and self._selected_id:
            self._set_selected("")
            event.accept()
            return
        if key == Qt.Key.Key_R:
            self.refresh_requested.emit()
            event.accept()
            return
        if key in (Qt.Key.Key_Left, Qt.Key.Key_Right, Qt.Key.Key_Up, Qt.Key.Key_Down):
            self._navigate(key)
            event.accept()
            return
        super().keyPressEvent(event)

    def _navigate(self, key: int) -> None:
        """Raycast-style directional node navigation across the RTL column graph."""
        if not self._visible_nodes:
            return
        cur_id = self._selected_id or self._hovered_id
        cur_rect = self._node_rects.get(cur_id)
        if cur_rect is None:
            # Enter from the RTL start edge: rightmost column, topmost card.
            start = None
            start_key = None
            for n in self._visible_nodes:
                r = self._node_rects.get(n.id)
                if r is None:
                    continue
                k = (-r.center().x(), r.top())
                if start_key is None or k < start_key:
                    start_key = k
                    start = n.id
            if start:
                self._set_selected(start)
            return
        cx, cy = cur_rect.center().x(), cur_rect.center().y()
        horizontal = key in (Qt.Key.Key_Left, Qt.Key.Key_Right)
        best_id = ""
        best_score = float("inf")
        for n in self._visible_nodes:
            if n.id == cur_id:
                continue
            r = self._node_rects.get(n.id)
            if r is None:
                continue
            dx = r.center().x() - cx
            dy = r.center().y() - cy
            if key == Qt.Key.Key_Right and dx <= 4.0:
                continue
            if key == Qt.Key.Key_Left and dx >= -4.0:
                continue
            if key == Qt.Key.Key_Down and dy <= 4.0:
                continue
            if key == Qt.Key.Key_Up and dy >= -4.0:
                continue
            primary = abs(dx) if horizontal else abs(dy)
            cross = abs(dy) if horizontal else abs(dx)
            score = primary + cross * 2.2
            if score < best_score:
                best_score = score
                best_id = n.id
        if best_id:
            self._set_selected(best_id)

    def _hit_test(self, pos: QPointF) -> str:
        # Fitts's Law: generous +4px click/hover margin around every node card
        for node in reversed(self._visible_nodes):
            rect = self._node_rects.get(node.id)
            if rect is not None and rect.adjusted(-4.0, -4.0, 4.0, 4.0).contains(pos):
                return node.id
        return ""

    def mouseMoveEvent(self, event) -> None:  # type: ignore[override]
        hit = self._hit_test(event.position())
        if hit != self._hovered_id:
            self._hovered_id = hit
            self.setCursor(Qt.CursorShape.PointingHandCursor if hit else Qt.CursorShape.ArrowCursor)
            if hit:
                n = self._nmap.get(hit)
                if n is not None:
                    hint = _NODE_HINTS_FA.get(n.kind, "")
                    lines = [n.title, n.subtitle]
                    if n.metric:
                        lines.append(n.metric)
                    if hint:
                        lines.append(hint)
                    self.setToolTip("\n".join(lines))
            else:
                self.setToolTip("")
            if not self._selected_id:
                self._dim_factor = 1.0 if hit else 0.0
            self.update()

    def leaveEvent(self, event) -> None:  # type: ignore[override]
        if self._hovered_id:
            self._hovered_id = ""
            self.setCursor(Qt.CursorShape.ArrowCursor)
            if not self._selected_id:
                self._dim_factor = 0.0
            self.update()
        super().leaveEvent(event)

    def mousePressEvent(self, event) -> None:  # type: ignore[override]
        if event.button() == Qt.MouseButton.LeftButton:
            self.setFocus(Qt.FocusReason.MouseFocusReason)
            hit = self._hit_test(event.position())
            self._set_selected(hit if hit != self._selected_id else "")

    def _active_focus_id(self) -> str:
        return self._selected_id or self._hovered_id

    def _related_sets(self, focus_id: str) -> tuple[set[str], set[tuple[str, str]]]:
        if not focus_id:
            return set(), set()
        rel_nodes = {focus_id}
        rel_edges: set[tuple[str, str]] = set()
        for ce in self._cached_edges:
            e = ce.edge
            if e.source_id == focus_id or e.target_id == focus_id:
                rel_nodes.add(e.source_id)
                rel_nodes.add(e.target_id)
                rel_edges.add((e.source_id, e.target_id))
        return rel_nodes, rel_edges

    def paintEvent(self, _event) -> None:  # type: ignore[override]
        p = QPainter(self)
        p.drawPixmap(0, 0, self._ensure_bg_cache())
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        pal = self._palette
        if self._error_message or (not self._visible_nodes and not self._loading):
            msg = self._error_message or "هنوز اطلاعاتی از شبکه و کلاینت‌های VPN دریافت نشده است."
            p.setFont(self._f_title)
            p.setPen(QColor(pal["warn_fg"] if self._error_message else pal["muted"]))
            p.drawText(QRectF(24.0, 24.0, self.width() - 48.0, self.height() - 48.0), msg, self._opt_center)
            p.end()
            return
        if self._loading and not self._visible_nodes:
            p.setFont(self._f_title)
            p.setPen(QColor(pal["muted"]))
            p.drawText(QRectF(24.0, 24.0, self.width() - 48.0, self.height() - 48.0), "در حال بررسی توپولوژی شبکه…", self._opt_center)
            p.end()
            return

        focus_id = self._active_focus_id()
        rel_nodes, rel_edges = self._related_sets(focus_id)
        dim_t = self._dim_factor if focus_id else 0.0

        # ── Crisp minimalist edges + tiny port dots ─────────────────────────
        bg_col = QColor(pal["bg"])
        for ce in self._cached_edges:
            e = ce.edge
            is_rel = (e.source_id, e.target_id) in rel_edges
            alpha = 1.0
            if focus_id and not is_rel:
                alpha = 1.0 - 0.72 * dim_t
            elif not e.active:
                alpha = 0.38

            col = self._edge_color(e)
            col.setAlphaF(max(0.16, min(1.0, alpha * (0.95 if is_rel else 0.72))))
            width = 1.75 if is_rel else (1.3 if e.active else 1.0)
            pen = QPen(col, width)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            if e.confidence == "inferred":
                pen.setDashPattern([4.0, 4.0])
            elif e.confidence == "unknown":
                pen.setDashPattern([2.0, 4.0])

            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(ce.path)

            # Minimal 2px port anchors
            p.setPen(QPen(bg_col, 1.0))
            p.setBrush(col)
            p.drawEllipse(ce.src_pt, 2.2 if is_rel else 1.9, 2.2 if is_rel else 1.9)
            p.drawEllipse(ce.dst_pt, 2.4 if is_rel else 2.0, 2.4 if is_rel else 2.0)

        # ── Calm flat 3-row node cards (zero gradients, zero glows) ─────────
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
            if focus_id and not is_rel:
                alpha = max(0.32, 1.0 - 0.60 * dim_t)
            elif is_sec and not (is_sel or is_hov):
                alpha = 0.85

            def _ac(val: str | QColor, a: float = alpha) -> QColor:
                c = QColor(val) if isinstance(val, str) else QColor(val)
                c.setAlphaF(a)
                return c

            st_color = self._status_color(n.status)
            card_bg = pal["surface_alt"] if (is_hov or is_sel) else pal["surface"]
            if is_sel:
                border_col = _ac(pal["accent"], 0.90)
                bw = 1.3
            elif is_hov:
                border_col = _ac(pal["border_strong"], 0.95)
                bw = 1.0
            else:
                border_col = _ac(pal["border"], alpha)
                bw = 1.0

            p.setPen(QPen(border_col, bw))
            p.setBrush(_ac(card_bg))
            p.drawRoundedRect(rect, 7.0, 7.0)

            # Minimal 2px RTL selection tick on selected card only (zero clutter on idle cards)
            if is_sel:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(_ac(pal["accent"]))
                p.drawRoundedRect(QRectF(rect.right() - 2.5, rect.top() + 12.0, 2.0, rect.height() - 24.0), 1.0, 1.0)

            # Adaptive vertical rhythm keeps all 3 rows crisp even with 5 stacked cards in col 0
            compact_card = rect.height() < 68.0
            r1_y = rect.top() + (5.0 if compact_card else 8.0)
            r2_y = rect.top() + (22.0 if compact_card else 29.0)
            div_y = rect.bottom() - (20.0 if compact_card else 24.0)
            r3_y = rect.bottom() - (17.5 if compact_card else 21.0)
            ic_y = rect.top() + (7.0 if compact_card else 11.0)
            dot_y = rect.top() + (14.0 if compact_card else 18.0)

            # Row 1: Bare crisp icon + Title + tiny status dot
            ic_color = st_color.name() if (is_sel or n.status in ("connected", "warning")) else pal["icon_muted"]
            ic_pm = self._get_icon_pm(n.icon, ic_color, 14)
            if alpha < 0.99:
                p.setOpacity(alpha)
                p.drawPixmap(int(rect.right() - 26.0), int(ic_y), ic_pm)
                p.setOpacity(1.0)
            else:
                p.drawPixmap(int(rect.right() - 26.0), int(ic_y), ic_pm)

            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(_ac(st_color))
            p.drawEllipse(QPointF(rect.left() + 12.0, dot_y), 2.5, 2.5)

            p.setFont(self._f_title)
            p.setPen(_ac(pal["text"]))
            p.drawText(
                QRectF(rect.left() + 20.0, r1_y, rect.width() - 52.0, 18.0 if compact_card else 20.0),
                txt.title,
                self._opt_ltr_r if txt.is_ascii_title else self._opt_rtl_r,
            )

            # Row 2: Single-line muted subtitle
            p.setFont(self._f_mono if txt.is_ascii_sub else self._f_sub)
            p.setPen(_ac(pal["muted"]))
            p.drawText(
                QRectF(rect.left() + 10.0, r2_y, rect.width() - 20.0, 15.0 if compact_card else 16.0),
                txt.sub,
                self._opt_ltr_r if txt.is_ascii_sub else self._opt_rtl_r,
            )

            # Hairline divider separating Row 2 and Row 3
            p.setPen(QPen(_ac(pal.get("hairline", pal["border"]), alpha * 0.9), 1.0))
            p.drawLine(QPointF(rect.left() + 10.0, div_y), QPointF(rect.right() - 10.0, div_y))

            # Row 3: Tabular monospace metric/rate
            if txt.metric:
                p.setFont(self._f_mono if txt.is_ascii_m else self._f_sub)
                m_color = pal["warn_fg"] if n.status == "warning" else (pal["ok_fg"] if n.status == "connected" else pal["text_secondary"])
                p.setPen(_ac(m_color))
                p.drawText(
                    QRectF(rect.left() + 10.0, r3_y, rect.width() - 20.0, 14.0 if compact_card else 16.0),
                    txt.metric,
                    self._opt_ltr_l if txt.is_ascii_m else self._opt_rtl_r,
                )

        p.end()


class NetworkTopologyView(QFrame):
    """Balanced UniFi/Linear/Fluent 2 interactive topology card with actionable Inspector drawer."""

    action_requested = Signal(str, str)  # (action_key, node_id)
    refresh_requested = Signal()
    toast_requested = Signal(str, str)  # (message, kind)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Panel")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setMinimumWidth(0)
        self._snapshot = TopologySnapshot()
        self._nmap: dict[str, TopologyNode] = {}
        self._compact = False
        self._last_insp_key: tuple | None = None
        self._palette: dict[str, str] = get_palette("dark")
        self._copy_value: str = ""
        self._current_action_key: str = ""
        self._current_node_id: str = ""

        self._f_insp_title = QFont()
        self._f_insp_title.setPointSize(9)
        self._f_insp_title.setBold(True)
        self._f_insp_sub = QFont()
        self._f_insp_sub.setPointSize(8)
        self._f_insp_mono = QFont("Cascadia Mono", 8)
        self._f_insp_mono.setStyleHint(QFont.StyleHint.Monospace)

        self._copy_reset_timer = QTimer(self)
        self._copy_reset_timer.setSingleShot(True)
        self._copy_reset_timer.setInterval(1800)
        self._copy_reset_timer.timeout.connect(self._reset_copy_btn)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        t_lbl = make_rtl_label("توپولوژی زنده شبکه", "SectionTitle")
        hdr.addWidget(t_lbl)

        self._pill_nodes = make_badge("۰ گره", "neutral", "تعداد کل اجزای شناسایی‌شده در نقشه شبکه")
        self._pill_conf = make_badge(
            "۰ تأییدشده",
            "ok",
            "ارتباطاتی که مستقیماً از وضعیت کلاینت VPN، رجیستری ویندوز یا جدول مسیریابی تأیید شده‌اند.",
        )
        self._pill_inf = make_badge(
            "۰ استنباط‌شده",
            "warn",
            "ارتباطات یا نرخ‌هایی که به‌صورت تخمینی (مثلاً کسر تونل از کارت فیزیکی) محاسبه شده‌اند.",
        )
        hdr.addWidget(self._pill_nodes)
        hdr.addWidget(self._pill_conf)
        hdr.addWidget(self._pill_inf)
        hdr.addStretch(1)

        legend = make_rtl_label("پیوسته: تأییدشده  •  خط‌چین: استنباط‌شده", "Muted")
        legend.setToolTip(
            "کلیک: انتخاب گره و نمایش جزئیات\n"
            "کلیدهای جهت‌دار: جابه‌جایی انتخاب بین گره‌ها\n"
            "Esc: لغو انتخاب  •  R: بروزرسانی"
        )
        hdr.addWidget(legend)

        self._btn_retry = QPushButton("بروزرسانی")
        self._btn_retry.setObjectName("GhostButton")
        self._btn_retry.setToolTip("بررسی مجدد توپولوژی و شبکه (کلید R)")
        self._btn_retry.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_retry.clicked.connect(self.refresh_requested.emit)
        hdr.addWidget(self._btn_retry)

        self._btn_toggle_branches = QPushButton("نمای هسته")
        self._btn_toggle_branches.setObjectName("GhostButton")
        self._btn_toggle_branches.setCheckable(True)
        self._btn_toggle_branches.setChecked(True)
        self._btn_toggle_branches.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_toggle_branches.setToolTip("جابه‌جایی بین نمای کامل و نمای فشرده هسته")
        self._btn_toggle_branches.clicked.connect(self._on_toggle_branches)
        hdr.addWidget(self._btn_toggle_branches)
        root.addLayout(hdr)
        root.addWidget(make_divider())

        self._body_frame = QWidget()
        self._body_frame.setFixedHeight(_VIEW_LOCKED_H)
        self._body_lay = QGridLayout(self._body_frame)
        self._body_lay.setContentsMargins(0, 0, 0, 0)
        self._body_lay.setSpacing(12)

        self._canvas = _TopologyCanvas(self)
        self._canvas.node_selected.connect(self._on_node_selected)
        self._canvas.refresh_requested.connect(self.refresh_requested.emit)

        # Zero-Layout-Shift side Inspector Drawer (fixed width + fixed height + internal scroll + pinned footer)
        self._inspector = QFrame()
        self._inspector.setObjectName("InspectorDrawer")
        self._inspector.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self._inspector.setFixedSize(_INSP_LOCKED_W, _VIEW_LOCKED_H)
        insp_lay = QVBoxLayout(self._inspector)
        insp_lay.setContentsMargins(0, 0, 0, 0)
        insp_lay.setSpacing(0)

        # Fixed header slot
        hdr_box = QWidget()
        hdr_box.setFixedHeight(46)
        itop = QHBoxLayout(hdr_box)
        itop.setContentsMargins(14, 8, 14, 8)
        itop.setSpacing(8)
        self._insp_title = make_rtl_label("بازرس گره", "SectionTitle")
        self._insp_title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._insp_badge = make_badge("بدون انتخاب", "neutral")
        itop.addWidget(self._insp_title, 1)
        itop.addWidget(self._insp_badge, 0)
        insp_lay.addWidget(hdr_box)
        insp_lay.addWidget(make_divider())

        # Internal QScrollArea guarantees long metadata NEVER stretches canvas or inspector
        self._insp_scroll = QScrollArea()
        self._insp_scroll.setWidgetResizable(True)
        self._insp_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._insp_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._insp_scroll.viewport().setAutoFillBackground(False)

        scroll_content = QWidget()
        scroll_content.setObjectName("ScrollBody")
        scroll_content.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        sc_lay = QVBoxLayout(scroll_content)
        sc_lay.setContentsMargins(14, 10, 14, 12)
        sc_lay.setSpacing(8)
        sc_lay.setSizeConstraint(QVBoxLayout.SizeConstraint.SetMinimumSize)

        # Empty-state widget (minimal Fluent icon + calm hint)
        self._insp_empty = QWidget()
        em_lay = QVBoxLayout(self._insp_empty)
        em_lay.setContentsMargins(8, 56, 8, 24)
        em_lay.setSpacing(10)
        em_lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._insp_empty_icon = QLabel()
        self._insp_empty_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._insp_empty_icon.setPixmap(
            make_nav_icon("overview", self._palette["muted"], 28, filled=False).pixmap(28, 28)
        )
        em_txt = QLabel("برای مشاهده جزئیات، مسیرها و اطلاعات واقعی آداپتور، روی هر گره کلیک کنید.")
        em_txt.setObjectName("Muted")
        em_txt.setWordWrap(True)
        em_txt.setAlignment(Qt.AlignmentFlag.AlignCenter)
        em_lay.addWidget(self._insp_empty_icon)
        em_lay.addWidget(em_txt)
        sc_lay.addWidget(self._insp_empty)

        self._insp_conf = make_rtl_label("", "Muted", word_wrap=True)
        self._insp_conf.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        self._insp_conf.hide()
        sc_lay.addWidget(self._insp_conf)

        self._insp_details_host = QWidget()
        self._insp_details_host.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        self._insp_details_lay = QVBoxLayout(self._insp_details_host)
        self._insp_details_lay.setContentsMargins(0, 0, 0, 0)
        self._insp_details_lay.setSpacing(4)
        self._insp_details_lay.setSizeConstraint(QVBoxLayout.SizeConstraint.SetMinimumSize)
        # Fixed reusable pool of 8 detail rows (zero QObject churn / zero leak on repeated node clicks!)
        self._insp_row_pool: list[tuple[QFrame | None, QWidget, QLabel, QLabel]] = []
        for idx in range(8):
            div = make_divider() if idx > 0 else None
            if div is not None:
                div.hide()
                self._insp_details_lay.addWidget(div)
            row_w = QWidget()
            row_w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
            rl = QVBoxLayout(row_w)
            rl.setContentsMargins(0, 4, 0, 4)
            rl.setSpacing(2)
            rl.setSizeConstraint(QVBoxLayout.SizeConstraint.SetMinimumSize)
            k_lbl = make_rtl_label("", "Muted")
            k_lbl.setMinimumHeight(16)
            k_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
            v_lbl = make_rtl_label("", "SecondaryText")
            v_lbl.setMinimumHeight(18)
            v_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
            v_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            rl.addWidget(k_lbl)
            rl.addWidget(v_lbl)
            row_w.hide()
            self._insp_details_lay.addWidget(row_w)
            self._insp_row_pool.append((div, row_w, k_lbl, v_lbl))
        self._insp_details_host.hide()
        sc_lay.addWidget(self._insp_details_host)
        sc_lay.addStretch(1)

        self._insp_scroll.setWidget(scroll_content)
        insp_lay.addWidget(self._insp_scroll, 1)

        # Pinned bottom action bar — ALWAYS occupies fixed height so layout never shifts 1px
        self._insp_actions_host = QFrame()
        self._insp_actions_host.setObjectName("InspectorFooter")
        self._insp_actions_host.setFixedHeight(50)
        act_lay = QHBoxLayout(self._insp_actions_host)
        act_lay.setContentsMargins(12, 8, 12, 8)
        act_lay.setSpacing(8)
        self._btn_copy = QPushButton("کپی مقدار")
        self._btn_copy.setProperty("compact", True)
        self._btn_copy.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_copy.setEnabled(False)
        self._btn_copy.setToolTip("ابتدا یک گره را از نقشه انتخاب کنید.")
        self._btn_copy.clicked.connect(self._on_copy_clicked)
        self._btn_quick_action = QPushButton("مدیریت بخش")
        self._btn_quick_action.setObjectName("PrimaryButton")
        self._btn_quick_action.setProperty("compact", True)
        self._btn_quick_action.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_quick_action.setEnabled(False)
        self._btn_quick_action.setToolTip("ابتدا یک گره را از نقشه انتخاب کنید.")
        self._btn_quick_action.clicked.connect(self._on_quick_action_clicked)
        act_lay.addWidget(self._btn_copy)
        act_lay.addWidget(self._btn_quick_action, 1)
        insp_lay.addWidget(self._insp_actions_host)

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
        self._palette = dict(p)
        self._insp_empty_icon.setPixmap(
            make_nav_icon("overview", p["muted"], 28, filled=False).pixmap(28, 28)
        )
        self._canvas.apply_palette(p)

    def set_snapshot(self, snap: TopologySnapshot) -> None:
        confirmed_cnt = sum(1 for e in snap.edges if e.confidence == "confirmed")
        inferred_cnt = sum(1 for e in snap.edges if e.confidence == "inferred")
        t_nodes = f"{fa_num(len(snap.nodes))} گره"
        t_conf = f"{fa_num(confirmed_cnt)} تأییدشده"
        t_inf = f"{fa_num(inferred_cnt)} استنباط‌شده"
        if self._pill_nodes.text() != t_nodes:
            self._pill_nodes.setText(t_nodes)
        if self._pill_conf.text() != t_conf:
            self._pill_conf.setText(t_conf)
        if self._pill_inf.text() != t_inf:
            self._pill_inf.setText(t_inf)

        self._snapshot = snap
        self._nmap = snap.node_map()
        self._canvas.set_snapshot(snap)
        sel = self._canvas.selected_node_id()
        if sel:
            self._on_node_selected(sel)

    def _clear_inspector_rows(self) -> None:
        for div, row_w, _k_lbl, _v_lbl in self._insp_row_pool:
            if div is not None:
                div.hide()
            row_w.hide()

    def set_error(self, message: str) -> None:
        self._canvas.set_state_flags(loading=False, error_message=message)

    def set_loading(self, loading: bool) -> None:
        self._canvas.set_state_flags(loading=loading, error_message="")

    def _reset_copy_btn(self) -> None:
        self._btn_copy.setText("کپی مقدار")

    def _on_copy_clicked(self) -> None:
        if not self._copy_value:
            return
        app = QApplication.instance()
        if app is not None:
            app.clipboard().setText(self._copy_value)
        self._btn_copy.setText("کپی شد ✓")
        self._copy_reset_timer.start()
        self.toast_requested.emit("مقدار انتخاب‌شده در کلیپ‌بورد کپی شد.", "ok")

    def _on_quick_action_clicked(self) -> None:
        if self._current_action_key:
            self.action_requested.emit(self._current_action_key, self._current_node_id)

    def _resolve_node_action(self, node: TopologyNode) -> tuple[str, str, str]:
        """Return (action_key, button_label, copyable_primary_value)."""
        if node.kind == "client":
            path_val = next((v for k, v in node.details if "مسیر پیکربندی" in k), node.title)
            return "open_clients", "مدیریت کلاینت", path_val
        if node.kind == "host":
            return "open_logs", "گزارش شبکه", node.title
        if node.kind == "path_vpn":
            return "open_clients", "وضعیت کلاینت", node.subtitle
        if node.kind in ("policy", "path_direct"):
            return "open_domains", "قوانین دامنه", node.subtitle
        if node.kind == "path_policy":
            return "open_domains", "سیاست‌های خروجی", node.subtitle
        if node.kind == "download_apps":
            return "open_downloads", "مسیریابی دانلود", node.subtitle
        if node.kind in ("gateway", "dns", "tun", "physical"):
            return "open_logs", "گزارش و DNS", node.subtitle if node.subtitle != "نامشخص" else node.title
        return "open_domains", "قوانین دامنه", node.title

    def _on_node_selected(self, node_id: str) -> None:
        if not node_id:
            if self._last_insp_key == ("",):
                return
            self._last_insp_key = ("",)
            self._copy_value = ""
            self._current_action_key = ""
            self._current_node_id = ""
            self._clear_inspector_rows()
            self._insp_title.setText("بازرس گره")
            self._insp_title.setToolTip("")
            self._insp_badge.setText("بدون انتخاب")
            self._insp_badge.setProperty("badge", "neutral")
            self._insp_badge.style().unpolish(self._insp_badge)
            self._insp_badge.style().polish(self._insp_badge)
            self._insp_conf.hide()
            self._insp_details_host.hide()
            self._btn_copy.setText("کپی مقدار")
            self._btn_copy.setEnabled(False)
            self._btn_copy.setToolTip("ابتدا یک گره را از نقشه انتخاب کنید.")
            self._btn_quick_action.setText("مدیریت بخش")
            self._btn_quick_action.setEnabled(False)
            self._btn_quick_action.setToolTip("ابتدا یک گره را از نقشه انتخاب کنید.")
            self._insp_empty.show()
            self._insp_scroll.verticalScrollBar().setValue(0)
            return

        node: TopologyNode | None = self._nmap.get(node_id)
        if node is None:
            return
        insp_key = (node.id, node.title, node.subtitle, node.status, node.confidence, tuple(node.details))
        if insp_key == self._last_insp_key:
            return
        self._last_insp_key = insp_key
        self._clear_inspector_rows()

        self._insp_empty.hide()
        self._insp_conf.show()
        self._insp_details_host.show()

        self._current_action_key, act_label, copy_val = self._resolve_node_action(node)
        self._current_node_id = node.id
        self._copy_value = copy_val
        self._btn_quick_action.setText(act_label)
        self._btn_quick_action.setEnabled(True)
        self._btn_quick_action.setToolTip(f"رفتن به بخش «{act_label}»")
        self._btn_copy.setText("کپی مقدار")
        self._btn_copy.setEnabled(bool(copy_val))
        self._btn_copy.setToolTip(f"کپی «{copy_val}»")

        self._f_insp_title.setFamily(self.font().family())
        self._f_insp_sub.setFamily(self.font().family())
        el_title = QFontMetrics(self._f_insp_title).elidedText(node.title, Qt.TextElideMode.ElideRight, 138)
        self._insp_title.setText(el_title)
        self._insp_title.setToolTip(node.title)

        st_txt, st_lvl = _STATUS_META.get(node.status, ("نامشخص", "neutral"))
        self._insp_badge.setText(st_txt)
        self._insp_badge.setProperty("badge", st_lvl)
        self._insp_badge.style().unpolish(self._insp_badge)
        self._insp_badge.style().polish(self._insp_badge)
        conf_txt, _ = _CONF_META.get(node.confidence, ("نامشخص", "neutral"))
        self._insp_conf.setText(f"اطمینان: {conf_txt}  •  \u2066{node.subtitle}\u2069")
        self._insp_conf.setToolTip(f"اطمینان: {conf_txt}\n{node.subtitle}")

        val_budget = max(140, (self._inspector.width() or _INSP_LOCKED_W) - 52)
        fm_mono = QFontMetrics(self._f_insp_mono)
        fm_sub = QFontMetrics(self._f_insp_sub)
        details = node.details
        pool_n = len(self._insp_row_pool)
        overflow = len(details) > pool_n

        for idx, (div, row_w, lbl, v_lbl) in enumerate(self._insp_row_pool):
            if overflow and idx == pool_n - 1:
                # Honest overflow summary in the last pooled row: no silent truncation,
                # full remainder available via tooltip. Fixed pool size preserved.
                rest = details[idx:]
                if div is not None:
                    div.show()
                lbl.setText("جزئیات بیشتر")
                if v_lbl.objectName() != "SecondaryText":
                    v_lbl.setObjectName("SecondaryText")
                    v_lbl.style().unpolish(v_lbl)
                    v_lbl.style().polish(v_lbl)
                v_lbl.setWordWrap(True)
                v_lbl.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
                v_lbl.setAlignment(ABS_RIGHT)
                v_lbl.setText(f"+ {fa_num(len(rest))} مورد دیگر (نشانگر را روی این ردیف نگه دارید)")
                v_lbl.setToolTip("\n".join(f"{k}: {val}" for k, val in rest))
                row_w.show()
                continue
            if idx >= len(details):
                if div is not None:
                    div.hide()
                row_w.hide()
                continue
            key, val = details[idx]
            if div is not None:
                div.show()
            lbl.setText(key)
            is_path = "\\" in val or ("/" in val and not val.startswith("http"))
            is_comma_list = "," in val and not is_path
            is_tech = all(ord(ch) < 128 or ch in "↓↑≈~•/" for ch in val)
            obj_name = "MonoLabel" if is_path else "SecondaryText"
            if v_lbl.objectName() != obj_name:
                v_lbl.setObjectName(obj_name)
                v_lbl.style().unpolish(v_lbl)
                v_lbl.style().polish(v_lbl)
            if is_tech and not is_comma_list:
                elide_mode = Qt.TextElideMode.ElideMiddle if is_path else Qt.TextElideMode.ElideRight
                elided = (fm_mono if is_path else fm_sub).elidedText(val, elide_mode, val_budget)
                v_lbl.setWordWrap(False)
                v_lbl.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
                v_lbl.setAlignment(ABS_RIGHT)
                v_lbl.setText(f"\u2066{elided}\u2069")
                v_lbl.setToolTip(val)
            elif is_comma_list:
                v_lbl.setWordWrap(True)
                v_lbl.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
                v_lbl.setAlignment(ABS_RIGHT)
                v_lbl.setText(val)
                v_lbl.setToolTip(val)
            else:
                v_lbl.setWordWrap(True)
                v_lbl.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
                v_lbl.setAlignment(ABS_RIGHT)
                v_lbl.setText(val)
                v_lbl.setToolTip(val if len(val) > 36 else "")
            row_w.show()
        self._insp_scroll.verticalScrollBar().setValue(0)

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        compact = self.width() < 800
        if compact != self._compact:
            self._compact = compact
            self._body_lay.removeWidget(self._canvas)
            self._body_lay.removeWidget(self._inspector)
            if compact:
                self._body_lay.addWidget(self._canvas, 0, 0)
                self._body_lay.addWidget(self._inspector, 1, 0)
                self._body_lay.setColumnStretch(0, 1)
                self._body_lay.setColumnStretch(1, 0)
                self._inspector.setMinimumWidth(0)
                self._inspector.setMaximumWidth(16777215)
                self._inspector.setFixedHeight(_INSP_COMPACT_H)
                self._body_frame.setFixedHeight(_VIEW_LOCKED_H + _INSP_COMPACT_H + 12)
            else:
                self._body_lay.addWidget(self._canvas, 0, 0)
                self._body_lay.addWidget(self._inspector, 0, 1)
                self._body_lay.setColumnStretch(0, 1)
                self._body_lay.setColumnStretch(1, 0)
                self._inspector.setFixedSize(_INSP_LOCKED_W, _VIEW_LOCKED_H)
                self._body_frame.setFixedHeight(_VIEW_LOCKED_H)
