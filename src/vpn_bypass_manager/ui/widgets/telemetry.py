"""Restrained, technical network architecture diagram and honest dual-line throughput monitor."""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from vpn_bypass_manager.core.traffic_monitor import TrafficSample, format_bytes, format_rate
from vpn_bypass_manager.ui import fa_num
from vpn_bypass_manager.ui.widgets.components import make_rtl_label


class RoutingTopologyWidget(QFrame):
    """
    Static, engineering-grade Windows split-tunnel architecture diagram.

    Zero decorative animations, zero glowing node fills, zero idle timer CPU overhead.
    Displays real active client, tunnel interface, physical uplink, and honest residual rates.
    """

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("HeroStrip")
        self.setMinimumHeight(124)
        self.setMaximumHeight(134)
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        self._vpn_connected = False
        self._vpn_client = "—"
        self._vpn_mode = "—"
        self._vpn_iface = "—"
        self._phys_iface = "—"
        self._direct_rules_cnt = 0
        self._direct_apps_cnt = 0
        self._download_mode = "vpn"

        self._classification_mode = "no_tun"
        self._vpn_rx_bps = 0.0
        self._phys_rx_bps = 0.0
        self._est_dir_rx_bps: float | None = None
        self._overhead_only_rx = False
        self._uncertainty_reason = ""

        # Palette tokens
        self._bg_node = QColor("#1F242E")
        self._border = QColor("#2A303C")
        self._border_strong = QColor("#3A4252")
        self._text = QColor("#E6EAF0")
        self._muted = QColor("#838D9E")
        self._vpn = QColor("#4C87C8")
        self._accent = QColor("#2B8A78")
        self._phys = QColor("#8C96A6")

    def apply_palette(self, p: dict[str, str]) -> None:
        self._bg_node = QColor(p["surface_alt"])
        self._border = QColor(p["border"])
        self._border_strong = QColor(p["border_strong"])
        self._text = QColor(p["text"])
        self._muted = QColor(p["muted"])
        self._vpn = QColor(p["vpn"])
        self._accent = QColor(p["accent"])
        self._phys = QColor(p.get("physical", p["muted"]))
        self.update()

    def set_state(
        self,
        *,
        vpn_connected: bool,
        vpn_client: str,
        vpn_mode: str,
        vpn_iface: str,
        direct_iface: str,
        direct_rules_cnt: int,
        direct_apps_cnt: int,
        download_mode: str,
    ) -> None:
        state_tuple = (
            bool(vpn_connected),
            vpn_client or "قطع",
            vpn_mode or "—",
            vpn_iface or "—",
            direct_iface or "—",
            int(direct_rules_cnt),
            int(direct_apps_cnt),
            download_mode,
        )
        cur = (
            self._vpn_connected,
            self._vpn_client,
            self._vpn_mode,
            self._vpn_iface,
            self._phys_iface,
            self._direct_rules_cnt,
            self._direct_apps_cnt,
            self._download_mode,
        )
        if state_tuple == cur:
            return
        (
            self._vpn_connected,
            self._vpn_client,
            self._vpn_mode,
            self._vpn_iface,
            self._phys_iface,
            self._direct_rules_cnt,
            self._direct_apps_cnt,
            self._download_mode,
        ) = state_tuple
        self.update()

    def update_traffic(self, sample: TrafficSample) -> None:
        self._classification_mode = sample.classification_mode
        self._vpn_rx_bps = sample.vpn_rx_bps
        self._phys_rx_bps = sample.physical_rx_bps
        self._est_dir_rx_bps = sample.estimated_direct_rx_bps
        self._overhead_only_rx = sample.overhead_only_rx
        self._uncertainty_reason = sample.uncertainty_reason
        self.update()

    def _draw_box(
        self,
        p: QPainter,
        rect: QRectF,
        title: str,
        line1: str,
        line2: str,
        dot_color: QColor,
        right_stripe: QColor | None = None,
    ) -> None:
        p.setPen(QPen(self._border_strong, 1.0))
        p.setBrush(self._bg_node)
        p.drawRoundedRect(rect, 4.0, 4.0)

        if right_stripe is not None:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(right_stripe)
            p.drawRect(QRectF(rect.right() - 2.5, rect.top() + 1.0, 2.5, rect.height() - 2.0))

        # Status dot (6px flat circle)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(dot_color)
        p.drawEllipse(QPointF(rect.right() - 13.0, rect.top() + 15.0), 3.0, 3.0)

        f_t = QFont(self.font())
        f_t.setPointSize(9)
        f_t.setBold(True)
        p.setFont(f_t)
        p.setPen(self._text)
        p.drawText(
            QRectF(rect.left() + 8.0, rect.top() + 6.0, rect.width() - 30.0, 17.0),
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            title,
        )

        f_s = QFont(self.font())
        f_s.setPointSize(8)
        f_s.setBold(False)
        p.setFont(f_s)
        p.setPen(self._muted)
        p.drawText(
            QRectF(rect.left() + 8.0, rect.top() + 23.0, rect.width() - 18.0, 15.0),
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            line1,
        )

        is_ascii = all(ord(ch) < 128 for ch in line2)
        f_m = QFont("Cascadia Mono", 8) if is_ascii else QFont(self.font())
        if not is_ascii:
            f_m.setPointSize(8)
        p.setFont(f_m)
        p.setPen(self._text if is_ascii else self._muted)
        p.drawText(
            QRectF(rect.left() + 8.0, rect.top() + 38.0, rect.width() - 18.0, 15.0),
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            line2,
        )

    def paintEvent(self, event) -> None:  # type: ignore[override]
        super().paintEvent(event)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w, h = float(self.width()), float(self.height())
        pad_x = 14.0
        box_h = 56.0
        box_w = max(145.0, min(230.0, (w - pad_x * 2.0) * 0.29))
        mid_w = max(135.0, min(215.0, (w - pad_x * 2.0) * 0.26))
        right_w = max(140.0, min(215.0, (w - pad_x * 2.0) * 0.27))

        # RTL flow: Right [Host] -> Center [Physical Uplink] -> Left [VPN Tunnel / Est. Direct]
        host_rect = QRectF(w - pad_x - right_w, (h - box_h) / 2.0, right_w, box_h)
        gap_y = 6.0
        top_y = (h - (box_h * 2.0 + gap_y)) / 2.0
        vpn_rect = QRectF(pad_x, top_y, box_w, box_h)
        dir_rect = QRectF(pad_x, top_y + box_h + gap_y, box_w, box_h)

        # Clean orthogonal hairline connector lines (no marching ants!)
        line_pen = QPen(self._border_strong, 1.2)
        p.setPen(line_pen)
        p.setBrush(Qt.BrushStyle.NoBrush)

        show_mid = w >= 780
        if show_mid:
            mid_x = (host_rect.left() + vpn_rect.right() - mid_w) / 2.0
            uplink_rect = QRectF(mid_x, (h - box_h) / 2.0, mid_w, box_h)
            p.drawLine(
                QPointF(host_rect.left(), host_rect.center().y()),
                QPointF(uplink_rect.right(), uplink_rect.center().y()),
            )
            spine_x = (uplink_rect.left() + vpn_rect.right()) / 2.0
            p.drawLine(
                QPointF(uplink_rect.left(), uplink_rect.center().y()),
                QPointF(spine_x, uplink_rect.center().y()),
            )
        else:
            spine_x = (host_rect.left() + vpn_rect.right()) / 2.0
            p.drawLine(
                QPointF(host_rect.left(), host_rect.center().y()),
                QPointF(spine_x, host_rect.center().y()),
            )
            uplink_rect = None

        # Vertical split spine
        p.drawLine(QPointF(spine_x, vpn_rect.center().y()), QPointF(spine_x, dir_rect.center().y()))
        p.drawLine(QPointF(spine_x, vpn_rect.center().y()), QPointF(vpn_rect.right(), vpn_rect.center().y()))
        p.drawLine(QPointF(spine_x, dir_rect.center().y()), QPointF(dir_rect.right(), dir_rect.center().y()))

        # Draw Host node
        dl_short = "دانلود: مستقیم" if self._download_mode == "direct" else "دانلود: VPN"
        self._draw_box(
            p,
            host_rect,
            "سیستم محلی",
            f"{fa_num(self._direct_rules_cnt)} دامنه • {dl_short}",
            f"{fa_num(self._direct_apps_cnt)} برنامه دانلود فعال",
            self._accent if self._download_mode == "direct" else self._vpn,
        )

        # Draw Physical Uplink node (center) — explicitly labeled as TOTAL carrier (VPN + Direct)
        if uplink_rect is not None:
            phys_rate = f"Total ↓ {format_rate(self._phys_rx_bps)}" if self._phys_rx_bps > 0 else "Idle"
            self._draw_box(
                p,
                uplink_rect,
                "حامل فیزیکی (کل)",
                f"رابط {self._phys_iface}",
                phys_rate,
                self._phys,
            )

        # Draw VPN Tunnel node (top-left)
        vpn_line2 = (
            f"{self._vpn_iface}  ↓ {format_rate(self._vpn_rx_bps)}"
            if self._vpn_connected
            else "غیرفعال"
        )
        self._draw_box(
            p,
            vpn_rect,
            f"تونل VPN ({self._vpn_client})",
            f"حالت {self._vpn_mode} • {'متصل' if self._vpn_connected else 'قطع'}",
            vpn_line2,
            self._vpn if self._vpn_connected else self._muted,
            right_stripe=self._vpn if self._vpn_connected else None,
        )

        # Draw Direct / Residual node (bottom-left) — honest about uncertainty & tunnel overhead!
        if self._classification_mode == "single_tun":
            if self._overhead_only_rx:
                dir_sub = "تخمین پس از کسر تونل"
                dir_val = "≈ 0 B/s (سربار تونل)"
            else:
                dir_sub = "تخمین مستقیم (فیزیکی − تونل)"
                dir_val = f"~ ↓ {format_rate(self._est_dir_rx_bps or 0.0)}"
        elif self._classification_mode in ("multi_vpn_ambiguous", "virtual_ambiguous"):
            dir_sub = "تفکیک نامشخص"
            dir_val = "چند/آداپتور مجازی فعال"
        else:
            dir_sub = "حالت بدون تونل"
            dir_val = f"↓ {format_rate(self._phys_rx_bps)}"

        self._draw_box(
            p,
            dir_rect,
            "مستقیم (تخمین)",
            dir_sub,
            dir_val,
            self._accent if self._classification_mode == "single_tun" else self._muted,
            right_stripe=self._accent if self._classification_mode == "single_tun" else None,
        )
        p.end()


class _LegendSwatch(QWidget):
    """Tiny painted line sample (solid or dashed) so chart series are separable by pattern, not just color."""

    def __init__(self, color: str, dashed: bool, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._color = QColor(color)
        self._dashed = dashed
        self.setFixedSize(22, 10)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)

    def set_color(self, color: str) -> None:
        self._color = QColor(color)
        self.update()

    def paintEvent(self, _event) -> None:  # type: ignore[override]
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        pen = QPen(self._color, 2.0)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        if self._dashed:
            pen.setDashPattern([3.0, 2.5])
        p.setPen(pen)
        y = self.height() / 2.0
        p.drawLine(QPointF(1.0, y), QPointF(self.width() - 1.0, y))
        p.end()


class _TrafficCanvas(QWidget):
    """Restrained dual-line monitor chart: Physical Uplink (total carrier) vs VPN Tunnel."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(98)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self._samples: list[TrafficSample] = []
        self._vpn_color = QColor("#4C87C8")
        self._phys_color = QColor("#8C96A6")
        self._grid_color = QColor("#2A303C")
        self._muted_color = QColor("#838D9E")

    def apply_palette(self, p: dict[str, str]) -> None:
        self._vpn_color = QColor(p["vpn"])
        self._phys_color = QColor(p.get("physical", p["muted"]))
        self._grid_color = QColor(p["border"])
        self._muted_color = QColor(p["muted"])
        self.update()

    def set_samples(self, samples: list[TrafficSample]) -> None:
        self._samples = samples
        self.update()

    def paintEvent(self, _event) -> None:  # type: ignore[override]
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        pad_l, pad_r, pad_t, pad_b = 62.0, 8.0, 8.0, 12.0
        plot_w = max(10.0, w - pad_l - pad_r)
        plot_h = max(10.0, h - pad_t - pad_b)

        max_bps = 1024.0
        for s in self._samples:
            max_bps = max(max_bps, s.physical_rx_bps + s.physical_tx_bps, s.vpn_rx_bps + s.vpn_tx_bps)
        max_bps *= 1.15

        grid_pen = QPen(self._grid_color, 1.0)
        f_axis = QFont("Cascadia Mono", 7)
        p.setFont(f_axis)
        for step in (0.0, 0.5, 1.0):
            y = pad_t + plot_h * (1.0 - step)
            p.setPen(grid_pen)
            p.drawLine(QPointF(pad_l, y), QPointF(w - pad_r, y))
            p.setPen(self._muted_color)
            p.drawText(
                QRectF(0.0, y - 8.0, pad_l - 6.0, 16.0),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                format_rate(max_bps * step),
            )

        if len(self._samples) < 2:
            f_empty = QFont(self.font())
            f_empty.setPointSize(8)
            p.setFont(f_empty)
            p.setPen(self._muted_color)
            p.drawText(
                QRectF(pad_l, pad_t, plot_w, plot_h),
                Qt.AlignmentFlag.AlignCenter,
                "در حال گردآوری داده از شمارنده‌های آداپتور ویندوز…",
            )
            p.end()
            return

        def _plot_line(values: list[float], color: QColor, dashed: bool = False) -> None:
            n = len(values)
            x_step = plot_w / max(1, 59)
            start_x = pad_l + plot_w - (n - 1) * x_step
            path = QPainterPath()
            for i, val in enumerate(values):
                x = start_x + i * x_step
                y = pad_t + plot_h * (1.0 - min(1.0, max(0.0, val / max_bps)))
                if i == 0:
                    path.moveTo(x, y)
                else:
                    path.lineTo(x, y)

            pen = QPen(color, 1.5)
            if dashed:
                pen.setDashPattern([4.0, 3.0])
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(path)

        # Physical uplink total (dashed muted line = includes encrypted VPN carrier)
        _plot_line([s.physical_rx_bps + s.physical_tx_bps for s in self._samples], self._phys_color, dashed=True)
        # VPN tunnel payload (solid crisp blue line)
        _plot_line([s.vpn_rx_bps + s.vpn_tx_bps for s in self._samples], self._vpn_color, dashed=False)
        p.end()


class LiveTrafficCard(QFrame):
    """Honest, non-double-counting adapter monitor (Physical Uplink Total vs VPN Tunnel)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Panel")
        self.setMinimumWidth(0)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(4)

        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        title = make_rtl_label("پایش آداپتورهای شبکه", "SectionTitle")
        hdr.addWidget(title)
        hdr.addStretch(1)
        # Pattern + color legend: solid = VPN tunnel payload, dashed = total physical carrier.
        self._legend_vpn = _LegendSwatch("#4C87C8", dashed=False, parent=self)
        hdr.addWidget(self._legend_vpn, 0, Qt.AlignmentFlag.AlignVCenter)
        hdr.addWidget(make_rtl_label("تونل VPN", "Muted"))
        hdr.addSpacing(6)
        self._legend_phys = _LegendSwatch("#8C96A6", dashed=True, parent=self)
        hdr.addWidget(self._legend_phys, 0, Qt.AlignmentFlag.AlignVCenter)
        hdr.addWidget(make_rtl_label("کل فیزیکی", "Muted"))
        lay.addLayout(hdr)

        rates_row = QHBoxLayout()
        rates_row.setSpacing(12)
        self._phys_lbl = make_rtl_label("فیزیکی: —", "SecondaryText")
        self._vpn_lbl = make_rtl_label("تونل VPN: —", "InfoText")
        self._dir_lbl = make_rtl_label("تخمین مستقیم: —", "OkText")
        rates_row.addWidget(self._phys_lbl)
        rates_row.addWidget(self._vpn_lbl)
        rates_row.addWidget(self._dir_lbl)
        rates_row.addStretch(1)
        lay.addLayout(rates_row)

        self._note_lbl = QLabel(
            "حامل فیزیکی شامل ترافیک رمزگذاری‌شده VPN نیز هست؛ تخمین مستقیم بدون شمارش مضاعف (فیزیکی − تونل) محاسبه می‌شود."
        )
        self._note_lbl.setObjectName("Muted")
        self._note_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
        self._note_lbl.setWordWrap(True)
        lay.addWidget(self._note_lbl)

        self._canvas = _TrafficCanvas(self)
        lay.addWidget(self._canvas, 1)

    def apply_palette(self, p: dict[str, str]) -> None:
        self._canvas.apply_palette(p)
        self._legend_vpn.set_color(p["vpn"])
        self._legend_phys.set_color(p.get("physical", p["muted"]))

    def update_data(self, sample: TrafficSample, history: list[TrafficSample]) -> None:
        self._phys_lbl.setText(
            f"فیزیکی (کل): \u2066↓ {format_rate(sample.physical_rx_bps)} ↑ {format_rate(sample.physical_tx_bps)}\u2069"
        )
        self._vpn_lbl.setText(
            f"تونل VPN: \u2066↓ {format_rate(sample.vpn_rx_bps)} ↑ {format_rate(sample.vpn_tx_bps)}\u2069"
        )
        if sample.classification_mode == "single_tun":
            if sample.overhead_only_rx:
                self._dir_lbl.setText("تخمین مستقیم: ≈ 0 B/s (سربار تونل)")
            else:
                self._dir_lbl.setText(
                    f"تخمین مستقیم: \u2066~↓ {format_rate(sample.estimated_direct_rx_bps or 0.0)}\u2069"
                )
            tot_phys = sample.physical_total_rx + sample.physical_total_tx
            tot_vpn = sample.vpn_total_rx + sample.vpn_total_tx
            self._note_lbl.setText(
                f"بدون شمارش مضاعف (خط‌چین: کل فیزیکی، خط پیوسته: تونل VPN)  •  جلسه: کل \u2066{format_bytes(tot_phys)}\u2069 / تونل \u2066{format_bytes(tot_vpn)}\u2069"
            )
        else:
            self._dir_lbl.setText("تخمین مستقیم: نامشخص")
            self._note_lbl.setText(sample.uncertainty_reason)
        self._canvas.set_samples(history)
