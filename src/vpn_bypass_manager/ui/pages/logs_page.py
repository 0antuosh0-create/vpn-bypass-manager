"""Logs & Diagnostics page: live network snapshot (DNS/routes/IPv6), audit log, and app.log viewer."""

from __future__ import annotations

from collections import deque
import os
from pathlib import Path
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.ui import fa_num, format_iso_short_fa
from vpn_bypass_manager.ui.widgets.components import (
    ABS_LEFT,
    ABS_RIGHT,
    EmptyState,
    PageHeader,
    clear_table_clean,
    make_badge,
    make_divider,
    make_mono_label,
    make_rtl_label,
    set_table_headers,
)


class LogsPage(QWidget):
    """Unified diagnostics: active network interfaces/DNS/IPv6, operation history, and redacted app.log."""

    diagnostics_refresh_requested = Signal()
    toast_requested = Signal(str, str)  # (message, kind)

    def __init__(self, registry: DomainRegistry, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.registry = registry
        self._raw_log_lines: deque[str] = deque(maxlen=300)

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 20, 28, 18)
        root.setSpacing(14)

        hdr = PageHeader(
            "گزارش و عیب‌یابی",
            "بازبینی زنده رابط‌های شبکه، مسیرهای IPv4/IPv6، سرورهای DNS، تاریخچه عملیات و لاگ برنامه",
            help_body="اگه جایی حس کردی ترافیک راهش رو گم کرده، اینجا دقیق‌ترین شواهد DNS، گیت‌وی و لاگ عملیات برنامه رو پیدا می‌کنی.",
            help_tip="همه لاگ‌ها قبل از نمایش و ذخیره، خودکار از رمزها و توکن‌ها پاک‌سازی می‌شن.",
        )
        self.btn_refresh = QPushButton("بروزرسانی عیب‌یابی")
        self.btn_refresh.setObjectName("PrimaryButton")
        self.btn_refresh.clicked.connect(self._on_refresh_clicked)
        btn_open_logs = QPushButton("باز کردن پوشه لاگ")
        btn_open_logs.clicked.connect(self._open_logs_dir)
        hdr.add_action(btn_open_logs)
        hdr.add_action(self.btn_refresh)
        root.addWidget(hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.viewport().setAutoFillBackground(False)
        body = QWidget()
        body.setObjectName("ScrollBody")
        body_lay = QVBoxLayout(body)
        body_lay.setContentsMargins(0, 0, 2, 0)
        body_lay.setSpacing(12)

        # Live Network Diagnostics Panel
        net_panel = QFrame()
        net_panel.setObjectName("Panel")
        nl = QVBoxLayout(net_panel)
        nl.setContentsMargins(14, 12, 14, 12)
        nl.setSpacing(8)
        nh = QHBoxLayout()
        nt = make_rtl_label("وضعیت شبکه و DNS (فقط‌خواندنی)", "SectionTitle")
        self.ipv6_badge = make_badge("IPv6: نامشخص", "neutral")
        nh.addWidget(nt)
        nh.addStretch()
        nh.addWidget(self.ipv6_badge)
        nl.addLayout(nh)
        nl.addWidget(make_divider())

        self.routes_val = make_mono_label("در حال خواندن مسیرهای شبکه…", align_right=True)
        self.routes_val.setWordWrap(True)
        routes_row = QHBoxLayout()
        routes_cap = make_rtl_label("مسیر پیش‌فرض \u2066IPv4\u2069:", "Muted")
        routes_row.addWidget(routes_cap)
        routes_row.addWidget(self.routes_val, 1)
        nl.addLayout(routes_row)

        self.dns_table = QTableWidget(0, 3)
        set_table_headers(self.dns_table, [
            ("رابط شبکه", Qt.AlignmentFlag.AlignLeft),
            ("خانواده", Qt.AlignmentFlag.AlignCenter),
            ("سرورهای DNS", Qt.AlignmentFlag.AlignLeft),
        ])
        self.dns_table.setAlternatingRowColors(True)
        self.dns_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.dns_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.dns_table.verticalHeader().setVisible(False)
        self.dns_table.verticalHeader().setDefaultSectionSize(32)
        self.dns_table.setFixedHeight(165)
        self.dns_table.setShowGrid(False)
        dh = self.dns_table.horizontalHeader()
        dh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        dh.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        dh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.dns_table.setColumnWidth(0, 200)
        self.dns_table.setColumnWidth(1, 78)
        nl.addWidget(self.dns_table)
        body_lay.addWidget(net_panel)

        # Operation Audit History
        op_panel = QFrame()
        op_panel.setObjectName("Panel")
        ol = QVBoxLayout(op_panel)
        ol.setContentsMargins(14, 12, 14, 12)
        ol.setSpacing(8)
        ot = make_rtl_label("تاریخچه عملیات برنامه", "SectionTitle")
        ol.addWidget(ot)

        self.ops_table = QTableWidget(0, 4)
        set_table_headers(self.ops_table, [
            ("زمان", Qt.AlignmentFlag.AlignRight),
            ("وضعیت", Qt.AlignmentFlag.AlignCenter),
            ("شرح عملیات", Qt.AlignmentFlag.AlignRight),
            ("جزئیات", Qt.AlignmentFlag.AlignRight),
        ])
        self.ops_table.setAlternatingRowColors(True)
        self.ops_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.ops_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.ops_table.verticalHeader().setVisible(False)
        self.ops_table.verticalHeader().setDefaultSectionSize(36)
        self.ops_table.setMinimumHeight(175)
        self.ops_table.setShowGrid(False)
        oh = self.ops_table.horizontalHeader()
        oh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        oh.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        oh.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        oh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.ops_table.setColumnWidth(0, 145)
        self.ops_table.setColumnWidth(1, 80)
        self.ops_table.setColumnWidth(2, 315)
        ol.addWidget(self.ops_table)

        self.ops_empty = EmptyState(
            "تاریخچه عملیات خالی است",
            "تمام عملیات همگام‌سازی، بازیابی و مهاجرت اولیه در این بخش ثبت می‌شوند.",
        )
        ol.addWidget(self.ops_empty)
        body_lay.addWidget(op_panel)

        # Application Log Viewer (app.log — secrets redacted)
        log_panel = QFrame()
        log_panel.setObjectName("Panel")
        ll = QVBoxLayout(log_panel)
        ll.setContentsMargins(14, 12, 14, 12)
        ll.setSpacing(8)

        lh = QHBoxLayout()
        lt = make_rtl_label("گزارش فنی (app.log — اطلاعات حساس حذف‌شده)", "SectionTitle")
        self.level_combo = QComboBox()
        self.level_combo.addItem("همه سطوح", "ALL")
        self.level_combo.addItem("INFO", "INFO")
        self.level_combo.addItem("WARNING", "WARNING")
        self.level_combo.addItem("ERROR / CRITICAL", "ERROR")
        self.level_combo.currentIndexChanged.connect(self._apply_log_filter)
        btn_copy = QPushButton("کپی لاگ")
        btn_copy.clicked.connect(self._copy_logs)
        lh.addWidget(lt)
        lh.addStretch()
        lh.addWidget(self.level_combo)
        lh.addWidget(btn_copy)
        ll.addLayout(lh)

        self.log_viewer = QPlainTextEdit()
        self.log_viewer.setObjectName("LogViewer")
        self.log_viewer.setReadOnly(True)
        self.log_viewer.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.log_viewer.setMinimumHeight(200)
        self.log_viewer.setPlaceholderText("هنوز خطی در app.log ثبت نشده است.")
        ll.addWidget(self.log_viewer)
        body_lay.addWidget(log_panel)

        body_lay.addStretch()
        scroll.setWidget(body)
        root.addWidget(scroll, 1)

        self.refresh_logs()

    def _on_refresh_clicked(self) -> None:
        self.refresh_logs()
        self.diagnostics_refresh_requested.emit()

    def set_network_summary(self, summary: dict[str, object]) -> None:
        has_v6 = bool(summary.get("has_ipv6_default_route"))
        self.ipv6_badge.setText("مسیر پیش‌فرض IPv6: فعال" if has_v6 else "مسیر پیش‌فرض IPv6: ندارد")
        self.ipv6_badge.setProperty("badge", "info" if has_v6 else "neutral")
        self.ipv6_badge.style().unpolish(self.ipv6_badge)
        self.ipv6_badge.style().polish(self.ipv6_badge)

        ifaces = summary.get("ipv4_default_interfaces") or []
        self.routes_val.setText("  |  ".join(str(x) for x in ifaces) if ifaces else "یافت نشد")

        dns_rows = summary.get("dns_servers") or []
        if isinstance(dns_rows, dict):
            dns_rows = [dns_rows]
        # Filter to clean relevant adapters
        filtered = [r for r in dns_rows if isinstance(r, dict) and r.get("ServerAddresses")]
        from PySide6.QtGui import QFont

        mono_font = QFont("Cascadia Mono", 10)
        mono_font.setStyleHint(QFont.StyleHint.Monospace)
        self.dns_table.setUpdatesEnabled(False)
        try:
            clear_table_clean(self.dns_table)
            self.dns_table.setRowCount(len(filtered))
            for idx, row in enumerate(filtered):
                alias = str(row.get("InterfaceAlias") or "—")
                fam = "IPv4" if str(row.get("AddressFamily")) == "2" else "IPv6"
                addrs = row.get("ServerAddresses") or []
                if isinstance(addrs, str):
                    addrs = [addrs]
                a_item = QTableWidgetItem(alias)
                a_item.setFont(mono_font)
                a_item.setTextAlignment(ABS_LEFT)
                self.dns_table.setItem(idx, 0, a_item)
                fam_item = QTableWidgetItem(fam)
                fam_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.dns_table.setItem(idx, 1, fam_item)
                s_item = QTableWidgetItem("\u2066" + ", ".join(str(x) for x in addrs) + "\u2069")
                s_item.setFont(mono_font)
                s_item.setTextAlignment(ABS_LEFT)
                self.dns_table.setItem(idx, 2, s_item)
        finally:
            self.dns_table.setUpdatesEnabled(True)

    def refresh_logs(self) -> None:
        # Operation audit history
        ops = list(reversed(self.registry.operations[-100:]))
        self.ops_table.setVisible(bool(ops))
        self.ops_empty.setVisible(not bool(ops))
        self.ops_table.setUpdatesEnabled(False)
        try:
            clear_table_clean(self.ops_table)
            self.ops_table.setRowCount(len(ops))
            for idx, op in enumerate(ops):
                ts_item = QTableWidgetItem(format_iso_short_fa(op.timestamp))
                ts_item.setTextAlignment(ABS_RIGHT)
                self.ops_table.setItem(idx, 0, ts_item)
                bw = QWidget()
                bl = QHBoxLayout(bw)
                bl.setContentsMargins(4, 0, 4, 0)
                bl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                b_kind = "ok" if op.status == "success" else ("warn" if op.status == "partial" else "err")
                b_txt = "موفق" if op.status == "success" else ("ناقص" if op.status == "partial" else "ناموفق")
                bl.addWidget(make_badge(b_txt, b_kind))
                self.ops_table.setCellWidget(idx, 1, bw)
                sum_item = QTableWidgetItem(op.summary)
                sum_item.setTextAlignment(ABS_RIGHT)
                self.ops_table.setItem(idx, 2, sum_item)
                det_item = QTableWidgetItem(op.details or "—")
                det_item.setTextAlignment(ABS_RIGHT)
                det_item.setToolTip(op.details or "")
                self.ops_table.setItem(idx, 3, det_item)
        finally:
            self.ops_table.setUpdatesEnabled(True)

        # Tail last 64 KB only so UI never reads a full 1 MB log synchronously
        log_path = self.registry.data_dir / "logs" / "app.log"
        if log_path.exists():
            try:
                size = log_path.stat().st_size
                with open(log_path, "rb") as fh:
                    if size > 65536:
                        fh.seek(size - 65536)
                        chunk = fh.read().decode("utf-8", errors="replace")
                        lines = chunk.splitlines()[1:]  # drop partial first line
                    else:
                        lines = fh.read().decode("utf-8", errors="replace").splitlines()
                self._raw_log_lines = deque(lines[-300:], maxlen=300)
            except OSError as exc:
                self._raw_log_lines = deque([f"[ERROR] Failed to read app.log: {exc}"], maxlen=300)
        else:
            self._raw_log_lines = deque(maxlen=300)
        self._apply_log_filter()

    def _apply_log_filter(self) -> None:
        level = str(self.level_combo.currentData() or "ALL")
        if level == "ALL":
            shown = self._raw_log_lines
        elif level == "ERROR":
            shown = [line for line in self._raw_log_lines if "[ERROR]" in line or "[CRITICAL]" in line]
        else:
            shown = [line for line in self._raw_log_lines if f"[{level}]" in line]
        self.log_viewer.setPlainText("\n".join(shown))
        if shown:
            sb = self.log_viewer.verticalScrollBar()
            sb.setValue(sb.maximum())

    def _copy_logs(self) -> None:
        app = QApplication.instance()
        if app is not None:
            text = self.log_viewer.toPlainText()
            app.clipboard().setText(text)
            count = len(text.splitlines()) if text else 0
            self.toast_requested.emit(f"{fa_num(count)} خط گزارش در حافظه کپی شد.", "ok")

    def _open_logs_dir(self) -> None:
        log_dir = Path(self.registry.data_dir) / "logs"
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
            os.startfile(str(log_dir))
        except OSError as exc:
            QMessageBox.warning(self, "خطا در باز کردن پوشه", f"باز کردن پوشه لاگ ممکن نشد: {exc}")
