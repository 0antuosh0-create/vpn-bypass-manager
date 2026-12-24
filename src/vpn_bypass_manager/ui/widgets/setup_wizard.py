"""First-Run System Discovery & Safe Setup Wizard (Persian RTL, Fluent iconography)."""

from __future__ import annotations

import logging
from pathlib import Path

from PySide6.QtCore import QSize, Qt, QThread, Signal
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager import APP_TITLE_FA, __version__
from vpn_bypass_manager.core.discovery import (
    DiscoveredClient,
    DiscoveryReport,
    apply_safe_setup,
    export_diagnostic_report,
    run_system_discovery,
)
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.ui import fa_num
from vpn_bypass_manager.ui.theme import get_palette
from vpn_bypass_manager.ui.widgets.components import make_badge, make_divider, make_mono_label
from vpn_bypass_manager.ui.widgets.icons import make_brand_pixmap, make_nav_icon

_STATUS_BADGE: dict[str, tuple[str, str]] = {
    "ready": ("آماده و سازگار", "ok"),
    "running": ("در حال اجرا", "ok"),
    "needs_config": ("نیازمند تنظیم مسیر", "warn"),
    "needs_verify": ("نیاز به بررسی دستی", "warn"),
    "readonly": ("فقط شناسایی", "info"),
    "not_detected": ("شناسایی نشد", "neutral"),
}

_CONFIDENCE_FA: dict[str, str] = {
    "high": "اطمینان بالا",
    "medium": "اطمینان متوسط",
    "low": "اطمینان پایین",
    "none": "نامشخص",
}

_ADAPTER_CAT_FA: dict[str, str] = {
    "vpn": "تونل / VPN",
    "physical": "کارت فیزیکی",
    "virtual_other": "مجازی دیگر",
}


logger = logging.getLogger("vpn_bypass_manager.wizard")


class _DiscoveryWorker(QThread):
    """Background read-only discovery thread emitting genuine stage progress."""

    progress = Signal(int, int, str)
    completed = Signal(object)  # DiscoveryReport
    failed = Signal(str)

    def __init__(self, registry: DomainRegistry) -> None:
        super().__init__()
        self.registry = registry

    def run(self) -> None:
        try:
            report = run_system_discovery(
                self.registry,
                progress_cb=lambda cur, total, msg: self.progress.emit(cur, total, msg),
            )
            self.completed.emit(report)
        except Exception as exc:
            self.failed.emit(str(exc))


class SetupWizardDialog(QDialog):
    """Four-stage guided discovery, manual path recovery, and safe setup wizard."""

    setup_finished = Signal(list)  # list[str] notes applied

    _STEP_TITLES = [
        "۱. خوش‌آمدگویی",
        "۲. بررسی سیستم",
        "۳. نتایج و تنظیم دستی",
        "۴. خلاصه آمادگی",
    ]

    def __init__(
        self,
        registry: DomainRegistry,
        parent: QWidget | None = None,
        auto_start_scan: bool = False,
        theme_name: str | None = None,
    ) -> None:
        super().__init__(parent)
        self.registry = registry
        self.theme_name = theme_name or registry.settings.theme
        self._worker: _DiscoveryWorker | None = None
        self._report: DiscoveryReport | None = None
        self._applied_notes: list[str] = []

        self.setWindowTitle(f"جادوگر راه‌اندازی و شناسایی سیستم — {APP_TITLE_FA}")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.resize(820, 610)
        self.setMinimumSize(720, 520)

        p = get_palette(self.theme_name)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Header band
        header = QFrame()
        header.setObjectName("TopBar")
        h_lay = QHBoxLayout(header)
        h_lay.setContentsMargins(20, 14, 20, 14)
        h_lay.setSpacing(12)

        brand_lbl = QLabel()
        brand_lbl.setFixedSize(34, 34)
        brand_lbl.setPixmap(make_brand_pixmap(p["icon_active"], p["surface_alt"], 34))

        htxt = QVBoxLayout()
        htxt.setSpacing(2)
        title = QLabel(f"راه‌اندازی و شناسایی هوشمند — {APP_TITLE_FA}")
        title.setObjectName("SectionTitle")
        sub = QLabel(f"نسخه {fa_num(__version__)} · بررسی ایمن و فقط-خواندنی سیستم پیش از هر تغییری")
        sub.setObjectName("Muted")
        htxt.addWidget(title)
        htxt.addWidget(sub)

        h_lay.addWidget(brand_lbl)
        h_lay.addLayout(htxt, 1)
        root.addWidget(header)

        # Stepper strip
        stepper = QFrame()
        stepper.setObjectName("SubPanel")
        st_lay = QHBoxLayout(stepper)
        st_lay.setContentsMargins(18, 8, 18, 8)
        st_lay.setSpacing(8)
        self._step_badges: list[QLabel] = []
        for idx, label in enumerate(self._STEP_TITLES):
            b = make_badge(label, "info" if idx == 0 else "neutral")
            self._step_badges.append(b)
            st_lay.addWidget(b)
        st_lay.addStretch(1)
        root.addWidget(stepper)

        # Pages
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_welcome_page(p))
        self.stack.addWidget(self._build_scan_page(p))
        self.stack.addWidget(self._build_results_page(p))
        self.stack.addWidget(self._build_summary_page(p))
        root.addWidget(self.stack, 1)

        root.addWidget(make_divider())

        # Footer navigation bar
        footer = QFrame()
        footer.setObjectName("TopBar")
        f_lay = QHBoxLayout(footer)
        f_lay.setContentsMargins(20, 10, 20, 10)
        f_lay.setSpacing(8)

        self.btn_export = QPushButton("خروجی گزارش تشخیصی")
        self.btn_export.setObjectName("GhostButton")
        self.btn_export.setIcon(make_nav_icon("copy", p["icon_muted"], 14))
        self.btn_export.setIconSize(QSize(14, 14))
        self.btn_export.clicked.connect(self._on_export_report)
        self.btn_export.setVisible(False)

        self.btn_rescan = QPushButton("بررسی مجدد")
        self.btn_rescan.setIcon(make_nav_icon("sync", p["icon_muted"], 14))
        self.btn_rescan.setIconSize(QSize(14, 14))
        self.btn_rescan.clicked.connect(self.start_discovery)
        self.btn_rescan.setVisible(False)

        self.btn_cancel = QPushButton("بستن")
        self.btn_cancel.clicked.connect(self.reject)

        self.btn_back = QPushButton("مرحله قبل")
        self.btn_back.clicked.connect(self._on_back)
        self.btn_back.setVisible(False)

        self.btn_next = QPushButton("شروع شناسایی سیستم")
        self.btn_next.setObjectName("PrimaryButton")
        self.btn_next.setMinimumWidth(148)
        self.btn_next.clicked.connect(self._on_next)

        f_lay.addWidget(self.btn_export)
        f_lay.addWidget(self.btn_rescan)
        f_lay.addStretch(1)
        f_lay.addWidget(self.btn_cancel)
        f_lay.addWidget(self.btn_back)
        f_lay.addWidget(self.btn_next)
        root.addWidget(footer)

        if auto_start_scan:
            self._go_to_step(1)
            self.start_discovery()

    # ── Page builders ───────────────────────────────────────────────────────

    def _build_welcome_page(self, p: dict[str, str]) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 22, 24, 18)
        lay.setSpacing(14)

        h = QLabel("بررسی ایمن محیط ویندوز پیش از شروع کار")
        h.setObjectName("PageTitle")
        desc = QLabel(
            "این جادوگر سیستم شما را بدون هیچ تغییری در شبکه بررسی می‌کند تا کلاینت‌های VPN نصب‌شده، "
            "کارت‌های شبکه مجازی و دانلود منیجرها را شناسایی کرده و مسیرهای سازگار را به‌صورت امن ثبت نماید."
        )
        desc.setObjectName("SecondaryText")
        desc.setWordWrap(True)
        lay.addWidget(h)
        lay.addWidget(desc)

        panel = QFrame()
        panel.setObjectName("Panel")
        pl = QVBoxLayout(panel)
        pl.setContentsMargins(18, 14, 18, 14)
        pl.setSpacing(10)

        items = [
            ("shield", "فقط-خواندنی و ایمن", "هیچ مسیر ویندوز، DNS، فایروال یا فایل تنظیمات کلاینت‌ها در حین شناسایی تغییر نمی‌کند."),
            ("clients", "تشخیص چندسیگنالی", "کلاینت‌های Arman VPN، v2rayN، PattN، هسته Xray، آداپتورهای Wintun و WireSock و دانلود منیجرها بررسی می‌شوند."),
            ("settings", "تنظیم دستی و بازیابی", "اگر کلاینتی در مسیر سفارشی نصب باشد، می‌توانید پوشه آن را دستی انتخاب و اعتبارسنجی کنید."),
        ]
        for icon_name, heading, body in items:
            row = QHBoxLayout()
            row.setSpacing(10)
            ic = QLabel()
            ic.setFixedSize(20, 20)
            ic.setPixmap(make_nav_icon(icon_name, p["accent"], 18, filled=False).pixmap(18, 18))
            col = QVBoxLayout()
            col.setSpacing(1)
            t = QLabel(heading)
            t.setObjectName("SectionTitle")
            b = QLabel(body)
            b.setObjectName("Muted")
            b.setWordWrap(True)
            col.addWidget(t)
            col.addWidget(b)
            row.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)
            row.addLayout(col, 1)
            pl.addLayout(row)
        lay.addWidget(panel)

        note = QFrame()
        note.setObjectName("InfoBanner")
        nl = QHBoxLayout(note)
        nl.setContentsMargins(12, 9, 12, 9)
        n_lbl = QLabel(
            "توجه: راه‌اندازی مجدد یا قطع اتصال VPN فعال هرگز توسط این جادوگر انجام نمی‌شود. "
            "در صورت نیاز به دسترسی Administrator در مراحل بعدی، فقط از پنجره رسمی UAC ویندوز درخواست می‌شود."
        )
        n_lbl.setObjectName("InfoText")
        n_lbl.setWordWrap(True)
        nl.addWidget(n_lbl)
        lay.addWidget(note)
        lay.addStretch(1)
        return page

    def _build_scan_page(self, p: dict[str, str]) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 34, 24, 24)
        lay.setSpacing(14)

        self.scan_title = QLabel("در حال بررسی سیستم…")
        self.scan_title.setObjectName("PageTitle")
        self.scan_status = QLabel("آماده‌سازی مراحل شناسایی")
        self.scan_status.setObjectName("SecondaryText")
        self.scan_status.setWordWrap(True)

        self.scan_bar = QProgressBar()
        self.scan_bar.setRange(0, 5)
        self.scan_bar.setValue(0)
        self.scan_bar.setFixedHeight(10)
        self.scan_bar.setTextVisible(False)

        self.scan_step_lbl = QLabel("مرحله ۰ از ۵")
        self.scan_step_lbl.setObjectName("Muted")

        self.scan_log = QFrame()
        self.scan_log.setObjectName("Panel")
        self._scan_log_lay = QVBoxLayout(self.scan_log)
        self._scan_log_lay.setContentsMargins(16, 12, 16, 12)
        self._scan_log_lay.setSpacing(6)
        self._scan_log_rows: list[QLabel] = []
        stage_names = [
            "بررسی نسخه ویندوز، معماری، دسترسی و فضای دیسک",
            "شناسایی کارت‌های شبکه فیزیکی، Wintun و WireSock",
            "بررسی نصب و تنظیمات Arman VPN",
            "بررسی v2rayN، PattN، هسته Xray و کلاینت‌های فقط-شناسایی",
            "شناسایی دانلود منیجرها و تدوین گزارش تشخیصی",
        ]
        for s_name in stage_names:
            lbl = QLabel(f"• {s_name}")
            lbl.setObjectName("Muted")
            self._scan_log_lay.addWidget(lbl)
            self._scan_log_rows.append(lbl)

        self.scan_error_banner = QFrame()
        self.scan_error_banner.setObjectName("ErrorBanner")
        se_lay = QHBoxLayout(self.scan_error_banner)
        se_lay.setContentsMargins(12, 8, 12, 8)
        self.scan_error_lbl = QLabel("")
        self.scan_error_lbl.setObjectName("ErrorText")
        self.scan_error_lbl.setWordWrap(True)
        se_lay.addWidget(self.scan_error_lbl)
        self.scan_error_banner.hide()

        lay.addWidget(self.scan_title)
        lay.addWidget(self.scan_status)
        lay.addWidget(self.scan_bar)
        lay.addWidget(self.scan_step_lbl)
        lay.addWidget(self.scan_log)
        lay.addWidget(self.scan_error_banner)
        lay.addStretch(1)
        return page

    def _build_results_page(self, p: dict[str, str]) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(18, 12, 18, 10)
        outer.setSpacing(8)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.viewport().setAutoFillBackground(False)
        body = QWidget()
        body.setObjectName("ScrollBody")
        self._results_lay = QVBoxLayout(body)
        self._results_lay.setContentsMargins(0, 0, 2, 0)
        self._results_lay.setSpacing(10)

        self.results_banner = QFrame()
        self.results_banner.setObjectName("InfoBanner")
        rb_lay = QHBoxLayout(self.results_banner)
        rb_lay.setContentsMargins(12, 8, 12, 8)
        self.results_banner_lbl = QLabel("")
        self.results_banner_lbl.setObjectName("InfoText")
        self.results_banner_lbl.setWordWrap(True)
        rb_lay.addWidget(self.results_banner_lbl)
        self._results_lay.addWidget(self.results_banner)

        # OS info summary
        self.os_panel = QFrame()
        self.os_panel.setObjectName("Panel")
        ol = QVBoxLayout(self.os_panel)
        ol.setContentsMargins(14, 10, 14, 10)
        ol.setSpacing(4)
        ot = QLabel("محیط سیستم‌عامل")
        ot.setObjectName("SectionTitle")
        self.os_detail_lbl = QLabel("—")
        self.os_detail_lbl.setObjectName("SecondaryText")
        self.os_detail_lbl.setWordWrap(True)
        ol.addWidget(ot)
        ol.addWidget(self.os_detail_lbl)
        self._results_lay.addWidget(self.os_panel)

        # Clients container (populated dynamically after scan)
        c_hdr = QLabel("کلاینت‌های VPN شناسایی‌شده")
        c_hdr.setObjectName("SectionTitle")
        self._results_lay.addWidget(c_hdr)
        self._clients_box = QWidget()
        self._clients_lay = QVBoxLayout(self._clients_box)
        self._clients_lay.setContentsMargins(0, 0, 0, 0)
        self._clients_lay.setSpacing(8)
        self._results_lay.addWidget(self._clients_box)

        # Manual override recovery panel
        m_panel = QFrame()
        m_panel.setObjectName("SubPanel")
        ml = QVBoxLayout(m_panel)
        ml.setContentsMargins(14, 10, 14, 10)
        ml.setSpacing(6)
        mt = QLabel("تنظیم دستی مسیر (در صورت عدم شناسایی خودکار)")
        mt.setObjectName("SectionTitle")
        mh = QLabel("اگر Arman VPN، v2rayN یا PattN در پوشه سفارشی نصب است، مسیر آن را انتخاب و دوباره بررسی کنید.")
        mh.setObjectName("Muted")
        mh.setWordWrap(True)
        ml.addWidget(mt)
        ml.addWidget(mh)

        self.manual_arman_edit = self._make_manual_row(ml, "پوشه user-data در Arman VPN:", self.registry.settings.arman_user_data_dir)
        self.manual_v2_edit = self._make_manual_row(ml, "پوشه نصب v2rayN:", self.registry.settings.v2rayn_dir)

        apply_paths_row = QHBoxLayout()
        apply_paths_row.addStretch(1)
        self.btn_validate_manual = QPushButton("ثبت مسیر و بررسی مجدد")
        self.btn_validate_manual.setIcon(make_nav_icon("check", p["icon_muted"], 14))
        self.btn_validate_manual.setIconSize(QSize(14, 14))
        self.btn_validate_manual.clicked.connect(self._on_apply_manual_paths)
        apply_paths_row.addWidget(self.btn_validate_manual)
        ml.addLayout(apply_paths_row)
        self._results_lay.addWidget(m_panel)

        # Adapters & download managers compact summary
        self.extra_panel = QFrame()
        self.extra_panel.setObjectName("Panel")
        el = QVBoxLayout(self.extra_panel)
        el.setContentsMargins(14, 10, 14, 10)
        el.setSpacing(4)
        et = QLabel("کارت‌های شبکه و دانلود منیجرها")
        et.setObjectName("SectionTitle")
        self.adapters_lbl = QLabel("—")
        self.adapters_lbl.setObjectName("SecondaryText")
        self.adapters_lbl.setWordWrap(True)
        self.dl_apps_lbl = QLabel("—")
        self.dl_apps_lbl.setObjectName("Muted")
        self.dl_apps_lbl.setWordWrap(True)
        el.addWidget(et)
        el.addWidget(self.adapters_lbl)
        el.addWidget(self.dl_apps_lbl)
        self._results_lay.addWidget(self.extra_panel)

        self._results_lay.addStretch(1)
        scroll.setWidget(body)
        outer.addWidget(scroll, 1)
        return page

    def _make_manual_row(self, parent_lay: QVBoxLayout, caption: str, initial: str) -> QLineEdit:
        lbl = QLabel(caption)
        lbl.setObjectName("SecondaryText")
        parent_lay.addWidget(lbl)
        row = QHBoxLayout()
        row.setSpacing(6)
        edit = QLineEdit(initial)
        edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        edit.setPlaceholderText("C:\\Program Files\\...  (Auto)")
        browse = QPushButton("انتخاب پوشه…")
        browse.clicked.connect(lambda: self._browse_folder(edit))
        row.addWidget(edit, 1)
        row.addWidget(browse)
        parent_lay.addLayout(row)
        return edit

    def _build_summary_page(self, p: dict[str, str]) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 20, 24, 16)
        lay.setSpacing(12)

        self.summary_title = QLabel("خلاصه آمادگی سیستم")
        self.summary_title.setObjectName("PageTitle")
        self.summary_badge = make_badge("در انتظار بررسی", "neutral")

        top = QHBoxLayout()
        top.addWidget(self.summary_title)
        top.addStretch(1)
        top.addWidget(self.summary_badge)
        lay.addLayout(top)

        self.summary_panel = QFrame()
        self.summary_panel.setObjectName("Panel")
        sl = QVBoxLayout(self.summary_panel)
        sl.setContentsMargins(16, 14, 16, 14)
        sl.setSpacing(8)
        self.summary_body = QLabel("")
        self.summary_body.setObjectName("SecondaryText")
        self.summary_body.setWordWrap(True)
        self.summary_body.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignTop)
        sl.addWidget(self.summary_body)
        lay.addWidget(self.summary_panel)

        self.summary_notes_panel = QFrame()
        self.summary_notes_panel.setObjectName("SuccessBanner")
        snl = QVBoxLayout(self.summary_notes_panel)
        snl.setContentsMargins(12, 9, 12, 9)
        self.summary_notes_lbl = QLabel("")
        self.summary_notes_lbl.setObjectName("OkText")
        self.summary_notes_lbl.setWordWrap(True)
        snl.addWidget(self.summary_notes_lbl)
        self.summary_notes_panel.hide()
        lay.addWidget(self.summary_notes_panel)

        self.summary_warn_panel = QFrame()
        self.summary_warn_panel.setObjectName("WarningBanner")
        swl = QVBoxLayout(self.summary_warn_panel)
        swl.setContentsMargins(12, 9, 12, 9)
        self.summary_warn_lbl = QLabel("")
        self.summary_warn_lbl.setObjectName("WarningText")
        self.summary_warn_lbl.setWordWrap(True)
        swl.addWidget(self.summary_warn_lbl)
        self.summary_warn_panel.hide()
        lay.addWidget(self.summary_warn_panel)

        lay.addStretch(1)
        return page

    # ── Navigation & Worker control ─────────────────────────────────────────

    def _go_to_step(self, step_idx: int) -> None:
        self.stack.setCurrentIndex(step_idx)
        for i, badge in enumerate(self._step_badges):
            if i < step_idx:
                lvl = "ok"
            elif i == step_idx:
                lvl = "info"
            else:
                lvl = "neutral"
            badge.setProperty("badge", lvl)
            badge.style().unpolish(badge)
            badge.style().polish(badge)

        self.btn_back.setVisible(step_idx in (2, 3))
        self.btn_rescan.setVisible(step_idx == 2)
        self.btn_export.setVisible(step_idx in (2, 3) and self._report is not None)
        if step_idx == 0:
            self.btn_next.setText("شروع شناسایی سیستم")
            self.btn_next.setEnabled(True)
        elif step_idx == 1:
            self.btn_next.setText("در حال بررسی…")
            self.btn_next.setEnabled(False)
        elif step_idx == 2:
            self.btn_next.setText("ادامه و اعمال امن")
            self.btn_next.setEnabled(self._report is not None)
        elif step_idx == 3:
            self.btn_next.setText("پایان و ورود به برنامه")
            self.btn_next.setEnabled(True)
        self.btn_next.adjustSize()
        self.btn_next.updateGeometry()

    def _on_back(self) -> None:
        idx = self.stack.currentIndex()
        if idx == 3:
            self._go_to_step(2)
        elif idx == 2:
            self._go_to_step(0)

    def _on_next(self) -> None:
        idx = self.stack.currentIndex()
        if idx == 0:
            self._go_to_step(1)
            self.start_discovery()
        elif idx == 2 and self._report is not None:
            self._applied_notes = apply_safe_setup(self.registry, self._report)
            self._populate_summary(self._report, self._applied_notes)
            self._go_to_step(3)
        elif idx == 3:
            self.setup_finished.emit(list(self._applied_notes))
            self.accept()

    def start_discovery(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        self._go_to_step(1)
        self.scan_error_banner.hide()
        self.scan_title.setText("در حال بررسی سیستم…")
        self.scan_bar.setValue(0)
        self.scan_step_lbl.setText("مرحله ۰ از ۵")
        for lbl in self._scan_log_rows:
            lbl.setObjectName("Muted")
            lbl.style().unpolish(lbl)
            lbl.style().polish(lbl)

        self._worker = _DiscoveryWorker(self.registry)
        self._worker.progress.connect(self._on_scan_progress)
        self._worker.completed.connect(self._on_scan_completed)
        self._worker.failed.connect(self._on_scan_failed)
        self._worker.finished.connect(self._worker.deleteLater)
        self._worker.start()

    def _on_scan_progress(self, cur: int, total: int, msg: str) -> None:
        self.scan_bar.setRange(0, max(total, 1))
        self.scan_bar.setValue(cur)
        self.scan_status.setText(msg)
        self.scan_step_lbl.setText(f"مرحله {fa_num(cur)} از {fa_num(total)}")
        for i, lbl in enumerate(self._scan_log_rows):
            if i < cur - 1:
                name = "OkText"
            elif i == cur - 1:
                name = "InfoText"
            else:
                name = "Muted"
            if lbl.objectName() != name:
                lbl.setObjectName(name)
                lbl.style().unpolish(lbl)
                lbl.style().polish(lbl)

    def _on_scan_completed(self, report: DiscoveryReport) -> None:
        self._worker = None
        self._report = report
        self._populate_results(report)
        self._go_to_step(2)

    def _on_scan_failed(self, err: str) -> None:
        self._worker = None
        logger.error("System discovery failed: %s", err)
        self.scan_title.setText("بررسی سیستم متوقف شد")
        self.scan_error_lbl.setText("در حین شناسایی خطایی رخ داد. می‌توانید دوباره تلاش کنید یا مسیر را دستی انتخاب نمایید.")
        self.scan_error_banner.show()
        self.btn_rescan.setVisible(True)
        self.btn_back.setVisible(True)
        self.btn_next.setText("ادامه با تنظیم دستی")
        self.btn_next.setEnabled(True)

    # ── Population helpers ──────────────────────────────────────────────────

    def _clear_clients_box(self) -> None:
        while self._clients_lay.count():
            item = self._clients_lay.takeAt(0)
            w = item.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()

    def _populate_results(self, report: DiscoveryReport) -> None:
        if report.is_ready:
            b_name, l_name = "SuccessBanner", "OkText"
            msg = "حداقل یک کلاینت VPN سازگار شناسایی شد و برای همگام‌سازی امن آماده است."
        else:
            b_name, l_name = "WarningBanner", "WarningText"
            msg = "کلاینت VPN آماده و سازگار به‌صورت خودکار یافت نشد. می‌توانید مسیر آن را در بخش تنظیم دستی انتخاب کنید."
        self.results_banner.setObjectName(b_name)
        self.results_banner.style().unpolish(self.results_banner)
        self.results_banner.style().polish(self.results_banner)
        self.results_banner_lbl.setObjectName(l_name)
        self.results_banner_lbl.style().unpolish(self.results_banner_lbl)
        self.results_banner_lbl.style().polish(self.results_banner_lbl)
        self.results_banner_lbl.setText(msg)

        os_i = report.os_info
        admin_fa = "دسترسی Administrator" if os_i.is_admin else "کاربر استاندارد (توصیه‌شده)"
        write_fa = "قابل نوشتن" if os_i.data_dir_writable else "غیرقابل نوشتن!"
        self.os_detail_lbl.setText(
            f"سیستم‌عامل: \u2066{os_i.os_name} {os_i.os_version}\u2069 (بیلد {fa_num(os_i.build_number)})  ·  "
            f"معماری: \u2066{os_i.architecture}\u2069  ·  "
            f"{admin_fa}  ·  "
            f"فضای آزاد: {fa_num(os_i.free_disk_mb)} مگابایت  ·  "
            f"پوشه داده: {write_fa}"
        )

        self._clear_clients_box()
        for client in report.clients:
            self._clients_lay.addWidget(self._build_client_card(client))

        vpn_adapters = [a for a in report.adapters if a.category == "vpn"]
        phys_adapters = [a for a in report.adapters if a.category == "physical"]
        a_parts: list[str] = []
        if vpn_adapters:
            names = "، ".join(f"\u2066{a.name}\u2069" for a in vpn_adapters)
            a_parts.append(f"تونل/VPN ({fa_num(len(vpn_adapters))}): {names}")
        else:
            a_parts.append("تونل/VPN: شناسایی نشد")
        if phys_adapters:
            names = "، ".join(f"\u2066{a.name}\u2069" for a in phys_adapters)
            a_parts.append(f"فیزیکی ({fa_num(len(phys_adapters))}): {names}")
        self.adapters_lbl.setText("   |   ".join(a_parts))

        installed_dl = [d for d in report.download_apps if d.installed]
        if installed_dl:
            dl_txt = "، ".join(
                f"{d.display_name}{' (در حال اجرا)' if d.running else ''}" for d in installed_dl
            )
            self.dl_apps_lbl.setText(f"دانلود منیجرهای نصب‌شده: {dl_txt}")
        else:
            self.dl_apps_lbl.setText("دانلود منیجر شناخته‌شده‌ای شناسایی نشد.")

    def _build_client_card(self, c: DiscoveredClient) -> QFrame:
        card = QFrame()
        card.setObjectName("Panel")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(4)

        top = QHBoxLayout()
        name = QLabel(c.display_name)
        name.setObjectName("SectionTitle")
        st_lbl, st_lvl = _STATUS_BADGE.get(c.status, ("نامشخص", "neutral"))
        badge = make_badge(st_lbl, st_lvl)
        top.addWidget(name)
        if c.version:
            ver = make_mono_label(f"v{c.version}")
            top.addWidget(ver)
        top.addStretch(1)
        conf_lbl = QLabel(_CONFIDENCE_FA.get(c.confidence, ""))
        conf_lbl.setObjectName("Muted")
        top.addWidget(conf_lbl)
        top.addWidget(badge)
        lay.addLayout(top)

        if c.install_dir:
            p_lbl = make_mono_label(c.install_dir)
            p_lbl.setWordWrap(True)
            lay.addWidget(p_lbl)
        if c.missing:
            m_lbl = QLabel("موارد یافت‌نشده: " + "، ".join(c.missing))
            m_lbl.setObjectName("WarningText")
            m_lbl.setWordWrap(True)
            lay.addWidget(m_lbl)
        if c.guidance:
            g_lbl = QLabel(f"\u200f{c.guidance}")
            g_lbl.setObjectName("Muted")
            g_lbl.setWordWrap(True)
            g_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
            lay.addWidget(g_lbl)
        return card

    def _populate_summary(self, report: DiscoveryReport, notes: list[str]) -> None:
        ready_clients = [c.display_name for c in report.clients if c.compatible]
        running_clients = [c.display_name for c in report.clients if c.running]
        badge_txt = "آماده استفاده" if report.is_ready else "نیازمند تنظیم دستی"
        badge_lvl = "ok" if report.is_ready else "warn"
        self.summary_badge.setText(badge_txt)
        self.summary_badge.setProperty("badge", badge_lvl)
        self.summary_badge.style().unpolish(self.summary_badge)
        self.summary_badge.style().polish(self.summary_badge)

        lines = [
            f"کلاینت‌های سازگار شناسایی‌شده: {'، '.join(ready_clients) if ready_clients else 'هیچ‌کدام'}",
            f"کلاینت‌های در حال اجرا: {'، '.join(running_clients) if running_clients else 'هیچ‌کدام'}",
            f"کارت‌های شبکه بررسی‌شده: {fa_num(len(report.adapters))}",
            f"دانلود منیجرهای نصب‌شده: {fa_num(sum(1 for d in report.download_apps if d.installed))}",
            "حالت راه‌اندازی: غیرمخرب (هیچ تنظیمی در ویندوز یا فایل‌های VPN تغییر داده نشد).",
        ]
        self.summary_body.setText("\n".join(lines))

        if notes:
            self.summary_notes_lbl.setText("تنظیمات امن اعمال‌شده:\n• " + "\n• ".join(notes))
            self.summary_notes_panel.show()
        else:
            self.summary_notes_lbl.setText("مسیرهای فعلی حفظ شدند و نیازی به تغییر اضافه نبود.")
            self.summary_notes_panel.show()

        warn_lines = list(report.warnings) + list(report.manual_actions)
        if warn_lines:
            self.summary_warn_lbl.setText("نکات نیازمند توجه:\n• " + "\n• ".join(warn_lines))
            self.summary_warn_panel.show()
        else:
            self.summary_warn_panel.hide()

    # ── Actions ─────────────────────────────────────────────────────────────

    def _browse_folder(self, edit: QLineEdit) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "انتخاب پوشه", edit.text() or str(Path.home()))
        if chosen:
            edit.setText(chosen)

    def _on_apply_manual_paths(self) -> None:
        arman = self.manual_arman_edit.text().strip()
        v2 = self.manual_v2_edit.text().strip()
        if arman and not Path(arman).is_dir():
            QMessageBox.warning(self, "مسیر نامعتبر", "پوشه انتخاب‌شده برای Arman VPN وجود ندارد.")
            return
        if v2 and not Path(v2).is_dir():
            QMessageBox.warning(self, "مسیر نامعتبر", "پوشه انتخاب‌شده برای v2rayN وجود ندارد.")
            return
        self.registry.settings.arman_user_data_dir = arman
        self.registry.settings.v2rayn_dir = v2
        self.registry.save()
        self.start_discovery()

    def _on_export_report(self) -> None:
        if self._report is None:
            return
        dest, _ = QFileDialog.getSaveFileName(
            self,
            "ذخیره گزارش تشخیصی سیستم",
            str(Path.home() / "Desktop" / "vbm-diagnostic-report.json"),
            "JSON (*.json)",
        )
        if not dest:
            return
        try:
            export_diagnostic_report(self._report, Path(dest))
            QMessageBox.information(self, "گزارش ذخیره شد", f"گزارش تشخیصی بدون هیچ اطلاعات محرمانه‌ای در مسیر زیر ذخیره شد:\n{dest}")
        except OSError as exc:
            QMessageBox.warning(self, "خطا در ذخیره گزارش", f"ذخیره فایل ممکن نشد: {exc}")

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if self._worker is not None and self._worker.isRunning():
            self._worker.wait(4000)
        super().closeEvent(event)

    def wait_for_worker(self, timeout_ms: int = 5000) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.wait(timeout_ms)
