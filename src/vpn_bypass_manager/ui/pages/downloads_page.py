"""Download Traffic VPN Routing page: unmistakable dual-mode cards, process routing status, and download lists."""

from __future__ import annotations

from pathlib import Path
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.download_routing import (
    OPTIONAL_DOWNLOAD_DOMAIN_PRESETS,
    discover_installed_path,
)
from vpn_bypass_manager.core.models import ClientStatus
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.ui import fa_num
from vpn_bypass_manager.ui.widgets.components import (
    ABS_LEFT,
    ABS_RIGHT,
    EmptyState,
    PageHeader,
    clear_table_clean,
    make_badge,
    make_divider,
    make_rtl_label,
    make_status_dot,
    set_table_headers,
)
from vpn_bypass_manager.ui.widgets.motion import ToggleSwitch


class DownloadsPage(QWidget):
    """Dedicated workspace for controlling whether download traffic uses VPN or bypasses it."""

    routing_changed = Signal(str, object)  # (operation_label, pre_registry_snapshot)
    sync_requested = Signal()
    restart_client_requested = Signal(str)

    def __init__(self, registry: DomainRegistry, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.registry = registry
        self._last_statuses: list[ClientStatus] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 20, 28, 18)
        root.setSpacing(14)

        hdr = PageHeader(
            "مسیریابی دانلود",
            "تعیین کنید ترافیک دانلود منیجرها و دامنه‌های دانلود از طریق VPN عبور کند یا مستقیم متصل شود.",
            help_body="دانلودهای سنگین رو لازم نیست کل تونل VPN رو بکشن؛ با حالت مستقیم، ترافیک دانلود مستقیم از اینترنت خودت می‌گذره و وبگردیت امن سر جاش می‌مونه.",
            help_tip="قوانین برنامه‌ای مثل IDMan.exe فقط وقتی حالت TUN روشن باشه روی TCP و UDP اثر می‌کنن.",
        )
        self._restart_client_id = "v2rayn"
        self.btn_restart_v2 = QPushButton("راه‌اندازی مجدد v2rayN (UAC)")
        self.btn_restart_v2.clicked.connect(lambda: self.restart_client_requested.emit(self._restart_client_id))
        self.btn_restart_v2.hide()
        self.btn_sync = QPushButton("اعمال و همگام‌سازی")
        self.btn_sync.setObjectName("PrimaryButton")
        self.btn_sync.clicked.connect(self.sync_requested.emit)
        hdr.add_action(self.btn_restart_v2)
        hdr.add_action(self.btn_sync)
        root.addWidget(hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.viewport().setAutoFillBackground(False)
        body = QWidget()
        body.setObjectName("ScrollBody")
        body_lay = QVBoxLayout(body)
        body_lay.setContentsMargins(0, 0, 2, 0)
        body_lay.setSpacing(12)

        # Dual Visually Distinct Mode Cards
        cards_row = QHBoxLayout()
        cards_row.setSpacing(12)

        # Mode Card A: VPN ON (through VPN)
        self.card_vpn = QFrame()
        self.card_vpn.setObjectName("ModeCard")
        cv = QVBoxLayout(self.card_vpn)
        cv.setContentsMargins(16, 14, 16, 14)
        cv.setSpacing(8)
        cv_top = QHBoxLayout()
        self.dot_vpn = make_status_dot("info", 9)
        cv_title = make_rtl_label("دانلود از طریق VPN", "SectionTitle")
        self.badge_vpn = make_badge("فعال", "info")
        cv_top.addWidget(self.dot_vpn)
        cv_top.addWidget(cv_title)
        cv_top.addStretch()
        cv_top.addWidget(self.badge_vpn)
        cv.addLayout(cv_top)

        cv_desc = make_rtl_label(
            "ترافیک دانلود منیجرها (مثل IDM) و دامنه‌های دانلود این صفحه از تونل رمزنگاری‌شده VPN عبور می‌کند. "
            "استثناهای ثبت‌شده در صفحه «قوانین دامنه» بدون تغییر مستقیم باقی می‌مانند.",
            "SecondaryText",
            word_wrap=True,
        )
        cv.addWidget(cv_desc)
        cv.addStretch()
        self.btn_mode_vpn = QPushButton("فعال‌سازی عبور از VPN")
        self.btn_mode_vpn.setMinimumHeight(34)
        self.btn_mode_vpn.clicked.connect(lambda: self._set_mode("vpn"))
        cv.addWidget(self.btn_mode_vpn)

        # Mode Card B: VPN OFF (Direct bypass)
        self.card_direct = QFrame()
        self.card_direct.setObjectName("ModeCard")
        cd = QVBoxLayout(self.card_direct)
        cd.setContentsMargins(16, 14, 16, 14)
        cd.setSpacing(8)
        cd_top = QHBoxLayout()
        self.dot_direct = make_status_dot("ok", 9)
        cd_title = make_rtl_label("دانلود مستقیم بدون VPN", "SectionTitle")
        self.badge_direct = make_badge("فعال", "ok")
        cd_top.addWidget(self.dot_direct)
        cd_top.addWidget(cd_title)
        cd_top.addStretch()
        cd_top.addWidget(self.badge_direct)
        cd.addLayout(cd_top)

        cd_desc = make_rtl_label(
            "برنامه‌های دانلود فعال (TCP و UDP) و دامنه‌های دانلود زیر از VPN عبور نمی‌کنند و مستقیماً از اینترنت عادی "
            "استفاده می‌کنند. مناسب برای سرعت بیشتر و کاهش مصرف حجم VPN.",
            "SecondaryText",
            word_wrap=True,
        )
        cd.addWidget(cd_desc)
        cd.addStretch()
        self.btn_mode_direct = QPushButton("فعال‌سازی دانلود مستقیم")
        self.btn_mode_direct.setMinimumHeight(34)
        self.btn_mode_direct.clicked.connect(lambda: self._set_mode("direct"))
        cd.addWidget(self.btn_mode_direct)

        cards_row.addWidget(self.card_vpn, 1)
        cards_row.addWidget(self.card_direct, 1)
        body_lay.addLayout(cards_row)

        # Live Verification / Per-Client Status Strip
        status_panel = QFrame()
        status_panel.setObjectName("Panel")
        sp_lay = QVBoxLayout(status_panel)
        sp_lay.setContentsMargins(14, 11, 14, 11)
        sp_lay.setSpacing(8)

        sp_hdr = QHBoxLayout()
        sp_title = make_rtl_label("وضعیت اعمال روی کلاینت‌ها", "SectionTitle")
        sp_hdr.addWidget(sp_title)
        sp_hdr.addStretch()
        self.overall_dl_badge = make_badge("در حال بررسی…", "neutral")
        sp_hdr.addWidget(self.overall_dl_badge)
        sp_lay.addLayout(sp_hdr)
        sp_lay.addWidget(make_divider())

        self.client_rows_lay = QVBoxLayout()
        self.client_rows_lay.setSpacing(6)
        sp_lay.addLayout(self.client_rows_lay)

        self.bt_checkbox = QCheckBox(
            "در حالت دانلود مستقیم، ترافیک پروتکل BitTorrent / P2P نیز مستقیم مسیریابی شود (ویژه v2rayN / PattN / Xray)"
        )
        self.bt_checkbox.toggled.connect(self._on_bt_toggled)
        sp_lay.addWidget(make_divider())
        sp_lay.addWidget(self.bt_checkbox)
        body_lay.addWidget(status_panel)

        # Download Managers section
        apps_card = QFrame()
        apps_card.setObjectName("Panel")
        al = QVBoxLayout(apps_card)
        al.setContentsMargins(14, 12, 14, 12)
        al.setSpacing(10)

        a_hdr = QHBoxLayout()
        a_title = make_rtl_label("برنامه‌های دانلود (مسیریابی فرآیندی TCP و UDP در حالت TUN)", "SectionTitle")
        a_hdr.addWidget(a_title)
        a_hdr.addStretch()
        al.addLayout(a_hdr)

        add_app_row = QHBoxLayout()
        add_app_row.setSpacing(8)
        self.app_input = QLineEdit()
        self.app_input.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.app_input.setPlaceholderText("IDMan.exe  |  C:\\Tools\\aria2c.exe")
        self.app_input.returnPressed.connect(self._on_add_app)
        btn_browse_app = QPushButton("انتخاب فایل…")
        btn_browse_app.clicked.connect(self._on_browse_app)
        btn_add_app = QPushButton("افزودن برنامه")
        btn_add_app.clicked.connect(self._on_add_app)
        add_app_row.addWidget(self.app_input, 1)
        add_app_row.addWidget(btn_browse_app)
        add_app_row.addWidget(btn_add_app)
        al.addLayout(add_app_row)

        self.app_error = make_rtl_label("", "ErrorText", word_wrap=True)
        self.app_error.hide()
        al.addWidget(self.app_error)

        self.apps_table = QTableWidget(0, 5)
        set_table_headers(self.apps_table, [
            ("فعال", Qt.AlignmentFlag.AlignCenter),
            ("نام برنامه", Qt.AlignmentFlag.AlignRight),
            ("فایل اجرایی", Qt.AlignmentFlag.AlignLeft),
            ("وضعیت نصب", Qt.AlignmentFlag.AlignCenter),
            ("حذف", Qt.AlignmentFlag.AlignCenter),
        ])
        self.apps_table.setAlternatingRowColors(True)
        self.apps_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.apps_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.apps_table.verticalHeader().setVisible(False)
        self.apps_table.verticalHeader().setDefaultSectionSize(38)
        self.apps_table.setMinimumHeight(240)
        self.apps_table.setShowGrid(False)
        ahh = self.apps_table.horizontalHeader()
        ahh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        ahh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        ahh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        ahh.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        ahh.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.apps_table.setColumnWidth(0, 64)
        self.apps_table.setColumnWidth(2, 165)
        self.apps_table.setColumnWidth(3, 118)
        self.apps_table.setColumnWidth(4, 96)
        al.addWidget(self.apps_table)
        body_lay.addWidget(apps_card)

        # Optional Download Mirror Domains section
        dom_card = QFrame()
        dom_card.setObjectName("Panel")
        dl = QVBoxLayout(dom_card)
        dl.setContentsMargins(14, 12, 14, 12)
        dl.setSpacing(10)

        d_hdr = QHBoxLayout()
        d_title = make_rtl_label("دامنه‌های دانلود (اختیاری — ویژه دانلود مستقیم در مرورگر)", "SectionTitle")
        btn_presets = QPushButton("افزودن سایت‌های دانلود رایج")
        btn_presets.clicked.connect(self._on_add_presets)
        d_hdr.addWidget(d_title)
        d_hdr.addStretch()
        d_hdr.addWidget(btn_presets)
        dl.addLayout(d_hdr)

        d_hint = make_rtl_label(
            "این دامنه‌ها فقط زمانی که «دانلود مستقیم بدون VPN» فعال است از VPN عبور نمی‌کنند. "
            "قوانین صفحه «قوانین دامنه» مستقل هستند و با تغییر این حالت حذف نمی‌شوند.",
            "Muted",
            word_wrap=True,
        )
        dl.addWidget(d_hint)

        add_dom_row = QHBoxLayout()
        add_dom_row.setSpacing(8)
        self.dl_domain_input = QLineEdit()
        self.dl_domain_input.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.dl_domain_input.setPlaceholderText("download-mirror.example.ir")
        self.dl_domain_input.returnPressed.connect(self._on_add_dl_domain)
        self.dl_domain_label = QLineEdit()
        self.dl_domain_label.setPlaceholderText("برچسب اختیاری")
        self.dl_domain_label.setMaximumWidth(190)
        self.dl_domain_sub = QCheckBox("شامل زیردامنه‌ها")
        self.dl_domain_sub.setChecked(True)
        btn_add_dom = QPushButton("افزودن دامنه")
        btn_add_dom.clicked.connect(self._on_add_dl_domain)
        add_dom_row.addWidget(self.dl_domain_input, 2)
        add_dom_row.addWidget(self.dl_domain_label, 1)
        add_dom_row.addWidget(self.dl_domain_sub)
        add_dom_row.addWidget(btn_add_dom)
        dl.addLayout(add_dom_row)

        self.dl_dom_error = make_rtl_label("", "ErrorText", word_wrap=True)
        self.dl_dom_error.hide()
        dl.addWidget(self.dl_dom_error)

        self.dom_table = QTableWidget(0, 5)
        set_table_headers(self.dom_table, [
            ("فعال", Qt.AlignmentFlag.AlignCenter),
            ("دامنه", Qt.AlignmentFlag.AlignLeft),
            ("محدوده", Qt.AlignmentFlag.AlignCenter),
            ("برچسب", Qt.AlignmentFlag.AlignRight),
            ("حذف", Qt.AlignmentFlag.AlignCenter),
        ])
        self.dom_table.setAlternatingRowColors(True)
        self.dom_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.dom_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.dom_table.verticalHeader().setVisible(False)
        self.dom_table.verticalHeader().setDefaultSectionSize(38)
        self.dom_table.setMinimumHeight(140)
        self.dom_table.setShowGrid(False)
        dhh = self.dom_table.horizontalHeader()
        dhh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        dhh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        dhh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        dhh.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        dhh.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.dom_table.setColumnWidth(0, 64)
        self.dom_table.setColumnWidth(2, 148)
        self.dom_table.setColumnWidth(3, 160)
        self.dom_table.setColumnWidth(4, 90)
        dl.addWidget(self.dom_table)

        self.dom_empty = EmptyState(
            "دامنه دانلود اختصاصی ثبت نشده است",
            "اگر با مرورگر (بدون IDM) از سایت‌های دانلود ایرانی فایل می‌گیرید، آن‌ها را اینجا اضافه کنید.",
        )
        dl.addWidget(self.dom_empty)
        body_lay.addWidget(dom_card)

        # Technical Limitation Note (concise & honest)
        note_card = QFrame()
        note_card.setObjectName("SubPanel")
        nl = QVBoxLayout(note_card)
        nl.setContentsMargins(14, 10, 14, 10)
        nl.setSpacing(3)
        nt = make_rtl_label("محدودیت فنی رمزنگاری HTTPS / QUIC", "MetricLabel")
        nb = make_rtl_label(
            "بدون بازرسی غیرایمن TLS (MITM)، تفکیک دانلود فایل داخل مرورگر از وب‌گردی عادی روی همان دامنه (مثل github.com) ممکن نیست. "
            "برای دقت کامل، از دانلود منیجرهایی مثل IDM (شناسایی‌شده) یا فهرست دامنه‌های دانلود استفاده کنید.",
            "Muted",
            word_wrap=True,
        )
        nl.addWidget(nt)
        nl.addWidget(nb)
        body_lay.addWidget(note_card)

        body_lay.addStretch()
        scroll.setWidget(body)
        root.addWidget(scroll, 1)

        self.refresh()

    def _clear_layout(self, layout: QVBoxLayout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()

    def refresh(self, statuses: list[ClientStatus] | None = None) -> None:
        if statuses is not None:
            self._last_statuses = statuses
        cfg = self.registry.download_routing
        is_direct = cfg.mode == "direct"

        vpn_prop = "" if is_direct else "vpn"
        dir_prop = "direct" if is_direct else ""
        if self.card_vpn.property("selected") != vpn_prop:
            self.card_vpn.setProperty("selected", vpn_prop)
            self.card_vpn.style().unpolish(self.card_vpn)
            self.card_vpn.style().polish(self.card_vpn)
        if self.card_direct.property("selected") != dir_prop:
            self.card_direct.setProperty("selected", dir_prop)
            self.card_direct.style().unpolish(self.card_direct)
            self.card_direct.style().polish(self.card_direct)

        self.badge_vpn.setVisible(not is_direct)
        self.badge_direct.setVisible(is_direct)

        vpn_btn_name = "VpnButton" if not is_direct else ""
        if self.btn_mode_vpn.objectName() != vpn_btn_name:
            self.btn_mode_vpn.setObjectName(vpn_btn_name)
            self.btn_mode_vpn.style().unpolish(self.btn_mode_vpn)
            self.btn_mode_vpn.style().polish(self.btn_mode_vpn)
        self.btn_mode_vpn.setText("حالت فعال: عبور از VPN" if not is_direct else "تغییر به عبور از VPN")
        self.btn_mode_vpn.setEnabled(is_direct)

        dir_btn_name = "PrimaryButton" if is_direct else ""
        if self.btn_mode_direct.objectName() != dir_btn_name:
            self.btn_mode_direct.setObjectName(dir_btn_name)
            self.btn_mode_direct.style().unpolish(self.btn_mode_direct)
            self.btn_mode_direct.style().polish(self.btn_mode_direct)
        self.btn_mode_direct.setText("حالت فعال: دانلود مستقیم" if is_direct else "تغییر به دانلود مستقیم")
        self.btn_mode_direct.setEnabled(not is_direct)

        self.bt_checkbox.blockSignals(True)
        self.bt_checkbox.setChecked(cfg.route_bittorrent_direct)
        self.bt_checkbox.blockSignals(False)

        # Populate per-client download routing status rows
        self._clear_layout(self.client_rows_lay)
        supported = [s for s in self._last_statuses if s.installed and s.supports_domain_bypass]
        restart_forks = [s for s in supported if s.client_id in ("v2rayn", "pattn") and s.restart_required]
        if restart_forks:
            self._restart_client_id = restart_forks[0].client_id
            self.btn_restart_v2.setText(f"راه‌اندازی مجدد {restart_forks[0].display_name} (UAC)")
        self.btn_restart_v2.setVisible(bool(restart_forks))

        prev_dl_badge = self.overall_dl_badge.property("badge")
        if not supported:
            lbl = make_rtl_label("در حال بررسی وضعیت کلاینت‌های VPN…", "Muted")
            self.client_rows_lay.addWidget(lbl)
            self.overall_dl_badge.setText("در حال بررسی")
            new_dl_badge = "neutral"
        else:
            all_ok = all(s.download_in_sync and not s.restart_required for s in supported)
            self.overall_dl_badge.setText("اعمال و همگام" if all_ok else "نیاز به همگام‌سازی / راه‌اندازی مجدد")
            new_dl_badge = "ok" if all_ok else "warn"

            for s in supported:
                row = QFrame()
                row.setObjectName("SubPanel")
                rl = QHBoxLayout(row)
                rl.setContentsMargins(10, 7, 10, 7)
                rl.setSpacing(8)
                rl.addWidget(make_status_dot("ok" if s.download_in_sync and not s.restart_required else "warn", 7))
                name_lbl = make_rtl_label(s.display_name)
                rl.addWidget(name_lbl)
                mode_txt = f"\u2066{s.active_mode}\u2069" if s.active_mode else "نامشخص"
                mode_lbl = make_rtl_label(f"حالت: {mode_txt}", "Muted")
                rl.addWidget(mode_lbl)
                rl.addStretch()
                rl.addWidget(make_badge(f"{fa_num(s.managed_download_app_count)} برنامه مستقیم", "info"))
                if is_direct and s.supports_process_bypass and (s.active_mode or "").upper() != "TUN":
                    rl.addWidget(make_badge("نیاز به حالت TUN", "warn"))
                if s.restart_required:
                    rl.addWidget(make_badge("نیاز به راه‌اندازی مجدد", "warn"))
                elif s.download_in_sync:
                    rl.addWidget(make_badge("همگام", "ok"))
                else:
                    rl.addWidget(make_badge("ناهمگام", "warn"))
                self.client_rows_lay.addWidget(row)

        if prev_dl_badge != new_dl_badge:
            self.overall_dl_badge.setProperty("badge", new_dl_badge)
            self.overall_dl_badge.style().unpolish(self.overall_dl_badge)
            self.overall_dl_badge.style().polish(self.overall_dl_badge)

        self._refresh_apps_table()
        self._refresh_domains_table()

    def _refresh_apps_table(self) -> None:
        from PySide6.QtGui import QFont

        mono_font = QFont("Cascadia Mono", 10)
        mono_font.setStyleHint(QFont.StyleHint.Monospace)
        apps = self.registry.download_routing.apps
        self.apps_table.setUpdatesEnabled(False)
        try:
            clear_table_clean(self.apps_table)
            self.apps_table.setRowCount(len(apps))
            for idx, app in enumerate(apps):
                chk_wrap = QWidget()
                cl = QHBoxLayout(chk_wrap)
                cl.setContentsMargins(0, 0, 0, 0)
                cl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                chk = ToggleSwitch(checked=app.enabled)
                chk.setAccessibleName(f"فعال بودن {app.exe_name}")
                chk.toggled.connect(lambda checked, aid=app.id: self._on_toggle_app(aid, checked))
                cl.addWidget(chk)
                self.apps_table.setCellWidget(idx, 0, chk_wrap)

                app_name_item = QTableWidgetItem(app.display_name or app.exe_name)
                app_name_item.setTextAlignment(ABS_RIGHT)
                self.apps_table.setItem(idx, 1, app_name_item)

                exe_item = QTableWidgetItem(app.exe_name)
                exe_item.setFont(mono_font)
                exe_item.setTextAlignment(ABS_LEFT)
                self.apps_table.setItem(idx, 2, exe_item)

                detected = discover_installed_path(app.exe_name, app.custom_path)
                st_wrap = QWidget()
                sl = QHBoxLayout(st_wrap)
                sl.setContentsMargins(4, 0, 4, 0)
                sl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                sl.addWidget(
                    make_badge(
                        "نصب‌شده" if detected else "یافت نشد",
                        "ok" if detected else "neutral",
                        tooltip=detected,
                    )
                )
                self.apps_table.setCellWidget(idx, 3, st_wrap)

                if app.is_builtin:
                    b_item = QTableWidgetItem("پیش‌فرض")
                    b_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    self.apps_table.setItem(idx, 4, b_item)
                else:
                    act_wrap = QWidget()
                    al = QHBoxLayout(act_wrap)
                    al.setContentsMargins(4, 2, 4, 2)
                    al.setAlignment(Qt.AlignmentFlag.AlignCenter)
                    btn_del = QPushButton("حذف")
                    btn_del.setObjectName("DangerButton")
                    btn_del.setProperty("compact", True)
                    btn_del.clicked.connect(lambda _c=False, aid=app.id: self._on_remove_app(aid))
                    al.addWidget(btn_del)
                    self.apps_table.setCellWidget(idx, 4, act_wrap)
        finally:
            self.apps_table.setUpdatesEnabled(True)

    def _refresh_domains_table(self) -> None:
        from PySide6.QtGui import QFont

        mono_font = QFont("Cascadia Mono", 10)
        mono_font.setStyleHint(QFont.StyleHint.Monospace)
        doms = self.registry.download_routing.download_domains
        self.dom_table.setVisible(bool(doms))
        self.dom_empty.setVisible(not bool(doms))

        self.dom_table.setUpdatesEnabled(False)
        try:
            clear_table_clean(self.dom_table)
            self.dom_table.setRowCount(len(doms))
            for idx, rule in enumerate(doms):
                chk_wrap = QWidget()
                cl = QHBoxLayout(chk_wrap)
                cl.setContentsMargins(0, 0, 0, 0)
                cl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                chk = ToggleSwitch(checked=rule.enabled)
                chk.toggled.connect(lambda checked, rid=rule.id: self._on_toggle_dl_domain(rid, checked))
                cl.addWidget(chk)
                self.dom_table.setCellWidget(idx, 0, chk_wrap)

                dom_item = QTableWidgetItem(rule.domain)
                dom_item.setFont(mono_font)
                dom_item.setTextAlignment(ABS_LEFT)
                self.dom_table.setItem(idx, 1, dom_item)

                scope_txt = "دامنه + زیردامنه‌ها" if rule.include_subdomains else "فقط دامنه دقیق"
                scope_item = QTableWidgetItem(scope_txt)
                scope_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.dom_table.setItem(idx, 2, scope_item)

                lbl_item = QTableWidgetItem(rule.label or "—")
                lbl_item.setTextAlignment(ABS_RIGHT)
                self.dom_table.setItem(idx, 3, lbl_item)

                act_wrap = QWidget()
                al = QHBoxLayout(act_wrap)
                al.setContentsMargins(4, 2, 4, 2)
                al.setAlignment(Qt.AlignmentFlag.AlignCenter)
                btn_del = QPushButton("حذف")
                btn_del.setObjectName("DangerButton")
                btn_del.setProperty("compact", True)
                btn_del.clicked.connect(lambda _c=False, rid=rule.id: self._on_remove_dl_domain(rid))
                al.addWidget(btn_del)
                self.dom_table.setCellWidget(idx, 4, act_wrap)
        finally:
            self.dom_table.setUpdatesEnabled(True)

    def _set_mode(self, mode: str) -> None:
        if self.registry.download_routing.mode == mode:
            return
        pre_snap = self.registry.to_dict()
        self.registry.set_download_mode(mode)
        self.refresh()
        label = (
            "تغییر مسیریابی دانلود به مستقیم (بدون VPN)"
            if mode == "direct"
            else "تغییر مسیریابی دانلود به عبور از VPN"
        )
        self.routing_changed.emit(label, pre_snap)

    def _on_bt_toggled(self, checked: bool) -> None:
        pre_snap = self.registry.to_dict()
        self.registry.set_bittorrent_direct(checked)
        if self.registry.download_routing.mode == "direct":
            state_txt = "فعال‌سازی" if checked else "غیرفعال‌سازی"
            self.routing_changed.emit(f"{state_txt} اتصال مستقیم BitTorrent", pre_snap)

    def _on_toggle_app(self, app_id: str, checked: bool) -> None:
        pre_snap = self.registry.to_dict()
        app = self.registry.toggle_download_app(app_id, enabled=checked)
        if self.registry.download_routing.mode == "direct":
            state_txt = "فعال‌سازی" if app.enabled else "غیرفعال‌سازی"
            self.routing_changed.emit(f"{state_txt} برنامه دانلود {app.exe_name}", pre_snap)

    def _on_browse_app(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            "انتخاب فایل اجرایی برنامه دانلود",
            str(Path.home()),
            "برنامه‌های ویندوز (*.exe)",
        )
        if chosen:
            self.app_input.setText(chosen)

    def _on_add_app(self) -> None:
        self.app_error.hide()
        raw = self.app_input.text().strip()
        pre_snap = self.registry.to_dict()
        try:
            app = self.registry.add_download_app(raw)
            self.app_input.clear()
            self._refresh_apps_table()
            if self.registry.download_routing.mode == "direct":
                self.routing_changed.emit(f"افزودن برنامه دانلود {app.exe_name}", pre_snap)
        except ValueError as exc:
            self.app_error.setText(str(exc))
            self.app_error.show()

    def _on_remove_app(self, app_id: str) -> None:
        pre_snap = self.registry.to_dict()
        try:
            app = self.registry.remove_download_app(app_id)
            self._refresh_apps_table()
            if self.registry.download_routing.mode == "direct":
                self.routing_changed.emit(f"حذف برنامه دانلود {app.exe_name}", pre_snap)
        except KeyError:
            pass

    def _on_add_dl_domain(self) -> None:
        self.dl_dom_error.hide()
        pre_snap = self.registry.to_dict()
        try:
            rule = self.registry.add_download_domain(
                raw_domain=self.dl_domain_input.text(),
                include_subdomains=self.dl_domain_sub.isChecked(),
                label=self.dl_domain_label.text(),
            )
            self.dl_domain_input.clear()
            self.dl_domain_label.clear()
            self._refresh_domains_table()
            if self.registry.download_routing.mode == "direct":
                self.routing_changed.emit(f"افزودن دامنه دانلود {rule.domain}", pre_snap)
        except ValueError as exc:
            self.dl_dom_error.setText(str(exc))
            self.dl_dom_error.show()

    def _on_toggle_dl_domain(self, rule_id: str, checked: bool) -> None:
        pre_snap = self.registry.to_dict()
        rule = self.registry.toggle_download_domain(rule_id, enabled=checked)
        if self.registry.download_routing.mode == "direct":
            state_txt = "فعال‌سازی" if rule.enabled else "غیرفعال‌سازی"
            self.routing_changed.emit(f"{state_txt} دامنه دانلود {rule.domain}", pre_snap)

    def _on_remove_dl_domain(self, rule_id: str) -> None:
        pre_snap = self.registry.to_dict()
        try:
            rule = self.registry.remove_download_domain(rule_id)
            self._refresh_domains_table()
            if self.registry.download_routing.mode == "direct":
                self.routing_changed.emit(f"حذف دامنه دانلود {rule.domain}", pre_snap)
        except KeyError:
            pass

    def _on_add_presets(self) -> None:
        pre_snap = self.registry.to_dict()
        added = 0
        for dom, lbl in OPTIONAL_DOWNLOAD_DOMAIN_PRESETS:
            try:
                self.registry.add_download_domain(dom, include_subdomains=True, label=lbl)
                added += 1
            except ValueError:
                continue
        self._refresh_domains_table()
        if added:
            if self.registry.download_routing.mode == "direct":
                self.routing_changed.emit(f"افزودن {fa_num(added)} دامنه دانلود رایج", pre_snap)
            else:
                QMessageBox.information(
                    self,
                    "دامنه‌های دانلود اضافه شدند",
                    f"{fa_num(added)} دامنه دانلود به فهرست اضافه شد. با فعال‌سازی «دانلود مستقیم بدون VPN»، این دامنه‌ها مستقیم باز می‌شوند.",
                )
        else:
            QMessageBox.information(
                self, "بدون مورد جدید", "همه دامنه‌های دانلود رایج قبلاً در فهرست ثبت شده‌اند."
            )
