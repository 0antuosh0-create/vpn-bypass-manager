"""Domain Rules management screen: quick-add, search, filter, batch/import/export, and verification."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QFont, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.models import (
    DomainRule,
    DomainVerifyResult,
    ProfileSummary,
    RoutingPolicy,
    VerificationStage,
)
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.route_tester import QUICK_PRESETS, explain_route
from vpn_bypass_manager.core.validator import domain_entry_hint, normalize_and_validate_domain
from vpn_bypass_manager.ui import fa_num, stage_label_fa
from vpn_bypass_manager.ui.widgets.components import (
    ABS_LEFT,
    ABS_RIGHT,
    EmptyState,
    PageHeader,
    clear_table_clean,
    make_badge,
    make_rtl_label,
    set_table_headers,
)
from vpn_bypass_manager.ui.widgets.motion import ToggleSwitch
from vpn_bypass_manager.ui.widgets.dialogs import (
    BatchAddDialog,
    DomainEditDialog,
    PolicyDialog,
    VerifyResultsDialog,
)


class DomainsPage(QWidget):
    """Primary workspace for managing direct domain bypass rules & multi-outbound policies."""

    rules_changed = Signal(str, object)      # (operation_label, pre_registry_snapshot)
    policies_changed = Signal(str, object)   # (operation_label, pre_registry_snapshot)
    sync_requested = Signal()
    verify_domain_requested = Signal(str)    # emits rule_id
    verify_all_requested = Signal()
    toast_requested = Signal(str, str)       # (message, kind)

    def __init__(self, registry: DomainRegistry, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.registry = registry
        self._verify_cache: dict[str, list[DomainVerifyResult]] = {}
        self._row_rule_ids: list[str] = []
        self._row_policy_ids: list[str] = []
        self._profiles_provider: Callable[[], dict[str, list[ProfileSummary]]] | None = None
        self._profiles_cache: dict[str, list[ProfileSummary]] | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 20, 28, 18)
        root.setSpacing(12)

        hdr = PageHeader(
            "قوانین دامنه",
            "مدیریت استثناهای مستقیم (بدون VPN) و سیاست‌های مسیریابی چندخروجی (v2rayN / PattN).",
            help_body="اینجا می‌تونی به بعضی سایت‌ها یا بازی‌ها بلیط VIP بدی که از یه سرور دیگه رد بشن، در حالی که بقیه اینترنتت سر جاش می‌مونه.",
            help_tip="اولویت همیشه با «مسیریابی چندخروجی» هست؛ با دکمه «تست مسیر» می‌تونی قبل از اعمال مطمئن شی هر سایت یا برنامه دقیقاً از کجا رد میشه.",
        )
        self.btn_verify_all = QPushButton("بررسی مسیر همه")
        self.btn_verify_all.setToolTip("اجرای بررسی سه‌مرحله‌ای روی همه دامنه‌های فعال")
        self.btn_verify_all.clicked.connect(self.verify_all_requested.emit)
        self.btn_sync_all = QPushButton("همگام‌سازی همه")
        self.btn_sync_all.setObjectName("PrimaryButton")
        self.btn_sync_all.setToolTip("ذخیره و اعمال قوانین روی کلاینت‌های VPN نصب‌شده")
        self.btn_sync_all.clicked.connect(self.sync_requested.emit)
        hdr.add_action(self.btn_verify_all)
        hdr.add_action(self.btn_sync_all)
        root.addWidget(hdr)

        # Minimalist Segmented Switcher + quiet Presets & Route Tester triggers (sidebar stays at 7 items)
        seg_row = QHBoxLayout()
        seg_row.setContentsMargins(0, 0, 0, 0)
        seg_row.setSpacing(8)
        seg_bar = QFrame()
        seg_bar.setObjectName("SegmentedBar")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(3, 3, 3, 3)
        seg_lay.setSpacing(3)

        self.seg_group = QButtonGroup(self)
        self.seg_group.setExclusive(True)
        self.btn_seg_direct = QPushButton("استثنای مستقیم")
        self.btn_seg_direct.setObjectName("SegBtn")
        self.btn_seg_direct.setCheckable(True)
        self.btn_seg_direct.setChecked(True)
        self.btn_seg_policies = QPushButton("مسیریابی چندخروجی")
        self.btn_seg_policies.setObjectName("SegBtn")
        self.btn_seg_policies.setCheckable(True)
        self.seg_group.addButton(self.btn_seg_direct, 0)
        self.seg_group.addButton(self.btn_seg_policies, 1)
        seg_lay.addWidget(self.btn_seg_direct)
        seg_lay.addWidget(self.btn_seg_policies)
        seg_row.addWidget(seg_bar)
        seg_row.addStretch()

        self.btn_presets = QPushButton("پک‌های آماده")
        self.btn_presets.setObjectName("FilterChip")
        self.btn_presets.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_presets.setToolTip("افزودن سریع مجموعه‌های پرکاربرد (هوش مصنوعی، بانکی و ایرانی، گیمینگ)")
        preset_menu = QMenu(self.btn_presets)
        for pkey, (plabel, _items) in QUICK_PRESETS.items():
            act = preset_menu.addAction(plabel)
            act.triggered.connect(lambda _c=False, k=pkey: self._apply_preset(k))
        self.btn_presets.setMenu(preset_menu)
        seg_row.addWidget(self.btn_presets)

        self.btn_route_tester = QPushButton("تست مسیر")
        self.btn_route_tester.setObjectName("FilterChip")
        self.btn_route_tester.setCheckable(True)
        self.btn_route_tester.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_route_tester.setToolTip("نمایش تستر آفلاین: این سایت یا برنامه دقیقاً از کجا رد میشه؟")
        self.btn_route_tester.toggled.connect(self._on_toggle_route_tester)
        seg_row.addWidget(self.btn_route_tester)
        root.addLayout(seg_row)

        # Collapsible single-line offline Route Tester bar (hidden by default — zero clutter)
        self.route_bar = QFrame()
        self.route_bar.setObjectName("RouteTesterBar")
        rb_lay = QHBoxLayout(self.route_bar)
        rb_lay.setContentsMargins(10, 7, 10, 7)
        rb_lay.setSpacing(10)
        self.route_input = QLineEdit()
        self.route_input.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.route_input.setPlaceholderText("muse.ai  /  ems.sbu.ac.ir  /  REPO.exe")
        self.route_input.setClearButtonEnabled(True)
        self.route_input.setMaximumWidth(280)
        self.route_input.textChanged.connect(self._update_route_test)
        self.route_badge = make_badge("آماده تست", "neutral")
        self.route_detail_lbl = make_rtl_label("نام یک دامنه یا برنامه را بنویسید تا مسیرش دقیقاً نمایش داده شود.", "Muted", word_wrap=True)
        rb_lay.addWidget(make_rtl_label("این از کجا رد میشه؟", "SecondaryText"))
        rb_lay.addWidget(self.route_input)
        rb_lay.addWidget(self.route_badge)
        rb_lay.addWidget(self.route_detail_lbl, 1)
        self.route_bar.hide()
        root.addWidget(self.route_bar)

        self.mode_stack = QStackedWidget()
        direct_widget = QWidget()
        d_lay = QVBoxLayout(direct_widget)
        d_lay.setContentsMargins(0, 0, 0, 0)
        d_lay.setSpacing(12)

        # Quick-Add Bar
        quick_panel = QFrame()
        quick_panel.setObjectName("Panel")
        qp_lay = QVBoxLayout(quick_panel)
        qp_lay.setContentsMargins(14, 11, 14, 11)
        qp_lay.setSpacing(7)

        q_lbl = make_rtl_label("افزودن سریع دامنه", "MetricLabel")
        qp_lay.addWidget(q_lbl)

        row1 = QHBoxLayout()
        row1.setSpacing(8)

        self.quick_domain = QLineEdit()
        self.quick_domain.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.quick_domain.setPlaceholderText("example.com")
        self.quick_domain.setAccessibleName("نام دامنه جدید")
        self.quick_domain.textChanged.connect(self._update_quick_domain_hint)
        self.quick_domain.returnPressed.connect(self._on_quick_add)

        self.quick_label = QLineEdit()
        self.quick_label.setPlaceholderText("برچسب اختیاری (مثلاً دانشگاه)")
        self.quick_label.setMaximumWidth(210)
        self.quick_label.returnPressed.connect(self._on_quick_add)

        self.quick_sub = QCheckBox("شامل زیردامنه‌ها")
        self.quick_sub.setChecked(True)

        self.quick_add_btn = QPushButton("افزودن")
        self.quick_add_btn.setObjectName("PrimaryButton")
        self.quick_add_btn.clicked.connect(self._on_quick_add)

        row1.addWidget(self.quick_domain, 2)
        row1.addWidget(self.quick_label, 1)
        row1.addWidget(self.quick_sub)
        row1.addWidget(self.quick_add_btn)
        qp_lay.addLayout(row1)

        self.quick_hint = make_rtl_label("", "WarningText", word_wrap=True)
        self.quick_hint.hide()
        qp_lay.addWidget(self.quick_hint)

        self.quick_error = make_rtl_label("", "ErrorText", word_wrap=True)
        self.quick_error.hide()
        qp_lay.addWidget(self.quick_error)
        d_lay.addWidget(quick_panel)

        # Toolbar: Search, Filter, Batch/Import/Export
        tools = QHBoxLayout()
        tools.setSpacing(8)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("جست‌وجو در دامنه یا برچسب… (Ctrl+F)")
        self.search_edit.setClearButtonEnabled(True)
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(120)
        self._search_timer.timeout.connect(self.refresh_table)
        self.search_edit.textChanged.connect(lambda _t: self._search_timer.start())

        self.filter_combo = QComboBox()
        self.filter_combo.addItem("همه قوانین", "all")
        self.filter_combo.addItem("فقط فعال", "enabled")
        self.filter_combo.addItem("فقط غیرفعال", "disabled")
        self.filter_combo.addItem("تأییدشده مستقیم", "verified")
        self.filter_combo.currentIndexChanged.connect(self.refresh_table)

        btn_batch = QPushButton("افزودن گروهی")
        btn_batch.clicked.connect(self._on_batch_add)
        btn_import = QPushButton("درون‌ریزی")
        btn_import.clicked.connect(self._on_import)
        btn_export = QPushButton("برون‌ریزی")
        btn_export.clicked.connect(self._on_export)

        tools.addWidget(self.search_edit, 2)
        tools.addWidget(self.filter_combo)
        tools.addStretch()
        tools.addWidget(btn_batch)
        tools.addWidget(btn_import)
        tools.addWidget(btn_export)
        d_lay.addLayout(tools)

        # Rules Table
        self.table = QTableWidget(0, 6)
        set_table_headers(self.table, [
            ("فعال", Qt.AlignmentFlag.AlignCenter),
            ("دامنه", Qt.AlignmentFlag.AlignLeft),
            ("محدوده", Qt.AlignmentFlag.AlignCenter),
            ("برچسب", Qt.AlignmentFlag.AlignRight),
            ("وضعیت تأیید", Qt.AlignmentFlag.AlignCenter),
            ("عملیات", Qt.AlignmentFlag.AlignCenter),
        ])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(42)
        self.table.setShowGrid(False)
        self.table.setToolTip("دوبار کلیک روی هر ردیف = ویرایش دامنه")
        self.table.cellDoubleClicked.connect(self._on_cell_double_clicked)

        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(0, 64)
        self.table.setColumnWidth(2, 148)
        self.table.setColumnWidth(3, 155)
        self.table.setColumnWidth(4, 180)
        self.table.setColumnWidth(5, 224)
        d_lay.addWidget(self.table, 1)

        self.empty_state = EmptyState(
            "قانون دامنه‌ای برای نمایش وجود ندارد",
            "از کادر افزودن سریع در بالا برای اضافه کردن دامنه استفاده کنید یا عبارت جست‌وجو/فیلتر را پاک کنید.",
        )
        self.empty_state.hide()
        d_lay.addWidget(self.empty_state)

        self.footer_lbl = make_rtl_label("", "Muted")
        d_lay.addWidget(self.footer_lbl)

        # ── Segment 1: Multi-Outbound Routing Policies ──────────────────────
        policies_widget = QWidget()
        p_lay = QVBoxLayout(policies_widget)
        p_lay.setContentsMargins(0, 0, 0, 0)
        p_lay.setSpacing(12)

        info_box = QFrame()
        info_box.setObjectName("InfoBanner")
        ib_lay = QVBoxLayout(info_box)
        ib_lay.setContentsMargins(14, 9, 14, 9)
        ib_lbl = make_rtl_label(
            "برنامه یا سایت‌های خاص را از یک سرور دیگر عبور دهید، در حالی که بقیه اینترنت روی سرور اصلی می‌ماند. "
            "فقط نام سرور (Remarks) ارجاع می‌شود و سیاست‌های فعال مقدم بر «استثنای مستقیم» هستند.",
            "InfoText",
            word_wrap=True,
        )
        ib_lay.addWidget(ib_lbl)
        p_lay.addWidget(info_box)

        p_tools = QHBoxLayout()
        p_tools.setSpacing(8)
        self.policy_search = QLineEdit()
        self.policy_search.setPlaceholderText("جست‌وجو در نام سیاست، مقصد یا سرور خروجی…")
        self.policy_search.setClearButtonEnabled(True)
        self.policy_search.textChanged.connect(lambda _t: self.refresh_policies())
        self.btn_refresh_profiles = QPushButton("بروزرسانی فهرست سرورها")
        self.btn_refresh_profiles.clicked.connect(self._on_refresh_profiles)
        self.btn_add_policy = QPushButton("افزودن سیاست")
        self.btn_add_policy.setObjectName("PrimaryButton")
        self.btn_add_policy.clicked.connect(self._on_add_policy)
        p_tools.addWidget(self.policy_search, 2)
        p_tools.addStretch()
        p_tools.addWidget(self.btn_refresh_profiles)
        p_tools.addWidget(self.btn_add_policy)
        p_lay.addLayout(p_tools)

        self.policy_table = QTableWidget(0, 8)
        set_table_headers(self.policy_table, [
            ("فعال", Qt.AlignmentFlag.AlignCenter),
            ("نام سیاست", Qt.AlignmentFlag.AlignRight),
            ("نوع", Qt.AlignmentFlag.AlignCenter),
            ("مقاصد", Qt.AlignmentFlag.AlignLeft),
            ("کلاینت", Qt.AlignmentFlag.AlignCenter),
            ("سرور خروجی", Qt.AlignmentFlag.AlignRight),
            ("وضعیت", Qt.AlignmentFlag.AlignCenter),
            ("عملیات", Qt.AlignmentFlag.AlignCenter),
        ])
        self.policy_table.setAlternatingRowColors(True)
        self.policy_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.policy_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.policy_table.verticalHeader().setVisible(False)
        self.policy_table.verticalHeader().setDefaultSectionSize(44)
        self.policy_table.setShowGrid(False)
        self.policy_table.cellDoubleClicked.connect(self._on_policy_double_clicked)

        phh = self.policy_table.horizontalHeader()
        phh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        phh.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        phh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        phh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        phh.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        phh.setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        phh.setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
        phh.setSectionResizeMode(7, QHeaderView.ResizeMode.Fixed)
        self.policy_table.setColumnWidth(0, 60)
        self.policy_table.setColumnWidth(1, 140)
        self.policy_table.setColumnWidth(2, 72)
        self.policy_table.setColumnWidth(4, 88)
        self.policy_table.setColumnWidth(5, 160)
        self.policy_table.setColumnWidth(6, 134)
        self.policy_table.setColumnWidth(7, 162)
        p_lay.addWidget(self.policy_table, 1)

        self.policy_empty = EmptyState(
            "هنوز سیاست چندخروجی تعریف نشده است",
            "برنامه یا سایت‌های خاص را از یک سرور دیگر عبور دهید، در حالی که بقیه اینترنت روی سرور اصلی می‌ماند.",
        )
        self.policy_empty.hide()
        p_lay.addWidget(self.policy_empty)

        self.policy_footer_lbl = make_rtl_label("", "Muted")
        p_lay.addWidget(self.policy_footer_lbl)

        self.mode_stack.addWidget(direct_widget)
        self.mode_stack.addWidget(policies_widget)
        root.addWidget(self.mode_stack, 1)

        self.seg_group.idClicked.connect(self._on_segment_changed)

        # Keyboard shortcuts
        QShortcut(QKeySequence("Ctrl+F"), self, activated=self._focus_active_search)

    def set_verify_results(self, results: dict[str, list[DomainVerifyResult]]) -> None:
        self._verify_cache.update(results)
        self.refresh_table()

    def _aggregate_stage(self, rule: DomainRule) -> tuple[str, str]:
        if not rule.enabled:
            return ("غیرفعال", "neutral")
        results = self._verify_cache.get(rule.id)
        if not results:
            return ("بررسی‌نشده", "neutral")
        stages = [r.stage for r in results]
        if VerificationStage.FAILED in stages:
            return ("ناموفق", "err")
        verified_count = sum(1 for s in stages if s == VerificationStage.DIRECT_VERIFIED)
        if verified_count == len(stages):
            return ("مسیر مستقیم تأیید شد", "ok")
        if verified_count > 0:
            return (f"تأیید مستقیم ({fa_num(verified_count)} از {fa_num(len(stages))})", "info")
        if all(s == VerificationStage.LOADED_BY_CLIENT for s in stages):
            return ("بارگذاری‌شده در VPN", "info")
        if VerificationStage.SAVED_ONLY in stages:
            return ("ذخیره در فایل", "warn")
        if VerificationStage.INCONCLUSIVE in stages:
            return ("نامشخص / بدون پاسخ", "warn")
        return stage_label_fa(stages[0])

    def _aggregate_tooltip(self, rule: DomainRule) -> str:
        results = self._verify_cache.get(rule.id) or []
        return "\n".join(f"{r.client_id}: {r.summary}" for r in results)

    def refresh_table(self) -> None:
        query = self.search_edit.text().strip().lower()
        filt = self.filter_combo.currentData()

        filtered: list[DomainRule] = []
        for r in self.registry.rules:
            if query and query not in r.domain.lower() and query not in r.label.lower():
                continue
            if filt == "enabled" and not r.enabled:
                continue
            if filt == "disabled" and r.enabled:
                continue
            if filt == "verified":
                res = self._verify_cache.get(r.id, [])
                if not any(x.stage == VerificationStage.DIRECT_VERIFIED for x in res):
                    continue
            filtered.append(r)

        has_rows = bool(filtered)
        self.table.setVisible(has_rows)
        if not has_rows:
            if self.registry.rules and (query or filt != "all"):
                self.empty_state.set_text(
                    "موردی مطابق جست‌وجو / فیلتر یافت نشد",
                    "عبارت جست‌وجو را کوتاه‌تر کنید یا فیلتر را روی «همه قوانین» بگذارید.",
                )
            else:
                self.empty_state.set_text(
                    "هنوز قانون دامنه‌ای ثبت نشده است",
                    "اولین دامنه را در کادر «افزودن سریع» بالا وارد کنید؛ مثلاً سامانه دانشگاه یا سایت دانلود.",
                )
        self.empty_state.setVisible(not has_rows)

        from PySide6.QtGui import QFont

        mono_font = QFont("Cascadia Mono", 10)
        mono_font.setStyleHint(QFont.StyleHint.Monospace)

        self.table.setUpdatesEnabled(False)
        try:
            clear_table_clean(self.table)
            self.table.setRowCount(len(filtered))
            self._row_rule_ids = [r.id for r in filtered]
            for row_idx, rule in enumerate(filtered):
                # 0: Enabled animated toggle switch
                chk_wrap = QWidget()
                cl = QHBoxLayout(chk_wrap)
                cl.setContentsMargins(0, 0, 0, 0)
                cl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                chk = ToggleSwitch(checked=rule.enabled)
                chk.setAccessibleName(f"فعال بودن {rule.domain}")
                chk.toggled.connect(lambda checked, rid=rule.id: self._on_toggle(rid, checked))
                cl.addWidget(chk)
                self.table.setCellWidget(row_idx, 0, chk_wrap)

                # 1: Domain (native item, LTR monospace — zero widget overlap)
                dom_item = QTableWidgetItem(rule.domain)
                dom_item.setFont(mono_font)
                dom_item.setTextAlignment(ABS_LEFT)
                dom_item.setToolTip(rule.domain)
                self.table.setItem(row_idx, 1, dom_item)

                # 2: Scope
                scope_txt = "دامنه + زیردامنه‌ها" if rule.include_subdomains else "فقط دامنه دقیق"
                scope_item = QTableWidgetItem(scope_txt)
                scope_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.table.setItem(row_idx, 2, scope_item)

                # 3: Label
                lbl_item = QTableWidgetItem(rule.label or "—")
                lbl_item.setTextAlignment(ABS_RIGHT)
                self.table.setItem(row_idx, 3, lbl_item)

                # 4: Verification badge
                badge_wrap = QWidget()
                bl = QHBoxLayout(badge_wrap)
                bl.setContentsMargins(6, 0, 6, 0)
                bl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                st_txt, st_lvl = self._aggregate_stage(rule)
                bl.addWidget(make_badge(st_txt, st_lvl, tooltip=self._aggregate_tooltip(rule)))
                self.table.setCellWidget(row_idx, 4, badge_wrap)

                # 5: Actions
                act_wrap = QWidget()
                al = QHBoxLayout(act_wrap)
                al.setContentsMargins(4, 2, 4, 2)
                al.setSpacing(6)
                btn_ver = QPushButton("بررسی")
                btn_ver.setProperty("compact", True)
                btn_ver.clicked.connect(lambda _c=False, rid=rule.id: self.verify_domain_requested.emit(rid))
                btn_edit = QPushButton("ویرایش")
                btn_edit.setProperty("compact", True)
                btn_edit.clicked.connect(lambda _c=False, rid=rule.id: self._on_edit(rid))
                btn_del = QPushButton("حذف")
                btn_del.setObjectName("DangerButton")
                btn_del.setProperty("compact", True)
                btn_del.clicked.connect(lambda _c=False, rid=rule.id: self._on_delete(rid))
                al.addWidget(btn_ver)
                al.addWidget(btn_edit)
                al.addWidget(btn_del)
                self.table.setCellWidget(row_idx, 5, act_wrap)
        finally:
            self.table.setUpdatesEnabled(True)

        total = len(self.registry.rules)
        enabled = len(self.registry.enabled_rules())
        self.footer_lbl.setText(
            f"مجموع: {fa_num(total)} دامنه   |   فعال: {fa_num(enabled)}   |   نمایش‌داده‌شده: {fa_num(len(filtered))}"
        )
        if self.mode_stack.currentIndex() == 1:
            self.refresh_policies()
        if self.route_bar.isVisible():
            self._update_route_test(self.route_input.text())

    def _on_cell_double_clicked(self, row: int, column: int) -> None:
        # Power-user shortcut: double-click anywhere on the row (except toggle/actions) opens edit.
        if column in (0, 5):
            return
        if 0 <= row < len(self._row_rule_ids):
            self._on_edit(self._row_rule_ids[row])

    def _update_quick_domain_hint(self, text: str) -> None:
        raw = (text or "").strip()
        if not raw:
            self.quick_hint.hide()
            return
        val = normalize_and_validate_domain(raw)
        hint = domain_entry_hint(val.normalized) if val.valid else ""
        if hint:
            self.quick_hint.setText(hint)
            self.quick_hint.show()
        else:
            self.quick_hint.hide()

    def _on_quick_add(self) -> None:
        self.quick_error.hide()
        raw = self.quick_domain.text()
        val = normalize_and_validate_domain(raw)
        if not val.valid:
            self.quick_error.setText(val.error)
            self.quick_error.show()
            return
        pre_snap = self.registry.to_dict()
        try:
            rule = self.registry.add_rule(
                raw_domain=val.normalized,
                include_subdomains=self.quick_sub.isChecked(),
                label=self.quick_label.text(),
                enabled=True,
            )
            self.quick_domain.clear()
            self.quick_label.clear()
            self.refresh_table()
            self.rules_changed.emit(f"افزودن دامنه {rule.domain}", pre_snap)
            self.toast_requested.emit(f"دامنه \u2066{rule.domain}\u2069 به فهرست استثناها افزوده شد.", "ok")
        except ValueError as exc:
            self.quick_error.setText(str(exc))
            self.quick_error.show()

    def _on_toggle(self, rule_id: str, checked: bool | None = None) -> None:
        pre_snap = self.registry.to_dict()
        try:
            rule = self.registry.toggle_rule(rule_id, enabled=checked)
        except KeyError:
            self.refresh_table()
            return
        self._verify_cache.pop(rule_id, None)
        self.refresh_table()
        state_txt = "فعال‌سازی" if rule.enabled else "غیرفعال‌سازی"
        self.rules_changed.emit(f"{state_txt} دامنه {rule.domain}", pre_snap)

    def _on_edit(self, rule_id: str) -> None:
        rule = self.registry.get_rule(rule_id)
        if not rule:
            return
        dlg = DomainEditDialog(self, rule=rule)
        try:
            if dlg.exec() == DomainEditDialog.DialogCode.Accepted:
                dom, inc_sub, label, enabled = dlg.values()
                pre_snap = self.registry.to_dict()
                try:
                    updated = self.registry.update_rule(rule_id, dom, inc_sub, label, enabled)
                    self._verify_cache.pop(rule_id, None)
                    self.refresh_table()
                    self.rules_changed.emit(f"ویرایش دامنه {updated.domain}", pre_snap)
                except ValueError as exc:
                    QMessageBox.warning(self, "خطا در ویرایش", str(exc))
        finally:
            dlg.deleteLater()

    def _on_delete(self, rule_id: str) -> None:
        rule = self.registry.get_rule(rule_id)
        if not rule:
            return
        box = QMessageBox(self)
        box.setWindowTitle("حذف دامنه")
        box.setText(f"دامنه {rule.domain} از فهرست استثناها حذف شود؟")
        box.setInformativeText("پس از همگام‌سازی، ترافیک این دامنه دوباره از مسیر VPN عبور می‌کند.")
        del_btn = box.addButton("حذف دامنه", QMessageBox.ButtonRole.DestructiveRole)
        box.addButton("انصراف", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() != del_btn:
            return
        pre_snap = self.registry.to_dict()
        self.registry.remove_rule(rule_id)
        self._verify_cache.pop(rule_id, None)
        self.refresh_table()
        self.rules_changed.emit(f"حذف دامنه {rule.domain}", pre_snap)

    def _on_batch_add(self) -> None:
        dlg = BatchAddDialog(self)
        try:
            if dlg.exec() != BatchAddDialog.DialogCode.Accepted:
                return
            tokens = dlg.parsed_domains()
            if not tokens:
                return
            inc_sub = dlg.sub_check.isChecked()
            label = dlg.label_edit.text().strip()
        finally:
            dlg.deleteLater()
        pre_snap = self.registry.to_dict()
        added = 0
        errors: list[str] = []
        for tok in tokens:
            try:
                self.registry.add_rule(tok, include_subdomains=inc_sub, label=label, enabled=True)
                added += 1
            except ValueError as exc:
                errors.append(f"{tok}: {exc}")
        self.refresh_table()
        if added:
            self.rules_changed.emit(f"افزودن گروهی {fa_num(added)} دامنه", pre_snap)
            self.toast_requested.emit(f"{fa_num(added)} دامنه به فهرست استثناها افزوده شد.", "ok")
        if errors:
            QMessageBox.information(
                self,
                "نتیجه افزودن گروهی",
                f"{fa_num(added)} دامنه اضافه شد.\nموارد ردشده:\n" + "\n".join(errors[:10]),
            )

    def _on_import(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            "درون‌ریزی فهرست دامنه‌ها",
            str(Path.home()),
            "فایل‌های دامنه‌ (*.json *.txt);;همه فایل‌ها (*.*)",
        )
        if not path_str:
            return
        pre_snap = self.registry.to_dict()
        try:
            content = Path(path_str).read_text(encoding="utf-8-sig")
            added, skipped, errors = self.registry.import_rules(content)
            self.refresh_table()
            if added:
                self.rules_changed.emit(f"درون‌ریزی {fa_num(added)} دامنه", pre_snap)
            msg = f"افزوده‌شده: {fa_num(added)} | تکراری: {fa_num(skipped)}"
            if errors:
                msg += "\nخطاها:\n" + "\n".join(errors[:10])
            QMessageBox.information(self, "نتیجه درون‌ریزی", msg)
        except Exception as exc:
            QMessageBox.warning(self, "خطا در درون‌ریزی", f"خواندن فایل ممکن نشد: {exc}")

    def _on_export(self) -> None:
        path_str, selected_filter = QFileDialog.getSaveFileName(
            self,
            "برون‌ریزی فهرست دامنه‌ها",
            str(Path.home() / "vpn-bypass-domains.json"),
            "فایل JSON (*.json);;فایل متنی (*.txt)",
        )
        if not path_str:
            return
        p = Path(path_str)
        try:
            if p.suffix.lower() == ".txt" or "متنی" in selected_filter:
                p.write_text(self.registry.export_rules_text(), encoding="utf-8")
            else:
                p.write_text(self.registry.export_rules_json(), encoding="utf-8")
            QMessageBox.information(self, "برون‌ریزی انجام شد", f"فهرست دامنه‌ها در مسیر زیر ذخیره شد:\n{p}")
        except OSError as exc:
            QMessageBox.warning(self, "خطا در برون‌ریزی", f"ذخیره فایل ممکن نشد: {exc}")

    def show_verify_dialog(self, domain: str, results: list[DomainVerifyResult]) -> None:
        dlg = VerifyResultsDialog(domain, results, self)
        try:
            dlg.exec()
        finally:
            dlg.deleteLater()

    # ── Quick Presets & Instant Offline Route Tester ───────────────────────

    def _on_toggle_route_tester(self, checked: bool) -> None:
        self.route_bar.setVisible(checked)
        if checked:
            self.route_input.setFocus()
            self._update_route_test(self.route_input.text())

    def _update_route_test(self, text: str) -> None:
        dec = explain_route(text, self.registry, profiles_by_client=self._profiles_cache)
        badge_map = {
            "policy": "ok",
            "direct": "info",
            "proxy": "neutral",
            "unknown": "warn" if dec.kind == "invalid" and text.strip() else "neutral",
        }
        kind = badge_map.get(dec.route, "neutral")
        self.route_badge.setText(dec.route_label_fa)
        self.route_badge.setProperty("badge", kind)
        self.route_badge.style().unpolish(self.route_badge)
        self.route_badge.style().polish(self.route_badge)

        parts: list[str] = []
        if dec.matched_rule:
            parts.append(dec.matched_rule)
        if dec.client_note:
            parts.append(dec.client_note)
        if dec.overlap_note:
            parts.append(dec.overlap_note)
        if dec.warnings:
            parts.append(" • ".join(dec.warnings))
        self.route_detail_lbl.setText("  |  ".join(parts) if parts else "نام یک دامنه یا برنامه را بنویسید.")

    def _apply_preset(self, preset_key: str) -> None:
        if preset_key not in QUICK_PRESETS:
            return
        label, entries = QUICK_PRESETS[preset_key]
        if self.mode_stack.currentIndex() == 1:
            # On Multi-Outbound tab, open PolicyDialog pre-filled so user picks a server in 1 click
            profiles = self._load_profiles()
            seed = RoutingPolicy(
                name=label,
                match_type="domain",
                targets=[dom for dom, _lbl in entries],
                outbound_remark="",
                target_client="both",
                enabled=True,
            )
            dlg = PolicyDialog(self.registry, profiles, parent=self, policy=seed)
            try:
                dlg.setWindowTitle(f"پک آماده: {label}")
                if dlg.exec() != PolicyDialog.DialogCode.Accepted:
                    return
                name, mtype, targets, remark, tclient, enabled = dlg.values()
            finally:
                dlg.deleteLater()
            pre_snap = self.registry.to_dict()
            try:
                pol = self.registry.add_policy(name, mtype, targets, remark, tclient, enabled)
                self.refresh_policies()
                self.policies_changed.emit(f"افزودن پک آماده «{pol.name}»", pre_snap)
                self.toast_requested.emit(f"پک «{label}» به مسیریابی چندخروجی افزوده شد.", "ok")
            except ValueError as exc:
                QMessageBox.warning(self, "خطا در افزودن پک", str(exc))
            return

        # On Direct bypass tab: smartly add missing domains without duplicates
        pre_snap = self.registry.to_dict()
        added = 0
        skipped = 0
        for dom, tag in entries:
            try:
                self.registry.add_rule(dom, include_subdomains=True, label=tag, enabled=True)
                added += 1
            except ValueError:
                skipped += 1
        self.refresh_table()
        if self.route_bar.isVisible():
            self._update_route_test(self.route_input.text())
        if added:
            self.rules_changed.emit(f"افزودن پک آماده «{label}» ({fa_num(added)} دامنه)", pre_snap)
            self.toast_requested.emit(
                f"{fa_num(added)} دامنه از پک «{label}» اضافه شد"
                + (f" ({fa_num(skipped)} تکراری رد شد)." if skipped else "."),
                "ok",
            )
        else:
            self.toast_requested.emit(f"همه دامنه‌های پک «{label}» قبلاً ثبت شده بودند.", "info")

    # ── Multi-Outbound Routing Policies Segment ────────────────────────────

    def set_policy_profiles_provider(
        self, provider: Callable[[], dict[str, list[ProfileSummary]]]
    ) -> None:
        self._profiles_provider = provider
        self._profiles_cache = None

    def invalidate_profiles_cache(self) -> None:
        self._profiles_cache = None

    def show_segment(self, idx: int) -> None:
        btn = self.seg_group.button(idx)
        if btn is not None:
            btn.setChecked(True)
        self._on_segment_changed(idx)

    def _focus_active_search(self) -> None:
        if self.mode_stack.currentIndex() == 1:
            self.policy_search.setFocus()
        else:
            self.search_edit.setFocus()

    def _on_segment_changed(self, idx: int) -> None:
        self.mode_stack.setCurrentIndex(idx)
        self.btn_verify_all.setVisible(idx == 0)
        if idx == 1:
            if self._profiles_cache is None:
                self._load_profiles()
            self.refresh_policies()

    def _load_profiles(self) -> dict[str, list[ProfileSummary]]:
        if self._profiles_provider is not None:
            try:
                self._profiles_cache = self._profiles_provider()
            except Exception:
                self._profiles_cache = {}
        elif self._profiles_cache is None:
            self._profiles_cache = {}
        return self._profiles_cache

    def _on_refresh_profiles(self) -> None:
        self._load_profiles()
        self.refresh_policies()
        self.toast_requested.emit("فهرست سرورهای v2rayN و PattN بروزرسانی شد.", "info")

    def _policy_status_badge(
        self, pol: RoutingPolicy, profiles_by_client: dict[str, list[ProfileSummary]]
    ) -> tuple[str, str, str]:
        """Return (label, badge_kind, tooltip)."""
        if not pol.enabled:
            return ("غیرفعال", "neutral", "این سیاست غیرفعال است و اعمال نمی‌شود.")
        if pol.outbound_remark.strip().lower() == "direct":
            return ("مستقیم", "ok", "عبور مستقیم (بدون VPN) — پیش از مسدودسازی UDP/443")
        if not profiles_by_client or not any(profiles_by_client.values()):
            return ("بررسی‌نشده", "neutral", "فهرست سرورها از v2rayN/PattN هنوز خوانده نشده است.")
        clients = ("v2rayn", "pattn") if pol.target_client == "both" else (pol.target_client,)
        issues: list[str] = []
        ok_any = False
        has_dup_pattn = False
        has_dup_v2 = False
        for cid in clients:
            profs = profiles_by_client.get(cid, [])
            matches = [p for p in profs if p.remarks == pol.outbound_remark]
            dup_cnt = max(len(matches), max((m.duplicate_count for m in matches), default=1))
            cname = "v2rayN" if cid == "v2rayn" else "PattN"
            if not matches:
                issues.append(f"سرور «{pol.outbound_remark}» در {cname} یافت نشد.")
            elif dup_cnt > 1:
                if cid == "pattn":
                    has_dup_pattn = True
                    issues.append(f"نام «{pol.outbound_remark}» در PattN {fa_num(dup_cnt)} بار تکراری است و رد می‌شود.")
                else:
                    has_dup_v2 = True
                    ok_any = True
                    issues.append(f"نام «{pol.outbound_remark}» در v2rayN {fa_num(dup_cnt)} بار تکراری است.")
            else:
                ok_any = True

        overlaps = self.registry.find_policy_direct_overlaps(pol)
        if overlaps:
            issues.append(
                f"هم‌پوشانی با استثنای مستقیم ({', '.join(overlaps[:4])}): اولویت با این سیاست است."
            )

        if has_dup_pattn:
            return ("نام تکراری", "err", "\n".join(issues))
        if not ok_any and issues:
            return ("سرور یافت نشد", "warn", "\n".join(issues))
        if has_dup_v2:
            return ("آماده (تکراری)", "warn", "\n".join(issues))
        if overlaps:
            return ("فعال • هم‌پوشانی", "warn", "\n".join(issues))
        if issues:
            return ("فعال (جزئی)", "info", "\n".join(issues))
        return ("فعال", "ok", f"مسیریابی از طریق «{pol.outbound_remark}»")

    def refresh_policies(self) -> None:
        profiles = self._profiles_cache if self._profiles_cache is not None else {}
        query = self.policy_search.text().strip().lower()
        filtered: list[RoutingPolicy] = []
        for pol in self.registry.routing_policies:
            if query:
                blob = f"{pol.name} {pol.outbound_remark} {' '.join(pol.targets)}".lower()
                if query not in blob:
                    continue
            filtered.append(pol)

        has_rows = bool(filtered)
        self.policy_table.setVisible(has_rows)
        self.policy_empty.setVisible(not has_rows)

        mono_font = QFont("Cascadia Mono", 10)
        mono_font.setStyleHint(QFont.StyleHint.Monospace)
        client_labels = {"both": "هر دو", "v2rayn": "v2rayN", "pattn": "PattN"}
        overlap_total = 0

        self.policy_table.setUpdatesEnabled(False)
        try:
            clear_table_clean(self.policy_table)
            self.policy_table.setRowCount(len(filtered))
            self._row_policy_ids = [p.id for p in filtered]
            for row_idx, pol in enumerate(filtered):
                if pol.enabled and self.registry.find_policy_direct_overlaps(pol):
                    overlap_total += 1
                chk_wrap = QWidget()
                cl = QHBoxLayout(chk_wrap)
                cl.setContentsMargins(0, 0, 0, 0)
                cl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                chk = ToggleSwitch(checked=pol.enabled)
                chk.setAccessibleName(f"فعال بودن سیاست {pol.name}")
                chk.toggled.connect(lambda checked, pid=pol.id: self._on_toggle_policy(pid, checked))
                cl.addWidget(chk)
                self.policy_table.setCellWidget(row_idx, 0, chk_wrap)

                name_item = QTableWidgetItem(pol.name)
                name_item.setTextAlignment(ABS_RIGHT)
                name_item.setToolTip(pol.name)
                self.policy_table.setItem(row_idx, 1, name_item)

                type_txt = "دامنه" if pol.match_type == "domain" else "برنامه"
                type_item = QTableWidgetItem(type_txt)
                type_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.policy_table.setItem(row_idx, 2, type_item)

                t_preview = ", ".join(pol.targets[:3]) + (" …" if len(pol.targets) > 3 else "")
                t_item = QTableWidgetItem(t_preview)
                t_item.setFont(mono_font)
                t_item.setTextAlignment(ABS_LEFT)
                t_item.setToolTip("\n".join(pol.targets))
                self.policy_table.setItem(row_idx, 3, t_item)

                c_item = QTableWidgetItem(client_labels.get(pol.target_client, pol.target_client))
                c_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.policy_table.setItem(row_idx, 4, c_item)

                out_item = QTableWidgetItem(pol.outbound_remark)
                out_item.setTextAlignment(ABS_RIGHT)
                out_item.setToolTip(pol.outbound_remark)
                self.policy_table.setItem(row_idx, 5, out_item)

                badge_wrap = QWidget()
                bl = QHBoxLayout(badge_wrap)
                bl.setContentsMargins(6, 0, 6, 0)
                bl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                st_txt, st_lvl, st_tip = self._policy_status_badge(pol, profiles)
                bl.addWidget(make_badge(st_txt, st_lvl, tooltip=st_tip))
                self.policy_table.setCellWidget(row_idx, 6, badge_wrap)

                act_wrap = QWidget()
                al = QHBoxLayout(act_wrap)
                al.setContentsMargins(6, 2, 6, 2)
                al.setSpacing(6)
                btn_edit = QPushButton("ویرایش")
                btn_edit.setProperty("compact", True)
                btn_edit.setMinimumWidth(62)
                btn_edit.clicked.connect(lambda _c=False, pid=pol.id: self._on_edit_policy(pid))
                btn_del = QPushButton("حذف")
                btn_del.setObjectName("DangerButton")
                btn_del.setProperty("compact", True)
                btn_del.setMinimumWidth(52)
                btn_del.clicked.connect(lambda _c=False, pid=pol.id: self._on_delete_policy(pid))
                al.addWidget(btn_edit)
                al.addWidget(btn_del)
                self.policy_table.setCellWidget(row_idx, 7, act_wrap)
        finally:
            self.policy_table.setUpdatesEnabled(True)

        total = len(self.registry.routing_policies)
        enabled = len(self.registry.enabled_policies())
        footer = f"مجموع: {fa_num(total)} سیاست   |   فعال: {fa_num(enabled)}"
        if overlap_total:
            footer += f"   |   هم‌پوشانی با مستقیم: {fa_num(overlap_total)} (اولویت با سیاست)"
        footer += "   •   فقط v2rayN و PattN"
        self.policy_footer_lbl.setText(footer)

    def _on_policy_double_clicked(self, row: int, column: int) -> None:
        if column in (0, 7):
            return
        if 0 <= row < len(self._row_policy_ids):
            self._on_edit_policy(self._row_policy_ids[row])

    def _on_add_policy(self) -> None:
        profiles = self._load_profiles()
        dlg = PolicyDialog(self.registry, profiles, parent=self)
        try:
            if dlg.exec() != PolicyDialog.DialogCode.Accepted:
                return
            name, mtype, targets, remark, tclient, enabled = dlg.values()
        finally:
            dlg.deleteLater()
        pre_snap = self.registry.to_dict()
        try:
            pol = self.registry.add_policy(
                name=name,
                match_type=mtype,
                targets=targets,
                outbound_remark=remark,
                target_client=tclient,
                enabled=enabled,
            )
            self.refresh_policies()
            self.policies_changed.emit(f"افزودن سیاست چندخروجی «{pol.name}»", pre_snap)
            self.toast_requested.emit(f"سیاست «{pol.name}» ثبت شد.", "ok")
        except ValueError as exc:
            QMessageBox.warning(self, "خطا در افزودن سیاست", str(exc))

    def _on_edit_policy(self, policy_id: str) -> None:
        pol = self.registry.get_policy(policy_id)
        if not pol:
            return
        profiles = self._load_profiles()
        dlg = PolicyDialog(self.registry, profiles, parent=self, policy=pol)
        try:
            if dlg.exec() != PolicyDialog.DialogCode.Accepted:
                return
            name, mtype, targets, remark, tclient, enabled = dlg.values()
        finally:
            dlg.deleteLater()
        pre_snap = self.registry.to_dict()
        try:
            updated = self.registry.update_policy(
                policy_id=policy_id,
                name=name,
                match_type=mtype,
                targets=targets,
                outbound_remark=remark,
                target_client=tclient,
                enabled=enabled,
            )
            self.refresh_policies()
            self.policies_changed.emit(f"ویرایش سیاست چندخروجی «{updated.name}»", pre_snap)
            self.toast_requested.emit(f"سیاست «{updated.name}» بروزرسانی شد.", "ok")
        except ValueError as exc:
            QMessageBox.warning(self, "خطا در ویرایش سیاست", str(exc))

    def _on_toggle_policy(self, policy_id: str, checked: bool | None = None) -> None:
        pre_snap = self.registry.to_dict()
        try:
            pol = self.registry.toggle_policy(policy_id, enabled=checked)
        except KeyError:
            self.refresh_policies()
            return
        self.refresh_policies()
        state_txt = "فعال‌سازی" if pol.enabled else "غیرفعال‌سازی"
        self.policies_changed.emit(f"{state_txt} سیاست «{pol.name}»", pre_snap)

    def _on_delete_policy(self, policy_id: str) -> None:
        pol = self.registry.get_policy(policy_id)
        if not pol:
            return
        box = QMessageBox(self)
        box.setWindowTitle("حذف سیاست چندخروجی")
        box.setText(f"سیاست «{pol.name}» حذف شود؟")
        box.setInformativeText("پس از همگام‌سازی، این مقاصد به مسیر پیش‌فرض یا استثنای مستقیم برمی‌گردند.")
        del_btn = box.addButton("حذف سیاست", QMessageBox.ButtonRole.DestructiveRole)
        box.addButton("انصراف", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() != del_btn:
            return
        pre_snap = self.registry.to_dict()
        self.registry.remove_policy(policy_id)
        self.refresh_policies()
        self.policies_changed.emit(f"حذف سیاست «{pol.name}»", pre_snap)
