"""Domain Rules management screen: quick-add, search, filter, batch/import/export, and verification."""

from __future__ import annotations

from pathlib import Path
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.models import DomainRule, DomainVerifyResult, VerificationStage
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.validator import normalize_and_validate_domain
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
    VerifyResultsDialog,
)


class DomainsPage(QWidget):
    """Primary workspace for managing domain bypass rules."""

    rules_changed = Signal(str, object)   # (operation_label, pre_registry_snapshot)
    sync_requested = Signal()
    verify_domain_requested = Signal(str)   # emits rule_id
    verify_all_requested = Signal()
    toast_requested = Signal(str, str)  # (message, kind)

    def __init__(self, registry: DomainRegistry, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.registry = registry
        self._verify_cache: dict[str, list[DomainVerifyResult]] = {}
        self._row_rule_ids: list[str] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 20, 28, 18)
        root.setSpacing(14)

        hdr = PageHeader(
            "قوانین دامنه",
            "دامنه‌های فعال این فهرست همیشه بدون عبور از تونل VPN و از طریق اینترنت مستقیم باز می‌شوند.",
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

        self.quick_error = make_rtl_label("", "ErrorText", word_wrap=True)
        self.quick_error.hide()
        qp_lay.addWidget(self.quick_error)
        root.addWidget(quick_panel)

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
        root.addLayout(tools)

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
        root.addWidget(self.table, 1)

        self.empty_state = EmptyState(
            "قانون دامنه‌ای برای نمایش وجود ندارد",
            "از کادر افزودن سریع در بالا برای اضافه کردن دامنه استفاده کنید یا عبارت جست‌وجو/فیلتر را پاک کنید.",
        )
        self.empty_state.hide()
        root.addWidget(self.empty_state)

        self.footer_lbl = make_rtl_label("", "Muted")
        root.addWidget(self.footer_lbl)

        # Keyboard shortcuts
        QShortcut(QKeySequence("Ctrl+F"), self, activated=self.search_edit.setFocus)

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

    def _on_cell_double_clicked(self, row: int, column: int) -> None:
        # Power-user shortcut: double-click anywhere on the row (except toggle/actions) opens edit.
        if column in (0, 5):
            return
        if 0 <= row < len(self._row_rule_ids):
            self._on_edit(self._row_rule_ids[row])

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
        if dlg.exec() != BatchAddDialog.DialogCode.Accepted:
            return
        tokens = dlg.parsed_domains()
        if not tokens:
            return
        inc_sub = dlg.sub_check.isChecked()
        label = dlg.label_edit.text().strip()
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
        dlg.exec()
