"""Application Settings page: cleanly grouped sections for appearance, sync/UAC, client paths, and data."""

from __future__ import annotations

import os
from pathlib import Path
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.registry import DomainRegistry, atomic_write_json
from vpn_bypass_manager.ui import fa_num
from vpn_bypass_manager.ui.widgets.components import PageHeader, make_divider, make_mono_label, make_rtl_label


class SettingsPage(QWidget):
    """Configures UI theme, automatic sync / UAC behavior, portable rules I/O, and client folder overrides."""

    settings_saved = Signal()
    rules_imported = Signal(str, object)  # (operation_label, pre_registry_snapshot)
    theme_changed = Signal(str)
    setup_wizard_requested = Signal()

    def __init__(self, registry: DomainRegistry, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.registry = registry

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 20, 28, 18)
        root.setSpacing(14)

        hdr = PageHeader(
            "تنظیمات",
            "پیکربندی پوسته، رفتار همگام‌سازی خودکار، دسترسی UAC و مسیر کلاینت‌های VPN",
            help_body="اینجا می‌تونی رفتار خودکار برنامه، مسیر پوشه‌ها و خروجی/ورود بدون رمز قوانین رو تنظیم کنی.",
            help_tip="فایل Export JSON هیچ رمز، آدرس سرور یا مسیر شخصی نداره؛ با خیال راحت می‌تونی به سیستم دیگه ببری.",
        )
        save_top = QPushButton("ذخیره تنظیمات")
        save_top.setObjectName("PrimaryButton")
        save_top.setToolTip("ذخیره و اعمال تنظیمات (Ctrl+S)")
        save_top.clicked.connect(self._save)
        hdr.add_action(save_top)
        root.addWidget(hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.viewport().setAutoFillBackground(False)
        body = QWidget()
        body.setObjectName("ScrollBody")
        body_lay = QVBoxLayout(body)
        body_lay.setContentsMargins(0, 0, 2, 0)
        body_lay.setSpacing(12)

        # Appearance panel
        p0 = QFrame()
        p0.setObjectName("Panel")
        l0 = QVBoxLayout(p0)
        l0.setContentsMargins(16, 13, 16, 13)
        l0.setSpacing(8)
        l0_t = make_rtl_label("ظاهر برنامه", "SectionTitle")
        l0.addWidget(l0_t)
        l0.addWidget(make_divider())

        t_row = QHBoxLayout()
        t_lbl = make_rtl_label("پوسته ظاهری")
        self.theme_combo = QComboBox()
        self.theme_combo.addItem("حالت تاریک (Slate Dark)", "dark")
        self.theme_combo.addItem("حالت روشن (Clean Light)", "light")
        self.theme_combo.setMinimumWidth(230)
        self.theme_combo.currentIndexChanged.connect(self._on_theme_pick)
        t_row.addWidget(t_lbl)
        t_row.addStretch()
        t_row.addWidget(self.theme_combo)
        l0.addLayout(t_row)
        body_lay.addWidget(p0)

        # Synchronization & UAC panel
        p1 = QFrame()
        p1.setObjectName("Panel")
        l1 = QVBoxLayout(p1)
        l1.setContentsMargins(16, 13, 16, 13)
        l1.setSpacing(6)
        l1_t = make_rtl_label("همگام‌سازی خودکار، بررسی مسیر و UAC", "SectionTitle")
        l1.addWidget(l1_t)
        l1.addWidget(make_divider())

        self.auto_sync_chk = QCheckBox(
            "همگام‌سازی خودکار پس از افزودن، ویرایش، فعال/غیرفعال یا حذف دامنه و تغییر حالت دانلود"
        )
        self.auto_sync_startup_chk = QCheckBox(
            "شناسایی و همگام‌سازی خودکار مغایرت‌های قوانین هنگام شروع برنامه (بدون قطع VPN فعال)"
        )
        self.auto_restart_uac_chk = QCheckBox(
            "در صورت نیاز به راه‌اندازی مجدد v2rayN یا PattN با دسترسی مدیر، پنجره رسمی UAC به‌صورت خودکار باز شود"
        )
        self.live_verify_chk = QCheckBox(
            "تست اتصال مستقیم زنده (HTTPS + بررسی سوکت ویندوز) هنگام بررسی مسیر"
        )
        l1.addWidget(self.auto_sync_chk)
        l1.addWidget(self._setting_hint(
            "هر تغییر بلافاصله با پشتیبان خودکار روی کلاینت‌های نصب‌شده اعمال می‌شود؛ در غیر این صورت از دکمه «همگام‌سازی» استفاده کنید."
        ))
        l1.addSpacing(4)
        l1.addWidget(self.auto_sync_startup_chk)
        l1.addWidget(self._setting_hint(
            "فقط فایل پیکربندی کلاینت‌ها را ترمیم می‌کند و اتصال VPN فعال را قطع نمی‌کند."
        ))
        l1.addSpacing(4)
        l1.addWidget(self.auto_restart_uac_chk)
        l1.addWidget(self._setting_hint(
            "پنجره UAC رسمی ویندوز نمایش داده می‌شود؛ راه‌اندازی مجدد ممکن است اتصال‌های فعال را برای چند لحظه قطع کند."
        ))
        l1.addSpacing(4)
        l1.addWidget(self.live_verify_chk)
        l1.addWidget(self._setting_hint(
            "یک اتصال HTTPS واقعی برای تأیید مسیر مستقیم برقرار می‌شود؛ هیچ داده شخصی ارسال نمی‌شود."
        ))
        body_lay.addWidget(p1)

        # Client Paths panel
        p2 = QFrame()
        p2.setObjectName("Panel")
        l2 = QVBoxLayout(p2)
        l2.setContentsMargins(16, 13, 16, 13)
        l2.setSpacing(9)

        p2_title = make_rtl_label("مسیر پوشه کلاینت‌ها (خالی = شناسایی خودکار)", "SectionTitle")
        l2.addWidget(p2_title)
        l2.addWidget(make_divider())

        self.arman_edit = self._add_path_row(l2, "پوشه user-data در Arman VPN:")
        self.v2_edit = self._add_path_row(l2, "پوشه نصب v2rayN:")
        self.pattn_edit = self._add_path_row(l2, "پوشه نصب PattN:")

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        reset_btn = QPushButton("بازنشانی به خودکار")
        reset_btn.clicked.connect(self._reset_paths)
        save_btn = QPushButton("ذخیره تنظیمات")
        save_btn.setObjectName("PrimaryButton")
        save_btn.clicked.connect(self._save)
        btn_row.addWidget(reset_btn)
        btn_row.addWidget(save_btn)
        l2.addLayout(btn_row)

        self.save_status_lbl = make_rtl_label("", "OkText", word_wrap=True)
        self.save_status_lbl.hide()
        l2.addWidget(self.save_status_lbl)
        body_lay.addWidget(p2)

        # First-run wizard / system discovery panel
        p_wiz = QFrame()
        p_wiz.setObjectName("Panel")
        lw = QHBoxLayout(p_wiz)
        lw.setContentsMargins(16, 12, 16, 12)
        lw.setSpacing(10)
        w_col = QVBoxLayout()
        w_col.setSpacing(2)
        w_cap = make_rtl_label("شناسایی هوشمند سیستم و تنظیم اولیه", "SectionTitle")
        w_desc = make_rtl_label(
            "بررسی مجدد کلاینت‌های VPN نصب‌شده، کارت‌های شبکه مجازی و دانلود منیجرها بدون تغییر تنظیمات شبکه",
            "Muted",
            word_wrap=True,
        )
        w_col.addWidget(w_cap)
        w_col.addWidget(w_desc)
        wizard_btn = QPushButton("اجرای مجدد جادوگر شناسایی")
        wizard_btn.clicked.connect(self.setup_wizard_requested.emit)
        lw.addLayout(w_col, 1)
        lw.addWidget(wizard_btn)
        body_lay.addWidget(p_wiz)

        # Portable secret-free Export / Import panel
        p_io = QFrame()
        p_io.setObjectName("Panel")
        lio = QHBoxLayout(p_io)
        lio.setContentsMargins(16, 12, 16, 12)
        lio.setSpacing(10)
        io_col = QVBoxLayout()
        io_col.setSpacing(2)
        io_col.addWidget(make_rtl_label("خروجی و ورود قوانین (بدون رمز)", "SectionTitle"))
        io_col.addWidget(make_rtl_label(
            "فقط قوانین دامنه، تنظیمات دانلود و سیاست‌های چندخروجی ذخیره می‌شوند (بدون رمز، آدرس سرور یا مسیر سیستم).",
            "Muted",
            word_wrap=True,
        ))
        self.btn_export_bundle = QPushButton("خروجی قوانین (JSON)")
        self.btn_export_bundle.clicked.connect(self._export_portable_bundle)
        self.btn_import_bundle = QPushButton("ورود قوانین (JSON)")
        self.btn_import_bundle.clicked.connect(self._import_portable_bundle)
        lio.addLayout(io_col, 1)
        lio.addWidget(self.btn_export_bundle)
        lio.addWidget(self.btn_import_bundle)
        body_lay.addWidget(p_io)

        # Data & logs panel
        p3 = QFrame()
        p3.setObjectName("Panel")
        l3 = QHBoxLayout(p3)
        l3.setContentsMargins(16, 12, 16, 12)
        l3.setSpacing(10)
        d_col = QVBoxLayout()
        d_col.setSpacing(2)
        d_cap = make_rtl_label("مسیر داده‌ها، پشتیبان‌ها و گزارش‌ها", "SectionTitle")
        d_path = make_mono_label(str(self.registry.data_dir), align_right=True)
        d_path.setWordWrap(True)
        d_col.addWidget(d_cap)
        d_col.addWidget(d_path)
        open_data_btn = QPushButton("باز کردن پوشه داده‌ها")
        open_data_btn.clicked.connect(self._open_data_dir)
        l3.addLayout(d_col, 1)
        l3.addWidget(open_data_btn)
        body_lay.addWidget(p3)

        body_lay.addStretch()
        scroll.setWidget(body)
        root.addWidget(scroll, 1)

        self.load_from_settings()

        # Scoped save shortcut: active only while the Settings page (or a child) has focus.
        save_sc = QShortcut(QKeySequence("Ctrl+S"), self)
        save_sc.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        save_sc.activated.connect(self._save)

    def _setting_hint(self, text: str) -> QLabel:
        lbl = make_rtl_label(text, "Muted", word_wrap=True)
        lbl.setStyleSheet("padding-right: 22px;")
        return lbl

    def _add_path_row(self, parent_lay: QVBoxLayout, label_text: str) -> QLineEdit:
        lbl = make_rtl_label(label_text, "SecondaryText")
        parent_lay.addWidget(lbl)
        row = QHBoxLayout()
        row.setSpacing(8)
        edit = QLineEdit()
        edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        edit.setPlaceholderText("C:\\Program Files\\...  (Auto)")
        browse = QPushButton("انتخاب پوشه…")
        browse.clicked.connect(lambda: self._browse_dir(edit))
        row.addWidget(edit, 1)
        row.addWidget(browse)
        parent_lay.addLayout(row)
        return edit

    def _browse_dir(self, edit: QLineEdit) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "انتخاب پوشه", edit.text() or str(Path.home()))
        if chosen:
            edit.setText(chosen)

    def _reset_paths(self) -> None:
        self.arman_edit.clear()
        self.v2_edit.clear()
        self.pattn_edit.clear()

    def load_from_settings(self) -> None:
        s = self.registry.settings
        idx = self.theme_combo.findData(s.theme)
        if idx >= 0:
            self.theme_combo.blockSignals(True)
            self.theme_combo.setCurrentIndex(idx)
            self.theme_combo.blockSignals(False)
        self.auto_sync_chk.setChecked(s.auto_sync)
        self.auto_sync_startup_chk.setChecked(s.auto_sync_on_startup)
        self.auto_restart_uac_chk.setChecked(s.auto_restart_v2rayn_uac)
        self.live_verify_chk.setChecked(s.verify_live_socket)
        self.arman_edit.setText(s.arman_user_data_dir)
        self.v2_edit.setText(s.v2rayn_dir)
        self.pattn_edit.setText(s.pattn_dir)

    def _on_theme_pick(self) -> None:
        theme = str(self.theme_combo.currentData())
        self.registry.settings.theme = theme
        self.registry.save()
        self.theme_changed.emit(theme)

    def _save(self) -> None:
        arman_dir = self.arman_edit.text().strip()
        v2_dir = self.v2_edit.text().strip()
        pattn_dir = self.pattn_edit.text().strip()
        warnings: list[str] = []
        if arman_dir and not Path(arman_dir).is_dir():
            warnings.append(f"مسیر پوشه Arman VPN یافت نشد یا یک پوشه معتبر نیست: {arman_dir}")
        if v2_dir and not Path(v2_dir).is_dir():
            warnings.append(f"مسیر پوشه v2rayN یافت نشد یا یک پوشه معتبر نیست: {v2_dir}")
        if pattn_dir and not Path(pattn_dir).is_dir():
            warnings.append(f"مسیر پوشه PattN یافت نشد یا یک پوشه معتبر نیست: {pattn_dir}")

        s = self.registry.settings
        s.theme = str(self.theme_combo.currentData())
        s.auto_sync = self.auto_sync_chk.isChecked()
        s.auto_sync_on_startup = self.auto_sync_startup_chk.isChecked()
        s.auto_restart_v2rayn_uac = self.auto_restart_uac_chk.isChecked()
        s.verify_live_socket = self.live_verify_chk.isChecked()
        s.arman_user_data_dir = arman_dir
        s.v2rayn_dir = v2_dir
        s.pattn_dir = pattn_dir
        self.registry.save()

        target_name = "WarningText" if warnings else "OkText"
        if self.save_status_lbl.objectName() != target_name:
            self.save_status_lbl.setObjectName(target_name)
            self.save_status_lbl.style().unpolish(self.save_status_lbl)
            self.save_status_lbl.style().polish(self.save_status_lbl)
        if warnings:
            self.save_status_lbl.setText("تنظیمات ذخیره شد، اما هشدار مسیر وجود دارد:\n" + "\n".join(warnings))
        else:
            self.save_status_lbl.setText("تنظیمات با موفقیت ذخیره و اعمال شد.")
        self.save_status_lbl.show()
        self.settings_saved.emit()

    def _export_portable_bundle(self) -> None:
        path_str, _ = QFileDialog.getSaveFileName(
            self,
            "خروجی بدون رمز از قوانین (JSON)",
            str(Path.home() / "vpn-bypass-rules.json"),
            "فایل JSON (*.json)",
        )
        if not path_str:
            return
        try:
            import json

            payload = json.loads(self.registry.export_portable_bundle())
            atomic_write_json(Path(path_str), payload)
            QMessageBox.information(
                self,
                "خروجی ذخیره شد",
                "فایل بدون رمز قوانین با موفقیت ذخیره شد.",
            )
        except Exception as exc:
            QMessageBox.warning(self, "خطا در خروجی", f"ذخیره فایل ممکن نشد: {exc}")

    def _import_portable_bundle(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            "ورود قوانین از فایل JSON",
            str(Path.home()),
            "فایل JSON (*.json);;همه فایل‌ها (*.*)",
        )
        if not path_str:
            return
        pre_snap = self.registry.to_dict()
        try:
            content = Path(path_str).read_text(encoding="utf-8-sig")
            added_r, added_p, dl_upd = self.registry.import_portable_bundle(content)
            msg = (
                f"قوانین دامنه افزوده‌شده: {fa_num(added_r)}\n"
                f"سیاست‌های چندخروجی افزوده‌شده: {fa_num(added_p)}\n"
                f"تنظیمات دانلود: {'بروزرسانی شد' if dl_upd else 'بدون تغییر'}"
            )
            QMessageBox.information(self, "ورود قوانین انجام شد", msg)
            self.rules_imported.emit(
                f"ورود بسته قوانین ({fa_num(added_r)} دامنه، {fa_num(added_p)} سیاست)",
                pre_snap,
            )
        except ValueError as exc:
            QMessageBox.warning(self, "فایل نامعتبر", f"ورود قوانین انجام نشد و اطلاعات فعلی دست نخورد:\n{exc}")
        except OSError as exc:
            QMessageBox.warning(self, "خطا در خواندن فایل", f"خواندن فایل ممکن نشد: {exc}")

    def _open_data_dir(self) -> None:
        try:
            self.registry.data_dir.mkdir(parents=True, exist_ok=True)
            os.startfile(str(self.registry.data_dir))
        except OSError as exc:
            QMessageBox.warning(self, "خطا در باز کردن پوشه", f"باز کردن پوشه داده‌ها ممکن نشد: {exc}")
