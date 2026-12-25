"""Backups & Recovery page: view history, undo latest, restore per-client or full, export ZIP."""

from __future__ import annotations

from pathlib import Path
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.ui import fa_num, format_iso_short_fa
from vpn_bypass_manager.ui.widgets.components import (
    ABS_RIGHT,
    EmptyState,
    PageHeader,
    clear_table_clean,
    make_badge,
    make_rtl_label,
    set_table_headers,
)


class BackupsPage(QWidget):
    """Backup history, undo, per-client restore, and ZIP export."""

    export_requested = Signal(str)
    undo_requested = Signal()
    restore_requested = Signal(str, str)  # (backup_id, client_id_or_empty)

    def __init__(self, backup_manager: BackupManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.backup_manager = backup_manager

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 20, 28, 18)
        root.setSpacing(14)

        hdr = PageHeader(
            "پشتیبان و بازیابی",
            "پیش از هر تغییر پیکربندی، نسخه پشتیبان خودکار همراه با بررسی یکپارچگی SHA-256 ذخیره می‌شود.",
            help_body="قبل از هر تغییری که برنامه می‌ده، یه کمربند ایمنی می‌بندیم! هر زمان پشیمون شدی، با یک کلیک برمی‌گردی به نسخه قبل.",
            help_tip="برای انتقال امن قوانین به سیستم دیگه بدون هیچ رمز یا آدرس سرور، از خروجی JSON داخل «تنظیمات» استفاده کن.",
        )
        self.btn_export = QPushButton("خروجی کامل (ZIP)")
        self.btn_export.clicked.connect(self._on_export_zip)
        self.btn_undo = QPushButton("بازگردانی آخرین تغییر")
        self.btn_undo.setObjectName("PrimaryButton")
        self.btn_undo.clicked.connect(self._on_undo)
        hdr.add_action(self.btn_export)
        hdr.add_action(self.btn_undo)
        root.addWidget(hdr)

        self.table = QTableWidget(0, 5)
        set_table_headers(self.table, [
            ("زمان ایجاد", Qt.AlignmentFlag.AlignRight),
            ("نوع / شرح عملیات", Qt.AlignmentFlag.AlignRight),
            ("کلاینت‌ها", Qt.AlignmentFlag.AlignRight),
            ("فایل‌ها", Qt.AlignmentFlag.AlignCenter),
            ("بازیابی", Qt.AlignmentFlag.AlignCenter),
        ])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(54)
        self.table.setShowGrid(False)

        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(0, 142)
        self.table.setColumnWidth(2, 134)
        self.table.setColumnWidth(3, 56)
        self.table.setColumnWidth(4, 336)
        root.addWidget(self.table, 1)

        self.empty_state = EmptyState(
            "هنوز نسخه پشتیبانی ثبت نشده است",
            "با اولین همگام‌سازی یا تغییر تنظیمات، نسخه پشتیبان امن به‌صورت خودکار اینجا ساخته می‌شود.",
        )
        self.empty_state.hide()
        root.addWidget(self.empty_state)

    def refresh(self) -> None:
        records = self.backup_manager.list_backups()
        self.table.setVisible(bool(records))
        self.empty_state.setVisible(not bool(records))
        self.table.setUpdatesEnabled(False)
        try:
            clear_table_clean(self.table)
            self.table.setRowCount(len(records))
            self.btn_undo.setEnabled(any(r.undoable and not r.is_baseline for r in records))

            for row_idx, rec in enumerate(records):
                ts_item = QTableWidgetItem(format_iso_short_fa(rec.created_at))
                ts_item.setTextAlignment(ABS_RIGHT)
                self.table.setItem(row_idx, 0, ts_item)

                op_wrap = QWidget()
                ol = QHBoxLayout(op_wrap)
                ol.setContentsMargins(6, 2, 6, 2)
                ol.setSpacing(6)
                if rec.is_baseline:
                    ol.addWidget(make_badge("پایه اولیه", "info"))
                op_text = rec.operation or rec.backup_id
                lbl = make_rtl_label(op_text, word_wrap=True)
                lbl.setToolTip(op_text)
                ol.addWidget(lbl, 1)
                self.table.setCellWidget(row_idx, 1, op_wrap)

                clients_txt = "، ".join(rec.clients) if rec.clients else "—"
                c_item = QTableWidgetItem(clients_txt)
                c_item.setTextAlignment(ABS_RIGHT)
                self.table.setItem(row_idx, 2, c_item)

                existed_cnt = sum(1 for f in rec.files if f.existed)
                cnt_item = QTableWidgetItem(fa_num(existed_cnt))
                cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.table.setItem(row_idx, 3, cnt_item)

                act_wrap = QWidget()
                al = QHBoxLayout(act_wrap)
                al.setContentsMargins(4, 2, 4, 2)
                al.setSpacing(6)

                btn_all = QPushButton("بازیابی کامل")
                btn_all.setProperty("compact", True)
                btn_all.setFixedWidth(104)
                btn_all.clicked.connect(
                    lambda _c=False, bid=rec.backup_id: self._confirm_restore(
                        bid, "", "همه کلاینت‌ها و فهرست قوانین"
                    )
                )
                al.addWidget(btn_all)

                for cid in rec.clients:
                    label = (
                        "Arman VPN" if cid == "arman_vpn"
                        else ("v2rayN" if cid == "v2rayn" else ("PattN" if cid == "pattn" else cid))
                    )
                    btn_c = QPushButton(label)
                    btn_c.setProperty("compact", True)
                    btn_c.setMinimumWidth(108 if cid == "arman_vpn" else 80)
                    btn_c.clicked.connect(
                        lambda _c=False, bid=rec.backup_id, c=cid, lbl_t=label: self._confirm_restore(
                            bid, c, lbl_t
                        )
                    )
                    al.addWidget(btn_c)
                al.addStretch()

                self.table.setCellWidget(row_idx, 4, act_wrap)
        finally:
            self.table.setUpdatesEnabled(True)

    def _on_undo(self) -> None:
        box = QMessageBox(self)
        box.setWindowTitle("بازگردانی آخرین تغییر")
        box.setText("تنظیمات کلاینت‌ها و قوانین به وضعیت پیش از آخرین تغییر برگردانده شود؟")
        box.setInformativeText("پیش از بازیابی، یک پشتیبان ایمن از وضعیت فعلی نیز ذخیره می‌شود.")
        ok_btn = box.addButton("بازگردانی", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("انصراف", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() == ok_btn:
            self.undo_requested.emit()

    def _confirm_restore(self, backup_id: str, client_id: str, target_label: str) -> None:
        box = QMessageBox(self)
        box.setWindowTitle("بازیابی نسخه پشتیبان")
        box.setText(f"پیکربندی {target_label} از نسخه {backup_id} بازیابی شود؟")
        box.setInformativeText("فایل‌های فعلی پیش از بازنویسی در پشتیبان جدید ذخیره می‌شوند.")
        ok_btn = box.addButton("بازیابی", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("انصراف", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() == ok_btn:
            self.restore_requested.emit(backup_id, client_id)

    def _on_export_zip(self) -> None:
        path_str, _ = QFileDialog.getSaveFileName(
            self,
            "ذخیره پشتیبان کامل",
            str(Path.home() / "vpn-bypass-full-backup.zip"),
            "فایل ZIP (*.zip)",
        )
        if not path_str:
            return
        self.export_requested.emit(path_str)
