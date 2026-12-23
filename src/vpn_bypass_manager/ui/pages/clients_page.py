"""VPN Clients operational status, capability matrix, per-client sync, and UAC restart page."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.models import ClientStatus
from vpn_bypass_manager.ui import fa_num
from vpn_bypass_manager.ui.widgets.components import (
    PageHeader,
    make_badge,
    make_divider,
    make_mono_label,
    make_status_dot,
)


class ClientsPage(QWidget):
    """Displays modular VPN client operational cards and safe management actions."""

    sync_client_requested = Signal(str)
    restart_client_requested = Signal(str)
    refresh_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        hdr = PageHeader(
            "کلاینت‌های VPN",
            "وضعیت نصب، حالت مسیریابی، قابلیت‌های پشتیبانی‌شده، همگام‌سازی و راه‌اندازی مجدد امن",
        )
        ref_btn = QPushButton("بروزرسانی وضعیت")
        ref_btn.clicked.connect(self.refresh_requested.emit)
        hdr.add_action(ref_btn)
        root.addWidget(hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.viewport().setAutoFillBackground(False)
        self.container = QWidget()
        self.container.setObjectName("ScrollBody")
        self.cards_lay = QVBoxLayout(self.container)
        self.cards_lay.setContentsMargins(0, 0, 2, 0)
        self.cards_lay.setSpacing(10)
        scroll.setWidget(self.container)
        root.addWidget(scroll, 1)

    def refresh(self, statuses: list[ClientStatus]) -> None:
        self.container.setUpdatesEnabled(False)
        try:
            while self.cards_lay.count():
                item = self.cards_lay.takeAt(0)
                w = item.widget()
                if w is not None:
                    w.setParent(None)
                    w.deleteLater()
            self._populate_cards(statuses)
        finally:
            self.container.setUpdatesEnabled(True)

    def _populate_cards(self, statuses: list[ClientStatus]) -> None:
        # Sort: supported installed first, then other installed, then not installed
        ordered = sorted(
            statuses,
            key=lambda s: (
                0 if (s.installed and s.supports_domain_bypass) else (1 if s.installed else 2),
                s.display_name.lower(),
            ),
        )

        for s in ordered:
            card = QFrame()
            card.setObjectName("Panel")
            lay = QVBoxLayout(card)
            lay.setContentsMargins(16, 13, 16, 13)
            lay.setSpacing(8)

            top = QHBoxLayout()
            top.setSpacing(8)
            dot_lvl = "ok" if s.connected else ("info" if s.running else "neutral")
            top.addWidget(make_status_dot(dot_lvl, 9))
            name = QLabel(s.display_name)
            name.setObjectName("SectionTitle")
            top.addWidget(name)

            if not s.installed:
                top.addWidget(make_badge("نصب‌نشده", "neutral"))
            else:
                if s.connected:
                    top.addWidget(make_badge(f"متصل ({s.active_mode or 'TUN'})", "ok"))
                elif s.running:
                    top.addWidget(make_badge("در حال اجرا", "info"))
                else:
                    top.addWidget(make_badge("متوقف", "neutral"))

                if s.supports_domain_bypass:
                    if s.restart_required:
                        top.addWidget(make_badge("نیاز به راه‌اندازی مجدد", "warn"))
                    elif s.in_sync and s.download_in_sync:
                        top.addWidget(make_badge("همگام", "ok"))
                    else:
                        top.addWidget(make_badge("ناهمگام", "warn"))
                    if s.elevated:
                        top.addWidget(make_badge("Administrator", "info"))
                else:
                    top.addWidget(make_badge("فقط شناسایی", "neutral"))

            top.addStretch()

            if s.installed and s.supports_domain_bypass:
                btn_sync = QPushButton("همگام‌سازی")
                btn_sync.setObjectName("PrimaryButton")
                btn_sync.clicked.connect(lambda _c=False, cid=s.client_id: self.sync_client_requested.emit(cid))
                top.addWidget(btn_sync)

                if s.running or s.restart_required:
                    rst_txt = "راه‌اندازی مجدد (UAC)" if s.elevated else "راه‌اندازی مجدد"
                    btn_rst = QPushButton(rst_txt)
                    btn_rst.clicked.connect(lambda _c=False, cid=s.client_id: self.restart_client_requested.emit(cid))
                    top.addWidget(btn_rst)

            lay.addLayout(top)

            if s.installed:
                lay.addWidget(make_divider())
                meta_row = QHBoxLayout()
                meta_row.setSpacing(14)
                if s.active_mode:
                    meta_row.addWidget(QLabel(f"حالت: \u2066{s.active_mode}\u2069"))
                if s.active_profile_name:
                    p_lbl = QLabel(f"پروفایل فعال: \u2066{s.active_profile_name}\u2069")
                    meta_row.addWidget(p_lbl)
                if s.supports_domain_bypass:
                    meta_row.addWidget(QLabel(f"قوانین دامنه: {fa_num(s.managed_rule_count)}"))
                if s.supports_process_bypass:
                    meta_row.addWidget(QLabel(f"برنامه‌های دانلود مستقیم: {fa_num(s.managed_download_app_count)}"))
                meta_row.addStretch()
                lay.addLayout(meta_row)

                if s.config_path or s.install_path:
                    p_row = QHBoxLayout()
                    p_row.setSpacing(6)
                    p_cap = QLabel("مسیر:")
                    p_cap.setObjectName("Muted")
                    p_val = make_mono_label(s.config_path or s.install_path)
                    p_val.setWordWrap(True)
                    p_row.addWidget(p_cap)
                    p_row.addWidget(p_val, 1)
                    lay.addLayout(p_row)

            if s.notes:
                n_lbl = QLabel("\u2067" + s.notes + "\u2069")
                n_lbl.setObjectName("Muted")
                n_lbl.setWordWrap(True)
                n_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                lay.addWidget(n_lbl)

            for w in s.warnings:
                w_box = QFrame()
                w_box.setObjectName("WarningBanner")
                wl = QHBoxLayout(w_box)
                wl.setContentsMargins(10, 6, 10, 6)
                w_lbl = QLabel(w)
                w_lbl.setObjectName("WarningText")
                w_lbl.setWordWrap(True)
                wl.addWidget(w_lbl)
                lay.addWidget(w_box)

            self.cards_lay.addWidget(card)

        self.cards_lay.addStretch()
