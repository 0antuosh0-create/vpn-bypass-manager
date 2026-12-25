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
    EmptyState,
    PageHeader,
    make_badge,
    make_divider,
    make_mono_label,
    make_rtl_label,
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
        root.setContentsMargins(28, 20, 28, 18)
        root.setSpacing(14)

        hdr = PageHeader(
            "کلاینت‌های VPN",
            "وضعیت نصب، حالت مسیریابی، قابلیت‌های پشتیبانی‌شده، همگام‌سازی و راه‌اندازی مجدد امن",
            help_body="دو تا VPN هم‌زمان روی TUN مثل دو تا راننده پشت یه فرمونه؛ یکی رو از Tray ببند تا جاده صاف شه.",
            help_tip="وقتی تغییرات فایل روی v2rayN یا PattN ذخیره بشه، فقط یک‌بار ری‌استارت لازم داری تا هسته قوانین تازه رو بخونه.",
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
        if not statuses:
            self.cards_lay.addWidget(
                EmptyState(
                    "کلاینت VPN شناسایی نشد",
                    "مسیر نصب Arman VPN، v2rayN یا PattN را در تنظیمات بررسی کنید، سپس «بروزرسانی وضعیت» را بزنید.",
                    icon="clients",
                )
            )
            self.cards_lay.addStretch()
            return
        # Sort: supported installed first, then other installed, then not installed
        from vpn_bypass_manager.core.sync_engine import detect_dual_tun_conflicts

        tun_conflict_names = set(detect_dual_tun_conflicts(statuses))
        ordered = sorted(
            statuses,
            key=lambda s: (
                0 if (s.installed and s.supports_domain_bypass) else (1 if s.installed else 2),
                s.display_name.lower(),
            ),
        )

        for s in ordered:
            card = QFrame()
            card.setObjectName("ClientCard")
            card.setProperty(
                "state",
                "connected" if s.connected else ("running" if s.running else "off"),
            )
            lay = QVBoxLayout(card)
            lay.setContentsMargins(16, 13, 16, 13)
            lay.setSpacing(8)

            top = QHBoxLayout()
            top.setSpacing(8)
            dot_lvl = "ok" if s.connected else ("info" if s.running else "neutral")
            top.addWidget(make_status_dot(dot_lvl, 9))
            name = make_rtl_label(s.display_name, "SectionTitle")
            top.addWidget(name)

            if not s.installed:
                top.addWidget(
                    make_badge(
                        "نصب‌نشده",
                        "neutral",
                        tooltip="فایل‌های این کلاینت در مسیرهای شناخته‌شده یا مسیر تنظیم‌شده پیدا نشد.",
                    )
                )
            else:
                if s.connected:
                    top.addWidget(make_badge(f"متصل ({s.active_mode or 'TUN'})", "ok"))
                    if s.display_name in tun_conflict_names and (s.active_mode or "").upper() == "TUN":
                        top.addWidget(
                            make_badge(
                                "تداخل TUN",
                                "warn",
                                tooltip="بیش از یک کلاینت VPN هم‌زمان در حالت TUN متصل است؛ این موضوع می‌تواند باعث تداخل مسیر پیش‌فرض یا نشت DNS شود.",
                            )
                        )
                elif s.running:
                    top.addWidget(
                        make_badge(
                            "در حال اجرا",
                            "info",
                            tooltip="فرآیند کلاینت باز است اما تونل فعال گزارش نشده است.",
                        )
                    )
                else:
                    top.addWidget(make_badge("متوقف", "neutral"))

                if s.supports_domain_bypass:
                    if s.restart_required:
                        top.addWidget(
                            make_badge(
                                "نیاز به راه‌اندازی مجدد",
                                "warn",
                                tooltip="قوانین در فایل ذخیره شده‌اند؛ برای اعمال زنده، راه‌اندازی مجدد کلاینت لازم است.",
                            )
                        )
                    elif s.in_sync and s.download_in_sync:
                        top.addWidget(
                            make_badge(
                                "همگام",
                                "ok",
                                tooltip="فایل پیکربندی کلاینت دقیقاً با فهرست قوانین و برنامه‌های دانلود این برنامه مطابقت دارد.",
                            )
                        )
                    else:
                        top.addWidget(
                            make_badge(
                                "ناهمگام",
                                "warn",
                                tooltip="بین فهرست قوانین این برنامه و فایل پیکربندی کلاینت مغایرت وجود دارد؛ «همگام‌سازی» را بزنید.",
                            )
                        )
                    if s.elevated:
                        top.addWidget(
                            make_badge(
                                "Administrator",
                                "info",
                                tooltip="کلاینت با دسترسی مدیر اجرا شده است؛ راه‌اندازی مجدد از طریق UAC انجام می‌شود.",
                            )
                        )
                else:
                    top.addWidget(make_badge("فقط شناسایی", "neutral"))

            top.addStretch()

            if s.installed and s.supports_domain_bypass:
                btn_sync = QPushButton("همگام‌سازی")
                btn_sync.setObjectName("PrimaryButton")
                btn_sync.setToolTip("ذخیره قوانین دامنه و مسیریابی دانلود در پیکربندی این کلاینت (با پشتیبان خودکار)")
                btn_sync.clicked.connect(lambda _c=False, cid=s.client_id: self.sync_client_requested.emit(cid))
                top.addWidget(btn_sync)

                if s.running or s.restart_required:
                    rst_txt = "راه‌اندازی مجدد (UAC)" if s.elevated else "راه‌اندازی مجدد"
                    btn_rst = QPushButton(rst_txt)
                    btn_rst.setToolTip("ممکن است اتصال‌های فعال برای چند لحظه قطع شوند؛ پس از اجرا، وضعیت هسته بررسی می‌شود.")
                    btn_rst.clicked.connect(lambda _c=False, cid=s.client_id: self.restart_client_requested.emit(cid))
                    top.addWidget(btn_rst)

            lay.addLayout(top)

            if s.installed:
                lay.addWidget(make_divider())
                meta_row = QHBoxLayout()
                meta_row.setSpacing(10)
                if s.supports_domain_bypass:
                    meta_row.addWidget(
                        make_badge(
                            "استثنای دامنه",
                            "info",
                            tooltip="این کلاینت می‌تواند دامنه‌های فهرست‌شده را بدون عبور از تونل VPN باز کند.",
                        )
                    )
                if s.supports_process_bypass:
                    meta_row.addWidget(
                        make_badge(
                            "مسیریابی فرآیند",
                            "info",
                            tooltip="در حالت TUN، ترافیک TCP/UDP برنامه‌های دانلود مشخص‌شده مستقیم مسیریابی می‌شود.",
                        )
                    )
                if s.active_mode:
                    meta_row.addWidget(make_rtl_label(f"حالت: \u2066{s.active_mode}\u2069"))
                if s.active_profile_name:
                    prof_txt = (
                        f"\u2066{s.active_profile_name}\u2069"
                        if s.active_profile_name.isascii()
                        else s.active_profile_name
                    )
                    p_lbl = make_rtl_label(f"پروفایل فعال: {prof_txt}")
                    meta_row.addWidget(p_lbl)
                if s.supports_domain_bypass:
                    meta_row.addWidget(make_rtl_label(f"قوانین دامنه: {fa_num(s.managed_rule_count)}"))
                if s.supports_process_bypass:
                    meta_row.addWidget(make_rtl_label(f"برنامه‌های دانلود مستقیم: {fa_num(s.managed_download_app_count)}"))
                meta_row.addStretch()
                lay.addLayout(meta_row)

                if s.config_path or s.install_path:
                    p_row = QHBoxLayout()
                    p_row.setSpacing(6)
                    p_cap = make_rtl_label("مسیر:", "Muted")
                    p_val = make_mono_label(s.config_path or s.install_path, align_right=True)
                    p_val.setWordWrap(True)
                    p_row.addWidget(p_cap)
                    p_row.addWidget(p_val, 1)
                    lay.addLayout(p_row)

            if s.notes:
                n_lbl = QLabel("\u2067" + s.notes + "\u2069")
                n_lbl.setObjectName("Muted")
                n_lbl.setWordWrap(True)
                n_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
                lay.addWidget(n_lbl)

            for w in s.warnings:
                w_box = QFrame()
                w_box.setObjectName("WarningBanner")
                wl = QHBoxLayout(w_box)
                wl.setContentsMargins(10, 6, 10, 6)
                w_lbl = make_rtl_label(w, "WarningText", word_wrap=True)
                wl.addWidget(w_lbl)
                lay.addWidget(w_box)

            self.cards_lay.addWidget(card)

        self.cards_lay.addStretch()
