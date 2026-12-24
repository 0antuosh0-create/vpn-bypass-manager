"""Reusable dialogs for domain editing, batch entry, verification report, and UAC restart confirmation."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.models import DomainRule, DomainVerifyResult
from vpn_bypass_manager.core.validator import normalize_and_validate_domain, parse_domain_batch
from vpn_bypass_manager.ui import stage_label_fa
from vpn_bypass_manager.ui.widgets.components import make_badge as make_badge  # re-export
from vpn_bypass_manager.ui.widgets.components import make_rtl_label


class DomainEditDialog(QDialog):
    """Dialog to add or edit a single domain bypass rule."""

    def __init__(self, parent: QWidget | None = None, rule: DomainRule | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("ویرایش دامنه" if rule else "افزودن دامنه")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setMinimumWidth(440)
        self._rule = rule

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        lbl_dom = make_rtl_label("نام دامنه", "SecondaryText")
        self.domain_edit = QLineEdit(rule.domain if rule else "")
        self.domain_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.domain_edit.setPlaceholderText("example.com")
        self.error_lbl = make_rtl_label("", "ErrorText", word_wrap=True)
        self.error_lbl.hide()

        self.sub_check = QCheckBox("شامل همه زیردامنه‌ها (مثلاً www و api)")
        self.sub_check.setChecked(rule.include_subdomains if rule else True)

        self.enabled_check = QCheckBox("قانون فعال باشد")
        self.enabled_check.setChecked(rule.enabled if rule else True)

        lbl_label = make_rtl_label("توضیح یا برچسب (اختیاری)", "SecondaryText")
        self.label_edit = QLineEdit(rule.label if rule else "")
        self.label_edit.setPlaceholderText("مثلاً سامانه دانشگاه")

        layout.addWidget(lbl_dom)
        layout.addWidget(self.domain_edit)
        layout.addWidget(self.error_lbl)
        layout.addWidget(self.sub_check)
        layout.addWidget(self.enabled_check)
        layout.addWidget(lbl_label)
        layout.addWidget(self.label_edit)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        save_btn = QPushButton("ذخیره")
        save_btn.setObjectName("PrimaryButton")
        save_btn.clicked.connect(self._on_accept)
        cancel_btn = QPushButton("انصراف")
        cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(save_btn)
        layout.addLayout(btn_row)

    def _on_accept(self) -> None:
        val = normalize_and_validate_domain(self.domain_edit.text())
        if not val.valid:
            self.error_lbl.setText(val.error)
            self.error_lbl.show()
            return
        self.domain_edit.setText(val.normalized)
        self.accept()

    def values(self) -> tuple[str, bool, str, bool]:
        return (
            self.domain_edit.text().strip(),
            self.sub_check.isChecked(),
            self.label_edit.text().strip(),
            self.enabled_check.isChecked(),
        )


class BatchAddDialog(QDialog):
    """Dialog to add multiple domains at once."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("افزودن گروهی دامنه‌ها")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setMinimumSize(480, 380)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        hint = make_rtl_label("هر دامنه را در یک خط یا با ویرگول/نقطه‌ویرگول جداشده وارد کنید.", "Muted", word_wrap=True)
        self.text_edit = QPlainTextEdit()
        self.text_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.text_edit.setPlaceholderText("ems.sbu.ac.ir\nlms1.sbu.ac.ir\nportal.example.ir")

        self.sub_check = QCheckBox("شامل همه زیردامنه‌ها برای دامنه‌های این فهرست")
        self.sub_check.setChecked(True)

        lbl_label = make_rtl_label("برچسب مشترک (اختیاری)", "SecondaryText")
        self.label_edit = QLineEdit()
        self.label_edit.setPlaceholderText("مثلاً سامانه‌های دانشگاه")

        layout.addWidget(hint)
        layout.addWidget(self.text_edit)
        layout.addWidget(self.sub_check)
        layout.addWidget(lbl_label)
        layout.addWidget(self.label_edit)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        add_btn = QPushButton("افزودن دامنه‌ها")
        add_btn.setObjectName("PrimaryButton")
        add_btn.clicked.connect(self.accept)
        cancel_btn = QPushButton("انصراف")
        cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(add_btn)
        layout.addLayout(btn_row)

    def parsed_domains(self) -> list[str]:
        return parse_domain_batch(self.text_edit.toPlainText())


class VerifyResultsDialog(QDialog):
    """Displays honest 3-stage verification breakdown for a domain."""

    def __init__(
        self,
        domain: str,
        results: list[DomainVerifyResult],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"نتیجه بررسی مسیر — {domain}")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setMinimumSize(580, 390)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        title = make_rtl_label(f"گزارش بررسی سه‌مرحله‌ای برای دامنه: \u2066{domain}\u2069", "SectionTitle")
        layout.addWidget(title)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        container = QWidget()
        v = QVBoxLayout(container)
        v.setSpacing(10)

        if not results:
            empty = QLabel("کلاینت پشتیبانی‌شده و نصبی برای بررسی یافت نشد.")
            empty.setObjectName("Muted")
            v.addWidget(empty)
        else:
            for r in results:
                card = QFrame()
                card.setObjectName("Panel")
                cl = QVBoxLayout(card)
                cl.setContentsMargins(14, 12, 14, 12)
                cl.setSpacing(6)

                top = QHBoxLayout()
                cname = QLabel(r.client_id.replace("_", " ").upper())
                cname.setObjectName("SectionTitle")
                lbl_txt, badge_kind = stage_label_fa(r.stage)
                top.addWidget(cname)
                top.addStretch()
                top.addWidget(make_badge(lbl_txt, badge_kind))
                cl.addLayout(top)

                stage_line = QLabel(
                    f"۱) ذخیره در فایل: {'بله' if r.saved_in_config else 'خیر'}   |   "
                    f"۲) بارگذاری در کلاینت: {'بله' if r.loaded_by_client is True else ('خیر' if r.loaded_by_client is False else 'نامشخص')}   |   "
                    f"۳) مسیر مستقیم زنده: {'تأیید شد' if r.direct_route_verified is True else ('ناموفق' if r.direct_route_verified is False else 'بررسی‌نشده')}"
                )
                stage_line.setWordWrap(True)
                cl.addWidget(stage_line)

                summary = QLabel(r.summary)
                summary.setObjectName("SecondaryText")
                summary.setWordWrap(True)
                cl.addWidget(summary)

                extra_parts = []
                if r.local_interface_ip or r.remote_ip:
                    extra_parts.append(f"سوکت خروجی: {r.local_interface_ip} -> {r.remote_ip}")
                if r.dns_resolved_ips:
                    extra_parts.append(f"DNS IPv4: {', '.join(r.dns_resolved_ips)}")
                if r.dns_resolved_ipv6:
                    extra_parts.append(f"DNS IPv6: {', '.join(r.dns_resolved_ipv6)}")
                if r.subdomain_matched is not None:
                    extra_parts.append(f"تطبیق زیردامنه: {'بله' if r.subdomain_matched else 'خیر'}")
                if r.unrelated_via_vpn is not None:
                    extra_parts.append(f"سایر سایت‌ها از VPN: {'بله' if r.unrelated_via_vpn else 'خیر'}")
                if r.details:
                    extra_parts.append(r.details)

                if extra_parts:
                    det = QLabel(" | ".join(extra_parts))
                    det.setObjectName("Muted")
                    det.setWordWrap(True)
                    cl.addWidget(det)

                v.addWidget(card)

        v.addStretch()
        scroll.setWidget(container)
        layout.addWidget(scroll)

        close_row = QHBoxLayout()
        close_row.addStretch()
        btn = QPushButton("بستن")
        btn.setObjectName("PrimaryButton")
        btn.clicked.connect(self.accept)
        close_row.addWidget(btn)
        layout.addLayout(close_row)


class RestartConfirmDialog(QDialog):
    """Explicit confirmation explaining interruption and UAC prompt before restarting any VPN client."""

    def __init__(self, client_name: str, reason: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"راه‌اندازی مجدد {client_name}")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setMinimumWidth(450)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        q = make_rtl_label(f"{client_name} برای اعمال کامل تغییرات نیاز به راه‌اندازی مجدد دارد.", "SectionTitle", word_wrap=True)
        body = make_rtl_label(reason, "SecondaryText", word_wrap=True)

        note_box = QFrame()
        note_box.setObjectName("WarningBanner")
        nl = QVBoxLayout(note_box)
        nl.setContentsMargins(10, 8, 10, 8)
        note = make_rtl_label(
            "توجه: راه‌اندازی مجدد ممکن است اتصال‌های فعال شبکه یا دانلودهای در حال انجام را برای چند لحظه قطع کند. "
            "پس از اجرا، وضعیت هسته و همگام‌سازی قوانین به‌صورت خودکار بررسی می‌شود.",
            "WarningText",
            word_wrap=True,
        )
        nl.addWidget(note)

        layout.addWidget(q)
        layout.addWidget(body)
        layout.addWidget(note_box)

        row = QHBoxLayout()
        row.addStretch()
        no_btn = QPushButton("انصراف")
        no_btn.clicked.connect(self.reject)
        yes_btn = QPushButton(f"راه‌اندازی مجدد {client_name}")
        yes_btn.setObjectName("PrimaryButton")
        yes_btn.clicked.connect(self.accept)
        row.addWidget(no_btn)
        row.addWidget(yes_btn)
        layout.addLayout(row)
