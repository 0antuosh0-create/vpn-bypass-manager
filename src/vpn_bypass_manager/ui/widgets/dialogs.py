"""Reusable dialogs for domain editing, batch entry, verification report, and UAC restart confirmation."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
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

from vpn_bypass_manager.core.models import (
    DomainRule,
    DomainVerifyResult,
    ProfileSummary,
    RoutingPolicy,
)
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.validator import normalize_and_validate_domain, parse_domain_batch
from vpn_bypass_manager.ui import fa_num, stage_label_fa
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


class PolicyDialog(QDialog):
    """Add or edit a Multi-Outbound RoutingPolicy targeting a saved v2rayN/PattN profile by Remarks."""

    def __init__(
        self,
        registry: DomainRegistry,
        profiles_by_client: dict[str, list[ProfileSummary]],
        parent: QWidget | None = None,
        policy: RoutingPolicy | None = None,
    ) -> None:
        super().__init__(parent)
        self.registry = registry
        self.profiles_by_client = profiles_by_client
        self._policy = policy
        self.setWindowTitle("ویرایش سیاست چندخروجی" if policy else "افزودن سیاست چندخروجی")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setMinimumWidth(520)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        lbl_name = make_rtl_label("نام سیاست", "SecondaryText")
        self.name_edit = QLineEdit(policy.name if policy else "")
        self.name_edit.setPlaceholderText("مثلاً مسیر بازی یا سرویس هوش مصنوعی")
        layout.addWidget(lbl_name)
        layout.addWidget(self.name_edit)

        row_meta = QHBoxLayout()
        row_meta.setSpacing(10)
        type_col = QVBoxLayout()
        type_col.setSpacing(4)
        type_col.addWidget(make_rtl_label("نوع تطبیق", "SecondaryText"))
        self.type_combo = QComboBox()
        self.type_combo.addItem("دامنه (شامل زیردامنه‌ها)", "domain")
        self.type_combo.addItem("برنامه / فرآیند (TCP و UDP)", "process")
        if policy and policy.match_type == "process":
            self.type_combo.setCurrentIndex(1)
        type_col.addWidget(self.type_combo)

        client_col = QVBoxLayout()
        client_col.setSpacing(4)
        client_col.addWidget(make_rtl_label("کلاینت هدف", "SecondaryText"))
        self.client_combo = QComboBox()
        self.client_combo.addItem("هر دو (v2rayN و PattN)", "both")
        self.client_combo.addItem("فقط v2rayN", "v2rayn")
        self.client_combo.addItem("فقط PattN", "pattn")
        if policy:
            idx = self.client_combo.findData(policy.target_client)
            if idx >= 0:
                self.client_combo.setCurrentIndex(idx)
        client_col.addWidget(self.client_combo)

        row_meta.addLayout(type_col, 1)
        row_meta.addLayout(client_col, 1)
        layout.addLayout(row_meta)

        self.targets_lbl = make_rtl_label("مقاصد (هر مورد در یک خط یا با ویرگول)", "SecondaryText")
        self.targets_edit = QPlainTextEdit()
        self.targets_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.targets_edit.setFixedHeight(86)
        if policy:
            self.targets_edit.setPlainText("\n".join(policy.targets))
        layout.addWidget(self.targets_lbl)
        layout.addWidget(self.targets_edit)

        lbl_srv = make_rtl_label("سرور خروجی (فقط نام Remarks — بدون ذخیره رمز یا آدرس)", "SecondaryText")
        layout.addWidget(lbl_srv)

        self.profile_search = QLineEdit()
        self.profile_search.setPlaceholderText("فیلتر در نام سرورهای موجود…")
        self.profile_search.setClearButtonEnabled(True)
        layout.addWidget(self.profile_search)

        self.profile_combo = QComboBox()
        self.profile_combo.setEditable(True)
        self.profile_combo.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        if policy:
            self.profile_combo.setEditText(policy.outbound_remark)
        layout.addWidget(self.profile_combo)

        self.status_banner = QFrame()
        self.status_banner.setObjectName("InfoBanner")
        sb_lay = QVBoxLayout(self.status_banner)
        sb_lay.setContentsMargins(10, 7, 10, 7)
        self.status_lbl = make_rtl_label("", "InfoText", word_wrap=True)
        sb_lay.addWidget(self.status_lbl)
        self.status_banner.hide()
        layout.addWidget(self.status_banner)

        self.overlap_banner = QFrame()
        self.overlap_banner.setObjectName("WarningBanner")
        ob_lay = QVBoxLayout(self.overlap_banner)
        ob_lay.setContentsMargins(10, 7, 10, 7)
        self.overlap_lbl = make_rtl_label("", "WarningText", word_wrap=True)
        ob_lay.addWidget(self.overlap_lbl)
        self.overlap_banner.hide()
        layout.addWidget(self.overlap_banner)

        self.error_lbl = make_rtl_label("", "ErrorText", word_wrap=True)
        self.error_lbl.hide()
        layout.addWidget(self.error_lbl)

        self.enabled_check = QCheckBox("سیاست فعال باشد")
        self.enabled_check.setChecked(policy.enabled if policy else True)
        layout.addWidget(self.enabled_check)

        arman_note = make_rtl_label(
            "توجه: Arman VPN فقط از مسیر مستقیم/VPN پشتیبانی می‌کند و در مسیریابی چندخروجی شرکت ندارد.",
            "Muted",
            word_wrap=True,
        )
        layout.addWidget(arman_note)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        cancel_btn = QPushButton("انصراف")
        cancel_btn.clicked.connect(self.reject)
        self.save_btn = QPushButton("ذخیره سیاست")
        self.save_btn.setObjectName("PrimaryButton")
        self.save_btn.clicked.connect(self._on_accept)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(self.save_btn)
        layout.addLayout(btn_row)

        self.type_combo.currentIndexChanged.connect(self._on_type_changed)
        self.client_combo.currentIndexChanged.connect(self._refresh_profile_items)
        self.profile_search.textChanged.connect(self._refresh_profile_items)
        self.profile_combo.currentTextChanged.connect(self._update_hints)
        self.targets_edit.textChanged.connect(self._update_hints)

        self._on_type_changed()
        self._refresh_profile_items()
        if policy:
            self._select_remark_or_keep(policy.outbound_remark)
        self._update_hints()

    def _on_type_changed(self) -> None:
        mtype = str(self.type_combo.currentData() or "domain")
        if mtype == "domain":
            self.targets_lbl.setText("دامنه‌ها (هر مورد در یک خط یا با ویرگول)")
            self.targets_edit.setPlaceholderText("chatgpt.com\nclaude.ai")
        else:
            self.targets_lbl.setText("برنامه‌ها یا مسیر فایل exe (در حالت TUN — TCP/UDP)")
            self.targets_edit.setPlaceholderText("game.exe\nC:/Games/App/client.exe")
        self._update_hints()

    def _scoped_profiles(self) -> list[ProfileSummary]:
        tclient = str(self.client_combo.currentData() or "both")
        clients = ("v2rayn", "pattn") if tclient == "both" else (tclient,)
        merged: dict[str, ProfileSummary] = {}
        for cid in clients:
            for p in self.profiles_by_client.get(cid, []):
                prev = merged.get(p.remarks)
                if prev is None:
                    merged[p.remarks] = ProfileSummary(
                        index_id=p.index_id,
                        remarks=p.remarks,
                        config_type=p.config_type,
                        sub_id=p.sub_id,
                        client_id=cid,
                        duplicate_count=p.duplicate_count,
                    )
                else:
                    # Preserve worst duplicate count across clients
                    if p.duplicate_count > prev.duplicate_count:
                        prev.duplicate_count = p.duplicate_count
        return sorted(merged.values(), key=lambda x: x.remarks.lower())

    def _current_raw_remark(self) -> str:
        idx = self.profile_combo.currentIndex()
        if idx >= 0 and self.profile_combo.itemText(idx) == self.profile_combo.currentText():
            data = self.profile_combo.itemData(idx)
            if isinstance(data, str) and data:
                return data
        return self.profile_combo.currentText().strip()

    def _select_remark_or_keep(self, remark: str) -> None:
        for i in range(self.profile_combo.count()):
            if self.profile_combo.itemData(i) == remark:
                self.profile_combo.setCurrentIndex(i)
                return
        self.profile_combo.setEditText(remark)

    def _refresh_profile_items(self) -> None:
        prev_remark = self._current_raw_remark()
        query = self.profile_search.text().strip().lower()
        profs = self._scoped_profiles()
        self.profile_combo.blockSignals(True)
        self.profile_combo.clear()
        for p in profs:
            if query and query not in p.remarks.lower() and query not in p.protocol_label.lower():
                continue
            label = f"{p.remarks}  •  {p.protocol_label}"
            if p.is_duplicate:
                label += f"  [تکراری ×{fa_num(p.duplicate_count)}]"
            self.profile_combo.addItem(label, p.remarks)
        if prev_remark:
            self._select_remark_or_keep(prev_remark)
        self.profile_combo.blockSignals(False)
        self._update_hints()

    def _parse_targets_raw(self) -> list[str]:
        raw = self.targets_edit.toPlainText().replace("،", ",").replace(";", ",").replace("\n", ",")
        return [x.strip() for x in raw.split(",") if x.strip()]

    def _duplicate_state(self, remark: str) -> tuple[bool, bool, str]:
        """Return (is_dup_pattn, is_dup_v2rayn, detail_fa)."""
        tclient = str(self.client_combo.currentData() or "both")
        clients = ("v2rayn", "pattn") if tclient == "both" else (tclient,)
        dup_pattn = False
        dup_v2 = False
        msgs: list[str] = []
        for cid in clients:
            matches = [p for p in self.profiles_by_client.get(cid, []) if p.remarks == remark]
            dup_cnt = max(len(matches), max((m.duplicate_count for m in matches), default=1))
            if matches and dup_cnt > 1:
                if cid == "pattn":
                    dup_pattn = True
                    msgs.append(
                        f"نام «{remark}» در PattN {fa_num(dup_cnt)} بار تکرار شده است؛ "
                        "PattN نام‌های تکراری را رد می‌کند. لطفاً سرور دیگری با نام یکتا انتخاب کنید."
                    )
                else:
                    dup_v2 = True
                    msgs.append(
                        f"هشدار: نام «{remark}» در v2rayN {fa_num(dup_cnt)} بار تکرار شده است "
                        "(v2rayN ممکن است اولین سرور هم‌نام را انتخاب کند)."
                    )
        return dup_pattn, dup_v2, " ".join(msgs)

    def _update_hints(self) -> None:
        remark = self._current_raw_remark()
        tclient = str(self.client_combo.currentData() or "both")
        clients = ("v2rayn", "pattn") if tclient == "both" else (tclient,)
        dup_pattn, dup_v2, dup_msg = self._duplicate_state(remark) if remark else (False, False, "")

        # Profile existence / duplicate notice
        if remark and (dup_pattn or dup_v2):
            self.status_banner.setObjectName("ErrorBanner" if dup_pattn else "WarningBanner")
            self.status_lbl.setObjectName("ErrorText" if dup_pattn else "WarningText")
            self.status_banner.style().unpolish(self.status_banner)
            self.status_banner.style().polish(self.status_banner)
            self.status_lbl.style().unpolish(self.status_lbl)
            self.status_lbl.style().polish(self.status_lbl)
            self.status_lbl.setText(dup_msg)
            self.status_banner.show()
        elif remark:
            missing_in = [
                ("v2rayN" if cid == "v2rayn" else "PattN")
                for cid in clients
                if not any(p.remarks == remark for p in self.profiles_by_client.get(cid, []))
            ]
            if missing_in and any(self.profiles_by_client.get(cid) for cid in clients):
                self.status_banner.setObjectName("InfoBanner")
                self.status_lbl.setObjectName("InfoText")
                self.status_banner.style().unpolish(self.status_banner)
                self.status_banner.style().polish(self.status_banner)
                self.status_lbl.style().unpolish(self.status_lbl)
                self.status_lbl.style().polish(self.status_lbl)
                self.status_lbl.setText(
                    f"سرور «{remark}» در {', '.join(missing_in)} یافت نشد؛ تا زمان وجود آن، قانون برای آن کلاینت رد می‌شود."
                )
                self.status_banner.show()
            else:
                self.status_banner.hide()
        else:
            self.status_banner.hide()

        self.save_btn.setEnabled(not dup_pattn)

        # Calm inline overlap hint with Direct bypass rules
        mtype = str(self.type_combo.currentData() or "domain")
        raw_targets = self._parse_targets_raw()
        if raw_targets:
            probe = RoutingPolicy(
                name="probe",
                match_type=mtype,
                targets=raw_targets,
                outbound_remark=remark or "probe",
                target_client=tclient,
            )
            overlaps = self.registry.find_policy_direct_overlaps(probe)
            if overlaps:
                preview = "، ".join(overlaps[:4]) + (" …" if len(overlaps) > 4 else "")
                self.overlap_lbl.setText(
                    f"هم‌پوشانی با استثنای مستقیم ({preview}): "
                    "اولویت با سیاست چندخروجی است و این موارد به‌جای مسیر مستقیم از سرور انتخابی عبور می‌کنند."
                )
                self.overlap_banner.show()
            else:
                self.overlap_banner.hide()
        else:
            self.overlap_banner.hide()

    def _on_accept(self) -> None:
        self.error_lbl.hide()
        remark = self._current_raw_remark()
        if not remark:
            self.error_lbl.setText("لطفاً یک سرور خروجی (Remarks) انتخاب کنید.")
            self.error_lbl.show()
            return
        dup_pattn, _dup_v2, dup_msg = self._duplicate_state(remark)
        if dup_pattn:
            self.error_lbl.setText(dup_msg)
            self.error_lbl.show()
            return
        raw_targets = self._parse_targets_raw()
        if not raw_targets:
            self.error_lbl.setText("حداقل یک دامنه یا نام برنامه معتبر وارد کنید.")
            self.error_lbl.show()
            return
        mtype = str(self.type_combo.currentData() or "domain")
        if mtype == "domain":
            for tok in raw_targets:
                val = normalize_and_validate_domain(tok)
                if not val.valid:
                    self.error_lbl.setText(f"دامنه نامعتبر ({tok}): {val.error}")
                    self.error_lbl.show()
                    return
        self.accept()

    def values(self) -> tuple[str, str, list[str], str, str, bool]:
        return (
            self.name_edit.text().strip(),
            str(self.type_combo.currentData() or "domain"),
            self._parse_targets_raw(),
            self._current_raw_remark(),
            str(self.client_combo.currentData() or "both"),
            self.enabled_check.isChecked(),
        )
