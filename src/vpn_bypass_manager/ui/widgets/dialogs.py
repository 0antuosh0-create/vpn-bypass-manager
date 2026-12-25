"""Reusable dialogs for domain editing, batch entry, verification report, and UAC restart confirmation."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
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
    """Simple 1-2-3 dialog to route specific websites or apps through a saved v2rayN/PattN server."""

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
        self._user_edited_name = bool(policy and policy.name.strip())
        self.setWindowTitle("ویرایش سیاست چندخروجی" if policy else "افزودن سیاست چندخروجی")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setMinimumWidth(500)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        # Step 1: What to route (inline segmented toggle)
        step1_col = QVBoxLayout()
        step1_col.setSpacing(5)
        step1_col.addWidget(make_rtl_label("۱. چه چیزی را از سرور دیگر عبور می‌دهید؟", "SecondaryText"))
        seg_row = QHBoxLayout()
        seg_bar = QFrame()
        seg_bar.setObjectName("SegmentedBar")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(3, 3, 3, 3)
        seg_lay.setSpacing(3)
        self.type_group = QButtonGroup(self)
        self.type_group.setExclusive(True)
        self.btn_type_domain = QPushButton("وب‌سایت / دامنه")
        self.btn_type_domain.setObjectName("SegBtn")
        self.btn_type_domain.setCheckable(True)
        self.btn_type_process = QPushButton("برنامه / فایل exe")
        self.btn_type_process.setObjectName("SegBtn")
        self.btn_type_process.setCheckable(True)
        self.type_group.addButton(self.btn_type_domain, 0)
        self.type_group.addButton(self.btn_type_process, 1)
        if policy and policy.match_type == "process":
            self.btn_type_process.setChecked(True)
        else:
            self.btn_type_domain.setChecked(True)
        seg_lay.addWidget(self.btn_type_domain)
        seg_lay.addWidget(self.btn_type_process)
        seg_row.addWidget(seg_bar)
        seg_row.addStretch()
        step1_col.addLayout(seg_row)
        layout.addLayout(step1_col)

        # Step 2: Targets + optional .exe browse button
        step2_col = QVBoxLayout()
        step2_col.setSpacing(5)
        t_hdr = QHBoxLayout()
        self.targets_lbl = make_rtl_label("۲. کدام سایت‌ها؟", "SecondaryText")
        t_hdr.addWidget(self.targets_lbl, 1)
        self.btn_browse_exe = QPushButton("انتخاب فایل .exe…")
        self.btn_browse_exe.setProperty("compact", True)
        self.btn_browse_exe.clicked.connect(self._on_browse_exe)
        self.btn_browse_exe.hide()
        t_hdr.addWidget(self.btn_browse_exe)
        step2_col.addLayout(t_hdr)

        self.targets_edit = QPlainTextEdit()
        self.targets_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.targets_edit.setFixedHeight(78)
        if policy:
            self.targets_edit.setPlainText("\n".join(policy.targets))
        step2_col.addWidget(self.targets_edit)
        layout.addLayout(step2_col)

        # Step 3: Target server picker (searchable, secret-free Remarks)
        step3_col = QVBoxLayout()
        step3_col.setSpacing(5)
        step3_col.addWidget(make_rtl_label("۳. از کدام سرور عبور کند؟ (فقط نام سرور / Remarks)", "SecondaryText"))
        self.profile_search = QLineEdit()
        self.profile_search.setPlaceholderText("جست‌وجو در سرورها…")
        self.profile_search.setClearButtonEnabled(True)
        step3_col.addWidget(self.profile_search)

        self.profile_combo = QComboBox()
        self.profile_combo.setEditable(True)
        self.profile_combo.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.profile_combo.lineEdit().setPlaceholderText("نام دقیق سرور (Remarks)")
        if policy:
            self.profile_combo.setEditText(policy.outbound_remark)
        step3_col.addWidget(self.profile_combo)

        self.empty_profiles_lbl = make_rtl_label(
            "فهرست سروری از v2rayN/PattN خوانده نشد؛ نام Remarks را دستی وارد کنید یا بعداً بروزرسانی بزنید.",
            "Muted",
            word_wrap=True,
        )
        self.empty_profiles_lbl.hide()
        step3_col.addWidget(self.empty_profiles_lbl)
        layout.addLayout(step3_col)

        # Optional Name + Target Client row (auto-fills sensible name if left blank)
        meta_row = QHBoxLayout()
        meta_row.setSpacing(10)
        name_col = QVBoxLayout()
        name_col.setSpacing(4)
        name_col.addWidget(make_rtl_label("نام دلخواه (اختیاری)", "Muted"))
        self.name_edit = QLineEdit(policy.name if policy else "")
        self.name_edit.setPlaceholderText("اگر خالی بماند، خودکار نام‌گذاری می‌شود")
        name_col.addWidget(self.name_edit)

        client_col = QVBoxLayout()
        client_col.setSpacing(4)
        client_col.addWidget(make_rtl_label("کلاینت هدف", "Muted"))
        self.client_combo = QComboBox()
        self.client_combo.addItem("هر دو (v2rayN و PattN)", "both")
        self.client_combo.addItem("فقط v2rayN", "v2rayn")
        self.client_combo.addItem("فقط PattN", "pattn")
        if policy:
            idx = self.client_combo.findData(policy.target_client)
            if idx >= 0:
                self.client_combo.setCurrentIndex(idx)
        client_col.addWidget(self.client_combo)

        meta_row.addLayout(name_col, 3)
        meta_row.addLayout(client_col, 2)
        layout.addLayout(meta_row)

        # Calm inline feedback banners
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

        btn_row = QHBoxLayout()
        arman_note = make_rtl_label("Arman VPN چندخروجی ندارد.", "Muted")
        btn_row.addWidget(arman_note)
        btn_row.addStretch()
        cancel_btn = QPushButton("انصراف")
        cancel_btn.clicked.connect(self.reject)
        self.save_btn = QPushButton("ذخیره سیاست")
        self.save_btn.setObjectName("PrimaryButton")
        self.save_btn.clicked.connect(self._on_accept)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(self.save_btn)
        layout.addLayout(btn_row)

        self.type_group.idClicked.connect(lambda _i: self._on_type_changed())
        self.client_combo.currentIndexChanged.connect(self._refresh_profile_items)
        self.profile_search.textChanged.connect(self._refresh_profile_items)
        self.profile_combo.currentTextChanged.connect(self._update_hints)
        self.targets_edit.textChanged.connect(self._update_hints)
        self.name_edit.textEdited.connect(lambda _t: setattr(self, "_user_edited_name", True))

        self._on_type_changed()
        self._refresh_profile_items()
        if policy:
            self._select_remark_or_keep(policy.outbound_remark)
        self._update_hints()

    def match_type(self) -> str:
        return "process" if self.type_group.checkedId() == 1 else "domain"

    def _on_browse_exe(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            "انتخاب فایل اجرایی برنامه",
            "",
            "برنامه‌های ویندوز (*.exe);;همه فایل‌ها (*.*)",
        )
        if not path_str:
            return
        norm = path_str.replace("\\", "/")
        existing = self._parse_targets_raw()
        if norm.lower() not in {x.lower() for x in existing}:
            existing.append(norm)
            self.targets_edit.setPlainText("\n".join(existing))

    def _on_type_changed(self) -> None:
        mtype = self.match_type()
        if mtype == "domain":
            self.targets_lbl.setText("۲. کدام وب‌سایت‌ها؟ (هر مورد در یک خط)")
            self.targets_edit.setPlaceholderText("spotify.com\nopenai.com")
            self.btn_browse_exe.hide()
        else:
            self.targets_lbl.setText("۲. کدام برنامه‌ها؟ (فقط در حالت TUN — TCP و UDP)")
            self.targets_edit.setPlaceholderText("REPO.exe\nC:/Games/App/client.exe")
            self.btn_browse_exe.show()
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
                elif p.duplicate_count > prev.duplicate_count:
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
        self.empty_profiles_lbl.setVisible(not profs and not query)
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
        """Parse targets cleanly without breaking Windows file paths that contain commas."""
        text = self.targets_edit.toPlainText()
        if self.match_type() == "domain":
            raw = text.replace("،", ",").replace(";", ",").replace("\n", ",")
            return [x.strip() for x in raw.split(",") if x.strip()]
        out: list[str] = []
        for line in text.replace(";", "\n").splitlines():
            tok = line.strip()
            if not tok:
                continue
            # Never split drive paths (e.g., E:\MovedFromC\god, please\app.exe) on commas
            if ":/" in tok or ":\\" in tok:
                out.append(tok)
            else:
                for part in tok.replace("،", ",").split(","):
                    p = part.strip()
                    if p:
                        out.append(p)
        return out

    def _suggest_name(self, targets: list[str], remark: str) -> str:
        if targets:
            first = targets[0].replace("\\", "/")
            if "/" in first:
                return first.rsplit("/", 1)[-1]
            return first
        return remark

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
                        f"نام «{remark}» در PattN {fa_num(dup_cnt)} بار تکراری است؛ سرور دیگری انتخاب کنید."
                    )
                else:
                    dup_v2 = True
                    msgs.append(
                        f"نام «{remark}» در v2rayN {fa_num(dup_cnt)} بار تکراری است (اولین هم‌نام انتخاب می‌شود)."
                    )
        return dup_pattn, dup_v2, " ".join(msgs)

    def _update_hints(self) -> None:
        remark = self._current_raw_remark()
        tclient = str(self.client_combo.currentData() or "both")
        clients = ("v2rayn", "pattn") if tclient == "both" else (tclient,)
        dup_pattn, dup_v2, dup_msg = self._duplicate_state(remark) if remark else (False, False, "")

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
                    f"در {', '.join(missing_in)} یافت نشد؛ تا زمان اضافه شدن سرور رد می‌شود."
                )
                self.status_banner.show()
            else:
                self.status_banner.hide()
        else:
            self.status_banner.hide()

        self.save_btn.setEnabled(not dup_pattn)

        mtype = self.match_type()
        raw_targets = self._parse_targets_raw()
        if not self._user_edited_name:
            suggested = self._suggest_name(raw_targets, remark)
            self.name_edit.setPlaceholderText(
                f"پیش‌فرض: {suggested}" if suggested else "اگر خالی بماند، خودکار نام‌گذاری می‌شود"
            )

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
                    f"هم‌پوشانی با استثنای مستقیم ({preview}) — اولویت با این سیاست است و از سرور انتخابی عبور می‌کند."
                )
                self.overlap_banner.show()
            else:
                self.overlap_banner.hide()
        else:
            self.overlap_banner.hide()

    def _on_accept(self) -> None:
        self.error_lbl.hide()
        remark = self._current_raw_remark()
        raw_targets = self._parse_targets_raw()
        if not raw_targets:
            self.error_lbl.setText("حداقل یک دامنه یا نام برنامه وارد کنید.")
            self.error_lbl.show()
            return
        mtype = self.match_type()
        if mtype == "domain":
            for tok in raw_targets:
                val = normalize_and_validate_domain(tok)
                if not val.valid:
                    self.error_lbl.setText(f"دامنه نامعتبر ({tok}): {val.error}")
                    self.error_lbl.show()
                    return
        if not remark:
            self.error_lbl.setText("لطفاً یک سرور خروجی (Remarks) انتخاب کنید.")
            self.error_lbl.show()
            return
        dup_pattn, _dup_v2, dup_msg = self._duplicate_state(remark)
        if dup_pattn:
            self.error_lbl.setText(dup_msg)
            self.error_lbl.show()
            return
        self.accept()

    def values(self) -> tuple[str, str, list[str], str, str, bool]:
        targets = self._parse_targets_raw()
        remark = self._current_raw_remark()
        name = self.name_edit.text().strip() or self._suggest_name(targets, remark)
        return (
            name,
            self.match_type(),
            targets,
            remark,
            str(self.client_combo.currentData() or "both"),
            self.enabled_check.isChecked(),
        )
