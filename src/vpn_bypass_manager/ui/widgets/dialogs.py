"""Reusable dialogs for domain editing, batch entry, verification report, and UAC restart confirmation."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QFontMetrics, QKeySequence, QPainter, QPen, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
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
from vpn_bypass_manager.ui.theme import get_palette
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


_ROLE_IS_HEADER = Qt.ItemDataRole.UserRole + 1
_ROLE_HEADER_COUNT = Qt.ItemDataRole.UserRole + 2
_ROLE_PROTO = Qt.ItemDataRole.UserRole + 3
_ROLE_DUP_COUNT = Qt.ItemDataRole.UserRole + 4


class _ServerListDelegate(QStyledItemDelegate):
    """Lightweight owner-drawn delegate for PolicyDialog's server list (zero per-row QWidgets)."""

    def __init__(self, theme_name: str, font_family: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._palette = get_palette(theme_name)
        self._f_hdr = QFont(font_family) if font_family else QFont()
        self._f_hdr.setPointSize(8)
        self._f_hdr.setBold(True)
        self._f_name = QFont(font_family) if font_family else QFont()
        self._f_name.setPointSize(9)
        self._f_badge = QFont(font_family) if font_family else QFont()
        self._f_badge.setPointSize(7)
        self._f_badge.setBold(True)

    def paint(
        self,
        painter: QPainter,
        option: QStyleOptionViewItem,
        index,
    ) -> None:
        p = self._palette
        rect = QRectF(option.rect)
        is_header = bool(index.data(_ROLE_IS_HEADER))

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        if is_header:
            hr = rect.adjusted(2.0, 2.0, -2.0, -1.0)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(p["surface_alt"]))
            painter.drawRoundedRect(hr, 4.0, 4.0)
            painter.setPen(QPen(QColor(p["hairline"]), 1.0))
            painter.drawLine(hr.bottomLeft(), hr.bottomRight())

            label = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
            cnt = int(index.data(_ROLE_HEADER_COUNT) or 0)
            # Wrap in RLI/PDI so RTL count order renders as "۳۱ سرور" even inside AlignLeft rect
            cnt_txt = f"\u2067{fa_num(cnt)} سرور\u2069"

            painter.setFont(self._f_hdr)
            fm_cnt = QFontMetrics(self._f_badge)
            cnt_w = fm_cnt.horizontalAdvance(f"{fa_num(cnt)} سرور") + 14.0

            # RTL: header label on right, server count muted on left
            painter.setPen(QColor(p["muted"]))
            painter.drawText(
                QRectF(hr.left() + cnt_w, hr.top(), hr.width() - cnt_w - 10.0, hr.height()),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter,
                label,
            )
            painter.setFont(self._f_badge)
            painter.drawText(
                QRectF(hr.left() + 8.0, hr.top(), cnt_w, hr.height()),
                Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter,
                cnt_txt,
            )
            painter.restore()
            return

        # Server row background (hover / selected)
        sr = rect.adjusted(1.0, 1.0, -1.0, -1.0)
        is_selected = bool(option.state & QStyle.StateFlag.State_Selected)
        is_hover = bool(option.state & QStyle.StateFlag.State_MouseOver)
        if is_selected:
            painter.setPen(QPen(QColor(p["accent_border"]), 1.0))
            painter.setBrush(QColor(p["selection"]))
            painter.drawRoundedRect(sr, 6.0, 6.0)
        elif is_hover:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(p["row_hover"]))
            painter.drawRoundedRect(sr, 6.0, 6.0)

        remark = str(index.data(Qt.ItemDataRole.UserRole) or "")
        proto = str(index.data(_ROLE_PROTO) or "")
        dup_cnt = int(index.data(_ROLE_DUP_COUNT) or 1)

        # RTL row: pills on the left, server Remarks right-aligned (with LTR char order preserved)
        left_x = sr.left() + 10.0
        painter.setFont(self._f_badge)
        fm_b = QFontMetrics(self._f_badge)

        def _draw_pill(text: str, bg: str, fg: str, bd: str) -> float:
            nonlocal left_x
            pw = float(fm_b.horizontalAdvance(text) + 14)
            ph = 18.0
            pr = QRectF(left_x, sr.center().y() - ph / 2.0, pw, ph)
            painter.setPen(QPen(QColor(bd), 1.0))
            painter.setBrush(QColor(bg))
            painter.drawRoundedRect(pr, 4.0, 4.0)
            painter.setPen(QColor(fg))
            painter.drawText(pr, Qt.AlignmentFlag.AlignCenter, text)
            left_x += pw + 6.0
            return pw

        if proto:
            _draw_pill(proto, p["neutral_bg"], p["neutral_fg"], p["neutral_border"])
        if dup_cnt > 1:
            _draw_pill(f"\u2067تکراری ×{fa_num(dup_cnt)}\u2069", p["warn_bg"], p["warn_fg"], p["warn_border"])

        name_rect = QRectF(left_x + 4.0, sr.top(), max(20.0, sr.right() - left_x - 16.0), sr.height())
        painter.setFont(self._f_name)
        painter.setPen(QColor(p["warn_fg"] if dup_cnt > 1 else p["text"]))
        fm_n = QFontMetrics(self._f_name)
        elided = fm_n.elidedText(remark, Qt.TextElideMode.ElideMiddle, int(name_rect.width()))
        painter.drawText(
            name_rect,
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter,
            elided,
        )
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index) -> QSize:
        if index.data(_ROLE_IS_HEADER):
            return QSize(0, 24)
        return QSize(0, 34)


class PolicyDialog(QDialog):
    """Effortless 2-step grouped picker to route websites or apps via a saved v2rayN/PattN server."""

    _QUICK_DOMAIN_EXAMPLES = ("spotify.com", "openai.com", "youtube.com")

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
        self._user_overrode_client = bool(policy and policy.outbound_remark.strip())
        self._selected_remark_value = policy.outbound_remark if policy else ""
        self._active_group_key: str = ""  # "" = all subscription groups
        self._group_buttons: list[QPushButton] = []
        self.setWindowTitle("ویرایش سیاست چندخروجی" if policy else "افزودن سیاست چندخروجی")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setMinimumWidth(540)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        # ── Step 1: What to route (inline toggle + compact input + quick chips / .exe browse) ──
        step1_col = QVBoxLayout()
        step1_col.setSpacing(6)
        s1_hdr = QHBoxLayout()
        s1_hdr.setSpacing(8)
        s1_hdr.addWidget(make_rtl_label("۱. چه چیزی را هدایت می‌کنید؟", "SecondaryText"))
        s1_hdr.addStretch(1)

        seg_bar = QFrame()
        seg_bar.setObjectName("SegmentedBar")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(2, 2, 2, 2)
        seg_lay.setSpacing(2)
        self.type_group = QButtonGroup(self)
        self.type_group.setExclusive(True)
        self.btn_type_domain = QPushButton("وب‌سایت")
        self.btn_type_domain.setObjectName("SegBtn")
        self.btn_type_domain.setCheckable(True)
        self.btn_type_process = QPushButton("برنامه (.exe)")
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
        s1_hdr.addWidget(seg_bar, 0)

        self.btn_browse_exe = QPushButton("انتخاب .exe…")
        self.btn_browse_exe.setProperty("compact", True)
        self.btn_browse_exe.clicked.connect(self._on_browse_exe)
        self.btn_browse_exe.hide()
        s1_hdr.addWidget(self.btn_browse_exe, 0)
        step1_col.addLayout(s1_hdr)

        self.targets_edit = QPlainTextEdit()
        self.targets_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.targets_edit.setFixedHeight(58)
        if policy:
            self.targets_edit.setPlainText("\n".join(policy.targets))
        step1_col.addWidget(self.targets_edit)

        self.quick_chips_host = QWidget()
        qc_lay = QHBoxLayout(self.quick_chips_host)
        qc_lay.setContentsMargins(0, 0, 0, 0)
        qc_lay.setSpacing(6)
        qc_lbl = make_rtl_label("نمونه سریع:", "Muted")
        qc_lay.addWidget(qc_lbl)
        for sample in self._QUICK_DOMAIN_EXAMPLES:
            chip = QPushButton(sample)
            chip.setObjectName("QuickChip")
            chip.setCursor(Qt.CursorShape.PointingHandCursor)
            chip.clicked.connect(lambda _c=False, d=sample: self._append_target(d))
            qc_lay.addWidget(chip)
        qc_lay.addStretch(1)
        step1_col.addWidget(self.quick_chips_host)
        layout.addLayout(step1_col)

        # ── Step 2: Which server (Subscription-grouped clickable list + filter + unique chip) ──
        step2_col = QVBoxLayout()
        step2_col.setSpacing(6)
        step2_col.setContentsMargins(0, 0, 0, 6)
        s2_hdr = QHBoxLayout()
        s2_hdr.addWidget(make_rtl_label("۲. از کدام سرور عبور کند؟", "SecondaryText"))
        s2_hdr.addStretch(1)
        self.selected_server_lbl = make_rtl_label("", "Muted")
        self.selected_server_lbl.hide()
        s2_hdr.addWidget(self.selected_server_lbl)
        step2_col.addLayout(s2_hdr)

        s_row = QHBoxLayout()
        s_row.setSpacing(8)
        self.profile_search = QLineEdit()
        self.profile_search.setPlaceholderText("جست‌وجو در همه اشتراک‌ها…")
        self.profile_search.setClearButtonEnabled(True)
        self.profile_search.installEventFilter(self)
        self.unique_only_btn = QPushButton("فقط نام‌های یکتا")
        self.unique_only_btn.setObjectName("FilterChip")
        self.unique_only_btn.setCheckable(True)
        self.unique_only_btn.setMinimumWidth(122)
        self.unique_only_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.unique_only_btn.setToolTip("پنهان کردن سرورهایی که نام تکراری (Remarks) دارند")
        s_row.addWidget(self.profile_search, 1)
        s_row.addWidget(self.unique_only_btn, 0)
        step2_col.addLayout(s_row)

        # Horizontal scrollable subscription filter bar (auto-hidden if < 2 groups)
        self.group_scroll = QScrollArea()
        self.group_scroll.setWidgetResizable(True)
        self.group_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.group_scroll.setFixedHeight(38)
        self.group_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.group_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.group_strip = QWidget()
        self.group_strip.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.group_strip_lay = QHBoxLayout(self.group_strip)
        self.group_strip_lay.setContentsMargins(0, 1, 0, 2)
        self.group_strip_lay.setSpacing(5)
        self.group_strip_lay.addStretch(1)
        self.group_scroll.setWidget(self.group_strip)
        self.group_scroll.hide()
        step2_col.addWidget(self.group_scroll)

        self.profile_list = QListWidget()
        self.profile_list.setObjectName("ServerList")
        self.profile_list.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.profile_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.profile_list.setUniformItemSizes(False)
        self.profile_list.setMouseTracking(True)
        self._server_delegate = _ServerListDelegate(
            registry.settings.theme,
            font_family=self.font().family(),
            parent=self.profile_list,
        )
        self.profile_list.setItemDelegate(self._server_delegate)
        self.profile_list.setMinimumWidth(480)
        self.profile_list.setFixedHeight(202)
        step2_col.addWidget(self.profile_list)

        self.manual_remark_edit = QLineEdit()
        self.manual_remark_edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.manual_remark_edit.setPlaceholderText("نام دقیق سرور (Remarks)")
        if policy:
            self.manual_remark_edit.setText(policy.outbound_remark)
        self.manual_remark_edit.hide()
        step2_col.addWidget(self.manual_remark_edit)

        self.empty_profiles_lbl = make_rtl_label(
            "فهرست سروری از v2rayN/PattN خوانده نشد؛ نام Remarks را دستی وارد کنید یا بعداً بروزرسانی بزنید.",
            "Muted",
            word_wrap=True,
        )
        self.empty_profiles_lbl.hide()
        step2_col.addWidget(self.empty_profiles_lbl)
        layout.addLayout(step2_col)

        # ── Progressive Disclosure: Collapsible secondary options ──
        disc_row = QHBoxLayout()
        self.more_btn = QPushButton("+ تنظیمات بیشتر (نام دلخواه، کلاینت هدف)")
        self.more_btn.setObjectName("DisclosureBtn")
        self.more_btn.setCheckable(True)
        self.more_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        disc_row.addWidget(self.more_btn)
        disc_row.addStretch(1)
        layout.addLayout(disc_row)

        self.more_panel = QWidget()
        more_lay = QVBoxLayout(self.more_panel)
        more_lay.setContentsMargins(0, 2, 0, 2)
        more_lay.setSpacing(8)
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
        else:
            default_client = self._smart_default_client()
            idx = self.client_combo.findData(default_client)
            if idx >= 0:
                self.client_combo.setCurrentIndex(idx)
        client_col.addWidget(self.client_combo)

        meta_row.addLayout(name_col, 3)
        meta_row.addLayout(client_col, 2)
        more_lay.addLayout(meta_row)

        self.enabled_check = QCheckBox("سیاست فعال باشد")
        self.enabled_check.setChecked(policy.enabled if policy else True)
        more_lay.addWidget(self.enabled_check)
        self.more_panel.hide()
        layout.addWidget(self.more_panel)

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

        btn_row = QHBoxLayout()
        arman_note = make_rtl_label("Arman VPN چندخروجی ندارد.", "Muted")
        btn_row.addWidget(arman_note)
        btn_row.addStretch()
        cancel_btn = QPushButton("انصراف")
        cancel_btn.clicked.connect(self.reject)
        self.save_btn = QPushButton("ذخیره سیاست")
        self.save_btn.setObjectName("PrimaryButton")
        self.save_btn.setDefault(True)
        self.save_btn.clicked.connect(self._on_accept)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(self.save_btn)
        layout.addLayout(btn_row)

        QShortcut(QKeySequence("Ctrl+Return"), self, activated=self._on_accept)
        QShortcut(QKeySequence("Ctrl+Enter"), self, activated=self._on_accept)

        self.more_btn.toggled.connect(self._on_toggle_more)
        self.type_group.idClicked.connect(lambda _i: self._on_type_changed())
        self.client_combo.activated.connect(self._on_user_client_override)
        self.profile_search.textChanged.connect(self._refresh_profile_items)
        self.unique_only_btn.toggled.connect(lambda _c: self._refresh_profile_items())
        self.profile_list.currentItemChanged.connect(self._on_profile_item_changed)
        self.manual_remark_edit.textChanged.connect(self._on_manual_remark_changed)
        self.targets_edit.textChanged.connect(self._update_hints)
        self.name_edit.textEdited.connect(lambda _t: setattr(self, "_user_edited_name", True))

        # Keep "فقط نام‌های یکتا" OFF by default so no server is silently hidden on open
        scoped_init = self._scoped_profiles()
        has_dup = any(p.is_duplicate for p in scoped_init)
        self.unique_only_btn.blockSignals(True)
        self.unique_only_btn.setChecked(False)
        self.unique_only_btn.setVisible(bool(scoped_init) and has_dup)
        self.unique_only_btn.blockSignals(False)

        self._on_type_changed()
        self._rebuild_group_chips()
        self._refresh_profile_items()
        if policy:
            self._select_remark_or_keep(policy.outbound_remark)
        self._update_hints()

    def eventFilter(self, obj, event):  # type: ignore[override]
        # Command-palette keyboard feel: Down arrow from search jumps to first selectable server row
        if obj is self.profile_search and event.type() == QEvent.Type.KeyPress:
            if event.key() == Qt.Key.Key_Down and self.profile_list.count() > 0:
                for i in range(self.profile_list.count()):
                    it = self.profile_list.item(i)
                    if it.flags() & Qt.ItemFlag.ItemIsSelectable:
                        self.profile_list.setCurrentRow(i)
                        self.profile_list.setFocus()
                        return True
        return super().eventFilter(obj, event)

    def _on_toggle_more(self, expanded: bool) -> None:
        self.more_panel.setVisible(expanded)
        prefix = "−" if expanded else "+"
        self.more_btn.setText(f"{prefix} تنظیمات بیشتر (نام دلخواه، کلاینت هدف)")
        self.adjustSize()

    def _append_target(self, token: str) -> None:
        existing = self._parse_targets_raw()
        if token.lower() not in {x.lower() for x in existing}:
            existing.append(token)
            self.targets_edit.setPlainText("\n".join(existing))

    def _smart_default_client(self) -> str:
        has_v2 = bool(self.profiles_by_client.get("v2rayn"))
        has_pt = bool(self.profiles_by_client.get("pattn"))
        if has_v2 and not has_pt:
            return "v2rayn"
        if has_pt and not has_v2:
            return "pattn"
        return "both"

    def _on_user_client_override(self, _index: int) -> None:
        self._user_overrode_client = True
        self._active_group_key = ""
        self._rebuild_group_chips()
        self._refresh_profile_items()

    def _on_manual_remark_changed(self, text: str) -> None:
        self._selected_remark_value = text.strip()
        self._update_hints()

    def _on_profile_item_changed(self, current: QListWidgetItem | None, _prev: QListWidgetItem | None) -> None:
        if current is None or not (current.flags() & Qt.ItemFlag.ItemIsSelectable):
            return
        remark = str(current.data(Qt.ItemDataRole.UserRole) or "")
        if not remark:
            return
        self._selected_remark_value = remark
        if not self._user_overrode_client:
            in_v2 = any(p.remarks == remark for p in self.profiles_by_client.get("v2rayn", []))
            in_pt = any(p.remarks == remark for p in self.profiles_by_client.get("pattn", []))
            target_cid = "v2rayn" if (in_v2 and not in_pt) else ("pattn" if (in_pt and not in_v2) else "both")
            idx = self.client_combo.findData(target_cid)
            if idx >= 0 and self.client_combo.currentIndex() != idx:
                self.client_combo.blockSignals(True)
                self.client_combo.setCurrentIndex(idx)
                self.client_combo.blockSignals(False)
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
        self._append_target(path_str.replace("\\", "/"))

    def _on_type_changed(self) -> None:
        mtype = self.match_type()
        if mtype == "domain":
            self.targets_edit.setPlaceholderText("spotify.com\nopenai.com")
            self.btn_browse_exe.hide()
            self.quick_chips_host.show()
        else:
            self.targets_edit.setPlaceholderText("REPO.exe\nC:/Games/App/client.exe")
            self.btn_browse_exe.show()
            self.quick_chips_host.hide()
        self._update_hints()

    def _scoped_profiles(self) -> list[ProfileSummary]:
        """Return every profile for the active client scope without dropping duplicate Remarks.

        When viewing both clients, only merge identical cross-client occurrences sharing the
        same (sub_id, remarks, config_type, occurrence_index) so duplicates within or across
        subscriptions are never silently swallowed.
        """
        tclient = str(self.client_combo.currentData() or "both")
        clients = ("v2rayn", "pattn") if tclient == "both" else (tclient,)
        merged: dict[tuple[str, str, int, int], ProfileSummary] = {}
        for cid in clients:
            seen_occ: dict[tuple[str, str, int], int] = {}
            for p in self.profiles_by_client.get(cid, []):
                base_key = (p.sub_id or "", p.remarks, p.config_type)
                occ = seen_occ.get(base_key, 0)
                seen_occ[base_key] = occ + 1
                key = (base_key[0], base_key[1], base_key[2], occ)
                prev = merged.get(key)
                if prev is None:
                    merged[key] = ProfileSummary(
                        index_id=p.index_id,
                        remarks=p.remarks,
                        config_type=p.config_type,
                        sub_id=p.sub_id,
                        client_id=cid,
                        duplicate_count=p.duplicate_count,
                        sub_name=p.sub_name or "دستی / بدون اشتراک",
                        sub_sort=p.sub_sort,
                    )
                elif p.duplicate_count > prev.duplicate_count:
                    prev.duplicate_count = p.duplicate_count
        return sorted(
            merged.values(),
            key=lambda x: (x.sub_sort, (x.sub_name or "").lower(), x.remarks.lower(), x.index_id),
        )

    def _group_key(self, p: ProfileSummary) -> str:
        # Group by SubItem.Id (never only by Remarks!) so duplicate subscription names stay distinct
        if p.sub_id:
            return f"sub:{p.sub_id}"
        return "ungrouped"

    def _group_label(self, p: ProfileSummary) -> str:
        return p.sub_name or "دستی / بدون اشتراک"

    def _ordered_groups(self, profs: list[ProfileSummary]) -> list[tuple[str, str, int]]:
        """Return [(group_key, display_label, count), ...] in SubItem Sort order."""
        meta: dict[str, tuple[str, int, int]] = {}
        for p in profs:
            gk = self._group_key(p)
            if gk not in meta:
                meta[gk] = (self._group_label(p), p.sub_sort, 1)
            else:
                lbl, srt, cnt = meta[gk]
                meta[gk] = (lbl, min(srt, p.sub_sort), cnt + 1)
        items = [(gk, lbl, cnt, srt) for gk, (lbl, srt, cnt) in meta.items()]
        items.sort(key=lambda x: (x[3], x[1].lower(), x[0]))
        return [(gk, lbl, cnt) for gk, lbl, cnt, _srt in items]

    def _rebuild_group_chips(self) -> None:
        while self.group_strip_lay.count():
            item = self.group_strip_lay.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        self._group_buttons.clear()

        profs = self._scoped_profiles()
        groups = self._ordered_groups(profs)
        if len(groups) < 2:
            self._active_group_key = ""
            self.group_scroll.hide()
            return

        valid_keys = {gk for gk, _, _ in groups}
        if self._active_group_key and self._active_group_key not in valid_keys:
            self._active_group_key = ""

        chip_specs = [("", f"همه ({fa_num(len(profs))})")] + [
            (gk, f"{lbl.replace('&', '&&')} ({fa_num(cnt)})") for gk, lbl, cnt in groups
        ]
        for gk, text in chip_specs:
            btn = QPushButton(text)
            btn.setObjectName("GroupChip")
            btn.setCheckable(True)
            btn.setChecked(gk == self._active_group_key)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, k=gk: self._on_group_chip_clicked(k))
            self.group_strip_lay.addWidget(btn)
            self._group_buttons.append(btn)
        self.group_strip_lay.addStretch(1)
        self.group_scroll.show()

    def _on_group_chip_clicked(self, group_key: str) -> None:
        self._active_group_key = group_key
        for btn in self._group_buttons:
            # Update checked state cleanly by comparing button order
            btn.setChecked(False)
        sender = self.sender()
        if isinstance(sender, QPushButton):
            sender.setChecked(True)
        self._refresh_profile_items()

    def _current_raw_remark(self) -> str:
        return self._selected_remark_value.strip()

    def _select_remark_or_keep(self, remark: str) -> None:
        self._selected_remark_value = remark.strip()
        if not self.manual_remark_edit.isHidden():
            self.manual_remark_edit.blockSignals(True)
            self.manual_remark_edit.setText(self._selected_remark_value)
            self.manual_remark_edit.blockSignals(False)
        self.profile_list.blockSignals(True)
        matched = False
        for i in range(self.profile_list.count()):
            item = self.profile_list.item(i)
            if (item.flags() & Qt.ItemFlag.ItemIsSelectable) and item.data(Qt.ItemDataRole.UserRole) == self._selected_remark_value:
                self.profile_list.setCurrentRow(i)
                self.profile_list.scrollToItem(item)
                matched = True
                break
        if not matched:
            self.profile_list.clearSelection()
            self.profile_list.setCurrentRow(-1)
        self.profile_list.blockSignals(False)
        self._update_hints()

    def _refresh_profile_items(self) -> None:
        prev_remark = self._selected_remark_value
        query = self.profile_search.text().strip().lower()
        unique_only = self.unique_only_btn.isChecked()
        profs = self._scoped_profiles()
        has_any = bool(profs)

        self.profile_list.setVisible(has_any)
        self.profile_search.setVisible(has_any)
        self.unique_only_btn.setVisible(has_any and any(p.is_duplicate for p in profs))
        self.manual_remark_edit.setVisible(not has_any)
        self.empty_profiles_lbl.setVisible(not has_any)

        self._last_visible_server_count = 0
        self._last_group_total_count = 0
        # Group filtered servers while preserving SubItem Sort order
        bucketed: dict[str, tuple[str, int, list[ProfileSummary]]] = {}
        for p in profs:
            gk = self._group_key(p)
            if self._active_group_key and gk != self._active_group_key:
                continue
            self._last_group_total_count += 1
            if unique_only and p.is_duplicate:
                continue
            if query:
                hay = f"{p.remarks} {p.protocol_label} {p.sub_name}".lower()
                if query not in hay:
                    continue
            self._last_visible_server_count += 1
            if gk not in bucketed:
                bucketed[gk] = (self._group_label(p), p.sub_sort, [p])
            else:
                lbl, srt, items = bucketed[gk]
                items.append(p)
                bucketed[gk] = (lbl, min(srt, p.sub_sort), items)

        ordered_buckets = sorted(
            bucketed.items(),
            key=lambda kv: (kv[1][1], kv[1][0].lower(), kv[0]),
        )
        show_headers = len(ordered_buckets) >= 2 or (not self._active_group_key and len(self._ordered_groups(profs)) >= 2)

        self.profile_list.blockSignals(True)
        self.profile_list.setUpdatesEnabled(False)
        try:
            self.profile_list.clear()
            selected_row = -1
            row_idx = 0
            for _gk, (g_lbl, _g_sort, items) in ordered_buckets:
                if show_headers:
                    h_item = QListWidgetItem(self.profile_list)
                    h_item.setFlags(Qt.ItemFlag.NoItemFlags)
                    h_item.setText(g_lbl)
                    h_item.setData(_ROLE_IS_HEADER, True)
                    h_item.setData(_ROLE_HEADER_COUNT, len(items))
                    row_idx += 1
                for p in items:
                    item = QListWidgetItem(self.profile_list)
                    item.setData(Qt.ItemDataRole.UserRole, p.remarks)
                    item.setData(_ROLE_IS_HEADER, False)
                    proto_short = "SS" if p.protocol_label == "Shadowsocks" else p.protocol_label
                    item.setData(_ROLE_PROTO, proto_short)
                    item.setData(_ROLE_DUP_COUNT, p.duplicate_count)
                    item.setToolTip(
                        f"{p.remarks} ({p.protocol_label}) — {g_lbl}"
                        + (f" — تکراری ×{fa_num(p.duplicate_count)}" if p.is_duplicate else "")
                    )
                    if prev_remark and p.remarks == prev_remark and selected_row < 0:
                        selected_row = row_idx
                    row_idx += 1
            if selected_row >= 0:
                self.profile_list.setCurrentRow(selected_row)
                self.profile_list.scrollToItem(self.profile_list.item(selected_row))
            else:
                self.profile_list.setCurrentRow(-1)
        finally:
            self.profile_list.setUpdatesEnabled(True)
            self.profile_list.blockSignals(False)
        self.profile_list.doItemsLayout()
        self._update_hints()

    def showEvent(self, event) -> None:  # type: ignore[override]
        super().showEvent(event)
        if not self.profile_list.isHidden():
            self.profile_list.doItemsLayout()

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

        if not self.profile_list.isHidden():
            vis_cnt = getattr(self, "_last_visible_server_count", 0)
            grp_cnt = getattr(self, "_last_group_total_count", 0)
            parts: list[str] = []
            if grp_cnt and vis_cnt < grp_cnt:
                parts.append(f"نمایش {fa_num(vis_cnt)} از {fa_num(grp_cnt)}")
            if remark:
                parts.append(f"سرور انتخاب‌شده: \u2066{remark}\u2069")
            if parts:
                self.selected_server_lbl.setText("  •  ".join(parts))
                self.selected_server_lbl.show()
            else:
                self.selected_server_lbl.hide()
        else:
            self.selected_server_lbl.hide()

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
