"""Overview / Dashboard page: authoritative live status strip, KPIs, client health, and recent activity."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager.core.models import ClientDriftInfo, ClientStatus
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.topology import build_topology_snapshot
from vpn_bypass_manager.core.traffic_monitor import AdapterInfo, TrafficSample
from vpn_bypass_manager.ui import fa_num, format_iso_short_fa
from vpn_bypass_manager.ui.widgets.components import (
    EmptyState,
    MetricTile,
    PageHeader,
    make_badge,
    make_divider,
    make_rtl_label,
    make_status_dot,
)
from vpn_bypass_manager.ui.widgets.telemetry import LiveTrafficCard
from vpn_bypass_manager.ui.widgets.topology_view import NetworkTopologyView


class OverviewPage(QWidget):
    """Technical dashboard showing VPN state, active client, routing mode, download routing, and sync health."""

    sync_requested = Signal()
    restart_client_requested = Signal(str)
    open_domains_requested = Signal()
    open_downloads_requested = Signal()
    open_clients_requested = Signal()
    open_logs_requested = Signal()
    refresh_requested = Signal()
    toast_requested = Signal(str, str)

    def __init__(self, registry: DomainRegistry, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.registry = registry
        self._last_net_summary: dict[str, object] = {}
        self._last_adapter_meta: dict[str, AdapterInfo] = {}
        self._last_traffic_sample: TrafficSample | None = None
        self._last_vpn_iface = "—"
        self._last_direct_iface = "—"
        self._last_statuses_cache: list[ClientStatus] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 20, 28, 20)
        root.setSpacing(14)

        hdr = PageHeader(
            "نمای کلی",
            "وضعیت زنده اتصال VPN، مسیریابی دانلود، همگام‌سازی قوانین و سلامت شبکه",
            help_body="اینجا اتاق فرمان شبکه‌ت هست؛ یک نگاه بنداز تا ببینی کدوم VPN روشنه، دانلودها از کجا میرن و نقشه واقعی اتصالات چطوریه.",
            help_tip="روی هر گره توی توپولوژی کلیک کن تا جزئیات و دکمه دسترسی سریعش باز شه (کلید R هم بروزرسانی می‌کنه).",
        )
        btn_domains = QPushButton("مدیریت دامنه‌ها")
        btn_domains.setToolTip("مشاهده و ویرایش قوانین استثنای دامنه")
        btn_domains.clicked.connect(self.open_domains_requested.emit)
        btn_downloads = QPushButton("مسیریابی دانلود")
        btn_downloads.setToolTip("تغییر وضعیت VPN برای ترافیک دانلود")
        btn_downloads.clicked.connect(self.open_downloads_requested.emit)
        self.btn_sync = QPushButton("همگام‌سازی همه")
        self.btn_sync.setObjectName("PrimaryButton")
        self.btn_sync.setToolTip("اعمال همه قوانین روی کلاینت‌های نصب‌شده")
        self.btn_sync.clicked.connect(self.sync_requested.emit)
        hdr.add_action(btn_domains)
        hdr.add_action(btn_downloads)
        hdr.add_action(self.btn_sync)
        root.addWidget(hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.viewport().setAutoFillBackground(False)
        body = QWidget()
        body.setObjectName("ScrollBody")
        body_lay = QVBoxLayout(body)
        body_lay.setContentsMargins(0, 0, 2, 0)
        body_lay.setSpacing(14)

        # Actionable Attention Banner (shown only when restart or drift requires action)
        self.attn_frame = QFrame()
        self.attn_frame.setObjectName("WarningBanner")
        attn_lay = QHBoxLayout(self.attn_frame)
        attn_lay.setContentsMargins(14, 10, 14, 10)
        attn_lay.setSpacing(10)
        attn_text_col = QVBoxLayout()
        attn_text_col.setSpacing(2)
        self.attn_title = make_rtl_label("نیاز به اقدام", "WarningText")
        self.attn_body = make_rtl_label("", "SecondaryText", word_wrap=True)
        attn_text_col.addWidget(self.attn_title)
        attn_text_col.addWidget(self.attn_body)
        attn_lay.addLayout(attn_text_col, 1)
        self._attn_restart_client_id = "v2rayn"
        self.attn_restart_btn = QPushButton("راه‌اندازی مجدد v2rayN (UAC)")
        self.attn_restart_btn.setObjectName("PrimaryButton")
        self.attn_restart_btn.clicked.connect(lambda: self.restart_client_requested.emit(self._attn_restart_client_id))
        attn_lay.addWidget(self.attn_restart_btn)
        self.attn_frame.hide()
        body_lay.addWidget(self.attn_frame)

        # Interactive Network Topology Map (100% real routing, gateway, DNS & adapter counters)
        self.topology = NetworkTopologyView(self)
        self.topology.action_requested.connect(self._on_topology_action)
        self.topology.refresh_requested.connect(self.refresh_requested.emit)
        self.topology.toast_requested.connect(self.toast_requested.emit)
        body_lay.addWidget(self.topology)

        # 4 Compact KPI Tiles with subtle semantic top accent (4x1 wide, 2x2 compact)
        self._kpi_grid = QGridLayout()
        self._kpi_grid.setSpacing(10)
        self._m_rules = MetricTile("قوانین دامنه", "۰", "مستقیم")
        self._m_dl_apps = MetricTile("برنامه‌های دانلود", "۰", "حالت مستقیم")
        self._m_sync = MetricTile("همگام‌سازی", "—", "")
        self._m_restart = MetricTile("راه‌اندازی مجدد", "عادی", "")
        self._kpi_tiles = (self._m_rules, self._m_dl_apps, self._m_sync, self._m_restart)
        for idx, tile in enumerate(self._kpi_tiles):
            tile.setMinimumWidth(0)
            self._kpi_grid.addWidget(tile, 0, idx)
            self._kpi_grid.setColumnStretch(idx, 1)
        body_lay.addLayout(self._kpi_grid)

        # Real-time dual-series throughput chart (psutil OS kernel counters — zero fake data)
        self.traffic_card = LiveTrafficCard(self)
        body_lay.addWidget(self.traffic_card)

        # Responsive detail area (side-by-side when wide, stacked vertically when compact!)
        self._cols_grid = QGridLayout()
        self._cols_grid.setSpacing(12)
        self._is_compact_layout = False

        # Clients summary panel
        self._clients_panel = QFrame()
        self._clients_panel.setObjectName("Panel")
        cp_lay = QVBoxLayout(self._clients_panel)
        cp_lay.setContentsMargins(14, 12, 14, 12)
        cp_lay.setSpacing(8)
        c_hdr = QHBoxLayout()
        c_title = make_rtl_label("کلاینت‌های VPN", "SectionTitle")
        c_more = QPushButton("مدیریت کلاینت‌ها")
        c_more.setObjectName("GhostButton")
        c_more.clicked.connect(self.open_clients_requested.emit)
        c_hdr.addWidget(c_title)
        c_hdr.addStretch()
        c_hdr.addWidget(c_more)
        cp_lay.addLayout(c_hdr)
        cp_lay.addWidget(make_divider())

        self.clients_container = QVBoxLayout()
        self.clients_container.setSpacing(6)
        cp_lay.addLayout(self.clients_container)
        cp_lay.addStretch()

        # Recent operations panel
        self._ops_panel = QFrame()
        self._ops_panel.setObjectName("Panel")
        op_lay = QVBoxLayout(self._ops_panel)
        op_lay.setContentsMargins(14, 12, 14, 12)
        op_lay.setSpacing(8)
        o_hdr = QHBoxLayout()
        o_title = make_rtl_label("عملیات اخیر", "SectionTitle")
        o_more = QPushButton("گزارش و عیب‌یابی")
        o_more.setObjectName("GhostButton")
        o_more.clicked.connect(self.open_logs_requested.emit)
        o_hdr.addWidget(o_title)
        o_hdr.addStretch()
        o_hdr.addWidget(o_more)
        op_lay.addLayout(o_hdr)
        op_lay.addWidget(make_divider())

        self.ops_container = QVBoxLayout()
        self.ops_container.setSpacing(6)
        op_lay.addLayout(self.ops_container)
        op_lay.addStretch()

        self._cols_grid.addWidget(self._clients_panel, 0, 0)
        self._cols_grid.addWidget(self._ops_panel, 0, 1)
        self._cols_grid.setColumnStretch(0, 3)
        self._cols_grid.setColumnStretch(1, 2)
        body_lay.addLayout(self._cols_grid)
        body_lay.addStretch()

        scroll.setWidget(body)
        root.addWidget(scroll, 1)

    def _on_topology_action(self, action: str, _node_id: str) -> None:
        if action == "open_clients":
            self.open_clients_requested.emit()
        elif action == "open_domains":
            self.open_domains_requested.emit()
        elif action == "open_downloads":
            self.open_downloads_requested.emit()
        elif action == "open_logs":
            self.open_logs_requested.emit()

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        compact = self.width() < 860
        if compact != self._is_compact_layout:
            self._is_compact_layout = compact
            for tile in self._kpi_tiles:
                self._kpi_grid.removeWidget(tile)
            if compact:
                for idx, tile in enumerate(self._kpi_tiles):
                    self._kpi_grid.addWidget(tile, idx // 2, idx % 2)
                self._kpi_grid.setColumnStretch(0, 1)
                self._kpi_grid.setColumnStretch(1, 1)
                self._kpi_grid.setColumnStretch(2, 0)
                self._kpi_grid.setColumnStretch(3, 0)
            else:
                for idx, tile in enumerate(self._kpi_tiles):
                    self._kpi_grid.addWidget(tile, 0, idx)
                    self._kpi_grid.setColumnStretch(idx, 1)

            self._cols_grid.removeWidget(self._clients_panel)
            self._cols_grid.removeWidget(self._ops_panel)
            if compact:
                self._cols_grid.addWidget(self._clients_panel, 0, 0)
                self._cols_grid.addWidget(self._ops_panel, 1, 0)
                self._cols_grid.setColumnStretch(0, 1)
                self._cols_grid.setColumnStretch(1, 0)
            else:
                self._cols_grid.addWidget(self._clients_panel, 0, 0)
                self._cols_grid.addWidget(self._ops_panel, 0, 1)
                self._cols_grid.setColumnStretch(0, 3)
                self._cols_grid.setColumnStretch(1, 2)

    def apply_palette(self, p: dict[str, str]) -> None:
        self.topology.apply_palette(p)
        self.traffic_card.apply_palette(p)

    def set_adapter_metadata(self, meta: dict[str, AdapterInfo]) -> None:
        self._last_adapter_meta = dict(meta or {})
        self._push_topology_state(self._last_statuses_cache)

    def update_traffic(self, sample: TrafficSample, history: list[TrafficSample]) -> None:
        self._last_traffic_sample = sample
        # Always update live interfaces (fixes Phase 11 bug where stale disconnected adapter stayed pinned)
        new_vpn = sample.vpn_ifaces[0] if sample.vpn_ifaces else "—"
        new_dir = sample.direct_ifaces[0] if sample.direct_ifaces else "—"
        self._last_vpn_iface = new_vpn
        self._last_direct_iface = new_dir
        self.traffic_card.update_data(sample, history)
        self._push_topology_state(self._last_statuses_cache)

    def _clear_layout(self, layout: QVBoxLayout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()

    def set_network_summary(self, summary: dict[str, object]) -> None:
        self._last_net_summary = summary or {}
        ifaces = self._last_net_summary.get("ipv4_default_interfaces") or []
        if isinstance(ifaces, list):
            for entry in ifaces:
                alias = str(entry).split(" (", 1)[0].strip()
                low = alias.lower()
                if any(k in low for k in ("tun", "tap", "xray", "sing", "arman", "wg", "vpn")):
                    self._last_vpn_iface = alias
                elif alias:
                    self._last_direct_iface = alias
        self._push_topology_state(self._last_statuses_cache)

    def _push_topology_state(self, statuses: list[ClientStatus]) -> None:
        snap = build_topology_snapshot(
            statuses=statuses,
            net_summary=self._last_net_summary,
            traffic_sample=self._last_traffic_sample,
            registry=self.registry,
            adapter_meta=self._last_adapter_meta,
        )
        self.topology.set_snapshot(snap)

    def refresh(
        self,
        statuses: list[ClientStatus],
        drifts: list[ClientDriftInfo] | None = None,
    ) -> None:
        self._last_statuses_cache = list(statuses)
        self.setUpdatesEnabled(False)
        try:
            self._refresh_inner(statuses, drifts or [])
        finally:
            self.setUpdatesEnabled(True)

    def _refresh_inner(
        self,
        statuses: list[ClientStatus],
        drifts: list[ClientDriftInfo],
    ) -> None:
        installed_list = [s for s in statuses if s.installed]
        supported_installed = [s for s in installed_list if s.supports_domain_bypass]
        self._push_topology_state(statuses)

        # KPI Tiles
        enabled_rules = len(self.registry.enabled_rules())
        self._m_rules.set_value(fa_num(enabled_rules), "info", "قانون فعال دامنه در فهرست اصلی")

        enabled_apps = sum(1 for a in self.registry.download_routing.apps if a.enabled)
        if self.registry.download_routing.mode == "direct":
            self._m_dl_apps.set_value(
                fa_num(enabled_apps),
                "ok",
                "برنامه در حالت اتصال مستقیم",
            )
        else:
            self._m_dl_apps.set_value(
                "غیرفعال",
                "info",
                f"{fa_num(enabled_apps)} برنامه آماده حالت مستقیم",
            )

        restart_clients = [s for s in supported_installed if s.restart_required]
        if supported_installed:
            synced_count = sum(1 for s in supported_installed if s.in_sync and s.download_in_sync and not s.restart_required)
            all_synced = synced_count == len(supported_installed)
            if restart_clients and all(s.in_sync and s.download_in_sync for s in supported_installed):
                sync_sub = "ذخیره شد — هسته هنوز با قوانین قبلی فعال است"
            elif all_synced:
                sync_sub = "همه کلاینت‌ها همگام و فعال هستند"
            else:
                sync_sub = "نیاز به همگام‌سازی"
            self._m_sync.set_value(
                f"{fa_num(synced_count)} از {fa_num(len(supported_installed))}",
                "ok" if all_synced else "warn",
                sync_sub,
            )
        else:
            self._m_sync.set_value("—", "neutral", "کلاینت پشتیبانی‌شده یافت نشد")

        if restart_clients:
            r_names = "، ".join(
                f"{s.display_name} (UAC)" if s.elevated else s.display_name
                for s in restart_clients
            )
            self._m_restart.set_value(
                "لازم است",
                "warn",
                f"{r_names} — قوانین قبلی هنوز فعال هستند",
            )
        else:
            self._m_restart.set_value("نیاز نیست", "ok", "هسته‌های فعال به‌روز هستند")

        # Attention banner for warnings / dual-TUN conflict / restart / drift
        from vpn_bypass_manager.core.sync_engine import detect_dual_tun_conflicts

        warn_lines: list[str] = []
        tun_conflicts = detect_dual_tun_conflicts(statuses)
        if tun_conflicts:
            warn_lines.append(
                f"تداخل احتمالی تونل TUN: {' و '.join(tun_conflicts)} هم‌زمان متصل هستند؛ برای جلوگیری از قطع یا نشت DNS، فقط یکی را فعال نگه دارید."
            )
        for s in supported_installed:
            for w in s.warnings:
                warn_lines.append(f"{s.display_name}: {w}")
        for d in drifts:
            if d.missing_domains:
                warn_lines.append(
                    f"{d.display_name}: {fa_num(len(d.missing_domains))} دامنه جاافتاده ({', '.join(d.missing_domains[:3])})"
                )
        if warn_lines or restart_clients:
            if tun_conflicts:
                self.attn_title.setText("تداخل هم‌زمان تونل‌های TUN")
            elif restart_clients:
                self.attn_title.setText("پس از پایان ویرایش‌ها راه‌اندازی مجدد کنید")
            else:
                self.attn_title.setText("مواردی نیازمند بررسی است")
            self.attn_body.setText("\n".join(warn_lines[:4]))
            fork_restarts = [s for s in restart_clients if s.client_id in ("v2rayn", "pattn")]
            if fork_restarts:
                self._attn_restart_client_id = fork_restarts[0].client_id
                self.attn_restart_btn.setText(f"اعمال و راه‌اندازی مجدد {fork_restarts[0].display_name}")
            self.attn_restart_btn.setVisible(bool(fork_restarts))
            self.attn_frame.show()
        else:
            self.attn_frame.hide()

        # Clients summary list
        self._clear_layout(self.clients_container)
        shown_clients = [s for s in statuses if s.installed or s.supports_domain_bypass]
        if not shown_clients:
            self.clients_container.addWidget(
                EmptyState("کلاینت VPN یافت نشد", "مسیر Arman VPN، v2rayN یا PattN را در تنظیمات بررسی کنید.")
            )
        else:
            for s in shown_clients:
                row = QFrame()
                row.setObjectName("SubPanel")
                row.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
                rl = QHBoxLayout(row)
                rl.setContentsMargins(12, 9, 12, 9)
                rl.setSpacing(8)

                dot_lvl = "ok" if s.connected else ("info" if s.running else "neutral")
                rl.addWidget(make_status_dot(dot_lvl, 8))

                info_col = QVBoxLayout()
                info_col.setSpacing(2)
                name = QLabel(s.display_name)
                name.setObjectName("SectionTitle")
                name.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
                meta_parts = []
                if s.installed:
                    if s.active_mode:
                        meta_parts.append(f"حالت: \u2066{s.active_mode}\u2069")
                    if s.supports_domain_bypass:
                        meta_parts.append(f"{fa_num(s.managed_rule_count)} دامنه")
                    if s.supports_process_bypass and self.registry.download_routing.mode == "direct":
                        meta_parts.append(f"{fa_num(s.managed_download_app_count)} برنامه دانلود")
                    if s.elevated:
                        meta_parts.append("دسترسی مدیر")
                else:
                    meta_parts.append("نصب‌نشده")
                meta = QLabel("  •  ".join(meta_parts))
                meta.setObjectName("Muted")
                meta.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
                info_col.addWidget(name)
                info_col.addWidget(meta)
                rl.addLayout(info_col, 1)

                if not s.installed:
                    rl.addWidget(make_badge("نصب‌نشده", "neutral"))
                elif not s.supports_domain_bypass:
                    rl.addWidget(make_badge("فقط‌خواندنی", "neutral"))
                else:
                    if s.restart_required:
                        rl.addWidget(make_badge("نیاز به راه‌اندازی مجدد", "warn"))
                    elif s.in_sync and s.download_in_sync:
                        rl.addWidget(make_badge("همگام", "ok"))
                    else:
                        rl.addWidget(make_badge("ناهمگام", "warn"))

                self.clients_container.addWidget(row)

        # Recent operations list
        self._clear_layout(self.ops_container)
        recent_ops = list(reversed(self.registry.operations[-6:]))
        if not recent_ops:
            self.ops_container.addWidget(
                EmptyState("هنوز عملیاتی ثبت نشده است", "پس از همگام‌سازی یا تغییر قوانین، تاریخچه اینجا نمایش داده می‌شود.")
            )
        else:
            for op in recent_ops:
                f = QFrame()
                f.setObjectName("SubPanel")
                f.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
                fl = QHBoxLayout(f)
                fl.setContentsMargins(10, 7, 10, 7)
                fl.setSpacing(8)
                b_kind = "ok" if op.status == "success" else ("warn" if op.status == "partial" else "err")
                b_txt = "موفق" if op.status == "success" else ("ناقص" if op.status == "partial" else "ناموفق")
                fl.addWidget(make_badge(b_txt, b_kind))
                msg = QLabel(op.summary)
                msg.setWordWrap(True)
                msg.setObjectName("SecondaryText")
                msg.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
                fl.addWidget(msg, 1)
                ts = QLabel(format_iso_short_fa(op.timestamp))
                ts.setObjectName("Muted")
                fl.addWidget(ts)
                self.ops_container.addWidget(f)
