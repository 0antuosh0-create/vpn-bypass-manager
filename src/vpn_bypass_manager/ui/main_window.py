"""Main application window coordinating navigation, sync, UAC restart, diagnostics, and backups."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QEvent, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QProgressBar,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from vpn_bypass_manager import APP_TITLE_FA, __version__
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import (
    ClientDriftInfo,
    ClientStatus,
    ClientSyncResult,
    DomainRule,
    DomainVerifyResult,
)
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine, detect_dual_tun_conflicts
from vpn_bypass_manager.core.traffic_monitor import TrafficMonitor, query_windows_adapter_metadata
from vpn_bypass_manager.core.verifier import RoutingVerifier, get_system_dns_and_ipv6_summary
from vpn_bypass_manager.ui import fa_num
from vpn_bypass_manager.ui.pages.backups_page import BackupsPage
from vpn_bypass_manager.ui.pages.clients_page import ClientsPage
from vpn_bypass_manager.ui.pages.domains_page import DomainsPage
from vpn_bypass_manager.ui.pages.downloads_page import DownloadsPage
from vpn_bypass_manager.ui.pages.logs_page import LogsPage
from vpn_bypass_manager.ui.pages.overview_page import OverviewPage
from vpn_bypass_manager.ui.pages.settings_page import SettingsPage
from vpn_bypass_manager.ui.theme import build_stylesheet, get_palette
from vpn_bypass_manager.ui.widgets.components import (
    make_badge,
    make_divider,
    make_rtl_label,
    make_status_dot,
)
from vpn_bypass_manager.ui.widgets.dialogs import RestartConfirmDialog
from vpn_bypass_manager.ui.widgets.icons import app_icon_path, make_brand_pixmap, make_nav_icon
from vpn_bypass_manager.ui.widgets.motion import NavItem, ToastNotification, animate_page_fade
from vpn_bypass_manager.ui.widgets.setup_wizard import SetupWizardDialog


class _VerifyWorker(QThread):
    """Background worker for 3-stage verification so UI stays responsive."""

    finished_rules = Signal(dict)  # rule_id -> list[DomainVerifyResult]

    def __init__(
        self,
        verifier: RoutingVerifier,
        rules: list[DomainRule],
        check_live: bool,
    ) -> None:
        super().__init__()
        self.verifier = verifier
        self.rules = rules
        self.check_live = check_live

    def run(self) -> None:
        try:
            out = self.verifier.verify_rules_batch(self.rules, check_live_route=self.check_live)
        except Exception:
            out = {}
        self.finished_rules.emit(out)


class _NetSummaryWorker(QThread):
    """Background read-only worker fetching DNS servers, routes, IPv6, and NetAdapter metadata."""

    finished_summary = Signal(dict)
    finished_metadata = Signal(dict)

    def run(self) -> None:
        try:
            self.finished_summary.emit(get_system_dns_and_ipv6_summary())
        except Exception:
            self.finished_summary.emit({"dns_servers": [], "has_ipv6_default_route": False, "ipv4_default_interfaces": []})
        try:
            meta = query_windows_adapter_metadata(timeout_s=4.0)
            if meta:
                self.finished_metadata.emit(meta)
        except Exception:
            pass


class _RefreshWorker(QThread):
    """Background worker for scanning VPN client statuses and drift without blocking UI."""

    failed = Signal(str)
    finished_statuses = Signal(list, list)  # (list[ClientStatus], list[ClientDriftInfo])

    def __init__(self, sync_engine: SyncEngine) -> None:
        super().__init__()
        self.sync_engine = sync_engine

    def run(self) -> None:
        try:
            self.sync_engine.migrate_existing_rules_if_needed()
            statuses, drifts = self.sync_engine.get_all_statuses_and_drift()
            self.finished_statuses.emit(statuses, drifts)
        except Exception as exc:
            self.failed.emit(str(exc))


class _SyncWorker(QThread):
    """Background worker for backup + client synchronization + post-sync verification."""

    finished_sync = Signal(list)

    def __init__(
        self,
        sync_engine: SyncEngine,
        label: str,
        client_ids: list[str] | None,
        pre_registry_snapshot: dict | None,
    ) -> None:
        super().__init__()
        self.sync_engine = sync_engine
        self.label = label
        self.client_ids = client_ids
        self.pre_registry_snapshot = pre_registry_snapshot

    def run(self) -> None:
        try:
            _, results = self.sync_engine.sync_all(
                operation_label=self.label,
                client_ids=self.client_ids,
                pre_registry_snapshot=self.pre_registry_snapshot,
            )
        except Exception as exc:
            results = [ClientSyncResult("", "همگام‌سازی", False, message=str(exc))]
        self.finished_sync.emit(results)


class _ExportWorker(QThread):
    completed = Signal(bool, str)

    def __init__(self, backups: BackupManager, destination: Path) -> None:
        super().__init__()
        self.backups = backups
        self.destination = destination

    def run(self) -> None:
        try:
            self.completed.emit(True, str(self.backups.export_archive(self.destination)))
        except Exception as exc:
            self.completed.emit(False, str(exc))


class _RestoreWorker(QThread):
    """Background worker for undo/restore operations."""

    finished_restore = Signal(bool, str, list)  # (ok, message_or_error, list[ClientStatus])

    def __init__(
        self,
        sync_engine: SyncEngine,
        backup_id: str | None = None,
        client_id: str | None = None,
    ) -> None:
        super().__init__()
        self.sync_engine = sync_engine
        self.backup_id = backup_id
        self.client_id = client_id

    def run(self) -> None:
        try:
            if self.backup_id is None:
                rec, restored, notices = self.sync_engine.undo_latest()
                if not rec:
                    msg = "\n".join(notices)
                else:
                    msg = f"نسخه {rec.backup_id} بازیابی شد.\nفایل‌های بازیابی‌شده: {fa_num(len(restored))}"
                    if notices:
                        msg += "\n" + "\n".join(notices)
            else:
                restored, notices = self.sync_engine.restore_snapshot(
                    self.backup_id, client_id=self.client_id
                )
                msg = f"بازیابی با موفقیت انجام شد.\nفایل‌های بازیابی‌شده: {fa_num(len(restored))}"
                if notices:
                    msg += "\n" + "\n".join(notices)
            statuses = self.sync_engine.get_all_statuses()
            self.finished_restore.emit(True, msg, statuses)
        except Exception as exc:
            self.finished_restore.emit(False, str(exc), [])


class _RestartWorker(QThread):
    """Background worker for restarting a VPN client (with UAC if needed) and verifying recovery."""

    finished_restart = Signal(bool, str, list)  # (ok, msg, list[ClientStatus])

    def __init__(self, sync_engine: SyncEngine, client_id: str) -> None:
        super().__init__()
        self.sync_engine = sync_engine
        self.client_id = client_id

    def run(self) -> None:
        import time
        from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter, _exception_tokens
        from vpn_bypass_manager.core.download_routing import compute_effective_rules

        adapter = self.sync_engine.get_adapter(self.client_id)
        if not adapter:
            self.finished_restart.emit(False, "کلاینت یافت نشد.", [])
            return

        if isinstance(adapter, V2RayNAdapter):
            eff_doms, _eff_apps, _bt = compute_effective_rules(
                self.sync_engine.registry.rules,
                self.sync_engine.registry.download_routing,
            )
            exc_tokens: list[str] = []
            for r in eff_doms:
                for tok in _exception_tokens(r):
                    if tok not in exc_tokens:
                        exc_tokens.append(tok)
            prev_managed = self.sync_engine.registry.get_managed_tokens(adapter.client_id)
            pending_exc = {
                "enabled_exceptions": exc_tokens,
                "domains_to_clean": sorted(prev_managed | {r.domain for r in eff_doms}),
            }
            ok, msg = adapter.restart_client(pending_exceptions=pending_exc)
            if ok:
                settled = False
                for _ in range(16):
                    st = adapter.get_status(managed_domains={r.domain for r in eff_doms})
                    if st.running and st.connected and not st.restart_required:
                        settled = True
                        break
                    time.sleep(0.5)
                drifts = [
                    d for d in self.sync_engine.detect_sync_drift() if d.client_id == self.client_id
                ]
                if settled and not drifts:
                    msg += "\nبررسی پس از راه‌اندازی مجدد: هسته و قوانین فعال تأیید شدند."
                elif drifts:
                    msg += "\nهشدار: پس از راه‌اندازی مجدد هنوز مغایرت یا نیاز به بررسی در قوانین وجود دارد."
                else:
                    msg += f"\nبررسی پس از راه‌اندازی مجدد: {adapter.display_name} در حال راه‌اندازی هسته است؛ چند لحظه بعد وضعیت را بررسی کنید."
        else:
            ok, msg = adapter.restart_client()

        statuses = self.sync_engine.get_all_statuses()
        self.finished_restart.emit(ok, msg, statuses)


class MainWindow(QMainWindow):
    """Production desktop window with RTL grouped sidebar, status strip, and 7 pages."""

    _NAV_SPECS = [
        ("نمای کلی", "overview", 0, "اصلی"),
        ("قوانین دامنه", "domains", 1, ""),
        ("مسیریابی دانلود", "downloads", 2, ""),
        ("کلاینت‌های VPN", "clients", 3, "شبکه و گزارش"),
        ("گزارش و عیب‌یابی", "logs", 4, ""),
        ("پشتیبان و بازیابی", "backups", 5, "سیستم"),
        ("تنظیمات", "settings", 6, ""),
    ]

    def __init__(
        self,
        registry: DomainRegistry,
        backup_manager: BackupManager,
        sync_engine: SyncEngine,
        verifier: RoutingVerifier,
        font_family: str = "Vazirmatn UI",
        allow_auto_wizard: bool = False,
    ) -> None:
        super().__init__()
        self.registry = registry
        self.backup_manager = backup_manager
        self.sync_engine = sync_engine
        self.verifier = verifier
        self.font_family = font_family

        self._verify_worker: _VerifyWorker | None = None
        self._refresh_worker: _RefreshWorker | None = None
        self._net_worker: _NetSummaryWorker | None = None
        self._sync_worker: _SyncWorker | None = None
        self._restore_worker: _RestoreWorker | None = None
        self._restart_worker: _RestartWorker | None = None
        self._export_worker: _ExportWorker | None = None
        self._refresh_pending = False
        self._startup_auto_sync_done = False
        self._has_pending_journal = False
        self._sync_queue: list[tuple[str, list[str] | None, dict | None]] = []
        self._last_statuses: list[ClientStatus] = []
        self._last_drifts: list[ClientDriftInfo] = []
        self._dirty_downloads = True
        self._dirty_logs = True
        self._dirty_backups = True
        self._verify_popup_rule_id: str | None = None
        self._active_jobs: set[QThread] = set()
        self._icon_cache: dict[tuple[str, str, bool], object] = {}
        self._closing = False
        self._topbar_key: tuple | None = None
        self.traffic_monitor = TrafficMonitor(history_size=60)

        self.setWindowTitle(f"{APP_TITLE_FA} — {__version__}")
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        ico = app_icon_path()
        if ico is not None:
            from PySide6.QtGui import QIcon

            self.setWindowIcon(QIcon(str(ico)))
        screen = QApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            self.resize(min(1360, max(940, avail.width() - 48)), min(800, max(620, avail.height() - 48)))
        else:
            self.resize(1360, 800)
        self.setMinimumSize(940, 620)

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Sidebar (explicitly anchored on the right edge, 8px spacing rhythm)
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        sidebar.setFixedWidth(216)
        sb_lay = QVBoxLayout(sidebar)
        sb_lay.setContentsMargins(12, 16, 12, 12)
        sb_lay.setSpacing(4)

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(4, 0, 4, 8)
        brand_row.setSpacing(9)
        self.brand_icon_lbl = QLabel()
        self.brand_icon_lbl.setFixedSize(30, 30)
        self.brand_icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_text = QVBoxLayout()
        brand_text.setSpacing(1)
        brand = QLabel(APP_TITLE_FA)
        brand.setObjectName("BrandTitle")
        brand.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
        brand_sub = QLabel("کنترل استثناها و دانلود")
        brand_sub.setObjectName("Muted")
        brand_sub.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
        brand_text.addWidget(brand)
        brand_text.addWidget(brand_sub)
        brand_row.addWidget(self.brand_icon_lbl, 0, Qt.AlignmentFlag.AlignVCenter)
        brand_row.addLayout(brand_text, 1)
        sb_lay.addLayout(brand_row)
        sb_lay.addWidget(make_divider())
        sb_lay.addSpacing(4)

        self._nav_buttons: list[tuple[NavItem, str]] = []
        for text, icon_name, idx, group_title in self._NAV_SPECS:
            if group_title:
                if idx > 0:
                    sb_lay.addSpacing(6)
                g_lbl = QLabel(group_title)
                g_lbl.setObjectName("NavGroupLabel")
                g_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
                sb_lay.addWidget(g_lbl)
            btn = NavItem(text)
            btn.setToolTip(f"{text}  (Ctrl+{idx + 1})")
            btn.clicked.connect(lambda _c=False, i=idx: self.switch_page(i))
            sb_lay.addWidget(btn)
            self._nav_buttons.append((btn, icon_name))

        sb_lay.addStretch()
        sb_lay.addWidget(make_divider())
        ver_row = QHBoxLayout()
        ver_row.setContentsMargins(6, 6, 6, 2)
        ver_row.setSpacing(6)
        ver_lbl = QLabel(f"نسخه {fa_num(__version__)}")
        ver_lbl.setObjectName("Muted")
        ver_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignAbsolute | Qt.AlignmentFlag.AlignVCenter)
        ver_row.addWidget(ver_lbl)
        ver_row.addStretch()
        self.sb_mode_dot = make_status_dot("neutral", 6)
        self.sb_mode_lbl = QLabel("آماده")
        self.sb_mode_lbl.setObjectName("Muted")
        ver_row.addWidget(self.sb_mode_dot)
        ver_row.addWidget(self.sb_mode_lbl)
        sb_lay.addLayout(ver_row)

        # Main column
        right_col = QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)

        self.topbar = QFrame()
        self.topbar.setObjectName("TopBar")
        self.topbar.setFixedHeight(56)
        tb_lay = QHBoxLayout(self.topbar)
        tb_lay.setContentsMargins(28, 0, 28, 0)
        tb_lay.setSpacing(8)

        self.activity = QProgressBar()
        self.activity.setRange(0, 0)
        self.activity.setFixedSize(64, 5)
        self.activity.setTextVisible(False)
        self.activity.hide()
        self.tb_status_lbl = make_rtl_label("در حال بررسی…", "SecondaryText")
        self.tb_badges_host = QWidget()
        self.tb_badge_wrap = QHBoxLayout(self.tb_badges_host)
        self.tb_badge_wrap.setContentsMargins(0, 0, 0, 0)
        self.tb_badge_wrap.setSpacing(6)

        tb_lay.addWidget(self.activity)
        tb_lay.addWidget(self.tb_status_lbl)
        tb_lay.addWidget(self.tb_badges_host)
        tb_lay.addStretch(1)

        self.tb_refresh_btn = QPushButton("بروزرسانی")
        self.tb_refresh_btn.setObjectName("GhostButton")
        self.tb_refresh_btn.setIconSize(QSize(15, 15))
        self.tb_refresh_btn.setToolTip("بررسی مجدد وضعیت کلاینت‌ها و شبکه (F5)")
        self.tb_refresh_btn.clicked.connect(self._on_manual_refresh)

        self.tb_theme_btn = QPushButton("حالت روشن")
        self.tb_theme_btn.setObjectName("GhostButton")
        self.tb_theme_btn.setIconSize(QSize(15, 15))
        self.tb_theme_btn.setToolTip("تغییر بین پوسته تاریک و روشن (Ctrl+T)")
        self.tb_theme_btn.clicked.connect(self._toggle_theme)

        tb_lay.addWidget(self.tb_refresh_btn)
        tb_lay.addWidget(self.tb_theme_btn)
        right_col.addWidget(self.topbar)

        # Inline sync status / drift / UAC restart banner
        self.sync_banner = QFrame()
        self.sync_banner.setObjectName("InfoBanner")
        sb_bar = QHBoxLayout(self.sync_banner)
        sb_bar.setContentsMargins(18, 7, 18, 7)
        sb_bar.setSpacing(10)
        self.sync_banner_lbl = make_rtl_label("", word_wrap=True)
        self._restart_banner_client_id = "v2rayn"
        self.sync_banner_action_btn = QPushButton("راه‌اندازی مجدد v2rayN (UAC)")
        self.sync_banner_action_btn.setObjectName("PrimaryButton")
        self.sync_banner_action_btn.clicked.connect(lambda: self._on_restart_client(self._restart_banner_client_id))
        self.sync_banner_action_btn.hide()
        self.sync_banner_dismiss_btn = QPushButton("بستن")
        self.sync_banner_dismiss_btn.setObjectName("GhostButton")
        self.sync_banner_dismiss_btn.clicked.connect(self.sync_banner.hide)
        sb_bar.addWidget(self.sync_banner_lbl, 1)
        sb_bar.addWidget(self.sync_banner_action_btn)
        sb_bar.addWidget(self.sync_banner_dismiss_btn)
        self.sync_banner.hide()
        right_col.addWidget(self.sync_banner)

        # W2: Dedicated external registry.json conflict banner (cleared ONLY after verified resolution)
        self.conflict_banner = QFrame()
        self.conflict_banner.setObjectName("WarningBanner")
        cb_bar = QHBoxLayout(self.conflict_banner)
        cb_bar.setContentsMargins(18, 7, 18, 7)
        cb_bar.setSpacing(10)
        self.conflict_banner_lbl = make_rtl_label("", word_wrap=True)
        self.conflict_banner_lbl.setObjectName("WarningText")
        self.conflict_reload_btn = QPushButton("بارگذاری از دیسک")
        self.conflict_reload_btn.setObjectName("PrimaryButton")
        self.conflict_reload_btn.clicked.connect(lambda: self._on_resolve_external_conflict("reload_disk"))
        self.conflict_ack_btn = QPushButton("تأیید و ثبت")
        self.conflict_ack_btn.setObjectName("GhostButton")
        self.conflict_ack_btn.clicked.connect(lambda: self._on_resolve_external_conflict("acknowledge"))
        cb_bar.addWidget(self.conflict_banner_lbl, 1)
        cb_bar.addWidget(self.conflict_reload_btn)
        cb_bar.addWidget(self.conflict_ack_btn)
        self.conflict_banner.hide()
        right_col.addWidget(self.conflict_banner)

        self.stack = QStackedWidget()
        self.overview_page = OverviewPage(self.registry)
        self.domains_page = DomainsPage(self.registry)
        self.downloads_page = DownloadsPage(self.registry)
        self.clients_page = ClientsPage()
        self.logs_page = LogsPage(self.registry)
        self.backups_page = BackupsPage(self.backup_manager)
        self.settings_page = SettingsPage(self.registry)

        self.stack.addWidget(self.overview_page)   # 0
        self.stack.addWidget(self.domains_page)    # 1
        self.stack.addWidget(self.downloads_page)  # 2
        self.stack.addWidget(self.clients_page)    # 3
        self.stack.addWidget(self.logs_page)       # 4
        self.stack.addWidget(self.backups_page)    # 5
        self.stack.addWidget(self.settings_page)   # 6
        right_col.addWidget(self.stack, 1)

        outer.addWidget(sidebar)
        outer.addLayout(right_col, 1)

        # Connect signals
        self.overview_page.sync_requested.connect(self._on_sync_all)
        self.overview_page.restart_client_requested.connect(self._on_restart_client)
        self.overview_page.open_domains_requested.connect(lambda: self.switch_page(1))
        self.overview_page.open_downloads_requested.connect(lambda: self.switch_page(2))
        self.overview_page.open_clients_requested.connect(lambda: self.switch_page(3))
        self.overview_page.open_logs_requested.connect(lambda: self.switch_page(4))
        self.overview_page.refresh_requested.connect(self._on_manual_refresh)
        self.overview_page.toast_requested.connect(self.show_toast)

        self.domains_page.set_policy_profiles_provider(self._load_policy_profiles)
        self.domains_page.rules_changed.connect(self._on_rules_changed)
        self.domains_page.policies_changed.connect(self._on_rules_changed)
        self.domains_page.sync_requested.connect(self._on_sync_all)
        self.domains_page.verify_domain_requested.connect(self._on_verify_single)
        self.domains_page.verify_all_requested.connect(self._on_verify_all)
        self.domains_page.toast_requested.connect(self.show_toast)

        self.downloads_page.routing_changed.connect(self._on_rules_changed)
        self.downloads_page.sync_requested.connect(self._on_sync_all)
        self.downloads_page.restart_client_requested.connect(self._on_restart_client)

        self.clients_page.sync_client_requested.connect(self._on_sync_client)
        self.clients_page.restart_client_requested.connect(self._on_restart_client)
        self.clients_page.refresh_requested.connect(self._on_manual_refresh)

        self.logs_page.diagnostics_refresh_requested.connect(self.refresh_network_summary)
        self.logs_page.toast_requested.connect(self.show_toast)

        self.backups_page.export_requested.connect(self._export_backup)
        self.backups_page.undo_requested.connect(self._on_undo)
        self.backups_page.restore_requested.connect(self._on_restore)

        self.settings_page.theme_changed.connect(self.apply_theme)
        self.settings_page.settings_saved.connect(self._on_settings_saved)
        self.settings_page.rules_imported.connect(self._on_rules_changed)
        self.settings_page.setup_wizard_requested.connect(lambda: self.open_setup_wizard(auto_start_scan=True))

        # Concise System Tray quick actions (guarded for headless/offscreen runs)
        self._tray_icon: QSystemTrayIcon | None = None
        self._tray_status_action = None
        self._tray_restart_v2_action = None
        self._tray_restart_pt_action = None
        self._setup_system_tray(ico)

        # Floating non-blocking toast overlay
        self.toast = ToastNotification(self)

        # Keyboard shortcuts for fast power-user navigation
        for idx in range(len(self._NAV_SPECS)):
            sc = QShortcut(QKeySequence(f"Ctrl+{idx + 1}"), self)
            sc.activated.connect(lambda i=idx: self.switch_page(i))
        QShortcut(QKeySequence("F5"), self).activated.connect(self._on_manual_refresh)
        QShortcut(QKeySequence("Ctrl+R"), self).activated.connect(self._on_manual_refresh)
        QShortcut(QKeySequence("Ctrl+T"), self).activated.connect(self._toggle_theme)
        QShortcut(QKeySequence("Ctrl+,"), self).activated.connect(lambda: self.switch_page(6))

        # Calm 2.0s zero-subprocess traffic monitor (strictly stopped when hidden/minimized/away from Overview)
        self._traffic_timer = QTimer(self)
        self._traffic_timer.setInterval(2000)
        self._traffic_timer.timeout.connect(self._on_traffic_tick)

        self.apply_theme(self.registry.settings.theme)
        self.switch_page(0)
        self._sync_traffic_timer_state()
        self._on_traffic_tick()
        self.tb_status_lbl.setText(
            f"قوانین فعال: {fa_num(len(self.registry.enabled_rules()))} — در حال بررسی کلاینت‌ها…"
        )
        self._initializing = not self.registry.migrated_initial
        self.stack.setEnabled(not self._initializing)
        self.tb_theme_btn.setEnabled(not self._initializing)
        self.refresh_all()
        self.refresh_network_summary()

        interrupted = self.sync_engine.check_interrupted_operation()
        if interrupted:
            self._has_pending_journal = True
            QTimer.singleShot(250, lambda info=interrupted: self._prompt_interrupted_op(info))
        elif (
            allow_auto_wizard
            and not self.registry.settings.setup_completed
            and not self.registry.migrated_initial
        ):
            QTimer.singleShot(180, lambda: self.open_setup_wizard(auto_start_scan=False))

    def open_setup_wizard(self, auto_start_scan: bool = False) -> None:
        if self._closing:
            return
        dlg = SetupWizardDialog(
            self.registry,
            parent=self,
            auto_start_scan=auto_start_scan,
            theme_name=self.registry.settings.theme,
        )
        dlg.setup_finished.connect(self._on_wizard_finished)
        dlg.exec()

    def _on_wizard_finished(self, notes: list[str]) -> None:
        self.settings_page.load_from_settings()
        self.sync_engine.refresh_adapters()
        self.refresh_all()
        if notes:
            self.show_toast("تنظیمات اولیه امن با موفقیت ذخیره شد.", kind="ok")
        else:
            self.show_toast("شناسایی سیستم کامل شد.", kind="info")

    def _get_cached_nav_icon(self, theme_name: str, icon_name: str, active: bool):
        key = (theme_name, icon_name, active)
        icon = self._icon_cache.get(key)
        if icon is None:
            p = get_palette(theme_name)
            color = p["accent"] if active else p["icon_muted"]
            icon = make_nav_icon(icon_name, color, 18, filled=active)
            self._icon_cache[key] = icon
        return icon

    def _refresh_nav_icons(self, theme_name: str) -> None:
        p = get_palette(theme_name)
        current_idx = self.stack.currentIndex()
        self.brand_icon_lbl.setPixmap(make_brand_pixmap(p["icon_active"], p["surface_alt"], 30))
        self.tb_refresh_btn.setIcon(make_nav_icon("sync", p["icon_muted"], 16))
        theme_icon = "sun" if theme_name == "dark" else "moon"
        self.tb_theme_btn.setIcon(make_nav_icon(theme_icon, p["icon_muted"], 16))
        for i, (btn, icon_name) in enumerate(self._nav_buttons):
            active = i == current_idx
            btn.apply_palette(p)
            btn.set_active(active)
            btn.set_icon(self._get_cached_nav_icon(theme_name, icon_name, active), 18)

    def _prompt_interrupted_op(self, info: dict) -> None:
        if self._closing:
            return
        op_name = str(info.get("operation") or "همگام‌سازی")
        backup_id = str(info.get("backup_id") or "")
        if not backup_id:
            self.sync_engine.dismiss_interrupted_operation()
            return
        box = QMessageBox(self)
        box.setWindowTitle("عملیات ناتمام شناسایی شد")
        box.setText(f"اجرای قبلی برنامه هنگام «{op_name}» به‌صورت ناگهانی متوقف شده است.")
        box.setInformativeText("می‌توانید تنظیمات را به پشتیبان ایمن پیش از آن عملیات بازگردانید.")
        restore_btn = box.addButton("بازگردانی پشتیبان", QMessageBox.ButtonRole.AcceptRole)
        dismiss_btn = box.addButton("نادیده گرفتن", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        self.sync_engine.dismiss_interrupted_operation()
        if box.clickedButton() == restore_btn:
            self._start_restore(backup_id=backup_id, client_id=None)
        elif box.clickedButton() == dismiss_btn:
            self.refresh_all()

    def _start_job(self, worker: QThread) -> None:
        self._active_jobs.add(worker)
        self.activity.show()
        worker.finished.connect(self._job_finished)
        worker.start()

    def show_toast(self, text: str, kind: str = "ok", duration_ms: int = 3400) -> None:
        self.toast.show_message(text, kind=kind, duration_ms=duration_ms)

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        if hasattr(self, "toast"):
            self.toast.reposition()

    def _job_finished(self) -> None:
        sender = self.sender()
        self._active_jobs.discard(sender)
        # Clean up finished one-shot QThread wrappers to prevent long-running memory growth
        if sender is not None and isinstance(sender, QThread):
            sender.deleteLater()
        if not self._active_jobs:
            self.activity.hide()
            if self._closing:
                QTimer.singleShot(0, self.close)

    def _sync_traffic_timer_state(self) -> None:
        """Stop traffic polling completely when hidden in System Tray, minimized, or off Overview."""
        if not hasattr(self, "_traffic_timer"):
            return
        should_run = (
            not self._closing
            and self.isVisible()
            and not self.isMinimized()
            and self.stack.currentWidget() is self.overview_page
        )
        if should_run and not self._traffic_timer.isActive():
            self._traffic_timer.start()
        elif not should_run and self._traffic_timer.isActive():
            self._traffic_timer.stop()

    def hideEvent(self, event) -> None:  # type: ignore[override]
        super().hideEvent(event)
        self._sync_traffic_timer_state()

    def showEvent(self, event) -> None:  # type: ignore[override]
        super().showEvent(event)
        self._sync_traffic_timer_state()
        if hasattr(self, "_traffic_timer") and self._traffic_timer.isActive():
            self._on_traffic_tick()

    def changeEvent(self, event) -> None:  # type: ignore[override]
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange:
            self._sync_traffic_timer_state()

    def _on_traffic_tick(self) -> None:
        if self._closing or self.isMinimized() or not self.isVisible():
            self._sync_traffic_timer_state()
            return
        if self.stack.currentWidget() is not self.overview_page:
            self._sync_traffic_timer_state()
            return
        try:
            sample = self.traffic_monitor.sample()
            self.overview_page.update_traffic(sample, self.traffic_monitor.get_history())
        except Exception:
            pass

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if hasattr(self, "_traffic_timer"):
            self._traffic_timer.stop()
        if any(worker.isRunning() for worker in self._active_jobs):
            self._closing = True
            self.centralWidget().setEnabled(False)
            self.tb_status_lbl.setText("در حال پایان عملیات و بستن برنامه…")
            event.ignore()
            return
        if self._tray_icon is not None:
            self._tray_icon.hide()
        super().closeEvent(event)

    def _setup_system_tray(self, ico) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        from PySide6.QtGui import QIcon

        tray = QSystemTrayIcon(self)
        if ico is not None:
            tray.setIcon(QIcon(str(ico)))
        tray.setToolTip(APP_TITLE_FA)
        menu = QMenu(self)
        menu.setLayoutDirection(Qt.LayoutDirection.RightToLeft)

        self._tray_status_action = menu.addAction("وضعیت: در حال بررسی…")
        self._tray_status_action.setEnabled(False)
        menu.addSeparator()

        act_show = menu.addAction("باز کردن پنجره")
        act_show.triggered.connect(self._restore_from_tray)
        act_sync = menu.addAction("همگام‌سازی الان")
        act_sync.triggered.connect(self._on_sync_all)

        self._tray_restart_v2_action = menu.addAction("راه‌اندازی مجدد v2rayN")
        self._tray_restart_v2_action.triggered.connect(lambda: self._on_restart_client("v2rayn"))
        self._tray_restart_v2_action.setVisible(False)

        self._tray_restart_pt_action = menu.addAction("راه‌اندازی مجدد PattN")
        self._tray_restart_pt_action.triggered.connect(lambda: self._on_restart_client("pattn"))
        self._tray_restart_pt_action.setVisible(False)

        menu.addSeparator()
        act_quit = menu.addAction("خروج")
        act_quit.triggered.connect(self.close)

        tray.setContextMenu(menu)
        tray.activated.connect(self._on_tray_activated)
        tray.show()
        self._tray_icon = tray

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _on_tray_activated(self, reason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.DoubleClick, QSystemTrayIcon.ActivationReason.Trigger):
            self._restore_from_tray()

    def _update_tray_menu(self, statuses: list[ClientStatus]) -> None:
        if self._tray_icon is None or self._tray_status_action is None:
            return
        dual_tun = detect_dual_tun_conflicts(statuses)
        supported = [s for s in statuses if s.installed and s.supports_domain_bypass]
        restart_pending = [s.display_name for s in supported if s.restart_required]
        if dual_tun:
            st_txt = f"تداخل TUN! ({' و '.join(dual_tun)})"
        elif restart_pending:
            st_txt = f"نیاز به ری‌استارت {' و '.join(restart_pending)}"
        elif any(not (s.in_sync and s.download_in_sync) for s in supported):
            st_txt = "مغایرت قوانین — نیاز به همگام‌سازی"
        else:
            st_txt = "همگام است"
        self._tray_status_action.setText(st_txt)
        self._tray_icon.setToolTip(f"{APP_TITLE_FA} — {st_txt}")

        by_id = {s.client_id: s for s in supported}
        for cid, act in (("v2rayn", self._tray_restart_v2_action), ("pattn", self._tray_restart_pt_action)):
            if act is None:
                continue
            st = by_id.get(cid)
            show = bool(st and (st.running or st.restart_required))
            act.setVisible(show)
            if show and st is not None:
                act.setText(
                    f"راه‌اندازی مجدد {st.display_name} (نیاز است)"
                    if st.restart_required
                    else f"راه‌اندازی مجدد {st.display_name}"
                )

    def prepare_shutdown(self) -> None:
        """Stop timers and prevent new background workers from spawning before teardown."""
        self._closing = True
        self._refresh_pending = False
        self._sync_queue.clear()
        if hasattr(self, "_traffic_timer"):
            self._traffic_timer.stop()
        if self._tray_icon is not None:
            self._tray_icon.hide()
            self._tray_icon.deleteLater()
            self._tray_icon = None

    def wait_for_workers(self, timeout_ms: int = 5000) -> None:
        """Wait for active background threads to finish cleanly."""
        deadline_loops = 3
        for _ in range(deadline_loops):
            running = []
            for worker in list(self._active_jobs):
                try:
                    if worker.isRunning():
                        running.append(worker)
                except RuntimeError:
                    self._active_jobs.discard(worker)
            if not running:
                break
            for worker in running:
                try:
                    worker.wait(timeout_ms)
                except RuntimeError:
                    pass

    def _load_policy_profiles(self) -> dict:
        from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter

        out: dict = {}
        for cid in ("v2rayn", "pattn"):
            ad = self.sync_engine.get_adapter(cid)
            if isinstance(ad, V2RayNAdapter):
                out[cid] = ad.list_available_profiles()
        return out

    def _on_settings_saved(self) -> None:
        self.domains_page.invalidate_profiles_cache()
        self.sync_engine.refresh_adapters()
        self.refresh_all()

    def _update_sidebar_badges(self, statuses: list[ClientStatus], theme_name: str | None = None) -> None:
        tname = theme_name or self.registry.settings.theme
        p = get_palette(tname)
        enabled_cnt = len(self.registry.enabled_rules())
        self._nav_buttons[1][0].set_badge(
            fa_num(enabled_cnt), bg=p["neutral_bg"], fg=p["neutral_fg"], border=p["neutral_border"]
        )
        supported = [s for s in statuses if s.installed and s.supports_domain_bypass]
        needs_restart = any(s.restart_required for s in supported)
        self._nav_buttons[3][0].set_badge(
            "!" if needs_restart else "",
            bg=p["warn_bg"],
            fg=p["warn_fg"],
            border=p["warn_border"],
        )

    def apply_theme(self, theme_name: str) -> None:
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(build_stylesheet(theme_name, self.font_family))
        self.tb_theme_btn.setText("حالت روشن" if theme_name == "dark" else "حالت تاریک")
        self._refresh_nav_icons(theme_name)
        self._update_sidebar_badges(self._last_statuses, theme_name=theme_name)
        self.overview_page.apply_palette(get_palette(theme_name))

    def _toggle_theme(self) -> None:
        new_theme = "light" if self.registry.settings.theme == "dark" else "dark"
        self.registry.settings.theme = new_theme
        self.registry.save()
        self.settings_page.load_from_settings()
        self.apply_theme(new_theme)

    def _is_worker_running(self, worker: QThread | None) -> bool:
        if worker is None:
            return False
        try:
            return worker.isRunning()
        except RuntimeError:
            return False

    def switch_page(self, index: int) -> None:
        prev_idx = self.stack.currentIndex()
        self.stack.setCurrentIndex(index)
        current = self.stack.currentWidget()
        if current is self.backups_page and self._dirty_backups:
            self._dirty_backups = False
            self.backups_page.refresh()
        elif current is self.downloads_page and self._dirty_downloads:
            self._dirty_downloads = False
            self.downloads_page.refresh(self._last_statuses or None)
        elif current is self.logs_page and self._dirty_logs:
            self._dirty_logs = False
            self.logs_page.refresh_logs()
        theme_name = self.registry.settings.theme
        if prev_idx != index and 0 <= prev_idx < len(self._nav_buttons):
            old_btn, old_icon = self._nav_buttons[prev_idx]
            old_btn.set_active(False)
            old_btn.set_icon(self._get_cached_nav_icon(theme_name, old_icon, False), 18)
        if 0 <= index < len(self._nav_buttons):
            new_btn, new_icon = self._nav_buttons[index]
            new_btn.set_active(True)
            new_btn.set_icon(self._get_cached_nav_icon(theme_name, new_icon, True), 18)
        if prev_idx != index and current is not None:
            animate_page_fade(current)
        self._sync_traffic_timer_state()

    def _on_manual_refresh(self) -> None:
        self.refresh_all()
        self.refresh_network_summary()

    def refresh_network_summary(self) -> None:
        if self._is_worker_running(self._net_worker):
            return
        self._net_worker = _NetSummaryWorker()
        self._net_worker.finished_summary.connect(self._on_net_summary)
        self._net_worker.finished_metadata.connect(self._on_adapter_metadata)
        self._start_job(self._net_worker)

    def _on_adapter_metadata(self, meta: dict) -> None:
        self.traffic_monitor.set_adapter_metadata(meta)
        self.overview_page.set_adapter_metadata(meta)

    def _on_net_summary(self, summary: dict) -> None:
        self.overview_page.set_network_summary(summary)
        self.logs_page.set_network_summary(summary)

    def refresh_all(self) -> None:
        """Schedule an asynchronous status scan so the UI thread never blocks."""
        if self._is_worker_running(self._refresh_worker):
            self._refresh_pending = True
            return
        self.domains_page.refresh_table()
        self._refresh_pending = False
        self._refresh_worker = _RefreshWorker(self.sync_engine)
        self._refresh_worker.finished_statuses.connect(self._scan_complete)
        self._refresh_worker.failed.connect(self._scan_failed)
        self._refresh_worker.finished.connect(self._on_refresh_thread_done)
        self._start_job(self._refresh_worker)

    def _scan_complete(
        self,
        statuses: list[ClientStatus],
        drifts: list[ClientDriftInfo] | None = None,
    ) -> None:
        if self._initializing:
            self._initializing = False
            self.stack.setEnabled(True)
            self.tb_theme_btn.setEnabled(True)
            self.domains_page.refresh_table()
        self._last_drifts = list(drifts or [])
        self._update_external_conflict_banner()
        self._apply_statuses(statuses)

        # Auto-sync missing/stale managed rules on startup (non-disruptive; never spawn during shutdown)
        config_drifts = [d for d in self._last_drifts if d.has_config_drift]
        if (
            not self._closing
            and not self._startup_auto_sync_done
            and not self._has_pending_journal
            and self.registry.settings.auto_sync_on_startup
        ):
            self._startup_auto_sync_done = True
            if config_drifts:
                cids = [d.client_id for d in config_drifts]
                names = "، ".join(d.display_name for d in config_drifts)
                missing_cnt = sum(len(d.missing_domains) + len(d.missing_apps) for d in config_drifts)
                self._show_sync_banner(
                    f"مغایرت قوانین در {names} شناسایی شد ({fa_num(missing_cnt)} مورد) — در حال همگام‌سازی خودکار…",
                    kind="warn",
                )
                self._run_sync(f"همگام‌سازی خودکار مغایرت‌ها ({names})", client_ids=cids)
                return

        restart_drifts = [d for d in self._last_drifts if d.needs_restart]
        if restart_drifts:
            fork_restart = [d for d in restart_drifts if d.client_id in ("v2rayn", "pattn")]
            if fork_restart:
                target = fork_restart[0]
                self._restart_banner_client_id = target.client_id
                self.sync_banner_action_btn.setText(f"اعمال و راه‌اندازی مجدد {target.display_name}")
            names = "، ".join(d.display_name for d in restart_drifts)
            uac_note = (
                " (نیاز به تأیید UAC یا ری‌استارت دستی)"
                if any(d.elevated for d in restart_drifts) and not self.registry.settings.auto_restart_v2rayn_uac
                else ""
            )
            self._show_sync_banner(
                f"ذخیره شد — اما {names} هنوز با قوانین قبلی فعال است؛ برای اعمال زنده راه‌اندازی مجدد کنید{uac_note}.",
                kind="warn",
                show_restart_btn=bool(fork_restart),
            )
        elif self.sync_banner.isVisible() and self.sync_banner_action_btn.isVisible():
            # Auto-clear the restart banner as soon as the client reloads or no diff remains
            self.sync_banner_action_btn.hide()
            self.sync_banner.hide()

    def _update_external_conflict_banner(self) -> None:
        warn = self.registry.external_conflict_warning
        if warn:
            details = ""
            if self.registry.external_conflicts:
                sample = "؛ ".join(
                    f"{c.get('label', '?')}: {c.get('detail', '')}"
                    for c in self.registry.external_conflicts[:2]
                )
                details = f"\n{sample}"
            self.conflict_banner_lbl.setText(f"{warn}{details}")
            self.conflict_banner.show()
        else:
            self.conflict_banner.hide()

    def _on_resolve_external_conflict(self, action: str) -> None:
        try:
            self.registry.resolve_external_conflicts(action=action)
        except Exception as exc:
            self.show_toast(f"رفع تعارض ناموفق بود: {exc}", kind="err")
            self._update_external_conflict_banner()
            return
        self._update_external_conflict_banner()
        self.domains_page.refresh_table()
        self._dirty_downloads = True
        self.settings_page.load_from_settings()
        msg = (
            "تنظیمات از دیسک بارگذاری و تعارض برطرف شد."
            if action == "reload_disk"
            else "وضعیت فعلی با موفقیت ذخیره و هشدار برطرف شد."
        )
        self.show_toast(msg, kind="ok")
        self.refresh_all()

    def _show_sync_banner(
        self,
        text: str,
        kind: str = "info",
        is_warning: bool | None = None,
        show_restart_btn: bool = False,
    ) -> None:
        if is_warning is not None:
            kind = "warn" if is_warning else "ok"
        banner_map = {
            "ok": ("SuccessBanner", "OkText"),
            "warn": ("WarningBanner", "WarningText"),
            "err": ("ErrorBanner", "ErrorText"),
            "info": ("InfoBanner", "InfoText"),
        }
        b_name, l_name = banner_map.get(kind, ("InfoBanner", "InfoText"))
        if self.sync_banner.objectName() != b_name:
            self.sync_banner.setObjectName(b_name)
            self.sync_banner.style().unpolish(self.sync_banner)
            self.sync_banner.style().polish(self.sync_banner)
        if self.sync_banner_lbl.objectName() != l_name:
            self.sync_banner_lbl.setObjectName(l_name)
            self.sync_banner_lbl.style().unpolish(self.sync_banner_lbl)
            self.sync_banner_lbl.style().polish(self.sync_banner_lbl)
        self.sync_banner_lbl.setText(text)
        self.sync_banner_action_btn.setVisible(show_restart_btn)
        self.sync_banner.show()
        if show_restart_btn:
            self.overview_page.attn_frame.hide()

    def _scan_failed(self, reason: str) -> None:
        if self._initializing:
            self._initializing = False
            self.stack.setEnabled(True)
            self.tb_theme_btn.setEnabled(True)
        self.tb_status_lbl.setText("بررسی وضعیت انجام نشد")
        self._show_sync_banner(f"خطا در بررسی کلاینت‌ها: {reason}", kind="err")
        QMessageBox.warning(self, "خطا در بررسی کلاینت‌ها", reason)

    def _on_refresh_thread_done(self) -> None:
        if self._closing:
            self._refresh_pending = False
            return
        if self._refresh_pending:
            self._refresh_pending = False
            self.refresh_all()

    def _apply_statuses(self, statuses: list[ClientStatus]) -> None:
        prev_conn = {s.client_id: s.connected for s in self._last_statuses}
        cur_conn = {s.client_id: s.connected for s in statuses}
        if prev_conn != cur_conn:
            self.traffic_monitor.invalidate_stats_cache()
        self._last_statuses = statuses
        self._dirty_downloads = True
        self._dirty_logs = True
        self._dirty_backups = True
        self._update_topbar(statuses)
        self.overview_page.refresh(statuses, drifts=self._last_drifts)
        # Avoid showing duplicate restart banners on Overview
        if self.sync_banner.isVisible() and self.sync_banner_action_btn.isVisible():
            self.overview_page.attn_frame.hide()
        if self.stack.currentWidget() is self.downloads_page:
            self._dirty_downloads = False
            self.downloads_page.refresh(statuses)
        self.clients_page.refresh(statuses)
        if self.stack.currentWidget() is self.backups_page:
            self._dirty_backups = False
            self.backups_page.refresh()
        elif self.stack.currentWidget() is self.logs_page:
            self._dirty_logs = False
            self.logs_page.refresh_logs()

    def _update_topbar(self, statuses: list[ClientStatus]) -> None:
        supported = [s for s in statuses if s.installed and s.supports_domain_bypass]
        enabled_cnt = len(self.registry.enabled_rules())
        dl_mode = self.registry.download_routing.mode
        # Diff badges by state key: no delete/recreate churn (and no flicker) on identical refreshes.
        key = (
            enabled_cnt,
            dl_mode,
            tuple(
                (s.client_id, s.display_name, s.connected, s.running, s.restart_required)
                for s in supported
            ),
        )
        base_txt = f"{fa_num(enabled_cnt)} قانون فعال"
        if self.tb_status_lbl.text() != base_txt:
            self.tb_status_lbl.setText(base_txt)
        if key != self._topbar_key:
            self._topbar_key = key
            while self.tb_badge_wrap.count():
                item = self.tb_badge_wrap.takeAt(0)
                w = item.widget()
                if w is not None:
                    w.setParent(None)
                    w.deleteLater()
            if dl_mode == "direct":
                self.tb_badge_wrap.addWidget(make_badge("دانلود: مستقیم", "ok"))
            else:
                self.tb_badge_wrap.addWidget(make_badge("دانلود: VPN", "info"))
            for s in supported:
                if s.restart_required:
                    self.tb_badge_wrap.addWidget(make_badge(f"{s.display_name}: ذخیره (قدیمی)", "warn"))
                elif s.connected:
                    self.tb_badge_wrap.addWidget(make_badge(f"{s.display_name}: متصل", "ok"))
                elif s.running:
                    self.tb_badge_wrap.addWidget(make_badge(f"{s.display_name}: باز", "info"))
                else:
                    self.tb_badge_wrap.addWidget(make_badge(f"{s.display_name}: متوقف", "neutral"))
        connected_any = any(s.connected for s in supported)

        dot_state = "ok" if connected_any else "neutral"
        if self.sb_mode_dot.property("dot") != dot_state:
            self.sb_mode_dot.setProperty("dot", dot_state)
            self.sb_mode_dot.style().unpolish(self.sb_mode_dot)
            self.sb_mode_dot.style().polish(self.sb_mode_dot)
        self.sb_mode_lbl.setText("متصل" if connected_any else "آماده")
        self._update_sidebar_badges(statuses)
        self._update_tray_menu(statuses)

    def _set_sync_busy(self, busy: bool) -> None:
        # Keep the app fluid and browsable! Only disable the conflicting sync triggers, NOT the entire window.
        self.overview_page.btn_sync.setEnabled(not busy)
        self.domains_page.btn_sync_all.setEnabled(not busy)
        self.domains_page.btn_sync_all.setText("در حال همگام‌سازی…" if busy else "همگام‌سازی همه")
        self.downloads_page.btn_sync.setEnabled(not busy)
        self.downloads_page.btn_sync.setText("در حال اعمال…" if busy else "اعمال و همگام‌سازی")
        self.backups_page.btn_undo.setEnabled(not busy)
        if busy:
            self.tb_status_lbl.setText(
                f"{fa_num(len(self.registry.enabled_rules()))} قانون فعال — در حال همگام‌سازی…"
            )

    def _on_rules_changed(self, operation_label: str, pre_snapshot: object = None) -> None:
        if self.registry.settings.auto_sync:
            self._run_sync(
                operation_label,
                pre_registry_snapshot=pre_snapshot if isinstance(pre_snapshot, dict) else None,
            )
        else:
            self._update_topbar(self._last_statuses)
            self.overview_page.refresh(self._last_statuses, drifts=self._last_drifts)
            self.refresh_all()

    def _on_sync_all(self) -> None:
        self._run_sync("همگام‌سازی دستی همه کلاینت‌ها")

    def _on_sync_client(self, client_id: str) -> None:
        self._run_sync(f"همگام‌سازی دستی {client_id}", client_ids=[client_id])

    def _run_sync(
        self,
        label: str,
        client_ids: list[str] | None = None,
        pre_registry_snapshot: dict | None = None,
    ) -> None:
        if self._is_worker_running(self._sync_worker):
            self._sync_queue.append((label, client_ids, pre_registry_snapshot))
            return

        self._set_sync_busy(True)
        self._sync_worker = _SyncWorker(
            self.sync_engine, label, client_ids, pre_registry_snapshot
        )
        self._sync_worker.finished_sync.connect(self._on_sync_finished)
        self._start_job(self._sync_worker)

    def _on_sync_finished(self, results: list[ClientSyncResult]) -> None:
        notices: list[str] = []
        has_error = False
        has_skipped_warn = False
        needs_fork_restart: list[tuple[str, str]] = []
        all_verified = True
        for r in results:
            prefix = "[رد شد]" if r.skipped else ("[موفق]" if r.success else "[خطا]")
            if not r.success:
                has_error = True
                all_verified = False
            if r.skipped and r.warnings:
                has_skipped_warn = True
            if r.restart_required and r.client_id in ("v2rayn", "pattn"):
                needs_fork_restart.append((r.client_id, r.display_name))
            if r.verified is False:
                all_verified = False
            ver_tag = " (تأییدشده)" if r.verified is True else (" (نیاز به بررسی)" if r.verified is False else "")
            notices.append(f"{prefix} {r.display_name}{ver_tag}: {r.message}")
            for w in r.warnings:
                notices.append(f"  - هشدار: {w}")

        if self._closing:
            self._sync_queue.clear()
            self._set_sync_busy(False)
            return

        if self._sync_queue:
            queued = self._sync_queue
            self._sync_queue = []
            last_label, last_cids, _ = queued[-1]
            first_pre = queued[0][2]
            if len(queued) > 1:
                last_label = f"همگام‌سازی تجمیعی ({fa_num(len(queued))} تغییر)"
                last_cids = None
            self._sync_worker = _SyncWorker(
                self.sync_engine, last_label, last_cids, first_pre
            )
            self._sync_worker.finished_sync.connect(self._on_sync_finished)
            self._start_job(self._sync_worker)
            return

        self._set_sync_busy(False)
        self._update_topbar(self._last_statuses)

        any_modified = any(bool(r.modified_files) for r in results)
        if has_error:
            self._show_sync_banner("همگام‌سازی با خطا مواجه شد. جزئیات را در بخش گزارش بررسی کنید.", kind="err")
            self.show_toast("همگام‌سازی با خطا مواجه شد.", kind="err", duration_ms=4500)
        elif needs_fork_restart:
            first_cid, first_name = needs_fork_restart[0]
            self._restart_banner_client_id = first_cid
            self.sync_banner_action_btn.setText(f"اعمال و راه‌اندازی مجدد {first_name}")
            r_names = "، ".join(n for _, n in needs_fork_restart)
            self._show_sync_banner(
                f"ذخیره شد — اما {r_names} هنوز با قوانین قبلی فعال است؛ برای اعمال زنده راه‌اندازی مجدد کنید.",
                kind="warn",
                show_restart_btn=True,
            )
            self.show_toast(
                f"ذخیره شد — برای اعمال زنده، {r_names} را راه‌اندازی مجدد کنید.",
                kind="warn",
                duration_ms=3400,
            )
        elif results and not any_modified:
            self.sync_banner_action_btn.hide()
            self.sync_banner.hide()
            self.show_toast("همگام است — تغییری لازم نبود.", kind="ok", duration_ms=2200)
        elif all_verified and results:
            self._show_sync_banner("همگام‌سازی انجام شد و با بررسی مجدد تأیید شد.", kind="ok")
            self.show_toast("همگام‌سازی انجام و تأیید شد.", kind="ok")

        self.refresh_all()

        if needs_fork_restart and self.registry.settings.auto_restart_v2rayn_uac:
            self._on_restart_client(needs_fork_restart[0][0])
            return

        if has_error or has_skipped_warn:
            QMessageBox.information(self, "نتیجه همگام‌سازی", "\n".join(notices))

    def _on_restart_client(self, client_id: str) -> None:
        adapter = self.sync_engine.get_adapter(client_id)
        if not adapter:
            return
        can, reason = adapter.can_restart_safely()
        if not can:
            QMessageBox.warning(self, f"راه‌اندازی مجدد {adapter.display_name}", reason)
            return

        dlg = RestartConfirmDialog(adapter.display_name, reason, self)
        if dlg.exec() != RestartConfirmDialog.DialogCode.Accepted:
            return

        if self._is_worker_running(self._restart_worker):
            return
        self.tb_status_lbl.setText(f"در حال راه‌اندازی مجدد {adapter.display_name}…")
        self._show_sync_banner(f"در حال راه‌اندازی مجدد {adapter.display_name} و بررسی هسته…", kind="info")
        self._restart_worker = _RestartWorker(self.sync_engine, client_id)
        self._restart_worker.finished_restart.connect(self._on_restart_finished)
        self._start_job(self._restart_worker)

    def _on_restart_finished(
        self, ok: bool, msg: str, statuses: list[ClientStatus]
    ) -> None:
        if statuses:
            self._update_external_conflict_banner()
            self._apply_statuses(statuses)
        else:
            self._update_topbar(self._last_statuses)
        if ok:
            self._show_sync_banner(msg.replace("\n", " | "), kind="ok")
            if not self._closing:
                self.show_toast("راه‌اندازی مجدد انجام و بررسی شد.", kind="ok", duration_ms=4200)
        else:
            self._show_sync_banner(msg.replace("\n", " | "), kind="err", show_restart_btn=True)
            if not self._closing:
                QMessageBox.warning(self, "خطا در راه‌اندازی مجدد", msg)

    def _on_verify_single(self, rule_id: str) -> None:
        rule = self.registry.get_rule(rule_id)
        if not rule:
            return
        self._start_verify([rule], popup_rule_id=rule_id)

    def _on_verify_all(self) -> None:
        rules = self.registry.enabled_rules()
        if not rules:
            self.show_toast("قانون فعالی برای بررسی وجود ندارد.", kind="info")
            return
        self._start_verify(rules, popup_rule_id=None)

    def _start_verify(self, rules: list[DomainRule], popup_rule_id: str | None) -> None:
        if self._is_worker_running(self._verify_worker):
            return
        self._verify_popup_rule_id = popup_rule_id
        self.domains_page.btn_verify_all.setEnabled(False)
        self.domains_page.btn_verify_all.setText("در حال بررسی…")

        self._verify_worker = _VerifyWorker(
            self.verifier,
            rules,
            check_live=self.registry.settings.verify_live_socket,
        )
        self._verify_worker.finished_rules.connect(self._on_verify_finished)
        self._start_job(self._verify_worker)

    def _on_verify_finished(self, results_map: dict[str, list[DomainVerifyResult]]) -> None:
        self.domains_page.btn_verify_all.setEnabled(True)
        self.domains_page.btn_verify_all.setText("بررسی مسیر همه")

        self.domains_page.set_verify_results(results_map)
        if self._closing:
            return
        self.show_toast(f"بررسی مسیر {fa_num(len(results_map))} دامنه کامل شد.", kind="info")

        if self._verify_popup_rule_id and self._verify_popup_rule_id in results_map:
            rule = self.registry.get_rule(self._verify_popup_rule_id)
            if rule:
                self.domains_page.show_verify_dialog(rule.domain, results_map[self._verify_popup_rule_id])

    def _export_backup(self, destination: str) -> None:
        self.backups_page.btn_export.setEnabled(False)
        self.tb_status_lbl.setText("در حال ساخت فایل پشتیبان…")
        self._export_worker = _ExportWorker(self.backup_manager, Path(destination))
        self._export_worker.completed.connect(self._export_complete)
        self._start_job(self._export_worker)

    def _export_complete(self, ok: bool, message: str) -> None:
        self.backups_page.btn_export.setEnabled(True)
        self._update_topbar(self._last_statuses)
        if self._closing:
            return
        if ok:
            self.show_toast("پشتیبان کامل (ZIP) ذخیره شد.", kind="ok", duration_ms=4200)
        else:
            QMessageBox.warning(self, "خطا در خروجی پشتیبان", message)

    def _on_undo(self) -> None:
        self._start_restore(backup_id=None, client_id=None)

    def _on_restore(self, backup_id: str, client_id: str) -> None:
        self._start_restore(backup_id=backup_id, client_id=client_id if client_id else None)

    def _start_restore(self, backup_id: str | None, client_id: str | None) -> None:
        if self._is_worker_running(self._restore_worker):
            return
        self.backups_page.btn_undo.setEnabled(False)
        self.tb_status_lbl.setText("در حال بازیابی نسخه پشتیبان…")
        self._restore_worker = _RestoreWorker(
            self.sync_engine, backup_id=backup_id, client_id=client_id
        )
        self._restore_worker.finished_restore.connect(self._on_restore_finished)
        self._start_job(self._restore_worker)

    def _on_restore_finished(
        self, ok: bool, msg: str, statuses: list[ClientStatus]
    ) -> None:
        self.backups_page.btn_undo.setEnabled(True)
        if statuses:
            self._update_external_conflict_banner()
            self._apply_statuses(statuses)
        else:
            self._update_topbar(self._last_statuses)
        self.domains_page.refresh_table()
        if ok:
            self._show_sync_banner("بازیابی نسخه پشتیبان انجام شد.", kind="ok")
            if not self._closing:
                self.show_toast("بازیابی نسخه پشتیبان انجام شد.", kind="ok", duration_ms=4200)
        else:
            self._show_sync_banner("خطا در بازیابی نسخه پشتیبان.", kind="err")
            if not self._closing:
                QMessageBox.warning(self, "خطا در بازیابی", msg)
