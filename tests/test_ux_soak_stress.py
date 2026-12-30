"""Automated UX overhaul & sustained performance soak/stress tests."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

import psutil

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QApplication

from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import ClientStatus
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.topology import build_topology_snapshot
from vpn_bypass_manager.core.traffic_monitor import TrafficSample
from vpn_bypass_manager.core.verifier import RoutingVerifier
from vpn_bypass_manager.ui.main_window import MainWindow
from vpn_bypass_manager.ui.theme import get_palette, load_vazirmatn_font
from vpn_bypass_manager.ui.widgets.topology_view import NetworkTopologyView


def _qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["pytest-soak"])
        app.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
    return app


def test_topology_actionable_inspector_keyboard_and_states(tmp_path: Path) -> None:
    app = _qapp()
    reg = DomainRegistry(data_dir=tmp_path)
    reg.add_rule("ems.sbu.ac.ir", True, "دانشگاه")
    reg.set_download_mode("direct")
    statuses = [
        ClientStatus(
            "v2rayn", "v2rayN", True, True, True, True,
            active_mode="TUN", supports_process_bypass=True, in_sync=True, download_in_sync=True,
            config_path=r"C:\Apps\v2rayN\guiNDB.db",
        )
    ]
    sample = TrafficSample(1.0, 500000, 50000, 350000, 35000, 150000, 15000, classification_mode="single_tun", vpn_ifaces=["xray_tun"], direct_ifaces=["Wi-Fi"])
    net = {"ipv4_gateways": [{"alias": "Wi-Fi", "prefix": "0.0.0.0/0", "gateway": "192.168.1.1"}], "dns_servers": [{"InterfaceAlias": "Wi-Fi", "AddressFamily": 2, "ServerAddresses": ["1.1.1.1"]}]}

    view = NetworkTopologyView()
    view.apply_palette(get_palette("dark"))
    view.resize(1040, 440)
    view.set_snapshot(build_topology_snapshot(statuses, net, sample, reg, {}))
    app.processEvents()

    actions: list[tuple[str, str]] = []
    refreshes: list[bool] = []
    toasts: list[str] = []
    view.action_requested.connect(lambda a, n: actions.append((a, n)))
    view.refresh_requested.connect(lambda: refreshes.append(True))
    view.toast_requested.connect(lambda m, _k: toasts.append(m))

    # Zero layout shift check across empty -> short -> long-path selections
    view.show()
    app.processEvents()
    g_empty = (
        view._inspector.width(),
        view._inspector.height(),
        view._canvas.width(),
        view._canvas.height(),
        view._insp_actions_host.y(),
    )
    view._canvas._set_selected("policy")
    app.processEvents()
    g_short = (
        view._inspector.width(),
        view._inspector.height(),
        view._canvas.width(),
        view._canvas.height(),
        view._insp_actions_host.y(),
    )

    # Select v2rayN -> copy & quick-action enabled and working with ZERO layout shift
    view._canvas._set_selected("client:v2rayn")
    app.processEvents()
    g_long = (
        view._inspector.width(),
        view._inspector.height(),
        view._canvas.width(),
        view._canvas.height(),
        view._insp_actions_host.y(),
    )
    assert g_empty == g_short == g_long, f"Layout shift detected: {g_empty} vs {g_short} vs {g_long}"
    assert view._btn_quick_action.isEnabled()
    assert view._btn_copy.isEnabled()
    assert view._btn_quick_action.text() == "مدیریت کلاینت"
    view._on_copy_clicked()
    assert view._btn_copy.text() == "کپی شد ✓"
    assert app.clipboard().text() == r"C:\Apps\v2rayN\guiNDB.db"
    assert toasts
    view._on_quick_action_clicked()
    assert actions == [("open_clients", "client:v2rayn")]

    # Esc deselects node (action bar stays pinned, buttons disabled); R triggers refresh
    esc = QKeyEvent(QKeyEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier)
    view._canvas.keyPressEvent(esc)
    assert view._canvas.selected_node_id() == ""
    assert not view._insp_empty.isHidden()
    assert not view._btn_copy.isEnabled()
    assert not view._btn_quick_action.isEnabled()

    r_key = QKeyEvent(QKeyEvent.Type.KeyPress, Qt.Key.Key_R, Qt.KeyboardModifier.NoModifier)
    view._canvas.keyPressEvent(r_key)
    assert len(refreshes) == 1

    # Error state renders cleanly without crashing
    view.set_error("خطای موقت")
    app.processEvents()
    view.set_loading(True)
    app.processEvents()
    view.close()
    view.deleteLater()
    app.processEvents()


def test_logs_page_tail_bounds_large_log_file(tmp_path: Path) -> None:
    app = _qapp()
    from vpn_bypass_manager.ui.pages.logs_page import LogsPage

    reg = DomainRegistry(data_dir=tmp_path)
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    big_log = log_dir / "app.log"
    # Write ~1 MB log file (10,000 lines)
    big_log.write_text(
        "\n".join(f"2026-12-24 11:00:00 [INFO] test: line-{i:05d} padding payload xyz" for i in range(10000)),
        encoding="utf-8",
    )
    page = LogsPage(reg)
    t0 = time.perf_counter()
    page.refresh_logs()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert len(page._raw_log_lines) == 300
    assert "line-09999" in page._raw_log_lines[-1]
    assert dt_ms < 200.0
    page.close()
    page.deleteLater()
    app.processEvents()


def test_heavy_soak_stress_latency_memory_and_threads(tmp_path: Path) -> None:
    """Soak: 210 tab switches + 300 topology ticks + rapid selections + 10 theme toggles."""
    app = _qapp()
    font = load_vazirmatn_font(app)
    reg = DomainRegistry(data_dir=tmp_path)
    reg.migrated_initial = True
    reg.settings.setup_completed = True
    reg.add_rule("ems.sbu.ac.ir", True, "uni")
    reg.set_download_mode("direct")
    bm = BackupManager(reg.data_dir)
    se = SyncEngine(reg, bm, adapters=[])
    vf = RoutingVerifier(se)

    win = MainWindow(reg, bm, se, vf, font_family=font, allow_auto_wizard=False)
    win.prepare_shutdown()
    win.wait_for_workers(12000)
    app.processEvents()

    statuses = [
        ClientStatus("v2rayn", "v2rayN", True, True, True, True, active_mode="TUN", supports_process_bypass=True, in_sync=True, download_in_sync=True),
    ]
    net = {"ipv4_gateways": [{"alias": "Wi-Fi", "prefix": "0.0.0.0/0", "gateway": "192.168.1.1"}], "dns_servers": [{"InterfaceAlias": "Wi-Fi", "AddressFamily": 2, "ServerAddresses": ["1.1.1.1"]}]}
    win.overview_page.set_network_summary(net)
    win._apply_statuses(statuses)
    app.processEvents()

    proc = psutil.Process()
    before_threads = threading.active_count()
    # Warm up once before measuring baseline RSS
    for idx in range(7):
        win.switch_page(idx)
    app.processEvents()
    rss_before_mb = proc.memory_info().rss / 1048576.0

    # 1. 210 rapid tab switches (30 cycles x 7 pages)
    switch_times_ms: list[float] = []
    for _cycle in range(30):
        for idx in range(7):
            t0 = time.perf_counter()
            win.switch_page(idx)
            app.processEvents()
            switch_times_ms.append((time.perf_counter() - t0) * 1000.0)

    # 2. 300 topology tick updates + rapid node selection/deselection
    win.switch_page(0)
    tick_times_ms: list[float] = []
    node_ids = ["host", "policy", "client:v2rayn", "tun:xray_tun", "phys:Wi-Fi", "path:vpn", "path:direct", ""]
    for i in range(300):
        s_i = TrafficSample(
            timestamp=float(i + 1),
            physical_rx_bps=float(300000 + (i % 50) * 1000),
            vpn_rx_bps=float(200000 + (i % 30) * 1000),
            estimated_direct_rx_bps=float(100000 + (i % 20) * 1000),
            classification_mode="single_tun",
            vpn_ifaces=["xray_tun"],
            direct_ifaces=["Wi-Fi"],
        )
        t0 = time.perf_counter()
        win.overview_page.update_traffic(s_i, [s_i])
        if i % 5 == 0:
            win.overview_page.topology._canvas._set_selected(node_ids[(i // 5) % len(node_ids)])
        app.processEvents()
        tick_times_ms.append((time.perf_counter() - t0) * 1000.0)

    # 3. 10 rapid theme toggles
    for i in range(10):
        win.apply_theme("light" if i % 2 == 0 else "dark")
        app.processEvents()

    import gc
    from PySide6.QtCore import QCoreApplication, QEvent

    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    gc.collect()
    app.processEvents()

    rss_after_mb = proc.memory_info().rss / 1048576.0
    after_threads = threading.active_count()
    rss_delta_mb = rss_after_mb - rss_before_mb

    print(
        f"SOAK_STATS: switch_max_ms={max(switch_times_ms):.2f} "
        f"switch_avg_ms={sum(switch_times_ms)/len(switch_times_ms):.2f} "
        f"tick_max_ms={max(tick_times_ms):.2f} "
        f"tick_avg_ms={sum(tick_times_ms)/len(tick_times_ms):.2f} "
        f"rss_before_mb={rss_before_mb:.2f} rss_after_mb={rss_after_mb:.2f} "
        f"rss_delta_mb={rss_delta_mb:.2f} threads_before={before_threads} threads_after={after_threads}"
    )

    assert sum(switch_times_ms) / len(switch_times_ms) < 20.0
    assert sum(tick_times_ms) / len(tick_times_ms) < 30.0
    assert rss_delta_mb < 25.0  # bounded memory growth under heavy soak
    assert after_threads == before_threads  # zero thread leak

    win.close()
    win.deleteLater()
    app.processEvents()
