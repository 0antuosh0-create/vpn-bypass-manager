import json
import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.verifier import RoutingVerifier
from vpn_bypass_manager.ui.main_window import MainWindow


def test_ui_offscreen_smoke(tmp_path):
    app = QApplication.instance() or QApplication([])
    app.setLayoutDirection(Qt.LayoutDirection.RightToLeft)

    ud = tmp_path / "arman"
    ud.mkdir()
    (ud / "config.json").write_text(
        json.dumps({"routing": {"enabled": True, "region": "", "direct": ["domain:ems.sbu.ac.ir"]}}),
        encoding="utf-8",
    )

    reg = DomainRegistry(data_dir=tmp_path / "app")
    bm = BackupManager(reg.data_dir)
    engine = SyncEngine(reg, bm, adapters=[ArmanVpnAdapter(user_data_dir=ud)])
    engine.migrate_existing_rules_if_needed()
    verifier = RoutingVerifier(engine)

    win = MainWindow(reg, bm, engine, verifier, font_family="Tahoma")
    assert win.domains_page.table.rowCount() == 1

    # Add domain via quick-add bar
    win.domains_page.quick_domain.setText("lms2.sbu.ac.ir")
    win.domains_page.quick_add_btn.click()
    win.wait_for_workers(timeout_ms=5000)
    app.processEvents()
    assert win.domains_page.table.rowCount() == 2
    assert "domain:lms2.sbu.ac.ir" in json.loads((ud / "config.json").read_text())["routing"]["direct"]

    # Switch through all 7 pages, test responsive sizes, and toggle theme
    for i in range(7):
        win.switch_page(i)
    win.resize(940, 620)
    app.processEvents()
    win.resize(1360, 820)
    app.processEvents()
    win._toggle_theme()
    assert reg.settings.theme == "light"

    # Toggle download routing OFF (direct) via UI button
    win.downloads_page.btn_mode_direct.click()
    win.wait_for_workers(timeout_ms=5000)
    app.processEvents()
    assert reg.download_routing.mode == "direct"
    assert win.downloads_page.btn_mode_vpn.isEnabled() is True
    assert win.downloads_page.btn_mode_direct.isEnabled() is False

    # Verify Logs page filtering works cleanly
    win.logs_page.set_network_summary({
        "has_ipv6_default_route": False,
        "ipv4_default_interfaces": ["xray_tun (0.0.0.0/0)", "Wi-Fi (0.0.0.0/0)"],
        "dns_servers": [{"InterfaceAlias": "xray_tun", "AddressFamily": 2, "ServerAddresses": ["1.1.1.1", "8.8.8.8"]}],
    })
    assert win.logs_page.dns_table.rowCount() == 1
    win.logs_page.refresh_logs()
    win.wait_for_workers(timeout_ms=5000)
    win.close()

def test_startup_keeps_event_loop_responsive(tmp_path, monkeypatch):
    from threading import Event
    from PySide6.QtCore import QEventLoop, QTimer

    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path)
    backups = BackupManager(tmp_path)
    engine = SyncEngine(reg, backups, [])
    release = Event()
    original = engine.migrate_existing_rules_if_needed
    def slow_migration():
        assert release.wait(5)
        return original()
    monkeypatch.setattr(engine, "migrate_existing_rules_if_needed", slow_migration)
    win = MainWindow(reg, backups, engine, RoutingVerifier(engine))
    win.show()
    loop = QEventLoop()
    QTimer.singleShot(30, loop.quit)
    try:
        loop.exec()
        assert win.activity.isVisible()
        assert not reg.migrated_initial
        win.close()
        assert win.isVisible()
    finally:
        release.set()
        win.wait_for_workers()
        app.processEvents()
        app.processEvents()
        win.close()
    assert reg.migrated_initial
