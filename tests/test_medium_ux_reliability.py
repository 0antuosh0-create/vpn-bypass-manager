"""Focused unit tests for single-instance lock, external registry merge, restart-required UI clarity, and www hint."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from vpn_bypass_manager.app import acquire_single_instance_lock
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import ClientDriftInfo, ClientStatus, DomainRule, RoutingPolicy
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.validator import domain_entry_hint
from vpn_bypass_manager.core.verifier import RoutingVerifier
from vpn_bypass_manager.ui.main_window import MainWindow
from vpn_bypass_manager.ui.pages.domains_page import DomainsPage
from vpn_bypass_manager.ui.theme import load_vazirmatn_font


def test_single_instance_lock_blocks_second_instance_and_releases(tmp_path: Path) -> None:
    lock1 = acquire_single_instance_lock(tmp_path)
    assert lock1 is not None
    try:
        lock2 = acquire_single_instance_lock(tmp_path)
        assert lock2 is None
    finally:
        lock1.unlock()

    lock3 = acquire_single_instance_lock(tmp_path)
    assert lock3 is not None
    lock3.unlock()


def test_external_registry_edit_is_backed_up_and_merged_on_save(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    reg = DomainRegistry(data_dir)
    reg.add_rule("initial.ir")
    assert reg.has_external_change() is False

    # Simulate an external CLI/process adding a rule and policy on disk
    raw = json.loads(reg.registry_path.read_text(encoding="utf-8"))
    ext_rule = DomainRule(domain="external.ir", include_subdomains=True).to_dict()
    ext_pol = RoutingPolicy(
        name="External Policy",
        match_type="domain",
        targets=["example.org"],
        outbound_remark="US-Clean",
        target_client="v2rayn",
    ).to_dict()
    raw["rules"].append(ext_rule)
    raw["routing_policies"].append(ext_pol)
    reg.registry_path.write_text(json.dumps(raw, indent=2, ensure_ascii=False), encoding="utf-8")
    # Bump mtime cleanly in case filesystem timestamp granularity matches the prior write
    future = time.time() + 2.0
    os.utime(reg.registry_path, (future, future))

    assert reg.has_external_change() is True

    # Local add must merge external additions instead of silently overwriting them
    reg.add_rule("local.ir")
    domains = {r.domain for r in reg.rules}
    assert {"initial.ir", "external.ir", "local.ir"}.issubset(domains)
    assert any(p.name == "External Policy" for p in reg.routing_policies)
    assert reg.external_conflict_warning != ""
    assert list(data_dir.glob("registry.external.*.json"))

    # Reload helper picks up subsequent external edits cleanly
    raw2 = json.loads(reg.registry_path.read_text(encoding="utf-8"))
    raw2["rules"].append(DomainRule(domain="reloaded.ir", include_subdomains=True).to_dict())
    reg.registry_path.write_text(json.dumps(raw2, indent=2, ensure_ascii=False), encoding="utf-8")
    future2 = time.time() + 4.0
    os.utime(reg.registry_path, (future2, future2))
    assert reg.reload_if_changed() is True
    assert "reloaded.ir" in {r.domain for r in reg.rules}


def test_restart_required_status_is_distinct_from_live_synced(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path / "data")
    bm = BackupManager(reg.data_dir)
    eng = SyncEngine(reg, bm, adapters=[])
    win = MainWindow(reg, bm, eng, RoutingVerifier(eng), load_vazirmatn_font(app), allow_auto_wizard=False)
    win.prepare_shutdown()
    win.wait_for_workers(timeout_ms=5000)
    win.stack.setEnabled(True)

    st = ClientStatus(
        client_id="v2rayn",
        display_name="v2rayN",
        installed=True,
        running=True,
        connected=True,
        supports_domain_bypass=True,
        active_mode="TUN",
        in_sync=True,
        download_in_sync=True,
        restart_required=True,
        elevated=True,
    )
    drift = ClientDriftInfo(
        client_id="v2rayn",
        display_name="v2rayN",
        needs_restart=True,
        elevated=True,
    )
    with patch.object(win, "refresh_all"):
        win._scan_complete([st], [drift])

    # Top banner must be WarningBanner (not InfoBanner/SuccessBanner) and clearly state old rules are active
    assert win.sync_banner.objectName() == "WarningBanner"
    assert "قوانین قبلی" in win.sync_banner_lbl.text()
    assert "UAC" in win.sync_banner_lbl.text()
    # Overview metrics must NOT look green/live while restart_required=True
    assert "قوانین قبلی" in win.overview_page._m_sync.hint_lbl.text()
    assert "لازم است" in win.overview_page._m_restart.val.text()
    assert "UAC" in win.overview_page._m_restart.hint_lbl.text()

    win.close()
    win.deleteLater()


def test_www_domain_entry_hint_is_non_blocking_and_preserves_input(tmp_path: Path) -> None:
    hint = domain_entry_hint("www.aparat.com")
    assert "www.aparat.com" in hint
    assert "aparat.com" in hint
    assert domain_entry_hint("aparat.com") == ""
    assert domain_entry_hint("www.ir") == ""

    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path / "data")
    page = DomainsPage(reg)
    page.quick_domain.setText("www.aparat.com")
    assert page.quick_domain.text() == "www.aparat.com"
    assert page.quick_hint.isHidden() is False
    assert "aparat.com" in page.quick_hint.text()

    # Non-www hides hint cleanly
    page.quick_domain.setText("aparat.com")
    assert page.quick_hint.isHidden() is True
    page.close()
    page.deleteLater()
