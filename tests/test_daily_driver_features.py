"""Tests for daily-driver features: route tester, presets, portable export/import, page help, tray."""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication

from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import ClientStatus, ProfileSummary
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.route_tester import QUICK_PRESETS, explain_route
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.validator import normalize_and_validate_domain
from vpn_bypass_manager.core.verifier import RoutingVerifier
from vpn_bypass_manager.ui.main_window import MainWindow
from vpn_bypass_manager.ui.pages.domains_page import DomainsPage
from vpn_bypass_manager.ui.theme import load_vazirmatn_font
from vpn_bypass_manager.ui.widgets.components import PageHeader, _HelpPopoverDialog


def test_route_tester_matches_exact_precedence_and_edge_cases(tmp_path: Path) -> None:
    reg = DomainRegistry(tmp_path / "data")
    reg.add_rule("sbu.ac.ir", include_subdomains=True)
    reg.add_rule("openai.com", include_subdomains=True)
    reg.add_rule("disabled.example.com", include_subdomains=True, enabled=False)
    reg.set_download_mode("direct")
    reg.add_download_app(r"C:\Tools\MyDL.exe", "MyDL")

    pol_dom = reg.add_policy("AI VIP", "domain", ["openai.com"], "SG-01", target_client="v2rayn")
    reg.add_policy("Game VIP", "process", [r"E:\Games\REPO.exe"], "DE-02", target_client="both")
    reg.add_policy("Off Pol", "domain", ["off.example.com"], "NL-01", enabled=False)

    profiles = {
        "v2rayn": [
            ProfileSummary("1", "SG-01", 5, "s1", "v2rayn", duplicate_count=1),
            ProfileSummary("2", "DE-02", 5, "s1", "v2rayn", duplicate_count=1),
        ],
        "pattn": [
            ProfileSummary("1", "DE-02", 5, "s1", "pattn", duplicate_count=2),
        ],
    }

    # 1. Domain policy overrides Direct bypass (with overlap_note)
    dec_ai = explain_route("api.openai.com", reg, profiles_by_client=profiles)
    assert dec_ai.route == "policy"
    assert "SG-01" in dec_ai.route_label_fa
    assert dec_ai.overlap_note
    assert dec_ai.warnings == []

    # 2. Direct domain & subdomain match
    dec_sbu = explain_route("ems.sbu.ac.ir", reg, profiles_by_client=profiles)
    assert dec_sbu.route == "direct"
    assert "sbu.ac.ir" in dec_sbu.matched_rule

    # 3. Process policy warns about duplicate on PattN
    dec_game = explain_route("REPO.exe", reg, profiles_by_client=profiles)
    assert dec_game.route == "policy"
    assert "DE-02" in dec_game.route_label_fa
    assert any("PattN" in w for w in dec_game.warnings)

    # 4. Direct download app (IDMan.exe / custom) in direct mode vs vpn mode
    # Explicitly enable IDMan.exe so test is deterministic on clean CI runners without IDM installed
    idm_app = next(a for a in reg.download_routing.apps if a.exe_name.lower() == "idman.exe")
    reg.toggle_download_app(idm_app.id, enabled=True)
    dec_idm = explain_route("IDMan.exe", reg)
    assert dec_idm.route == "direct"
    reg.set_download_mode("vpn")
    dec_idm_vpn = explain_route("IDMan.exe", reg)
    assert dec_idm_vpn.route == "proxy"

    # 5. Disabled policy does not hijack, emits helpful hint
    dec_off = explain_route("off.example.com", reg)
    assert dec_off.route == "proxy"
    assert any("غیرفعال" in w for w in dec_off.warnings)

    # 6. Disabling AI policy cleanly falls back to Direct rule
    reg.toggle_policy(pol_dom.id, enabled=False)
    dec_ai_after = explain_route("openai.com", reg)
    assert dec_ai_after.route == "direct"

    # 7. Default VPN proxy, URL normalization (must NOT be mistaken for a process path!), & invalid input
    assert explain_route("wikipedia.org", reg).route == "proxy"
    dec_url = explain_route("https://ems.sbu.ac.ir/login", reg)
    assert dec_url.kind == "domain" and dec_url.route == "direct"
    assert explain_route("not a domain !@#", reg).route == "unknown"


def test_quick_presets_are_valid_and_deduplicated(tmp_path: Path) -> None:
    for key, (label, entries) in QUICK_PRESETS.items():
        assert label
        assert entries
        for dom, tag in entries:
            assert normalize_and_validate_domain(dom).valid, f"{key}: invalid {dom}"
            assert tag

    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path / "data")
    page = DomainsPage(reg)
    page._apply_preset("ai")
    count_first = len(reg.rules)
    assert count_first == len(QUICK_PRESETS["ai"][1])
    # Applying again must add zero duplicates
    page._apply_preset("ai")
    assert len(reg.rules) == count_first
    page.close()


def test_portable_export_import_is_secret_free_and_rejects_malformed(tmp_path: Path) -> None:
    src = DomainRegistry(tmp_path / "src")
    src.add_rule("sbu.ac.ir", include_subdomains=True, label="Uni")
    src.set_download_mode("direct")
    src.add_download_app(r"C:\Users\Alice\AppData\Local\Programs\DL.exe", "DL")
    src.add_policy("AI", "domain", ["openai.com"], "NL-AI", target_client="v2rayn")

    raw_json = src.export_portable_bundle()
    # Zero local paths, usernames, or settings exported
    assert "Alice" not in raw_json
    assert "custom_path" not in raw_json
    assert "settings" not in raw_json
    assert "operations" not in raw_json

    parsed = json.loads(raw_json)
    assert parsed["format"] == "vpn-bypass-manager-bundle"
    assert parsed["schema_version"] == 1

    # Import into fresh registry
    dst = DomainRegistry(tmp_path / "dst")
    added_r, added_p, dl_upd = dst.import_portable_bundle(raw_json)
    assert added_r == 1
    assert added_p == 1
    assert dl_upd is True
    assert dst.download_routing.mode == "direct"
    assert any(a.exe_name.lower() == "dl.exe" and a.custom_path == "" for a in dst.download_routing.apps)

    # Re-import adds zero duplicates
    added_r2, added_p2, _ = dst.import_portable_bundle(raw_json)
    assert added_r2 == 0
    assert added_p2 == 0

    # Malformed / invalid payloads must raise ValueError and leave dst untouched
    before = dst.to_dict()
    for bad in [
        "",
        "{not json",
        json.dumps({"format": "other-app", "rules": []}),
        json.dumps({"format": "vpn-bypass-manager-bundle", "rules": [{"domain": "bad!!domain"}]}),
        json.dumps({"format": "vpn-bypass-manager-bundle", "routing_policies": [{"match_type": "domain", "targets": ["a.com"], "outbound_remark": ""}]}),
    ]:
        with pytest.raises(ValueError):
            dst.import_portable_bundle(bad)
    assert dst.rules == [r for r in dst.rules if r.domain == "sbu.ac.ir"]
    assert len(dst.routing_policies) == len(before["routing_policies"])


def test_all_pages_have_help_button_and_tray_status_logic(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    font = load_vazirmatn_font(app)
    reg = DomainRegistry(tmp_path / "data")
    reg.migrated_initial = True
    reg.settings.setup_completed = True
    bm = BackupManager(tmp_path / "data" / "backups")
    se = SyncEngine(reg, bm, adapters=[])
    vf = RoutingVerifier(se)

    win = MainWindow(reg, bm, se, vf, font_family=font, allow_auto_wizard=False)
    win.prepare_shutdown()
    win.wait_for_workers(4000)

    for idx in range(win.stack.count()):
        page = win.stack.widget(idx)
        hdrs = page.findChildren(PageHeader)
        assert hdrs, f"Page {idx} missing PageHeader"
        assert hdrs[0].help_btn is not None, f"Page {idx} missing '?' help button"

    # Quick smoke of _HelpPopoverDialog
    hdlg = _HelpPopoverDialog("عنوان", "متن کوتاه دوستانه", "یک نکته کاربردی", win)
    assert hdlg.windowTitle().startswith("راهنما")
    hdlg.close()

    # Check tray update helper handles synced, restart, and dual-TUN conflict states cleanly
    from PySide6.QtGui import QAction

    fake_status = QAction()
    fake_v2 = QAction()
    fake_pt = QAction()

    class _FakeTray:
        def __init__(self) -> None:
            self.tip = ""

        def setToolTip(self, t: str) -> None:
            self.tip = t

    win._tray_icon = _FakeTray()  # type: ignore[assignment]
    win._tray_status_action = fake_status
    win._tray_restart_v2_action = fake_v2
    win._tray_restart_pt_action = fake_pt

    win._update_tray_menu([
        ClientStatus("v2rayn", "v2rayN", True, True, True, True, active_mode="TUN", in_sync=True, download_in_sync=True),
        ClientStatus("pattn", "PattN", True, False, False, True, in_sync=True, download_in_sync=True),
    ])
    assert fake_status.text() == "همگام است"
    assert fake_v2.isVisible() and not fake_pt.isVisible()

    win._update_tray_menu([
        ClientStatus("v2rayn", "v2rayN", True, True, True, True, active_mode="TUN", in_sync=True, download_in_sync=True, restart_required=True),
    ])
    assert "v2rayN" in fake_status.text() and "ری‌استارت" in fake_status.text()

    win._update_tray_menu([
        ClientStatus("v2rayn", "v2rayN", True, True, True, True, active_mode="TUN", in_sync=True, download_in_sync=True),
        ClientStatus("arman_vpn", "Arman VPN", True, True, True, True, active_mode="TUN", in_sync=True, download_in_sync=True),
    ])
    assert "تداخل TUN" in fake_status.text()

    win._tray_icon = None
    win.close()
