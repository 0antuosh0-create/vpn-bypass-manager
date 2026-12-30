"""Regression tests for engineering audit fixes (stale policy detection, verify-before-managed, worker safety)."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import ClientStatus, ClientSyncResult, DomainRule
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine


def _make_v2rayn_policy_env(base: Path, db_policies: list[dict], bin_outbounds: list[dict], bin_rules: list[dict]) -> V2RayNAdapter:
    (base / "guiConfigs").mkdir(parents=True, exist_ok=True)
    (base / "binConfigs").mkdir(parents=True, exist_ok=True)
    (base / "v2rayN.exe").write_bytes(b"MZ" + b"\x00" * 32)
    gui_cfg = {
        "SystemProxyItem": {"SysProxyType": 0, "SystemProxyExceptions": "localhost;127.*"},
        "TunModeItem": {"EnableTun": True},
        "SimpleDNSItem": {"DirectDNS": "1.1.1.1"},
    }
    (base / "guiConfigs" / "guiNConfig.json").write_text(json.dumps(gui_cfg), encoding="utf-8")
    bin_cfg = {
        "dns": {"servers": ["https://cloudflare-dns.com/dns-query"]},
        "inbounds": [],
        "outbounds": bin_outbounds,
        "routing": {"rules": bin_rules},
    }
    (base / "binConfigs" / "config.json").write_text(json.dumps(bin_cfg), encoding="utf-8")
    db = sqlite3.connect(str(base / "guiConfigs" / "guiNDB.db"))
    db.execute(
        "CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT, Enabled INTEGER, RuleNum INTEGER, RuleSet TEXT, IsActive INTEGER)"
    )
    rules = [
        *db_policies,
        {
            "Id": "9400000000000000001",
            "OutboundTag": "direct",
            "Domain": ["domain:sbu.ac.ir"],
            "Enabled": True,
            "Remarks": "VPNBypassManager Direct",
        },
        {"Id": "r2", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True},
    ]
    db.execute("INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?)", ("p1", "Global", 1, len(rules), json.dumps(rules), 1))
    db.commit()
    db.close()
    return V2RayNAdapter(base)


def test_get_status_detects_stale_policy_domains_and_missing_outbound_after_restart(tmp_path: Path) -> None:
    # Case 1: guiNDB.db has 2 domains on policy, binConfigs/config.json only has 1 -> restart_required=True
    db_pol = [
        {
            "Id": "940000000000001p1",
            "OutboundTag": "US-Clean",
            "Domain": ["domain:muse.ai", "domain:fburl.com"],
            "Enabled": True,
            "Remarks": "VPNBypassManager Policy: muse.ai",
        }
    ]
    outbounds = [
        {"tag": "proxy", "protocol": "vless"},
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "12345-proxy-US-Clean", "protocol": "vless"},
    ]
    stale_bin_rules = [
        {"type": "field", "outboundTag": "12345-proxy-US-Clean", "domain": ["domain:muse.ai"]},
        {"type": "field", "outboundTag": "direct", "domain": ["domain:sbu.ac.ir"]},
        {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
    ]
    ad = _make_v2rayn_policy_env(tmp_path / "stale_dom", db_pol, outbounds, stale_bin_rules)
    with patch.object(ad, "_is_running_info", return_value=(True, True, True)):
        st = ad.get_status(managed_domains={"sbu.ac.ir"})
    assert st.restart_required is True
    assert any("سیاست‌های چندخروجی" in w for w in st.warnings)

    # Case 2: binConfigs/config.json matches guiNDB.db (including tagless regenerated rule) -> restart_required=False
    fresh_bin_rules = [
        {"type": "field", "outboundTag": "12345-proxy-US-Clean", "domain": ["domain:fburl.com", "domain:muse.ai"]},
        {"type": "field", "outboundTag": "direct", "domain": ["domain:sbu.ac.ir"]},
        {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
    ]
    ad_fresh = _make_v2rayn_policy_env(tmp_path / "fresh_dom", db_pol, outbounds, fresh_bin_rules)
    with patch.object(ad_fresh, "_is_running_info", return_value=(True, True, True)):
        st_fresh = ad_fresh.get_status(managed_domains={"sbu.ac.ir"})
    assert st_fresh.restart_required is False

    # Case 3: policy switched to an outbound not yet present in binConfigs/config.json -> restart_required=True
    db_pol_new_out = [
        {
            "Id": "940000000000001p2",
            "OutboundTag": "US-New",
            "Domain": ["domain:muse.ai"],
            "Enabled": True,
            "Remarks": "VPNBypassManager Policy: muse.ai",
        }
    ]
    ad_missing_ob = _make_v2rayn_policy_env(tmp_path / "missing_ob", db_pol_new_out, outbounds, fresh_bin_rules)
    with patch.object(ad_missing_ob, "_is_running_info", return_value=(True, True, True)):
        st_ob = ad_missing_ob.get_status(managed_domains={"sbu.ac.ir"})
    assert st_ob.restart_required is True


def test_sync_all_does_not_mark_success_or_update_managed_when_verify_fails(tmp_path: Path) -> None:
    ad = _make_v2rayn_policy_env(
        tmp_path / "v2",
        [],
        [{"tag": "proxy", "protocol": "vless"}, {"tag": "direct", "protocol": "freedom"}],
        [{"type": "field", "outboundTag": "direct", "domain": ["domain:sbu.ac.ir"]}, {"type": "field", "port": "0-65535", "outboundTag": "proxy"}],
    )
    reg = DomainRegistry(tmp_path / "data")
    reg.add_rule("sbu.ac.ir")
    reg.add_rule("example.ir")
    reg.set_managed_tokens("v2rayn", ["sbu.ac.ir"])
    bm = BackupManager(reg.data_dir)
    eng = SyncEngine(reg, bm, adapters=[ad])

    with (
        patch.object(ad, "_is_running_info", return_value=(False, False, False)),
        patch.object(
            ad,
            "apply_rules",
            return_value=ClientSyncResult(
                client_id="v2rayn",
                display_name="v2rayN",
                success=True,
                message="mocked write",
                modified_files=[str(ad.db_path)],
            ),
        ),
    ):
        _bak, results = eng.sync_all("verify failure test")

    assert results[0].verified is False
    # Must NOT advance managed_domains to include unverified example.ir
    assert reg.get_managed_tokens("v2rayn") == {"sbu.ac.ir"}
    # Operation log must NOT falsely record status="success"
    assert reg.operations[-1].status == "failed"


def test_verify_worker_exception_unlocks_and_restore_failure_preserves_ui_state(tmp_path: Path) -> None:
    from PySide6.QtWidgets import QApplication
    from vpn_bypass_manager.core.verifier import RoutingVerifier
    from vpn_bypass_manager.ui.main_window import MainWindow, _VerifyWorker
    from vpn_bypass_manager.ui.theme import load_vazirmatn_font

    app = QApplication.instance() or QApplication([])

    class _BoomVerifier:
        def verify_rules_batch(self, rules, check_live_route=True):
            raise RuntimeError("boom")

    worker = _VerifyWorker(_BoomVerifier(), [DomainRule(domain="sbu.ac.ir")], check_live=False)  # type: ignore[arg-type]
    emitted: list[dict] = []
    worker.finished_rules.connect(lambda res: emitted.append(res))
    worker.run()
    assert emitted == [{}]

    reg = DomainRegistry(tmp_path / "data")
    bm = BackupManager(reg.data_dir)
    # Create an undoable backup so backups_page.refresh() reflects a real failed-undo state
    bm.create_backup("before test", [], reg.to_dict(), is_baseline=False, undoable=True)
    eng = SyncEngine(reg, bm, adapters=[])
    win = MainWindow(reg, bm, eng, RoutingVerifier(eng), load_vazirmatn_font(app), allow_auto_wizard=False)
    win.prepare_shutdown()
    win.wait_for_workers(timeout_ms=5000)
    win.stack.setEnabled(True)  # Simulate post-initialization enabled state

    sample_status = [
        ClientStatus("v2rayn", "v2rayN", installed=True, running=True, connected=True, supports_domain_bypass=True, active_mode="TUN")
    ]
    win._apply_statuses(sample_status)
    win.backups_page.btn_undo.setEnabled(False)

    with patch("vpn_bypass_manager.ui.main_window.QMessageBox.warning"):
        win._on_restore_finished(False, "restore failed", [])

    # Button unlocked and previous live client statuses preserved (not wiped to [])
    assert win.backups_page.btn_undo.isEnabled() is True
    assert len(win._last_statuses) == 1
    assert win._last_statuses[0].client_id == "v2rayn"
    win.close()
    win.deleteLater()
