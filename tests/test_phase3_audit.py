import json
import os
import tempfile
import threading
from pathlib import Path

from vpn_bypass_manager.adapters import elevation
from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.adapters.v2rayn import _parse_lnk_binary
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.logger import redact_text
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.verifier import get_system_dns_and_ipv6_summary


def test_registry_thread_safety_concurrent_writes(tmp_path):
    reg = DomainRegistry(data_dir=tmp_path)
    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            for j in range(10):
                reg.record_operation("sync", "success", f"op-{idx}-{j}")
                _ = reg.to_dict()
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    reloaded = DomainRegistry(data_dir=tmp_path)
    assert len(reloaded.operations) == 40


def test_elevation_security_boundaries(tmp_path):
    # 1. Reject arbitrary folder lacking guiNDB.db or PE header
    spoof_dir = tmp_path / "spoof"
    spoof_dir.mkdir()
    (spoof_dir / "v2rayN.exe").write_bytes(b"not-a-pe")
    assert elevation._is_valid_v2rayn_dir(spoof_dir) is False

    # 2. Reject folder with valid PE header but missing guiNDB.db
    (spoof_dir / "v2rayN.exe").write_bytes(b"MZfake")
    assert elevation._is_valid_v2rayn_dir(spoof_dir) is False

    # 3. Accept genuine-looking v2rayN layout
    (spoof_dir / "guiConfigs").mkdir()
    (spoof_dir / "guiConfigs" / "guiNDB.db").write_bytes(b"sqlite")
    assert elevation._is_valid_v2rayn_dir(spoof_dir) is True

    # 4. Reject result/exceptions JSON paths outside %TEMP% or with wrong prefix
    outside = tmp_path / "vbm_uac_evil.json"
    assert elevation._validate_temp_json_path(outside, "vbm_uac_") is None

    temp_root = Path(tempfile.gettempdir())
    bad_name = temp_root / "other_name.json"
    assert elevation._validate_temp_json_path(bad_name, "vbm_uac_") is None

    good_name = temp_root / "vbm_uac_test123.json"
    assert elevation._validate_temp_json_path(good_name, "vbm_uac_") == good_name.resolve()

    # 5. Restart worker rejects invalid directory without touching anything
    ok, msg = elevation.restart_v2rayn_elevated_worker(tmp_path / "nonexistent")
    assert ok is False and "معتبر" in msg


def test_logger_redacts_keys_and_uuids():
    raw = '{"publicKey":"abcXYZ","privateKey":"priv123","shortId":"deadbeef"} 12345678-1234-1234-1234-123456789abc'
    out = redact_text(raw)
    assert "abcXYZ" not in out
    assert "priv123" not in out
    assert "deadbeef" not in out
    assert "12345678-1234-1234-1234-123456789abc" not in out


def test_backup_pruning_protects_baseline_and_latest_undoable(tmp_path):
    bm = BackupManager(tmp_path / "data")
    cfg = tmp_path / "cfg.json"
    cfg.write_text("{}", encoding="utf-8")

    baseline = bm.create_backup("baseline", [("arman_vpn", cfg)], {}, is_baseline=True)
    snaps = [bm.create_backup(f"snap-{i}", [("arman_vpn", cfg)], {}) for i in range(6)]
    deleted = bm.prune_old_backups(keep_latest=3)
    assert deleted == 3

    remaining_ids = {r.backup_id for r in bm.list_backups()}
    assert baseline.backup_id in remaining_ids
    assert snaps[-1].backup_id in remaining_ids
    assert len(remaining_ids) == 4  # 1 baseline + 3 newest


def test_single_pass_status_and_drift_and_fast_dns():
    reg_dir = Path(tempfile.mkdtemp())
    try:
        reg = DomainRegistry(data_dir=reg_dir)
        reg.migrated_initial = True
        bm = BackupManager(reg.data_dir)
        engine = SyncEngine(reg, bm, adapters=[])
        statuses, drifts = engine.get_all_statuses_and_drift()
        assert statuses == [] and drifts == []

        summary = get_system_dns_and_ipv6_summary()
        assert isinstance(summary, dict)
        assert "has_ipv6_default_route" in summary
        assert "dns_servers" in summary
    finally:
        import shutil
        shutil.rmtree(reg_dir, ignore_errors=True)


def test_arman_adapter_bypasses_system_proxy(tmp_path, monkeypatch):
    ud = tmp_path / "arman"
    ud.mkdir()
    (ud / "local-api.token").write_text("tok", encoding="utf-8")
    (ud / "config.json").write_text("{}", encoding="utf-8")
    used_handlers = []

    import urllib.request
    orig_build = urllib.request.build_opener

    def spy_build(*handlers):
        used_handlers.extend(handlers)
        class _DummyOpener:
            def open(self, *_a, **_kw):
                raise OSError("stop")
        return _DummyOpener()

    monkeypatch.setattr(urllib.request, "build_opener", spy_build)
    adapter = ArmanVpnAdapter(user_data_dir=ud, api_base="http://127.0.0.1:1")
    assert adapter._api_request("GET", "/api/status") is None
    assert any(isinstance(h, urllib.request.ProxyHandler) and h.proxies == {} for h in used_handlers)
    monkeypatch.setattr(urllib.request, "build_opener", orig_build)


def test_ui_stays_interactive_during_sync_and_motion_controls(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    from vpn_bypass_manager.core.verifier import RoutingVerifier
    from vpn_bypass_manager.ui.main_window import MainWindow
    from vpn_bypass_manager.ui.widgets.motion import ToggleSwitch

    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(data_dir=tmp_path)
    reg.migrated_initial = True
    reg.add_rule("ems.sbu.ac.ir")
    bm = BackupManager(tmp_path)
    engine = SyncEngine(reg, bm, adapters=[])
    win = MainWindow(reg, bm, engine, RoutingVerifier(engine))

    # Stack MUST remain enabled during sync (non-blocking UX!)
    win._set_sync_busy(True)
    assert win.stack.isEnabled() is True
    assert win.domains_page.btn_sync_all.isEnabled() is False
    win._set_sync_busy(False)
    assert win.domains_page.btn_sync_all.isEnabled() is True

    # Repeated page switching & toast overlay
    for _ in range(3):
        for i in range(7):
            win.switch_page(i)
    win.show_toast("پیام آزمایشی", kind="ok")
    assert not win.toast.isHidden()
    assert win.toast._msg.text() == "پیام آزمایشی"

    # ToggleSwitch works cleanly
    sw = ToggleSwitch(checked=False)
    sw.click()
    assert sw.isChecked() is True

    win.wait_for_workers(timeout_ms=5000)
    app.processEvents()
    win.close()
