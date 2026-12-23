import ctypes
import json
import os
import sqlite3
from pathlib import Path

from vpn_bypass_manager.adapters import elevation
from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import DomainRule
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine


def _build_minimal_v2(base: Path, domains: list[str]) -> None:
    (base / "guiConfigs").mkdir(parents=True)
    (base / "binConfigs").mkdir(parents=True)
    gui_cfg = {
        "SystemProxyItem": {"SysProxyType": 0, "SystemProxyExceptions": "localhost;127.*"},
        "TunModeItem": {"EnableTun": True},
        "SimpleDNSItem": {"DirectDNS": "119.29.29.29"},
    }
    (base / "guiConfigs" / "guiNConfig.json").write_text(json.dumps(gui_cfg), encoding="utf-8")
    bin_cfg = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["https://cloudflare-dns.com/dns-query"]},
        "inbounds": [],
        "outbounds": [
            {"tag": "proxy", "protocol": "freedom"},
            {"tag": "direct", "protocol": "freedom"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "outboundTag": "direct", "domain": [f"domain:{d}" for d in domains]},
                {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
            ],
        },
    }
    (base / "binConfigs" / "config.json").write_text(json.dumps(bin_cfg), encoding="utf-8")
    db = sqlite3.connect(str(base / "guiConfigs" / "guiNDB.db"))
    db.execute(
        "CREATE TABLE RoutingItem (id TEXT PRIMARY KEY, remarks TEXT, enabled INTEGER, ruleNum INTEGER, ruleSet TEXT, isActive INTEGER)"
    )
    rules = [
        {"Id": "9400000000000000001", "OutboundTag": "direct", "Domain": [f"domain:{d}" for d in domains], "Enabled": True, "Remarks": "VPNBypassManager Direct"},
        {"Id": "r2", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True},
    ]
    db.execute("INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?)", ("a1", "Global", 1, 2, json.dumps(rules), 1))
    db.commit()
    db.close()


def test_drift_detection_and_post_sync_verification(tmp_path, monkeypatch):
    arman_dir = tmp_path / "arman"
    arman_dir.mkdir()
    (arman_dir / "config.json").write_text(
        json.dumps({"routing": {"enabled": True, "region": "", "direct": ["domain:ems.sbu.ac.ir", "domain:web.bale.ai"]}}),
        encoding="utf-8",
    )
    v2_dir = tmp_path / "v2rayN"
    _build_minimal_v2(v2_dir, ["ems.sbu.ac.ir"])

    reg = DomainRegistry(data_dir=tmp_path / "app")
    reg.migrated_initial = True
    reg.add_rule("ems.sbu.ac.ir")
    reg.add_rule("web.bale.ai")
    reg.set_managed_tokens("arman_vpn", ["ems.sbu.ac.ir", "web.bale.ai"])
    reg.set_managed_tokens("v2rayn", ["ems.sbu.ac.ir"])

    arman = ArmanVpnAdapter(user_data_dir=arman_dir)
    v2 = V2RayNAdapter(v2rayn_dir=v2_dir)
    monkeypatch.setattr(v2, "_is_running_info", lambda process_snapshot=None: (False, False, False))

    engine = SyncEngine(reg, BackupManager(reg.data_dir), adapters=[arman, v2])
    drifts = engine.detect_sync_drift()
    assert len(drifts) == 1
    assert drifts[0].client_id == "v2rayn"
    assert drifts[0].missing_domains == ["web.bale.ai"]

    # Sync only the drifted client and confirm post-sync verification passes
    _bak, results = engine.sync_all("auto fix drift", client_ids=["v2rayn"])
    assert len(results) == 1
    assert results[0].success is True
    assert results[0].verified is True
    assert engine.detect_sync_drift() == []


def test_uac_elevation_handles_cancellation_and_preserves_safety(tmp_path, monkeypatch):
    v2_dir = tmp_path / "v2rayN"
    v2_dir.mkdir()
    (v2_dir / "v2rayN.exe").write_bytes(b"fake")

    monkeypatch.setattr(elevation, "is_current_process_admin", lambda: False)

    class _FakeShell32:
        def ShellExecuteW(self, *_args):
            return 5  # SE_ERR_ACCESSDENIED / UAC cancelled

    class _FakeWinDLL:
        shell32 = _FakeShell32()

    monkeypatch.setattr(ctypes, "windll", _FakeWinDLL(), raising=False)
    ok, msg = elevation.launch_elevated_v2rayn_restart(v2_dir)
    assert ok is False
    assert "UAC" in msg

    # V2RayNAdapter exposes UAC restart option when elevated
    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    monkeypatch.setattr(adapter, "_is_running_info", lambda process_snapshot=None: (True, True, True))
    can, reason = adapter.can_restart_safely()
    assert can is True
    assert "UAC" in reason


def test_startup_auto_sync_fixes_drift_automatically_in_ui(tmp_path, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    from vpn_bypass_manager.core.verifier import RoutingVerifier
    from vpn_bypass_manager.ui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    v2_dir = tmp_path / "v2rayN"
    _build_minimal_v2(v2_dir, ["ems.sbu.ac.ir"])

    reg = DomainRegistry(data_dir=tmp_path / "app")
    reg.migrated_initial = True
    reg.add_rule("ems.sbu.ac.ir")
    reg.add_rule("web.bale.ai")
    reg.settings.auto_sync_on_startup = True
    reg.save()

    v2 = V2RayNAdapter(v2rayn_dir=v2_dir)
    monkeypatch.setattr(v2, "_is_running_info", lambda process_snapshot=None: (False, False, False))

    engine = SyncEngine(reg, BackupManager(reg.data_dir), adapters=[v2])
    win = MainWindow(reg, BackupManager(reg.data_dir), engine, RoutingVerifier(engine))
    win.wait_for_workers(timeout_ms=5000)
    app.processEvents()
    win.wait_for_workers(timeout_ms=5000)
    app.processEvents()

    assert engine.detect_sync_drift() == []
    assert "web.bale.ai" in {e.domain for e in v2.read_rules()}
    assert win.sync_banner.isVisible() or "همگام‌سازی" in win.sync_banner_lbl.text()
    win.close()


def test_pending_exceptions_and_stale_core_detection(tmp_path, monkeypatch):
    v2_dir = tmp_path / "v2rayN"
    _build_minimal_v2(v2_dir, ["ems.sbu.ac.ir"])
    exc_file = tmp_path / "pending_exc.json"
    exc_file.write_text(
        json.dumps({
            "enabled_exceptions": ["ems.sbu.ac.ir", "*.ems.sbu.ac.ir", "web.bale.ai", "*.web.bale.ai"],
            "domains_to_clean": ["ems.sbu.ac.ir", "old.example.ir", "web.bale.ai"],
        }),
        encoding="utf-8",
    )
    # Seed an old stale managed domain into guiNConfig.json
    gui_cfg_p = v2_dir / "guiConfigs" / "guiNConfig.json"
    gui_cfg = json.loads(gui_cfg_p.read_text(encoding="utf-8"))
    gui_cfg["SystemProxyItem"]["SystemProxyExceptions"] = "localhost;127.*;old.example.ir;*.old.example.ir"
    gui_cfg_p.write_text(json.dumps(gui_cfg), encoding="utf-8")

    note = elevation._apply_pending_exceptions_file(v2_dir, exc_file)
    assert "SystemProxyExceptions" in note
    updated = json.loads(gui_cfg_p.read_text(encoding="utf-8"))["SystemProxyItem"]["SystemProxyExceptions"]
    assert "localhost;127.*" in updated
    assert "old.example.ir" not in updated
    assert "web.bale.ai;*.web.bale.ai" in updated

    # Verify _config_newer_than_running_core detects config modified after core start
    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    mtime = adapter.bin_config_path.stat().st_mtime
    monkeypatch.setattr("vpn_bypass_manager.adapters.v2rayn.find_running_pids", lambda names, process_snapshot=None: {"xray.exe": [1234]})
    monkeypatch.setattr("vpn_bypass_manager.adapters.v2rayn.get_process_start_time", lambda pid: mtime - 30.0)
    assert adapter._config_newer_than_running_core() is True
    monkeypatch.setattr("vpn_bypass_manager.adapters.v2rayn.get_process_start_time", lambda pid: mtime + 5.0)
    assert adapter._config_newer_than_running_core() is False
