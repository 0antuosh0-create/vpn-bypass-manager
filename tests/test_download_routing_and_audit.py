import json
import os
import sqlite3
import zipfile
from pathlib import Path

import pytest

from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.adapters.v2rayn import (
    MANAGED_BITTORRENT_RULE_ID,
    MANAGED_DOWNLOAD_APPS_RULE_ID,
    MANAGED_RULE_ID,
    V2RayNAdapter,
)
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.download_routing import (
    compute_effective_rules,
    validate_exe_name_or_path,
)
from vpn_bypass_manager.core.logger import redact_text, setup_logger
from vpn_bypass_manager.core.models import DomainRule, DownloadAppRule
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.validator import find_rule_conflict, parse_domain_batch
from vpn_bypass_manager.core.verifier import _is_physical_ip


def _build_v2rayn_env(base: Path) -> None:
    (base / "guiConfigs").mkdir(parents=True)
    (base / "binConfigs").mkdir(parents=True)
    gui_cfg = {
        "SystemProxyItem": {
            "SysProxyType": 0,
            "SystemProxyExceptions": "localhost;127.*;192.168.*",
        },
        "TunModeItem": {"EnableTun": True},
        "SimpleDNSItem": {"DirectDNS": "119.29.29.29"},
    }
    (base / "guiConfigs" / "guiNConfig.json").write_text(json.dumps(gui_cfg), encoding="utf-8")
    bin_cfg = {
        "log": {"loglevel": "warning"},
        "dns": {
            "servers": [
                {"address": "119.29.29.29", "domains": ["domain:ems.sbu.ac.ir"], "skipFallback": True, "tag": "direct-dns-2"},
                "https://cloudflare-dns.com/dns-query",
            ]
        },
        "inbounds": [
            {
                "tag": "tun",
                "protocol": "tun",
                "settings": {
                    "name": "xray_tun",
                    "MTU": 9000,
                    "gateway": ["172.18.0.1/30"],
                    "autoSystemRoutingTable": ["0.0.0.0/0"],
                    "autoOutboundsInterface": "auto",
                    "dns": ["1.1.1.1"],
                },
            }
        ],
        "outbounds": [
            {"tag": "proxy", "protocol": "freedom"},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "port": "443", "network": "udp", "outboundTag": "block"},
                {"type": "field", "outboundTag": "direct", "ip": ["geoip:private"], "domain": ["domain:ems.sbu.ac.ir"]},
                {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
                {"type": "field", "inboundTag": ["direct-dns-2"], "outboundTag": "direct"},
            ],
        },
    }
    (base / "binConfigs" / "config.json").write_text(json.dumps(bin_cfg), encoding="utf-8")
    db = sqlite3.connect(str(base / "guiConfigs" / "guiNDB.db"))
    db.execute(
        "CREATE TABLE RoutingItem (id TEXT PRIMARY KEY, remarks TEXT, enabled INTEGER, ruleNum INTEGER, ruleSet TEXT, isActive INTEGER)"
    )
    active_rules = [
        {"Id": "r1", "Port": "443", "Network": "udp", "OutboundTag": "block", "Enabled": True},
        {"Id": "r2", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True},
    ]
    db.execute(
        "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?)",
        ("act1", "Global", 1, 2, json.dumps(active_rules), 1),
    )
    db.commit()
    db.close()


def test_download_exe_validation_rejects_browsers_and_system():
    for bad in ("chrome.exe", "msedge.exe", "firefox.exe", "svchost.exe", "xray.exe", ""):
        ok, _exe, _p, err = validate_exe_name_or_path(bad)
        assert not ok and err
    ok, exe, _p, _err = validate_exe_name_or_path(r"C:\Tools\MyDownloader.exe")
    assert ok and exe == "MyDownloader.exe"


def test_effective_rules_preserve_user_domains_in_both_modes(tmp_path):
    reg = DomainRegistry(data_dir=tmp_path)
    reg.add_rule("ems.sbu.ac.ir", include_subdomains=True)
    reg.add_download_domain("ems.sbu.ac.ir", include_subdomains=True)  # overlaps user rule
    reg.add_download_domain("soft98.ir", include_subdomains=True)
    reg.download_routing.apps = [DownloadAppRule(exe_name="IDMan.exe", enabled=True, is_builtin=True)]

    # VPN ON for downloads: soft98.ir + IDMan.exe NOT bypassed; ems.sbu.ac.ir STILL bypassed!
    reg.set_download_mode("vpn")
    doms, apps, bt = compute_effective_rules(reg.rules, reg.download_routing)
    assert [d.domain for d in doms] == ["ems.sbu.ac.ir"]
    assert apps == []
    assert bt is False

    # VPN OFF for downloads (direct): both domains + IDMan.exe + BitTorrent bypassed, no duplicate ems.sbu.ac.ir
    reg.set_download_mode("direct")
    doms2, apps2, bt2 = compute_effective_rules(reg.rules, reg.download_routing)
    assert sorted(d.domain for d in doms2) == ["ems.sbu.ac.ir", "soft98.ir"]
    assert [a.exe_name for a in apps2] == ["IDMan.exe"]
    assert bt2 is True


def test_arman_tun_programs_sync_both_modes_and_preserves_user_entries(tmp_path):
    ud = tmp_path / "arman"
    ud.mkdir()
    (ud / "config.json").write_text(
        json.dumps({
            "version": 2,
            "routing": {"enabled": True, "region": "", "direct": ["geoip:private"]},
            "system_proxy": {"mode": "tun"},
            "tun": {"programs": ["UserCustomTool.exe"]},  # legacy string should auto-migrate
        }),
        encoding="utf-8",
    )
    reg = DomainRegistry(data_dir=tmp_path / "app")
    reg.add_rule("ems.sbu.ac.ir")
    reg.add_download_domain("soft98.ir")
    reg.download_routing.apps = [DownloadAppRule(exe_name="IDMan.exe", enabled=True, is_builtin=True)]
    bm = BackupManager(reg.data_dir)
    arman = ArmanVpnAdapter(user_data_dir=ud)
    engine = SyncEngine(reg, bm, adapters=[arman])

    # Switch to direct mode for downloads (v2 schema emits TunProgram objects)
    reg.set_download_mode("direct")
    _bak, results = engine.sync_all("direct downloads")
    assert results[0].success
    cfg = json.loads((ud / "config.json").read_text(encoding="utf-8"))
    assert {"name": "UserCustomTool.exe"} in cfg["tun"]["programs"]
    assert {"name": "IDMan.exe"} in cfg["tun"]["programs"]
    assert all(isinstance(e, dict) and "name" in e for e in cfg["tun"]["programs"])
    assert "domain:ems.sbu.ac.ir" in cfg["routing"]["direct"]
    assert "domain:soft98.ir" in cfg["routing"]["direct"]
    assert any("BitTorrent" in w for w in results[0].warnings)

    # Switch back to VPN mode for downloads
    reg.set_download_mode("vpn")
    _bak2, results2 = engine.sync_all("vpn downloads")
    assert results2[0].success
    cfg2 = json.loads((ud / "config.json").read_text(encoding="utf-8"))
    assert cfg2["tun"]["programs"] == [{"name": "UserCustomTool.exe"}]  # user entry preserved & migrated!
    assert "domain:ems.sbu.ac.ir" in cfg2["routing"]["direct"]  # user domain preserved!
    assert "domain:soft98.ir" not in cfg2["routing"]["direct"]  # download domain removed!


def test_v2rayn_download_routing_dns_leak_fix_and_combined_rule_preservation(tmp_path, monkeypatch):
    v2_dir = tmp_path / "v2rayN"
    _build_v2rayn_env(v2_dir)
    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    monkeypatch.setattr(adapter, "_is_running_info", lambda: (False, False, False))

    # Apply direct mode with ems.sbu.ac.ir + soft98.ir + IDMan.exe + BitTorrent
    res = adapter.apply_rules(
        enabled_rules=[DomainRule(domain="ems.sbu.ac.ir"), DomainRule(domain="soft98.ir")],
        previously_managed={"ems.sbu.ac.ir"},
        download_apps=[DownloadAppRule(exe_name="IDMan.exe", custom_path=r"C:\Program Files (x86)\Internet Download Manager\IDMan.exe")],
        previously_managed_apps=set(),
        route_bittorrent_direct=True,
        previously_managed_bittorrent=False,
    )
    assert res.success

    bin_cfg = json.loads((v2_dir / "binConfigs" / "config.json").read_text(encoding="utf-8"))
    rules = bin_cfg["routing"]["rules"]
    # Process rule handles TCP+UDP and sits BEFORE UDP 443 block!
    proc_idx = next(i for i, r in enumerate(rules) if r.get("process"))
    udp_block_idx = next(i for i, r in enumerate(rules) if r.get("outboundTag") == "block" and r.get("port") == "443")
    proxy_idx = next(i for i, r in enumerate(rules) if r.get("port") == "0-65535" and r.get("outboundTag") == "proxy")
    assert proc_idx < udp_block_idx < proxy_idx
    assert rules[proc_idx]["network"] == "tcp,udp"
    assert "C:/Program Files (x86)/Internet Download Manager/IDMan.exe" in rules[proc_idx]["process"]
    assert any(r.get("protocol") == ["bittorrent"] and r.get("outboundTag") == "direct" for r in rules)

    # Combined rule kept its geoip:private matcher when domain:ems.sbu.ac.ir was moved to managed rule!
    assert any(r.get("outboundTag") == "direct" and r.get("ip") == ["geoip:private"] for r in rules)

    # Verify DNS leak fix: old direct-dns-2 containing ems.sbu.ac.ir was removed AND its dangling inboundTag dropped!
    dns_tags = [s.get("tag") for s in bin_cfg["dns"]["servers"] if isinstance(s, dict)]
    assert "direct-dns-2" not in dns_tags
    assert "direct-dns-vbm" in dns_tags
    inbound_direct = next(r for r in rules if r.get("inboundTag"))
    assert "direct-dns-2" not in inbound_direct["inboundTag"]

    # Now disable ems.sbu.ac.ir + turn Downloads VPN ON -> NO DNS leak & NO leftover download rules!
    res2 = adapter.apply_rules(
        enabled_rules=[],
        previously_managed={"ems.sbu.ac.ir", "soft98.ir"},
        download_apps=[],
        previously_managed_apps={"idman.exe"},
        route_bittorrent_direct=False,
        previously_managed_bittorrent=True,
    )
    assert res2.success
    bin_cfg2 = json.loads((v2_dir / "binConfigs" / "config.json").read_text(encoding="utf-8"))
    for srv in bin_cfg2["dns"]["servers"]:
        if isinstance(srv, dict):
            assert "ems.sbu.ac.ir" not in str(srv.get("domains", []))
            assert "soft98.ir" not in str(srv.get("domains", []))
    assert not any(r.get("process") for r in bin_cfg2["routing"]["rules"])
    assert not any(r.get("protocol") == ["bittorrent"] for r in bin_cfg2["routing"]["rules"])

    # Check guiNDB.db cleaned up too
    db = sqlite3.connect(str(v2_dir / "guiConfigs" / "guiNDB.db"))
    act_rules = json.loads(db.execute("SELECT ruleSet FROM RoutingItem WHERE id='act1'").fetchone()[0])
    db.close()
    ids = {r["Id"] for r in act_rules}
    assert MANAGED_RULE_ID not in ids
    assert MANAGED_DOWNLOAD_APPS_RULE_ID not in ids
    assert MANAGED_BITTORRENT_RULE_ID not in ids


def test_v2rayn_validates_bin_config_before_touching_db(tmp_path, monkeypatch):
    v2_dir = tmp_path / "v2rayN"
    _build_v2rayn_env(v2_dir)
    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    monkeypatch.setattr(adapter, "_is_running_info", lambda: (False, False, False))
    monkeypatch.setattr(adapter, "validate_xray_config", lambda cfg: (False, "syntax error"))

    db_before = (v2_dir / "guiConfigs" / "guiNDB.db").read_bytes()
    res = adapter.apply_rules([DomainRule(domain="test.example.com")], set())
    assert not res.success
    # DB must remain byte-for-byte untouched!
    assert (v2_dir / "guiConfigs" / "guiNDB.db").read_bytes() == db_before


def test_real_xray_validates_generated_config(tmp_path, monkeypatch):
    import os
    import shutil
    from vpn_bypass_manager.adapters.v2rayn import _discover_v2rayn_dir

    candidates: list[Path] = []
    env_xray = os.environ.get("VBM_REAL_XRAY_PATH", "").strip()
    if env_xray:
        candidates.append(Path(env_xray))
    which_xray = shutil.which("xray")
    if which_xray:
        candidates.append(Path(which_xray))
    disc = _discover_v2rayn_dir()
    if disc is not None:
        candidates.append(disc / "bin" / "xray" / "xray.exe")

    real_xray = next((p for p in candidates if p.is_file()), None)
    if real_xray is None:
        pytest.skip("Real xray.exe not present")
    v2_dir = tmp_path / "v2rayN"
    _build_v2rayn_env(v2_dir)
    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    monkeypatch.setattr(adapter, "_is_running_info", lambda: (False, False, False))
    monkeypatch.setattr(type(adapter), "xray_exe_path", property(lambda _s: real_xray))
    # Point XRAY_LOCATION_ASSET properly via base_dir bin fallback in test
    bin_cfg = json.loads((v2_dir / "binConfigs" / "config.json").read_text(encoding="utf-8"))
    # Strip geoip:private so test doesn't need geoip.dat in tmp_path
    bin_cfg["routing"]["rules"] = [r for r in bin_cfg["routing"]["rules"] if r.get("ip") != ["geoip:private"]]
    (v2_dir / "binConfigs" / "config.json").write_text(json.dumps(bin_cfg), encoding="utf-8")

    res = adapter.apply_rules(
        enabled_rules=[DomainRule(domain="ems.sbu.ac.ir")],
        previously_managed=set(),
        download_apps=[DownloadAppRule(exe_name="IDMan.exe", custom_path=r"C:\Program Files (x86)\Internet Download Manager\IDMan.exe")],
        previously_managed_apps=set(),
        route_bittorrent_direct=True,
    )
    assert res.success, res.message


def test_corrupt_registry_recovery_and_crash_journal(tmp_path):
    # Corrupt registry.json creates a .corrupt. backup and starts cleanly
    reg_file = tmp_path / "registry.json"
    reg_file.write_text("{broken json", encoding="utf-8")
    reg = DomainRegistry(data_dir=tmp_path)
    assert reg.load_warning
    assert list(tmp_path.glob("registry.corrupt.*.json"))

    # Crash journal detection and dismissal
    bm = BackupManager(tmp_path)
    engine = SyncEngine(reg, bm, adapters=[])
    assert engine.check_interrupted_operation() is None
    engine._write_journal("test sync", "bak123")
    info = engine.check_interrupted_operation()
    assert info is not None and info["backup_id"] == "bak123"
    engine.dismiss_interrupted_operation()
    assert engine.check_interrupted_operation() is None


def test_skipped_previously_managed_client_warns(tmp_path):
    reg = DomainRegistry(data_dir=tmp_path / "app")
    reg.set_managed_tokens("v2rayn", ["ems.sbu.ac.ir"])
    bm = BackupManager(reg.data_dir)
    missing_v2 = V2RayNAdapter(v2rayn_dir=tmp_path / "does-not-exist")
    engine = SyncEngine(reg, bm, adapters=[missing_v2])
    _bak, results = engine.sync_all("sync missing")
    assert len(results) == 1
    assert results[0].skipped is True
    assert results[0].warnings


def test_backup_zip_uses_posix_paths_and_cleans_failed_snapshot(tmp_path, monkeypatch):
    bm = BackupManager(tmp_path / "data")
    f = tmp_path / "cfg.json"
    f.write_text("{}", encoding="utf-8")
    rec = bm.create_backup("ok", [("arman_vpn", f)], {})
    z = bm.export_archive(tmp_path / "archive.zip")
    with zipfile.ZipFile(z, "r") as zf:
        for name in zf.namelist():
            assert "\\" not in name

    before_dirs = set(bm.backups_dir.iterdir())
    import shutil
    def boom(_src, _dst):
        raise OSError("simulated disk error")
    monkeypatch.setattr(shutil, "copy2", boom)
    with pytest.raises(OSError):
        bm.create_backup("fail", [("arman_vpn", f)], {})
    assert set(bm.backups_dir.iterdir()) == before_dirs


def test_validator_logger_and_physical_ip_helpers(tmp_path):
    # Disabled parent rule does not falsely report covered
    disabled_parent = DomainRule(domain="sbu.ac.ir", include_subdomains=True, enabled=False)
    assert find_rule_conflict("ems.sbu.ac.ir", True, [disabled_parent])[0] is None

    # Inline comments and tabs handled
    assert parse_domain_batch("ems.sbu.ac.ir # uni\nlms1.sbu.ac.ir\tlms2.sbu.ac.ir") == [
        "ems.sbu.ac.ir",
        "lms1.sbu.ac.ir",
        "lms2.sbu.ac.ir",
    ]

    # Logger redacts JSON secrets and hy2/tuic/wg URIs, and rebinds log_dir cleanly
    s = redact_text('{"password_hash":"abc123","uuid":"1111-2222"} hy2://pass@host:443 wg://priv@1.2.3.4')
    assert "abc123" not in s and "1111-2222" not in s and "pass@host" not in s and "priv@1.2.3.4" not in s
    d1, d2 = tmp_path / "l1", tmp_path / "l2"
    logger = setup_logger(d1)
    logger.info("line1")
    logger = setup_logger(d2)
    logger.info("line2")
    assert "line2" in (d2 / "app.log").read_text(encoding="utf-8")

    # Physical IP helper rejects TUN ranges (Arman 198.18.* and Xray 172.18.0.*)
    assert _is_physical_ip("10.236.83.177") is True
    assert _is_physical_ip("192.168.1.10") is True
    assert _is_physical_ip("198.18.0.1") is False
    assert _is_physical_ip("172.18.0.1") is False
    assert _is_physical_ip("127.0.0.1") is False
    assert _is_physical_ip("fe80::1") is False


def test_ui_scan_failure_unlocks_window(tmp_path, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QMessageBox
    from vpn_bypass_manager.core.verifier import RoutingVerifier
    from vpn_bypass_manager.ui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(QMessageBox, "warning", lambda *args, **kwargs: None)
    reg = DomainRegistry(tmp_path)
    bm = BackupManager(tmp_path)
    engine = SyncEngine(reg, bm, adapters=[])
    win = MainWindow(reg, bm, engine, RoutingVerifier(engine))
    assert win._initializing is True
    win._scan_failed("boom")
    assert win._initializing is False
    assert win.stack.isEnabled() is True
    win.wait_for_workers()
    app.processEvents()
    win.close()
