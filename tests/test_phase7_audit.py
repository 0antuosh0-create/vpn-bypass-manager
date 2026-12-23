"""Phase 7 comprehensive audit tests: Fluent SVG icons, IDN/edge validation, rollback, and leak guards."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

from vpn_bypass_manager.adapters.base import VpnClientAdapter
from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import (
    ClientRuleEntry,
    ClientStatus,
    ClientSyncResult,
    DomainRule,
    DownloadAppRule,
)
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.traffic_monitor import TrafficMonitor, query_windows_adapter_metadata
from vpn_bypass_manager.core.validator import find_rule_conflict, normalize_and_validate_domain


def test_fluent_svg_icons_exist_and_render_hi_dpi():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    from vpn_bypass_manager.ui.widgets.icons import _assets_dir, make_brand_pixmap, make_nav_icon

    _app = QApplication.instance() or QApplication([])
    assets = _assets_dir()
    assert (assets / "LICENSE.txt").is_file()

    nav_names = ("overview", "domains", "downloads", "clients", "logs", "backups", "settings")
    for name in nav_names:
        for filled in (False, True):
            icon = make_nav_icon(name, "#2B8A78" if filled else "#838D9E", 18, filled=filled)
            pm = icon.pixmap(18, 18)
            assert not pm.isNull(), f"Icon failed to render: {name} (filled={filled})"

    for utility in ("sync", "sun", "moon", "alert", "shield", "check", "info", "add", "delete", "edit", "folder", "restart", "copy", "search"):
        icon = make_nav_icon(utility, "#E6EAF0", 16)
        assert not icon.pixmap(16, 16).isNull(), f"Utility icon failed: {utility}"

    brand = make_brand_pixmap("#E6EAF0", "#1F242E", 30)
    assert not brand.isNull()


def test_domain_validation_idn_punycode_and_edge_cases():
    # Valid IDN / Punycode
    idn = normalize_and_validate_domain("münchen.de")
    assert idn.valid and idn.normalized == "xn--mnchen-3ya.de"

    # Wildcard, trailing dot, URL with path & port
    w = normalize_and_validate_domain("https://*.Sub.Example.IR:8443/path?a=1#h")
    assert w.valid and w.normalized == "sub.example.ir" and w.stripped_wildcard is True

    # Reject IPv4, IPv6, leading hyphen, single-label, numeric TLD, spaces
    for bad in ("1.2.3.4", "2001:db8::1", "-bad.com", "localhost", "foo.123", "a b.com", ""):
        assert not normalize_and_validate_domain(bad).valid, f"Should reject: {bad!r}"

    # Subdomain overlap detection
    parent = DomainRule("sbu.ac.ir", include_subdomains=True, enabled=True)
    kind, _msg = find_rule_conflict("ems.sbu.ac.ir", True, [parent])
    assert kind == "covered"


class _StubAdapter(VpnClientAdapter):
    def __init__(self, cid: str, cfg_path: Path, fail_apply: bool = False) -> None:
        self.client_id = cid
        self.display_name = cid
        self.supports_domain_bypass = True
        self.supports_process_bypass = True
        self.cfg_path = cfg_path
        self.fail_apply = fail_apply
        if not cfg_path.exists():
            cfg_path.write_text('{"domains":[]}', encoding="utf-8")

    def get_status(self, managed_domains=None, process_snapshot=None) -> ClientStatus:
        return ClientStatus(self.client_id, self.display_name, True, False, False, True, "TUN", supports_process_bypass=True, in_sync=True)

    def get_backup_targets(self):
        return [(self.client_id, self.cfg_path)]

    def read_rules(self, managed_domains=None):
        data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        return [ClientRuleEntry(d, True, f"domain:{d}", True) for d in data.get("domains", [])]

    def apply_rules(self, enabled_rules, previously_managed, download_apps=None, previously_managed_apps=None, route_bittorrent_direct=False, previously_managed_bittorrent=False):
        if self.fail_apply:
            # Simulate partial corruption before failure so SyncEngine MUST roll back
            self.cfg_path.write_text('{"domains":["CORRUPTED"]}', encoding="utf-8")
            return ClientSyncResult(self.client_id, self.display_name, False, message="Simulated write failure")
        self.cfg_path.write_text(json.dumps({"domains": [r.domain for r in enabled_rules]}), encoding="utf-8")
        return ClientSyncResult(self.client_id, self.display_name, True, message="OK", modified_files=[str(self.cfg_path)])


def test_partial_sync_failure_rolls_back_only_failed_adapter(tmp_path: Path):
    reg = DomainRegistry(data_dir=tmp_path / "app")
    reg.migrated_initial = True
    reg.add_rule("ems.sbu.ac.ir")
    bm = BackupManager(tmp_path / "app")

    ok_cfg = tmp_path / "ok.json"
    bad_cfg = tmp_path / "bad.json"
    ok_ad = _StubAdapter("ok_client", ok_cfg, fail_apply=False)
    bad_ad = _StubAdapter("bad_client", bad_cfg, fail_apply=True)

    engine = SyncEngine(reg, bm, adapters=[ok_ad, bad_ad])
    _rec, results = engine.sync_all("partial test")

    assert any(r.client_id == "ok_client" and r.success for r in results)
    assert any(r.client_id == "bad_client" and not r.success for r in results)
    # Healthy client kept updated rules; failed client rolled back cleanly to pre-sync state!
    assert json.loads(ok_cfg.read_text(encoding="utf-8")) == {"domains": ["ems.sbu.ac.ir"]}
    assert json.loads(bad_cfg.read_text(encoding="utf-8")) == {"domains": []}
    assert reg.operations[-1].status == "partial"


def test_v2rayn_download_and_bittorrent_toggle_roundtrip_preserves_user_rules(tmp_path: Path):
    base = tmp_path / "v2rayN"
    (base / "guiConfigs").mkdir(parents=True)
    db_path = base / "guiConfigs" / "guiNDB.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE RoutingItem (id TEXT, remarks TEXT, ruleNum INT, ruleSet TEXT, isActive INT)")
    conn.execute(
        "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?)",
        (
            "r1",
            "Global",
            2,
            json.dumps([
                {"Id": "custom1", "OutboundTag": "direct", "Domain": ["domain:my-custom.ir"], "Enabled": True},
                {"Id": "catchall", "OutboundTag": "proxy", "Port": "0-65535", "Enabled": True},
            ]),
            1,
        ),
    )
    conn.commit()
    conn.close()
    (base / "guiConfigs" / "guiNConfig.json").write_text(
        json.dumps({"TunModeItem": {"EnableTun": True}, "SystemProxyItem": {"SysProxyType": 0}}),
        encoding="utf-8",
    )

    ad = V2RayNAdapter(v2rayn_dir=base)
    dom = DomainRule("ems.sbu.ac.ir", include_subdomains=True)
    app_idm = DownloadAppRule("IDMan.exe", "IDM", enabled=True)

    # Enable direct downloads + BitTorrent
    r1 = ad.apply_rules([dom], set(), download_apps=[app_idm], previously_managed_apps=set(), route_bittorrent_direct=True)
    assert r1.success is True
    assert ad.has_bittorrent_rule() is True
    assert "idman.exe" in ad.read_bypass_programs()

    # Switch back to VPN for downloads (removes managed app & BT, keeps user custom + domain rule!)
    r2 = ad.apply_rules([dom], {"ems.sbu.ac.ir"}, download_apps=[], previously_managed_apps={"IDMan.exe"}, route_bittorrent_direct=False, previously_managed_bittorrent=True)
    assert r2.success is True
    assert ad.has_bittorrent_rule() is False
    assert "idman.exe" not in ad.read_bypass_programs()
    remaining_domains = {e.domain for e in ad.read_rules()}
    assert "my-custom.ir" in remaining_domains
    assert "ems.sbu.ac.ir" in remaining_domains


def test_real_windows_winreg_metadata_and_clear_table_clean(tmp_path: Path):
    meta = query_windows_adapter_metadata()
    assert isinstance(meta, dict)
    assert len(meta) >= 1  # Real Windows machine always has at least 1 adapter entry
    mon = TrafficMonitor()
    mon.set_adapter_metadata(meta)
    s = mon.sample()
    assert s.classification_mode in ("single_tun", "multi_vpn_ambiguous", "virtual_ambiguous", "no_tun")

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QCoreApplication, QEvent
    from PySide6.QtWidgets import QApplication, QTableWidget, QWidget
    from vpn_bypass_manager.ui.widgets.components import clear_table_clean

    app = QApplication.instance() or QApplication([])
    tbl = QTableWidget(5, 2)
    for r in range(5):
        tbl.setCellWidget(r, 0, QWidget())
    clear_table_clean(tbl)
    app.processEvents()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    assert tbl.cellWidget(0, 0) is None
