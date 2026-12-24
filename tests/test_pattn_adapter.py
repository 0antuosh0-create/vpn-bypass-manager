"""Unit tests for PattN adapter, schema compatibility, isolation from v2rayN, and discovery."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from vpn_bypass_manager.adapters.elevation import _is_valid_v2rayn_dir
from vpn_bypass_manager.adapters.pattn import PattNAdapter
from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.discovery import apply_safe_setup, run_system_discovery
from vpn_bypass_manager.core.download_routing import validate_exe_name_or_path
from vpn_bypass_manager.core.models import ClientStatus, DomainRule, DownloadAppRule
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.topology import _match_client_to_tun


def _build_pattn_env(base: Path, with_gui_config: bool = True) -> None:
    """Create a realistic PattN v8.0.6-P51 directory (RuleVersion/FinalOutboundTag, no Locked)."""
    (base / "guiConfigs").mkdir(parents=True, exist_ok=True)
    (base / "binConfigs").mkdir(parents=True, exist_ok=True)
    (base / "bin" / "aether").mkdir(parents=True, exist_ok=True)
    # Minimal MZ PE stub for discovery/elevation validation tests
    (base / "PattN.exe").write_bytes(b"MZ" + b"\x00" * 64)
    (base / "bin" / "aether" / "aether.exe").write_bytes(b"MZ" + b"\x00" * 32)

    if with_gui_config:
        gui_cfg = {
            "TunModeItem": {"EnableTun": True},
            "SystemProxyItem": {"SysProxyType": 0, "SystemProxyExceptions": "localhost;127.*"},
            "SimpleDNSItem": {"DirectDNS": "1.1.1.1"},
        }
        (base / "guiConfigs" / "guiNConfig.json").write_text(json.dumps(gui_cfg), encoding="utf-8")

    db = sqlite3.connect(str(base / "guiConfigs" / "guiNDB.db"))
    db.execute(
        """
        CREATE TABLE RoutingItem (
            Id varchar PRIMARY KEY,
            Remarks varchar,
            Url varchar,
            RuleSet varchar,
            RuleNum INTEGER,
            RuleVersion INTEGER,
            Enabled INTEGER,
            CustomIcon varchar,
            CustomRulesetPath4Singbox varchar,
            DomainStrategy varchar,
            DomainStrategy4Singbox varchar,
            FinalOutboundTag varchar,
            Sort INTEGER,
            IsActive INTEGER
        )
        """
    )
    active_rules = [
        {"Id": "1", "Port": "443", "Network": "udp", "OutboundTag": "block", "Enabled": True},
        {"Id": "2", "OutboundTag": "direct", "Protocol": ["bittorrent"], "Enabled": True},
        {"Id": "3", "OutboundTag": "direct", "Domain": ["domain:ir", "geosite:category-ir"], "Enabled": True},
        {"Id": "4", "OutboundTag": "direct", "Ip": ["geoip:ir"], "Enabled": True},
    ]
    db.execute(
        "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("p1", "IR-ایران مستقیم، بقیه پراکسی", "", json.dumps(active_rules), 4, 1, 1, None, None, None, None, None, 4, 1),
    )
    db.commit()
    db.close()


def test_pattn_schema_sync_preserves_ir_rules_and_supports_downloads(tmp_path):
    pattn_dir = tmp_path / "PattN-windows-64"
    _build_pattn_env(pattn_dir, with_gui_config=False)  # fresh first-run PattN (no guiNConfig.json yet)

    adapter = PattNAdapter(pattn_dir=pattn_dir)
    st = adapter.get_status(process_snapshot={})
    assert st.installed is True
    assert st.running is False
    assert st.connected is False
    assert st.client_id == "pattn"
    assert st.display_name == "PattN"
    assert st.active_profile_name == "IR-ایران مستقیم، بقیه پراکسی"
    assert adapter.has_bittorrent_rule() is True

    res = adapter.apply_rules(
        enabled_rules=[DomainRule(domain="sbu.ac.ir", include_subdomains=True)],
        previously_managed=set(),
        download_apps=[DownloadAppRule(exe_name="IDMan.exe", enabled=True)],
        previously_managed_apps=set(),
        route_bittorrent_direct=True,
        previously_managed_bittorrent=False,
    )
    assert res.success is True
    rules = {e.domain for e in adapter.read_rules()}
    assert "sbu.ac.ir" in rules
    assert "ir" in rules  # built-in PattN IR rule preserved!
    assert "idman.exe" in adapter.read_bypass_programs()
    assert adapter.has_bittorrent_rule() is True


def test_pattn_never_confuses_v2rayn_process_snapshot(tmp_path):
    pattn_dir = tmp_path / "PattN-windows-64"
    v2_dir = tmp_path / "v2rayN-windows-64"
    _build_pattn_env(pattn_dir, with_gui_config=True)
    _build_pattn_env(v2_dir, with_gui_config=True)
    (v2_dir / "v2rayN.exe").write_bytes(b"MZ" + b"\x00" * 64)

    # Simulate v2rayN + xray.exe running while PattN is closed
    snap = {"v2rayn.exe": [1001], "xray.exe": [1002]}
    pattn = PattNAdapter(pattn_dir=pattn_dir)
    v2 = V2RayNAdapter(v2rayn_dir=v2_dir)

    p_status = pattn.get_status(process_snapshot=snap)
    v_status = v2.get_status(process_snapshot=snap)

    assert v_status.running is True
    assert p_status.running is False
    assert p_status.connected is False


def test_pattn_discovery_safe_setup_and_protections(tmp_path):
    from unittest.mock import patch

    pattn_dir = tmp_path / "PattN-windows-64"
    _build_pattn_env(pattn_dir, with_gui_config=False)

    reg = DomainRegistry(data_dir=tmp_path / "app")
    reg.settings.pattn_dir = str(pattn_dir)
    reg.save()

    with (
        patch("vpn_bypass_manager.core.discovery._discover_v2rayn_dir", return_value=None),
        patch("vpn_bypass_manager.core.discovery._discover_arman") as m_arman,
        patch("vpn_bypass_manager.core.discovery.snapshot_running_processes", return_value={}),
        patch("vpn_bypass_manager.core.discovery.get_readonly_adapters", return_value=[]),
        patch("vpn_bypass_manager.core.discovery.query_windows_adapter_metadata", return_value={}),
    ):
        from vpn_bypass_manager.core.discovery import DiscoveredClient

        m_arman.return_value = DiscoveredClient(
            client_id="arman_vpn", display_name="Arman VPN", status="not_detected", confidence="none"
        )
        report = run_system_discovery(reg)
    found = [c for c in report.clients if c.client_id == "pattn"]
    assert len(found) == 1
    assert found[0].compatible is True
    assert "aether_core_present" in found[0].signals
    assert report.is_ready is True

    # Verify apply_safe_setup persists without touching v2rayn_dir
    reg2 = DomainRegistry(data_dir=tmp_path / "app2")
    apply_safe_setup(reg2, report)
    assert reg2.settings.pattn_dir == str(pattn_dir)
    assert reg2.settings.v2rayn_dir == ""

    # Protected executables cannot be added as download managers
    for bad in ("PattN.exe", "aether.exe", "p-xray-p.exe"):
        ok, _exe, _p, err = validate_exe_name_or_path(bad)
        assert not ok and err

    # Elevation directory validator accepts PattN.exe and rejects arbitrary names
    assert _is_valid_v2rayn_dir(pattn_dir, exe_name="PattN.exe") is True
    assert _is_valid_v2rayn_dir(pattn_dir, exe_name="evil.exe") is False

    # Topology matcher recognizes PattN / aether TUN adapters
    p_st = ClientStatus(client_id="pattn", display_name="PattN", installed=True, connected=True, active_mode="TUN")
    assert _match_client_to_tun(p_st, "aether_tun", "Wintun Tunnel") == (True, "confirmed")
    assert _match_client_to_tun(p_st, "xray_tun", "Wintun Tunnel") == (True, "confirmed")

    # SyncEngine backup + sync works cleanly with PattNAdapter
    bm = BackupManager(reg.data_dir)
    reg.add_rule("digikala.com", include_subdomains=True)
    engine = SyncEngine(reg, bm, adapters=[PattNAdapter(pattn_dir=pattn_dir)])
    _bak, results = engine.sync_all("pattn test sync")
    assert len(results) == 1 and results[0].success and results[0].verified is True
