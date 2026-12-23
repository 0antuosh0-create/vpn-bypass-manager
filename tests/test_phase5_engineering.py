"""Phase 5 regression tests: real traffic monitor, DNS rule fallback, BitTorrent drift, and security."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from unittest.mock import patch

from vpn_bypass_manager.adapters.arman_vpn import _parse_arman_entry
from vpn_bypass_manager.adapters.base import is_pid_elevated_or_inaccessible
from vpn_bypass_manager.adapters.v2rayn import MANAGED_DNS_TAG, V2RayNAdapter
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import DomainRule
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.traffic_monitor import (
    AdapterInfo,
    TrafficMonitor,
    classify_interface,
    format_rate_fa,
)
from vpn_bypass_manager.core.verifier import _get_direct_wifi_or_eth_ip


def test_traffic_monitor_real_deltas_and_counter_reset_safety():
    mon = TrafficMonitor(history_size=20)
    assert classify_interface("xray_tun") == "vpn"
    assert classify_interface("ArmanVPNTun") == "vpn"
    assert classify_interface("Wi-Fi") == "physical"
    assert classify_interface("Loopback Pseudo-Interface 1") == "ignore"
    # WireSock disguised as generic 'Local Area Connection' MUST be classified as vpn via metadata!
    ws_meta = AdapterInfo(name="Local Area Connection", description="WireSock Virtual Adapter", is_virtual=True, is_hardware=False)
    assert classify_interface("Local Area Connection", ws_meta) == "vpn"
    # Unknown virtual adapter must NOT be misclassified as physical uplink
    unk_meta = AdapterInfo(name="MyVirt", description="Custom Virtual Switch", is_virtual=True, is_hardware=False)
    assert classify_interface("MyVirt", unk_meta) == "virtual_other"

    # First sample sets baseline (no history emitted)
    s0 = mon.sample(
        {"xray_tun": (1000, 500), "Wi-Fi": (5000, 2000), "Loopback Pseudo-Interface 1": (99999, 99999)},
        now=10.0,
    )
    assert s0.vpn_rx_bps == 0.0
    assert mon.get_history() == []

    # Second sample 2 seconds later: Wi-Fi carried 200 KB/s VPN + 100 KB/s direct = 300 KB/s total
    s1 = mon.sample(
        {
            "xray_tun": (1000 + 409_600, 500 + 40_960),
            "Wi-Fi": (5000 + 614_400, 2000 + 61_440),
            "Loopback Pseudo-Interface 1": (199999, 199999),
        },
        now=12.0,
    )
    assert s1.classification_mode == "single_tun"
    assert s1.vpn_rx_bps == 204800.0
    assert s1.physical_rx_bps == 307200.0
    # Non-double-counted residual = 307200 - 204800 = 102400 B/s (100 KB/s)
    assert s1.estimated_direct_rx_bps == 102400.0
    assert s1.overhead_only_rx is False
    assert format_rate_fa(s1.vpn_rx_bps) == "200.0 KB/s"

    # TLS/VLESS overhead case: Wi-Fi is only ~2% above xray_tun -> reported as overhead_only (~0 direct)
    s2 = mon.sample(
        {"xray_tun": (1000 + 409_600 + 200_000, 500 + 40_960 + 2_000), "Wi-Fi": (5000 + 614_400 + 204_000, 2000 + 61_440 + 2_500)},
        now=14.0,
    )
    assert s2.overhead_only_rx is True
    assert s2.estimated_direct_rx_bps == 0.0

    # Counter reset (adapter restart) never yields negative speeds
    s3 = mon.sample({"xray_tun": (100, 50), "Wi-Fi": (11144 + 204_000, 4048 + 2_500)}, now=16.0)
    assert s3.vpn_rx_bps == 0.0
    assert s3.vpn_tx_bps == 0.0

    # Multi-VPN ambiguity: refuses to guess subtraction
    s4 = mon.sample(
        {"xray_tun": (200, 100), "ArmanVPNTun": (500, 200), "Wi-Fi": (11144 + 206_000, 4048 + 3_000)},
        now=18.0,
    )
    assert s4.classification_mode == "multi_vpn_ambiguous"
    assert s4.estimated_direct_rx_bps is None

    # Disconnected adapters are excluded when if_up_map reports False
    s5 = mon.sample(
        {"xray_tun": (300, 150), "Ethernet": (999999, 999999), "Wi-Fi": (11144 + 207_000, 4048 + 3_500)},
        now=20.0,
        if_up_map={"xray_tun": True, "Ethernet": False, "Wi-Fi": True},
    )
    assert s5.direct_ifaces == ["Wi-Fi"]
    assert s5.classification_mode == "single_tun"


def test_traffic_monitor_live_psutil_sample():
    mon = TrafficMonitor()
    s = mon.sample()
    assert isinstance(s.vpn_ifaces, list)
    assert isinstance(s.direct_ifaces, list)


def test_v2rayn_inserts_direct_dns_routing_rule_when_template_lacks_inbound_rule(tmp_path: Path):
    base = tmp_path / "v2rayN"
    (base / "guiConfigs").mkdir(parents=True)
    (base / "binConfigs").mkdir(parents=True)
    db_path = base / "guiConfigs" / "guiNDB.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE RoutingItem (id TEXT, remarks TEXT, ruleNum INT, ruleSet TEXT, isActive INT)")
    conn.execute(
        "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?)",
        ("r1", "Global", 1, json.dumps([{"Port": "0-65535", "OutboundTag": "proxy", "Enabled": True}]), 1),
    )
    conn.commit()
    conn.close()
    (base / "guiConfigs" / "guiNConfig.json").write_text(
        json.dumps({"TunModeItem": {"EnableTun": True}, "SystemProxyItem": {"SysProxyType": 0}}),
        encoding="utf-8",
    )
    # Template intentionally has NO existing inboundTag->direct routing rule
    bin_cfg = {
        "dns": {"servers": ["1.1.1.1"]},
        "routing": {"rules": [{"port": "0-65535", "outboundTag": "proxy", "type": "field"}]},
    }
    (base / "binConfigs" / "config.json").write_text(json.dumps(bin_cfg), encoding="utf-8")

    adapter = V2RayNAdapter(v2rayn_dir=base)
    out = adapter._build_updated_bin_config(
        bin_cfg=bin_cfg,
        desired_tokens=["domain:ems.sbu.ac.ir"],
        tokens_to_remove=set(),
        desired_process_tokens=[],
        apps_to_remove=set(),
        route_bittorrent_direct=False,
        previously_managed_bittorrent=False,
    )
    dns_rules = [
        r for r in out["routing"]["rules"]
        if r.get("outboundTag") == "direct" and MANAGED_DNS_TAG in (r.get("inboundTag") or [])
    ]
    assert len(dns_rules) == 1

    # Case-insensitive verify_domain catches uppercase DOMAIN: prefix
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "UPDATE RoutingItem SET ruleSet=? WHERE id='r1'",
        (json.dumps([{"OutboundTag": "direct", "Enabled": True, "Domain": ["DOMAIN:ems.sbu.ac.ir"]}]),),
    )
    conn.commit()
    conn.close()
    (base / "binConfigs" / "config.json").write_text(json.dumps(out), encoding="utf-8")
    res = adapter.verify_domain(DomainRule("ems.sbu.ac.ir", include_subdomains=True))
    assert res.saved_in_config is True


def test_arman_case_insensitive_parser_and_backup_path_traversal_blocked(tmp_path: Path):
    e1 = _parse_arman_entry("DOMAIN:ems.sbu.ac.ir", {"ems.sbu.ac.ir"})
    assert e1 is not None and e1.domain == "ems.sbu.ac.ir" and e1.is_managed is True
    e2 = _parse_arman_entry("FULL:web.bale.ai", set())
    assert e2 is not None and e2.include_subdomains is False

    bm = BackupManager(tmp_path)
    assert bm.get_backup("../../outside") is None
    assert bm.get_backup("..\\outside") is None
    assert bm.get_backup("") is None


def test_bittorrent_drift_detection_on_v2rayn(tmp_path: Path):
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
            1,
            json.dumps([
                {"OutboundTag": "direct", "Enabled": True, "Domain": ["domain:ems.sbu.ac.ir"]},
                {"OutboundTag": "direct", "Enabled": True, "Process": ["IDMan.exe"]},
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

    reg = DomainRegistry(data_dir=tmp_path / "app")
    reg.migrated_initial = True
    reg.add_rule("ems.sbu.ac.ir")
    reg.set_download_mode("direct")
    reg.set_bittorrent_direct(True)
    reg.set_managed_apps("v2rayn", ["IDMan.exe"])

    adapter = V2RayNAdapter(v2rayn_dir=base)
    engine = SyncEngine(reg, BackupManager(tmp_path / "app"), adapters=[adapter])
    with patch("vpn_bypass_manager.adapters.v2rayn.find_running_pids", return_value={}):
        statuses, _drifts = engine.get_all_statuses_and_drift()
    assert statuses[0].has_bittorrent_rule if hasattr(statuses[0], "has_bittorrent_rule") else statuses[0].download_in_sync is False


def test_exited_pid_not_falsely_elevated_and_fast_physical_ip():
    # Non-existent PID should NOT be misreported as Administrator (ERROR_INVALID_PARAMETER != ERROR_ACCESS_DENIED)
    assert is_pid_elevated_or_inaccessible(99999999) is False
    ip = _get_direct_wifi_or_eth_ip()
    assert isinstance(ip, str)


def test_phase5_overview_topology_and_traffic_chart_render(tmp_path: Path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    from vpn_bypass_manager.core.verifier import RoutingVerifier
    from vpn_bypass_manager.ui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(data_dir=tmp_path)
    reg.migrated_initial = True
    reg.add_rule("ems.sbu.ac.ir")
    engine = SyncEngine(reg, BackupManager(tmp_path), adapters=[])
    win = MainWindow(reg, BackupManager(tmp_path), engine, RoutingVerifier(engine))

    s0 = win.traffic_monitor.sample({"xray_tun": (1000, 500), "Wi-Fi": (1000, 500)}, now=1.0)
    s1 = win.traffic_monitor.sample({"xray_tun": (6000, 1500), "Wi-Fi": (3000, 1000)}, now=2.0)
    win.overview_page.update_traffic(s1, win.traffic_monitor.get_history())
    assert win.overview_page.topology is not None
    assert win.overview_page.traffic_card is not None
    assert win.traffic_monitor.get_history()[-1].vpn_rx_bps == 5000.0
    assert s0.vpn_rx_bps == 0.0

    # Theme toggle updates telemetry palettes without errors
    win._toggle_theme()
    win._toggle_theme()
    win.wait_for_workers(timeout_ms=5000)
    app.processEvents()
    win.close()
