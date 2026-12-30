"""Phase 11 tests: interactive Network Topology model, UI, gateway parsing, stale-adapter fix & stress."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from vpn_bypass_manager.core.models import ClientStatus
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.topology import build_topology_snapshot
from vpn_bypass_manager.core.traffic_monitor import AdapterInfo, TrafficMonitor, TrafficSample
from vpn_bypass_manager.core.verifier import _parse_ipconfig_dns_and_routes
from vpn_bypass_manager.ui.theme import get_palette
from vpn_bypass_manager.ui.widgets.topology_view import NetworkTopologyView


def _qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["pytest-phase11"])
        app.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
    return app


def test_topology_snapshot_confirmed_vs_inferred_vs_unknown(tmp_path: Path) -> None:
    reg = DomainRegistry(data_dir=tmp_path)
    reg.add_rule("ems.sbu.ac.ir", True, "دانشگاه")
    reg.set_download_mode("direct")

    statuses = [
        ClientStatus(
            client_id="v2rayn",
            display_name="v2rayN",
            installed=True,
            running=True,
            connected=True,
            supports_domain_bypass=True,
            supports_process_bypass=True,
            active_mode="TUN",
            active_profile_name="V2Ray",
            managed_rule_count=1,
            managed_download_app_count=1,
            in_sync=True,
            download_in_sync=True,
        )
    ]
    meta = {
        "xray_tun": AdapterInfo("xray_tun", "Wintun Userspace Tunnel", is_virtual=True, is_hardware=False),
        "Wi-Fi": AdapterInfo("Wi-Fi", "Intel Wi-Fi 6", is_virtual=False, is_hardware=True),
    }
    sample = TrafficSample(
        timestamp=1.0,
        physical_rx_bps=500000.0,
        vpn_rx_bps=350000.0,
        estimated_direct_rx_bps=150000.0,
        classification_mode="single_tun",
        vpn_ifaces=["xray_tun"],
        direct_ifaces=["Wi-Fi"],
    )
    net_summary = {
        "dns_servers": [{"InterfaceAlias": "Wi-Fi", "AddressFamily": 2, "ServerAddresses": ["1.1.1.1"]}],
        "ipv4_default_interfaces": ["Wi-Fi (0.0.0.0/0)"],
        "ipv4_gateways": [{"alias": "Wi-Fi", "prefix": "0.0.0.0/0", "gateway": "192.168.1.1"}],
        "has_ipv6_default_route": False,
    }

    snap = build_topology_snapshot(statuses, net_summary, sample, reg, meta)
    nmap = snap.node_map()

    assert "host" in nmap and "policy" in nmap and "client:v2rayn" in nmap
    assert "tun:xray_tun" in nmap and "phys:Wi-Fi" in nmap
    assert "gateway" in nmap and nmap["gateway"].subtitle == "192.168.1.1"
    assert "dns" in nmap and nmap["dns"].subtitle == "1.1.1.1"
    assert nmap["path:vpn"].confidence == "confirmed"
    assert nmap["path:direct"].confidence == "inferred"

    # Confirmed edge: v2rayN -> xray_tun; Inferred edge: xray_tun -> Wi-Fi carrier
    e_map = {(e.source_id, e.target_id): e for e in snap.edges}
    assert e_map[("client:v2rayn", "tun:xray_tun")].confidence == "confirmed"
    assert e_map[("tun:xray_tun", "phys:Wi-Fi")].confidence == "inferred"
    assert e_map[("phys:Wi-Fi", "gateway")].confidence == "confirmed"
    assert e_map[("phys:Wi-Fi", "dns")].confidence == "confirmed"


def test_topology_multi_vpn_and_disconnected_honesty(tmp_path: Path) -> None:
    reg = DomainRegistry(data_dir=tmp_path)
    sample = TrafficSample(
        timestamp=2.0,
        classification_mode="multi_vpn_ambiguous",
        uncertainty_reason="چند آداپتور VPN همزمان فعال است.",
        vpn_ifaces=["xray_tun", "Local Area Connection"],
        direct_ifaces=["Wi-Fi"],
    )
    snap = build_topology_snapshot([], {}, sample, reg, {})
    nmap = snap.node_map()
    assert nmap["path:direct"].confidence == "unknown"
    assert nmap["path:direct"].metric == "نامشخص"
    assert nmap["gateway"].status == "unknown"
    assert nmap["dns"].status == "unknown"
    assert "client:none" in nmap


def test_parse_ipconfig_extracts_ipv4_gateways() -> None:
    fake_ipconfig = (
        "Wireless LAN adapter Wi-Fi:\n"
        "   IPv4 Address. . . . . . . . . . . : 192.168.1.25(Preferred)\n"
        "   DNS Servers . . . . . . . . . . . : 192.168.1.1\n"
    )
    fake_route4 = (
        "IPv4 Route Table\n"
        "Network Destination        Netmask          Gateway       Interface  Metric\n"
        "          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.25     35\n"
    )
    fake_route6 = "IPv6 Route Table\n"

    def fake_run(cmd, **_kw):
        exe = os.path.basename(cmd[0]).lower()
        txt = fake_ipconfig if exe.startswith("ipconfig") else (fake_route4 if "-4" in cmd else fake_route6)
        return type("R", (), {"stdout": txt})()

    with patch("vpn_bypass_manager.core.verifier.subprocess.run", side_effect=fake_run):
        res = _parse_ipconfig_dns_and_routes()
    assert res is not None
    assert res["ipv4_gateways"] == [
        {"alias": "Wi-Fi", "prefix": "0.0.0.0/0", "gateway": "192.168.1.1", "interface_ip": "192.168.1.25"}
    ]


def test_traffic_monitor_invalidate_stats_cache() -> None:
    tm = TrafficMonitor(stats_cache_ttl_s=60.0)
    calls = {"n": 0}

    def fake_stats():
        calls["n"] += 1
        return {"Wi-Fi": type("S", (), {"isup": calls["n"] > 1})()}

    with patch("vpn_bypass_manager.core.traffic_monitor.psutil.net_if_stats", side_effect=fake_stats):
        s1 = tm.sample(counters={"Wi-Fi": (100, 100)}, now=1.0, if_up_map=None)
        # Because counters was passed directly, test _get_if_up_map directly
        m1 = tm._get_if_up_map(1.0, {"Wi-Fi"})
        m2 = tm._get_if_up_map(2.0, {"Wi-Fi"})  # cached
        assert m1["Wi-Fi"] is False and m2["Wi-Fi"] is False
        assert calls["n"] == 1
        tm.invalidate_stats_cache()
        m3 = tm._get_if_up_map(3.0, {"Wi-Fi"})
        assert m3["Wi-Fi"] is True
        assert calls["n"] == 2
        assert s1 is not None


def test_topology_view_interactivity_branches_and_performance(tmp_path: Path) -> None:
    app = _qapp()
    reg = DomainRegistry(data_dir=tmp_path)
    reg.add_rule("ems.sbu.ac.ir", True, "دانشگاه")
    reg.set_download_mode("direct")
    statuses = [
        ClientStatus("v2rayn", "v2rayN", True, True, True, True, active_mode="TUN", supports_process_bypass=True, in_sync=True, download_in_sync=True)
    ]
    sample = TrafficSample(timestamp=1.0, physical_rx_bps=400000, vpn_rx_bps=300000, estimated_direct_rx_bps=100000, classification_mode="single_tun", vpn_ifaces=["xray_tun"], direct_ifaces=["Wi-Fi"])
    net = {"ipv4_gateways": [{"alias": "Wi-Fi", "prefix": "0.0.0.0/0", "gateway": "192.168.1.1"}], "dns_servers": [{"InterfaceAlias": "Wi-Fi", "AddressFamily": 2, "ServerAddresses": ["1.1.1.1"]}]}

    view = NetworkTopologyView()
    view.apply_palette(get_palette("dark"))
    view.resize(980, 360)
    snap = build_topology_snapshot(statuses, net, sample, reg, {})
    view.set_snapshot(snap)
    app.processEvents()

    # Branch expand/collapse toggle
    assert "gateway" in view._canvas._node_rects
    view._btn_toggle_branches.setChecked(False)
    view._on_toggle_branches()
    assert "gateway" not in view._canvas._node_rects
    view._btn_toggle_branches.setChecked(True)
    view._on_toggle_branches()
    assert "gateway" in view._canvas._node_rects

    # Node selection updates inspector & avoids redundant rebuild on unchanged details
    view._canvas._set_selected("phys:Wi-Fi")
    assert view._insp_title.text() == "Wi-Fi"
    old_key = view._last_insp_key
    view.set_snapshot(snap)
    assert view._last_insp_key == old_key

    # Rapid 40x live traffic updates remain fast and thread-clean
    before_threads = threading.active_count()
    t0 = time.perf_counter()
    for i in range(40):
        s_i = TrafficSample(timestamp=float(i + 2), physical_rx_bps=float(300000 + i * 1000), vpn_rx_bps=250000.0, estimated_direct_rx_bps=50000.0 + i * 1000, classification_mode="single_tun", vpn_ifaces=["xray_tun"], direct_ifaces=["Wi-Fi"])
        view.set_snapshot(build_topology_snapshot(statuses, net, s_i, reg, {}))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 1500.0
    assert threading.active_count() == before_threads

    view.close()
    view.deleteLater()
    app.processEvents()
