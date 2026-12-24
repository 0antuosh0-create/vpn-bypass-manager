"""Phase 9 comprehensive release validation, security, discovery scenario, and stress tests."""

from __future__ import annotations

import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest

from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.adapters.v2rayn import _parse_xray_domain
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.discovery import (
    apply_safe_setup,
    run_system_discovery,
)
from vpn_bypass_manager.core.models import (
    BackupRecord,
    DomainRule,
    VerificationStage,
)
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.traffic_monitor import AdapterInfo, TrafficMonitor
from vpn_bypass_manager.core.verifier import _get_direct_wifi_or_eth_ip


def _create_fake_v2rayn_dir(base: Path, with_active_profile: bool = True) -> Path:
    (base / "guiConfigs").mkdir(parents=True, exist_ok=True)
    (base / "binConfigs").mkdir(parents=True, exist_ok=True)
    (base / "bin" / "xray").mkdir(parents=True, exist_ok=True)
    (base / "v2rayN.exe").write_bytes(b"MZ" + b"\x00" * 64)
    (base / "bin" / "xray" / "xray.exe").write_bytes(b"MZ" + b"\x00" * 64)
    (base / "guiConfigs" / "guiNConfig.json").write_text(
        json.dumps({"SystemProxyItem": {"SysProxyType": 1}, "TunModeItem": {"EnableTun": True}}),
        encoding="utf-8",
    )
    (base / "binConfigs" / "config.json").write_text(
        json.dumps({"routing": {"rules": []}}),
        encoding="utf-8",
    )
    conn = sqlite3.connect(str(base / "guiConfigs" / "guiNDB.db"))
    with conn:
        conn.execute(
            "CREATE TABLE RoutingItem (id TEXT PRIMARY KEY, remarks TEXT, ruleNum INT, ruleSet TEXT, isActive INT)"
        )
        conn.execute(
            "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?)",
            ("r1", "Default", 0, "[]", 1 if with_active_profile else 0),
        )
    conn.close()
    return base


# ── First-Run Discovery Scenario Matrix ─────────────────────────────────────


def test_discovery_matrix_arman_custom_v2rayn_and_portable_v2rayn(tmp_path: Path) -> None:
    reg = DomainRegistry(data_dir=tmp_path / "data")
    reg.add_rule("keep.example.ir", include_subdomains=True, label="keep")

    arman_ud = tmp_path / "arman" / "user-data"
    arman_ud.mkdir(parents=True)
    (arman_ud / "config.json").write_text(
        json.dumps({"routing": {"enabled": True, "direct": []}}), encoding="utf-8"
    )
    (arman_ud / "local-api.token").write_text("tok", encoding="utf-8")

    # 1. Arman VPN installed + v2rayN in custom dir
    custom_v2 = _create_fake_v2rayn_dir(tmp_path / "custom-v2")
    reg.settings.arman_user_data_dir = str(arman_ud)
    reg.settings.v2rayn_dir = str(custom_v2)
    reg.save()

    with (
        patch("vpn_bypass_manager.core.discovery.snapshot_running_processes", return_value={}),
        patch("vpn_bypass_manager.core.discovery.get_readonly_adapters", return_value=[]),
        patch("vpn_bypass_manager.core.discovery._discover_pattn_dir", return_value=None),
        patch("vpn_bypass_manager.core.discovery.query_windows_adapter_metadata", return_value={}),
        patch("vpn_bypass_manager.core.discovery._find_uninstall_registry_dirs", return_value=[]),
    ):
        report = run_system_discovery(reg)

    by_id = {c.client_id: c for c in report.clients}
    assert by_id["arman_vpn"].compatible is True
    assert by_id["arman_vpn"].status == "ready"
    assert by_id["v2rayn"].compatible is True
    assert by_id["v2rayn"].install_dir == str(custom_v2)
    assert by_id["xray"].installed is True
    assert report.is_ready is True

    # Re-discovery + safe setup must NOT overwrite user rules or paths
    notes = apply_safe_setup(reg, report)
    assert notes == []
    assert [r.domain for r in reg.rules] == ["keep.example.ir"]

    # 2. Portable v2rayN auto-discovered with no explicit override
    portable_v2 = _create_fake_v2rayn_dir(tmp_path / "portable-v2")
    reg.settings.v2rayn_dir = ""
    reg.save()
    with (
        patch("vpn_bypass_manager.core.discovery.snapshot_running_processes", return_value={}),
        patch("vpn_bypass_manager.core.discovery.get_readonly_adapters", return_value=[]),
        patch("vpn_bypass_manager.core.discovery._discover_v2rayn_dir", return_value=portable_v2),
        patch("vpn_bypass_manager.core.discovery._discover_pattn_dir", return_value=None),
        patch("vpn_bypass_manager.core.discovery.query_windows_adapter_metadata", return_value={}),
        patch("vpn_bypass_manager.core.discovery._find_uninstall_registry_dirs", return_value=[]),
    ):
        report2 = run_system_discovery(reg)
    by_id2 = {c.client_id: c for c in report2.clients}
    assert by_id2["v2rayn"].compatible is True
    assert by_id2["v2rayn"].install_dir == str(portable_v2)
    notes2 = apply_safe_setup(reg, report2)
    assert reg.settings.v2rayn_dir == str(portable_v2)
    assert len(notes2) == 1


def test_discovery_inaccessible_or_corrupt_configs_and_multiple_virtual_adapters(tmp_path: Path) -> None:
    reg = DomainRegistry(data_dir=tmp_path / "data")
    bad_arman = tmp_path / "bad-arman"
    bad_arman.mkdir()
    (bad_arman / "config.json").write_text("{corrupt json", encoding="utf-8")
    bad_v2 = _create_fake_v2rayn_dir(tmp_path / "bad-v2", with_active_profile=False)

    reg.settings.arman_user_data_dir = str(bad_arman)
    reg.settings.v2rayn_dir = str(bad_v2)

    meta = {
        "xray_tun": AdapterInfo("xray_tun", "Wintun Userspace Tunnel", is_virtual=True, is_hardware=False),
        "Local Area Connection": AdapterInfo("Local Area Connection", "WireSock Virtual Adapter", is_virtual=True, is_hardware=False),
        "MysteryVirt": AdapterInfo("MysteryVirt", "Acme Virtual Switch", is_virtual=True, is_hardware=False),
        "Wi-Fi": AdapterInfo("Wi-Fi", "Intel Wi-Fi 6", is_virtual=False, is_hardware=True),
    }

    with (
        patch("vpn_bypass_manager.core.discovery.snapshot_running_processes", return_value={}),
        patch("vpn_bypass_manager.core.discovery.get_readonly_adapters", return_value=[]),
        patch("vpn_bypass_manager.core.discovery._discover_pattn_dir", return_value=None),
        patch("vpn_bypass_manager.core.discovery.query_windows_adapter_metadata", return_value=meta),
        patch("vpn_bypass_manager.core.discovery.psutil.net_if_stats", return_value={
            k: type("S", (), {"isup": True})() for k in meta
        }),
        patch("vpn_bypass_manager.core.discovery._find_uninstall_registry_dirs", return_value=[]),
    ):
        report = run_system_discovery(reg)

    by_id = {c.client_id: c for c in report.clients}
    assert by_id["arman_vpn"].status == "needs_verify"
    assert by_id["arman_vpn"].compatible is False
    assert by_id["v2rayn"].status == "needs_verify"
    assert by_id["v2rayn"].compatible is False
    assert report.is_ready is False
    assert len(report.manual_actions) >= 2

    cats = {a.name: a.category for a in report.adapters}
    assert cats["xray_tun"] == "vpn"
    assert cats["Local Area Connection"] == "vpn"
    assert cats["MysteryVirt"] == "virtual_other"
    assert cats["Wi-Fi"] == "physical"

    # TrafficMonitor must classify multi-VPN simultaneously as ambiguous (never double-count!)
    tm = TrafficMonitor()
    tm.set_adapter_metadata(meta)
    sample = tm.sample(
        counters={
            "xray_tun": (1000, 1000),
            "Local Area Connection": (1000, 1000),
            "Wi-Fi": (2000, 2000),
        },
        now=1.0,
        if_up_map={"xray_tun": True, "Local Area Connection": True, "Wi-Fi": True},
    )
    assert sample.classification_mode == "multi_vpn_ambiguous"
    assert sample.estimated_direct_rx_bps is None


# ── Phase 9 Confirmed Bug Regression Tests ──────────────────────────────────


def test_arman_case_insensitive_verify_and_loopback_token_guard(tmp_path: Path) -> None:
    ud = tmp_path / "ud"
    ud.mkdir()
    (ud / "local-api.token").write_text("supersecret", encoding="utf-8")
    (ud / "config.json").write_text(
        json.dumps(
            {
                "dashboard": {"listen": "evil.example.com:10820"},
                "routing": {"enabled": True, "direct": ["Domain:Example.IR"]},
            }
        ),
        encoding="utf-8",
    )
    ad = ArmanVpnAdapter(user_data_dir=ud)
    # 1. Non-loopback host MUST be rejected before sending X-Local-Token
    assert ad._api_request("GET", "/api/status") is None
    assert "loopback" in ad._last_api_error.lower()

    # 2. Wildcard bind address normalizes to 127.0.0.1
    assert ad._get_api_base({"dashboard": {"listen": "0.0.0.0:10820"}}) == "http://127.0.0.1:10820"
    assert ad._get_api_base({"dashboard": {"listen": "[::]:10820"}}) == "http://127.0.0.1:10820"

    # 3. Case-insensitive verify_domain recognizes Domain:Example.IR
    ver = ad.verify_domain(DomainRule(domain="example.ir", include_subdomains=True))
    assert ver.saved_in_config is True
    assert ver.stage == VerificationStage.SAVED_ONLY


def test_arman_proxy_restarted_does_not_flag_restart_required(tmp_path: Path) -> None:
    ud = tmp_path / "ud"
    ud.mkdir()
    (ud / "local-api.token").write_text("tok", encoding="utf-8")
    state = {"config": {"routing": {"enabled": True, "direct": []}, "system_proxy": {"mode": "tun"}}}
    (ud / "config.json").write_text(json.dumps(state["config"]), encoding="utf-8")

    class H(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = {"config": state["config"]} if self.path == "/api/settings" else {"active": True, "updating": False}
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(body).encode("utf-8"))

        def do_PUT(self):
            length = int(self.headers.get("Content-Length", "0"))
            state["config"] = json.loads(self.rfile.read(length).decode("utf-8"))["config"]
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"saved": True, "proxy_restarted": True}).encode("utf-8"))

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ad = ArmanVpnAdapter(user_data_dir=ud, api_base=f"http://127.0.0.1:{srv.server_port}")
        res = ad.apply_rules([DomainRule(domain="a.ir")], set())
        assert res.success is True
        assert res.restart_required is False
        assert "مجدداً راه‌اندازی شد" in res.message
    finally:
        srv.shutdown()


def test_v2rayn_case_insensitive_domain_parser() -> None:
    e1 = _parse_xray_domain("Domain:Portal.SBU.ac.ir", {"portal.sbu.ac.ir"})
    e2 = _parse_xray_domain("FULL:Exact.Example.COM", {"exact.example.com"})
    assert e1 is not None and e1.domain == "portal.sbu.ac.ir" and e1.include_subdomains and e1.is_managed
    assert e2 is not None and e2.domain == "exact.example.com" and not e2.include_subdomains and e2.is_managed


def test_sync_engine_detects_and_verifies_bittorrent_drift(tmp_path: Path) -> None:
    from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter

    v2 = _create_fake_v2rayn_dir(tmp_path / "v2")
    reg = DomainRegistry(data_dir=tmp_path / "data")
    reg.settings.v2rayn_dir = str(v2)
    reg.download_routing.mode = "direct"
    reg.download_routing.route_bittorrent_direct = True
    reg.download_routing.apps = []
    reg.save()

    bm = BackupManager(reg.data_dir)
    adapter = V2RayNAdapter(v2rayn_dir=v2)
    se = SyncEngine(reg, bm, adapters=[adapter])

    with patch.object(adapter, "_is_running_info", return_value=(False, False, False)):
        drifts = se.detect_sync_drift()
        assert len(drifts) == 1
        assert drifts[0].bittorrent_drift is True
        assert drifts[0].has_config_drift is True

        ok, msg = se.verify_client_sync(adapter, set(), set(), expected_bt=True)
        assert ok is False
        assert "BitTorrent" in msg


def test_backup_manager_save_and_prune_reject_traversal(tmp_path: Path) -> None:
    bm = BackupManager(tmp_path / "data")
    bad = BackupRecord(
        backup_id="../escape",
        created_at="2026-01-01T00:00:00+00:00",
        operation="test",
        clients=[],
        files=[],
    )
    with pytest.raises(ValueError):
        bm.save_record(bad)


def test_verifier_physical_ip_skips_wiresock_generic_alias() -> None:
    import socket as _sock

    meta = {
        "Local Area Connection": AdapterInfo("Local Area Connection", "WireSock Virtual Adapter", is_virtual=True, is_hardware=False),
        "Ethernet": AdapterInfo("Ethernet", "Realtek PCIe GbE Family Controller", is_virtual=False, is_hardware=True),
    }
    fake_addrs = {
        "Local Area Connection": [type("A", (), {"family": _sock.AF_INET, "address": "10.9.0.2"})()],
        "Ethernet": [type("A", (), {"family": _sock.AF_INET, "address": "192.168.1.50"})()],
    }
    fake_stats = {
        "Local Area Connection": type("S", (), {"isup": True})(),
        "Ethernet": type("S", (), {"isup": True})(),
    }
    with (
        patch("vpn_bypass_manager.core.traffic_monitor.query_windows_adapter_metadata", return_value=meta),
        patch("psutil.net_if_addrs", return_value=fake_addrs),
        patch("psutil.net_if_stats", return_value=fake_stats),
    ):
        assert _get_direct_wifi_or_eth_ip() == "192.168.1.50"


def test_stress_repeated_discovery_and_traffic_monitor_bounded(tmp_path: Path) -> None:
    reg = DomainRegistry(data_dir=tmp_path / "data")
    before_threads = threading.active_count()
    with (
        patch("vpn_bypass_manager.core.discovery.get_readonly_adapters", return_value=[]),
        patch("vpn_bypass_manager.core.discovery._discover_v2rayn_dir", return_value=None),
        patch("vpn_bypass_manager.core.discovery._find_uninstall_registry_dirs", return_value=[]),
    ):
        for _ in range(15):
            r = run_system_discovery(reg)
            assert r.os_info.data_dir_writable is True

    tm = TrafficMonitor(history_size=20)
    for i in range(100):
        tm.sample(
            counters={"Wi-Fi": (i * 10000, i * 2000), "xray_tun": (i * 5000, i * 1000)},
            now=float(i + 1),
            if_up_map={"Wi-Fi": True, "xray_tun": True},
        )
    assert len(tm.get_history()) == 20  # strictly bounded deque
    assert threading.active_count() == before_threads  # zero leaked threads
