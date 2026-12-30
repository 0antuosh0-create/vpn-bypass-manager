"""Regression tests for bugs identified and fixed during the v1.0.5 engineering audit."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.adapters.base import system_exe
from vpn_bypass_manager.adapters.v2rayn import (
    MANAGED_BITTORRENT_RULE_ID,
    MANAGED_DOWNLOAD_APPS_RULE_ID,
    MANAGED_POLICY_ID_PREFIX,
    MANAGED_RULE_ID,
    V2RayNAdapter,
)
from vpn_bypass_manager.app import main as app_main
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.logger import RedactingFilter
from vpn_bypass_manager.core.models import (
    ClientDriftInfo,
    ClientStatus,
    ClientSyncResult,
)
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.traffic_monitor import TrafficMonitor
from vpn_bypass_manager.core.verifier import RoutingVerifier


def _make_v2rayn_env(base: Path, bin_rules: list[dict], db_rules: list[dict] | None = None) -> V2RayNAdapter:
    (base / "guiConfigs").mkdir(parents=True, exist_ok=True)
    (base / "binConfigs").mkdir(parents=True, exist_ok=True)
    (base / "v2rayN.exe").write_bytes(b"MZ" + b"\x00" * 32)
    (base / "guiConfigs" / "guiNConfig.json").write_text(
        json.dumps({"SystemProxyItem": {"SysProxyType": 0}, "TunModeItem": {"EnableTun": True}}),
        encoding="utf-8",
    )
    (base / "binConfigs" / "config.json").write_text(
        json.dumps(
            {
                "dns": {"servers": ["https://cloudflare-dns.com/dns-query"]},
                "outbounds": [
                    {"tag": "proxy", "protocol": "vless"},
                    {"tag": "direct", "protocol": "freedom"},
                ],
                "routing": {"rules": bin_rules},
            }
        ),
        encoding="utf-8",
    )
    con = sqlite3.connect(str(base / "guiConfigs" / "guiNDB.db"))
    rows = db_rules if db_rules is not None else [{"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True}]
    con.execute(
        "CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT, Enabled INTEGER, RuleNum INTEGER, RuleSet TEXT, IsActive INTEGER)"
    )
    con.execute("INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?)", ("r1", "Global", 1, len(rows), json.dumps(rows), 1))
    con.commit()
    con.close()
    return V2RayNAdapter(base)


def test_smoke_check_is_isolated_from_real_data_dir(tmp_path: Path) -> None:
    fake_default = tmp_path / "real_appdata"
    with patch("vpn_bypass_manager.core.registry.default_data_dir", return_value=fake_default):
        rc = app_main(argv=["--smoke-check"])
    assert rc == 0
    assert not fake_default.exists()


def test_main_window_scan_complete_ignores_signals_while_closing(tmp_path: Path) -> None:
    from PySide6.QtWidgets import QApplication

    from vpn_bypass_manager.ui.main_window import MainWindow
    from vpn_bypass_manager.ui.theme import load_vazirmatn_font

    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path / "data")
    reg.migrated_initial = True
    reg.settings.setup_completed = True
    reg.settings.auto_sync_on_startup = True
    reg.save()
    bm = BackupManager(reg.data_dir)
    se = SyncEngine(reg, bm, adapters=[])
    win = MainWindow(reg, bm, se, RoutingVerifier(se), font_family=load_vazirmatn_font(app), allow_auto_wizard=False)
    win.prepare_shutdown()
    win.wait_for_workers(timeout_ms=5000)

    called = False

    def _fail_sync(*_a, **_kw):
        nonlocal called
        called = True

    with patch.object(win, "_run_sync", side_effect=_fail_sync):
        win._scan_complete(
            [ClientStatus("v2rayn", "v2rayN", True, True, True, True)],
            [ClientDriftInfo("v2rayn", "v2rayN", missing_domains=["a.ir"])],
        )
    assert called is False
    win.close()
    win.deleteLater()
    app.processEvents()


def test_v2rayn_tags_managed_bin_rules_and_cleans_orphans_without_tracking(tmp_path: Path) -> None:
    ad = _make_v2rayn_env(
        tmp_path / "v2",
        bin_rules=[{"type": "field", "port": "0-65535", "outboundTag": "proxy"}],
    )
    updated = ad._build_updated_bin_config(
        bin_cfg=ad._read_bin_config() or {},
        desired_tokens=["domain:sbu.ac.ir"],
        tokens_to_remove={"sbu.ac.ir"},
        desired_process_tokens=["IDMan.exe"],
        apps_to_remove={"idman.exe"},
        route_bittorrent_direct=True,
        previously_managed_bittorrent=False,
    )
    tags = {r.get("ruleTag") for r in updated["routing"]["rules"] if r.get("ruleTag")}
    assert MANAGED_RULE_ID in tags
    assert MANAGED_DOWNLOAD_APPS_RULE_ID in tags
    assert MANAGED_BITTORRENT_RULE_ID in tags

    # Re-sync with EMPTY managed tracking (simulates crash/restore/drift): tagged orphans MUST be stripped!
    cleaned = ad._build_updated_bin_config(
        bin_cfg=updated,
        desired_tokens=[],
        tokens_to_remove=set(),
        desired_process_tokens=[],
        apps_to_remove=set(),
        route_bittorrent_direct=False,
        previously_managed_bittorrent=False,
    )
    remaining_tags = {r.get("ruleTag") for r in cleaned["routing"]["rules"] if r.get("ruleTag")}
    assert not (remaining_tags & {MANAGED_RULE_ID, MANAGED_DOWNLOAD_APPS_RULE_ID, MANAGED_BITTORRENT_RULE_ID})


def test_v2rayn_detects_orphaned_policy_in_bin_config_after_delete(tmp_path: Path) -> None:
    ad = _make_v2rayn_env(
        tmp_path / "v2_orphan",
        bin_rules=[
            {
                "type": "field",
                "ruleTag": f"{MANAGED_POLICY_ID_PREFIX}deleted123",
                "outboundTag": "direct",
                "process": ["OldApp.exe"],
            },
            {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
        ],
        db_rules=[{"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True}],
    )
    with patch.object(ad, "_is_running_info", return_value=(True, True, False)):
        st = ad.get_status(managed_domains=set())
    assert st.restart_required is True


def test_sync_engine_records_operation_when_verify_fails_without_modified_files(tmp_path: Path) -> None:
    ad = _make_v2rayn_env(
        tmp_path / "v2_ver",
        bin_rules=[{"type": "field", "port": "0-65535", "outboundTag": "proxy"}],
    )
    reg = DomainRegistry(tmp_path / "data")
    reg.add_rule("missing.example.ir")
    bm = BackupManager(reg.data_dir)
    se = SyncEngine(reg, bm, adapters=[ad])
    with (
        patch.object(ad, "_is_running_info", return_value=(False, False, False)),
        patch.object(
            ad,
            "apply_rules",
            return_value=ClientSyncResult(
                client_id="v2rayn",
                display_name="v2rayN",
                success=True,
                message="noop claim",
                modified_files=[],
            ),
        ),
    ):
        _bak, results = se.sync_all("verify fail no modified files")
    assert results[0].verified is False
    assert reg.operations
    assert reg.operations[-1].status == "failed"


def test_traffic_monitor_resets_delta_after_long_sleep_gap() -> None:
    tm = TrafficMonitor()
    tm.sample(counters={"Wi-Fi": (1000, 1000)}, now=10.0, if_up_map={"Wi-Fi": True})
    # Simulate 2-hour Windows sleep/resume gap
    after_sleep = tm.sample(counters={"Wi-Fi": (100_000_000, 5_000_000)}, now=7210.0, if_up_map={"Wi-Fi": True})
    assert after_sleep.physical_rx_bps == 0.0
    assert after_sleep.physical_total_rx == 0


def test_redacting_filter_scrubs_exception_args() -> None:
    flt = RedactingFilter()
    rec = logging.LogRecord(
        name="test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="Failed calling endpoint: %s",
        args=(RuntimeError("vless://secret-id@host:443 token=abc123"),),
        exc_info=None,
    )
    assert flt.filter(rec) is True
    rendered = rec.getMessage()
    assert "secret-id" not in rendered
    assert "abc123" not in rendered


def test_arman_rejects_non_http_scheme_on_loopback(tmp_path: Path) -> None:
    ud = tmp_path / "ud"
    ud.mkdir()
    (ud / "local-api.token").write_text("tok", encoding="utf-8")
    ad = ArmanVpnAdapter(user_data_dir=ud, api_base="file://127.0.0.1")
    assert ad._api_request("GET", "/api/status") is None
    assert "HTTP" in ad._last_api_error


def test_system_exe_resolves_windows_system32() -> None:
    path = Path(system_exe("ipconfig.exe"))
    assert path.is_file()
    assert "system32" in str(path).lower()


def test_parse_ipconfig_ignores_persistent_routes_section() -> None:
    from vpn_bypass_manager.core.verifier import _parse_ipconfig_dns_and_routes

    fake_ip = (
        "Wireless LAN adapter Wi-Fi:\n"
        "   IPv4 Address. . . . . . . . . . . : 192.168.1.10(Preferred)\n"
        "   DNS Servers . . . . . . . . . . . : 192.168.1.1\n"
    )
    fake_rt4 = (
        "IPv4 Route Table\n"
        "Network Destination        Netmask          Gateway       Interface  Metric\n"
        "          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.10     35\n"
        "Persistent Routes:\n"
        "          0.0.0.0          0.0.0.0       10.0.0.1     10.0.0.2     1\n"
    )

    def _fake_run(cmd, **_kw):
        exe = os.path.basename(cmd[0]).lower()
        txt = fake_ip if exe.startswith("ipconfig") else (fake_rt4 if "-4" in cmd else "IPv6 Route Table\n")
        return type("R", (), {"stdout": txt})()

    with patch("vpn_bypass_manager.core.verifier.subprocess.run", side_effect=_fake_run):
        res = _parse_ipconfig_dns_and_routes()
    assert res is not None
    gws = res["ipv4_gateways"]
    assert isinstance(gws, list)
    assert len(gws) == 1
    assert gws[0]["gateway"] == "192.168.1.1"

