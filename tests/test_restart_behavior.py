"""Regression tests ensuring v2rayN & PattN only flag restart_required on real rule changes."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from unittest.mock import patch

from vpn_bypass_manager.adapters.pattn import PattNAdapter
from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import DomainRule
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine


def _build_fork_env(base: Path, exe_name: str, domains: list[str]) -> None:
    (base / "guiConfigs").mkdir(parents=True, exist_ok=True)
    (base / "binConfigs").mkdir(parents=True, exist_ok=True)
    (base / exe_name).write_bytes(b"MZ" + b"\x00" * 32)
    gui_cfg = {
        "SystemProxyItem": {"SysProxyType": 0, "SystemProxyExceptions": "localhost;127.*"},
        "TunModeItem": {"EnableTun": True},
        "SimpleDNSItem": {"DirectDNS": "119.29.29.29"},
    }
    (base / "guiConfigs" / "guiNConfig.json").write_text(json.dumps(gui_cfg), encoding="utf-8")
    bin_cfg = {
        "dns": {
            "servers": [
                "https://1.1.1.1/dns-query",
                {
                    "address": "119.29.29.29",
                    "domains": [f"domain:{d}" for d in domains],
                    "skipFallback": True,
                    "tag": "direct-dns-vbm",
                },
            ]
        },
        "inbounds": [],
        "outbounds": [{"tag": "proxy", "protocol": "freedom"}, {"tag": "direct", "protocol": "freedom"}],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["direct-dns-vbm"], "outboundTag": "direct"},
                {"type": "field", "outboundTag": "direct", "domain": [f"domain:{d}" for d in domains]},
                {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
            ]
        },
    }
    (base / "binConfigs" / "config.json").write_text(json.dumps(bin_cfg), encoding="utf-8")
    db = sqlite3.connect(str(base / "guiConfigs" / "guiNDB.db"))
    db.execute(
        "CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT, Enabled INTEGER, RuleNum INTEGER, RuleSet TEXT, IsActive INTEGER)"
    )
    rules = [
        {
            "Id": "9400000000000000001",
            "OutboundTag": "direct",
            "Domain": [f"domain:{d}" for d in domains],
            "Enabled": True,
            "Remarks": "VPNBypassManager Direct",
        },
        {"Id": "r2", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True},
    ]
    db.execute("INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?)", ("p1", "Global", 1, len(rules), json.dumps(rules), 1))
    db.commit()
    db.close()


def test_noop_sync_and_external_mtime_touch_do_not_request_restart_for_v2rayn_and_pattn(tmp_path: Path) -> None:
    for cls, exe_name, core_name in [
        (V2RayNAdapter, "v2rayN.exe", "xray.exe"),
        (PattNAdapter, "PattN.exe", "aether.exe"),
    ]:
        sub = tmp_path / exe_name.replace(".exe", "")
        _build_fork_env(sub, exe_name, ["sbu.ac.ir"])
        ad = cls(sub)

        core_snap = {exe_name.lower(): [100], core_name: [101]}
        core_path = str(sub / "bin" / core_name)

        # Simulate external touch (e.g., stats/log write making file mtime newer than core start time)
        future = time.time() + 120
        os.utime(ad.db_path, (future, future))
        os.utime(ad.bin_config_path, (future, future))

        with (
            patch("vpn_bypass_manager.adapters.v2rayn.get_process_start_time", return_value=future - 600),
            patch("vpn_bypass_manager.adapters.elevation._get_process_executable_path", return_value=core_path),
            patch.object(ad, "_is_running_info", return_value=(True, True, False)),
            patch("vpn_bypass_manager.adapters.v2rayn.find_running_pids", return_value=core_snap),
        ):
            st = ad.get_status(managed_domains={"sbu.ac.ir"}, process_snapshot=core_snap)
            assert st.restart_required is False

            # No-op sync: identical rules -> zero writes & zero restart_required
            db_mtime_before = ad.db_path.stat().st_mtime_ns
            bin_mtime_before = ad.bin_config_path.stat().st_mtime_ns
            res = ad.apply_rules([DomainRule(domain="sbu.ac.ir")], previously_managed={"sbu.ac.ir"})
            assert res.success is True
            assert res.restart_required is False
            assert res.modified_files == []
            assert ad.db_path.stat().st_mtime_ns == db_mtime_before
            assert ad.bin_config_path.stat().st_mtime_ns == bin_mtime_before


def test_real_diff_flags_restart_until_core_reloads_and_sync_skips_empty_backup(tmp_path: Path) -> None:
    sub = tmp_path / "v2rayN"
    _build_fork_env(sub, "v2rayN.exe", ["sbu.ac.ir"])
    ad = V2RayNAdapter(sub)
    reg = DomainRegistry(data_dir=tmp_path / "data")
    reg.add_rule("sbu.ac.ir")
    reg.set_managed_tokens("v2rayn", ["sbu.ac.ir"])
    bm = BackupManager(reg.data_dir)
    engine = SyncEngine(reg, bm, adapters=[ad])

    core_path = str(sub / "bin" / "xray" / "xray.exe")
    state = {"pid": 500, "start": 1000.0}

    def _pids(names, process_snapshot=None):
        return {"v2rayn.exe": [400], "xray.exe": [state["pid"]]}

    with (
        patch("vpn_bypass_manager.adapters.v2rayn.find_running_pids", side_effect=_pids),
        patch("vpn_bypass_manager.adapters.v2rayn.get_process_start_time", side_effect=lambda _pid: state["start"]),
        patch("vpn_bypass_manager.adapters.elevation._get_process_executable_path", return_value=core_path),
        patch.object(ad, "_is_running_info", return_value=(True, True, False)),
    ):
        # 1. No-op sync creates NO backup snapshot
        bak_noop, res_noop = engine.sync_all("noop")
        assert bak_noop is None
        assert res_noop[0].modified_files == []
        assert res_noop[0].restart_required is False
        assert bm.list_backups() == []

        # 2. Real change flags restart_required=True and creates backup
        reg.add_rule("digikala.com")
        bak_real, res_real = engine.sync_all("add digikala")
        assert bak_real is not None
        assert res_real[0].restart_required is True
        assert ad.get_status(managed_domains={"sbu.ac.ir", "digikala.com"}).restart_required is True

        # 3. No-op sync before core reload still knows restart is pending
        _bak2, res_again = engine.sync_all("noop while dirty")
        assert res_again[0].modified_files == []
        assert res_again[0].restart_required is True

        # 4. Core restarts (new PID + start time) -> restart_required auto-clears!
        state["pid"] = 999
        state["start"] = 2000.0
        assert ad.get_status(managed_domains={"sbu.ac.ir", "digikala.com"}).restart_required is False


def test_detect_dual_tun_conflicts() -> None:
    from vpn_bypass_manager.core.models import ClientStatus
    from vpn_bypass_manager.core.sync_engine import detect_dual_tun_conflicts

    v2_tun = ClientStatus("v2rayn", "v2rayN", installed=True, running=True, connected=True, supports_domain_bypass=True, active_mode="TUN")
    pt_tun = ClientStatus("pattn", "PattN", installed=True, running=True, connected=True, supports_domain_bypass=True, active_mode="TUN")
    pt_sys = ClientStatus("pattn", "PattN", installed=True, running=True, connected=True, supports_domain_bypass=True, active_mode="System Proxy")
    ar_off = ClientStatus("arman_vpn", "Arman VPN", installed=True, running=False, connected=False, supports_domain_bypass=True, active_mode="TUN")

    assert detect_dual_tun_conflicts([v2_tun, ar_off]) == []
    assert detect_dual_tun_conflicts([v2_tun, pt_sys]) == []
    assert detect_dual_tun_conflicts([v2_tun, pt_tun, ar_off]) == ["v2rayN", "PattN"]
