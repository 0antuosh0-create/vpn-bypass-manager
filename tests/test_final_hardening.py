"""Comprehensive regression tests for the v1.0.6 Final Hardening Phase (U2, W2, PattN, DNS, Arman, Elevation)."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from vpn_bypass_manager.adapters import elevation, residential_vpn
from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.adapters.v2rayn import (
    V2RayNAdapter,
    build_rule_signature,
    classify_tagless_rule,
)
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import DomainRule, RoutingPolicy
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.verifier import _get_process_sockets_for_port


def _make_v2_env(
    base: Path,
    bin_rules: list[dict],
    db_rules: list[dict],
    *,
    outbounds: list[dict] | None = None,
    dns: dict | None = None,
    with_final_outbound_col: bool = False,
    final_outbound_tag: str | None = None,
) -> V2RayNAdapter:
    (base / "guiConfigs").mkdir(parents=True, exist_ok=True)
    (base / "binConfigs").mkdir(parents=True, exist_ok=True)
    (base / "v2rayN.exe").write_bytes(b"MZ" + b"\x00" * 32)
    (base / "guiConfigs" / "guiNConfig.json").write_text(
        json.dumps({"SystemProxyItem": {"SysProxyType": 0}, "TunModeItem": {"EnableTun": True}}),
        encoding="utf-8",
    )
    obs = outbounds or [
        {"tag": "proxy", "protocol": "vless"},
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "99999-proxy-US-1", "protocol": "vless"},
    ]
    cfg: dict = {"outbounds": obs, "routing": {"rules": bin_rules}}
    if dns is not None:
        cfg["dns"] = dns
    (base / "binConfigs" / "config.json").write_text(json.dumps(cfg), encoding="utf-8")

    con = sqlite3.connect(str(base / "guiConfigs" / "guiNDB.db"))
    if with_final_outbound_col:
        con.execute(
            "CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT, Enabled INTEGER, RuleNum INTEGER, RuleSet TEXT, FinalOutboundTag TEXT, IsActive INTEGER)"
        )
        con.execute(
            "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("r1", "PattN Profile", 1, len(db_rules), json.dumps(db_rules), final_outbound_tag, 1),
        )
    else:
        con.execute(
            "CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT, Enabled INTEGER, RuleNum INTEGER, RuleSet TEXT, IsActive INTEGER)"
        )
        con.execute(
            "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?)",
            ("r1", "Global", 1, len(db_rules), json.dumps(db_rules), 1),
        )
    con.execute("CREATE TABLE ProfileItem (IndexId TEXT PRIMARY KEY, Remarks TEXT, ConfigType INTEGER, Subid TEXT)")
    con.execute("CREATE TABLE SubItem (Id TEXT PRIMARY KEY, Remarks TEXT, Sort INTEGER)")
    con.execute("INSERT INTO SubItem VALUES ('s1', 'Sub1', 1)")
    con.execute("INSERT INTO ProfileItem VALUES ('99999', 'US-1', 1, 's1')")
    con.commit()
    con.close()
    return V2RayNAdapter(base)


# ── U2: Persisted Managed Rule Ownership ───────────────────────────────────


def test_u2_deleted_policy_tagless_regeneration_detected_and_cleaned_idempotently(tmp_path: Path) -> None:
    ad = _make_v2_env(
        tmp_path / "u2",
        bin_rules=[{"type": "field", "port": "0-65535", "outboundTag": "proxy"}],
        db_rules=[{"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True}],
        dns={"servers": ["localhost"]},
    )
    reg = DomainRegistry(tmp_path / "data")
    pol = reg.add_policy("US Policy", "domain", ["example.test"], "US-1", target_client="v2rayn")
    bm = BackupManager(reg.data_dir)
    se = SyncEngine(reg, bm, adapters=[ad])

    with patch.object(ad, "_is_running_info", return_value=(False, False, False)):
        _bak, results = se.sync_all("initial policy sync")
    assert results[0].success and results[0].verified
    persisted = reg.get_managed_signatures("v2rayn")
    assert any(s["kind"] == "policy_domain" and s["outbound_tag_bin"] == "99999-proxy-US-1" for s in persisted)

    # Simulate v2rayN restart stripping ruleTag from binConfigs/config.json
    cfg = ad._read_bin_config()
    for r in cfg["routing"]["rules"]:
        r.pop("ruleTag", None)
    ad.bin_config_path.write_text(json.dumps(cfg), encoding="utf-8")

    # Simulate reload from disk (application restart) & user deleting the policy
    reg_reloaded = DomainRegistry(tmp_path / "data")
    reg_reloaded.remove_policy(pol.id)
    se2 = SyncEngine(reg_reloaded, bm, adapters=[ad])

    # State 1: SyncEngine detects policy_drift before DB sync
    with patch.object(ad, "_is_running_info", return_value=(True, True, False)):
        _statuses, drifts = se2.get_all_statuses_and_drift()
    assert any(d.client_id == "v2rayn" and d.policy_drift for d in drifts)

    # State 2: Policy removed from guiNDB.db while tagless copy still lingers in binConfigs/config.json
    con = sqlite3.connect(str(ad.db_path))
    con.execute(
        "UPDATE RoutingItem SET RuleSet=?, RuleNum=1 WHERE Id='r1'",
        (json.dumps([{"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True}]),),
    )
    con.commit()
    con.close()
    ad._invalidate_read_caches()
    with patch.object(ad, "_is_running_info", return_value=(True, True, False)):
        st = ad.get_status(
            managed_domains=set(),
            persisted_signatures=reg_reloaded.get_managed_signatures("v2rayn"),
        )
    assert st.restart_required is True

    # Re-sync cleanly removes the exact-signature stale tagless rule and clears signature
    with patch.object(ad, "_is_running_info", return_value=(False, False, False)):
        _bak2, res2 = se2.sync_all("cleanup deleted policy")
    assert res2[0].success and res2[0].verified
    after_rules = ad._read_bin_config()["routing"]["rules"]
    assert not any(r.get("outboundTag") == "99999-proxy-US-1" for r in after_rules)
    assert reg_reloaded.get_managed_signatures("v2rayn") == []

    # Idempotency check: second sync makes zero changes
    with patch.object(ad, "_is_running_info", return_value=(False, False, False)):
        _bak3, res3 = se2.sync_all("idempotent resync")
    assert res3[0].success and res3[0].modified_files == []


def test_u2_ambiguous_tagless_rule_is_preserved_and_warned(tmp_path: Path) -> None:
    sig = build_rule_signature(
        kind="policy_domain",
        source_id="pol1",
        outbound_tag_db="US-1",
        outbound_tag_bin="99999-proxy-US-1",
        rule={"outboundTag": "99999-proxy-US-1", "domain": ["domain:shared.test"]},
    )
    # Same domain, DIFFERENT outbound/source -> ambiguous conflict (MUST NOT delete!)
    modified_rule = {
        "type": "field",
        "outboundTag": "direct",
        "domain": ["domain:shared.test"],
        "source": ["10.0.0.9"],
    }
    cls, matched = classify_tagless_rule(modified_rule, [], [sig])
    assert cls == "ambiguous_conflict"
    assert matched is not None

    # Full-field mismatch on subdomain mode (`full:` vs `domain:`) -> ambiguous, NOT exact delete
    full_rule = {"type": "field", "outboundTag": "99999-proxy-US-1", "domain": ["full:shared.test"]}
    cls_full, _ = classify_tagless_rule(full_rule, [], [sig])
    assert cls_full != "previously_managed_deleted"

    # Unrelated user rule -> user_created
    user_rule = {"type": "field", "outboundTag": "direct", "domain": ["domain:my-own.ir"]}
    assert classify_tagless_rule(user_rule, [], [sig]) == ("user_created", None)

    ad = _make_v2_env(
        tmp_path / "ambig",
        bin_rules=[modified_rule, {"type": "field", "port": "0-65535", "outboundTag": "proxy"}],
        db_rules=[{"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True}],
        dns={"servers": ["localhost"]},
    )
    res = ad.apply_rules(
        enabled_rules=[],
        previously_managed=set(),
        previously_managed_signatures=[sig],
    )
    assert res.success is True
    assert any("مالکیت مبهم" in w for w in res.warnings)
    kept = ad._read_bin_config()["routing"]["rules"]
    assert any(r.get("source") == ["10.0.0.9"] for r in kept)


def test_u2_corrupt_or_missing_signatures_migrate_safely(tmp_path: Path) -> None:
    d = tmp_path / "mig"
    d.mkdir()
    (d / "registry.json").write_text(
        json.dumps({"schema_version": 2, "rules": [], "managed_rule_signatures": {"v2rayn": ["bad", {"no_hash": 1}]}}),
        encoding="utf-8",
    )
    reg = DomainRegistry(d)
    assert reg.get_managed_signatures("v2rayn") == []


# ── W2: External Registry Conflict Handling ────────────────────────────────


def test_w2_external_edits_deletions_and_three_way_conflicts(tmp_path: Path) -> None:
    reg = DomainRegistry(tmp_path / "w2")
    r_edit = reg.add_rule("edit.ir", label="orig")
    r_del = reg.add_rule("del.ir", label="drop")
    r_both = reg.add_rule("both.ir", label="base")

    # External editor edits edit.ir, deletes del.ir, edits both.ir, adds ext.ir
    raw = json.loads(reg.registry_path.read_text(encoding="utf-8"))
    new_rules = []
    for item in raw["rules"]:
        if item["id"] == r_del.id:
            continue
        if item["id"] == r_edit.id:
            item["enabled"] = False
            item["label"] = "ext-edit"
        if item["id"] == r_both.id:
            item["label"] = "disk-version"
        new_rules.append(item)
    new_rules.append({"id": "ext-1", "domain": "ext.ir", "include_subdomains": True, "enabled": True, "label": "ext"})
    raw["rules"] = new_rules
    time.sleep(0.02)
    reg.registry_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")

    # In-app modifies both.ir (true 3-way conflict!) and adds local.ir
    reg.update_rule(r_both.id, "both.ir", True, "mem-version", True)

    # Untouched external edit & deletion MUST be adopted; addition merged; 3-way conflict preserved disk version & flagged!
    assert reg.get_rule(r_edit.id).enabled is False
    assert reg.get_rule(r_edit.id).label == "ext-edit"
    assert reg.get_rule(r_del.id) is None
    assert any(r.domain == "ext.ir" for r in reg.rules)
    assert reg.get_rule(r_both.id).label == "disk-version"
    assert len(reg.external_conflicts) == 1
    assert reg.external_conflicts[0]["label"] == "both.ir"
    assert reg.external_conflict_warning

    # Subsequent save() MUST NOT silently clear unresolved conflict warning
    reg.save()
    assert reg.external_conflict_warning

    # Verified resolution clears warning
    reg.resolve_external_conflicts("reload_disk")
    assert reg.external_conflict_warning == ""
    assert reg.external_conflicts == []


def test_w2_main_window_conflict_banner_displays_and_resolves(tmp_path: Path) -> None:
    from PySide6.QtWidgets import QApplication

    from vpn_bypass_manager.core.verifier import RoutingVerifier
    from vpn_bypass_manager.ui.main_window import MainWindow
    from vpn_bypass_manager.ui.theme import load_vazirmatn_font

    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path / "ui_w2")
    reg.migrated_initial = True
    reg.settings.setup_completed = True
    reg.save()
    bm = BackupManager(reg.data_dir)
    se = SyncEngine(reg, bm, adapters=[])
    win = MainWindow(reg, bm, se, RoutingVerifier(se), font_family=load_vazirmatn_font(app), allow_auto_wizard=False)
    win.prepare_shutdown()
    win.wait_for_workers(5000)

    reg.external_conflicts = [{"kind": "rule", "id": "1", "label": "a.ir", "detail": "تعارض"}]
    reg.external_conflict_warning = "تعارض در registry.json"
    win._update_external_conflict_banner()
    assert not win.conflict_banner.isHidden()
    assert "a.ir" in win.conflict_banner_lbl.text()

    win._on_resolve_external_conflict("reload_disk")
    assert win.conflict_banner.isHidden()
    assert reg.external_conflict_warning == ""
    win.close()
    win.deleteLater()
    app.processEvents()


# ── PattN 8.0.6.0 FinalOutboundTag ─────────────────────────────────────────


def test_pattn_final_outbound_tag_warns_when_direct_without_catchall(tmp_path: Path) -> None:
    ad_dir = _make_v2_env(
        tmp_path / "pt_direct",
        bin_rules=[],
        db_rules=[{"Id": "d1", "OutboundTag": "direct", "Domain": ["domain:sbu.ac.ir"], "Enabled": True}],
        with_final_outbound_col=True,
        final_outbound_tag="direct",
    )
    with patch.object(ad_dir, "_is_running_info", return_value=(False, False, False)):
        st = ad_dir.get_status(managed_domains=set())
    assert any("FinalOutboundTag" in w and "direct" in w for w in st.warnings)

    ad_prx = _make_v2_env(
        tmp_path / "pt_proxy",
        bin_rules=[],
        db_rules=[{"Id": "d1", "OutboundTag": "direct", "Domain": ["domain:sbu.ac.ir"], "Enabled": True}],
        with_final_outbound_col=True,
        final_outbound_tag="proxy",
    )
    with patch.object(ad_prx, "_is_running_info", return_value=(False, False, False)):
        st_prx = ad_prx.get_status(managed_domains=set())
    assert not any("FinalOutboundTag" in w for w in st_prx.warnings)


# ── DNS Precedence & Missing DNS Section ───────────────────────────────────


def test_v2rayn_warns_when_dns_server_0_shadows_direct_dns_vbm(tmp_path: Path) -> None:
    ad = _make_v2_env(
        tmp_path / "dns_shadow",
        bin_rules=[{"type": "field", "port": "0-65535", "outboundTag": "proxy"}],
        db_rules=[{"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True}],
        dns={
            "servers": [
                {"address": "https://dns.example/dns-query", "domains": ["domain:sbu.ac.ir"], "skipFallback": True},
                "localhost",
            ]
        },
    )
    res = ad.apply_rules(enabled_rules=[DomainRule(domain="sbu.ac.ir", include_subdomains=True)], previously_managed=set())
    assert res.success is True
    assert any("اولویت DNS" in w for w in res.warnings)
    # User's dns.servers[0] order MUST be preserved untouched
    after_dns = ad._read_bin_config()["dns"]["servers"]
    assert after_dns[0]["address"] == "https://dns.example/dns-query"


def test_v2rayn_handles_missing_dns_section_safely(tmp_path: Path) -> None:
    ad = _make_v2_env(
        tmp_path / "dns_missing",
        bin_rules=[{"type": "field", "port": "0-65535", "outboundTag": "proxy"}],
        db_rules=[{"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True}],
        dns=None,
    )
    res = ad.apply_rules(enabled_rules=[DomainRule(domain="safe.ir", include_subdomains=True)], previously_managed=set())
    assert res.success is True
    assert "dns" in ad._read_bin_config()


# ── ArmanVpnAdapter Restart-State Correctness ──────────────────────────────


def test_arman_offline_fallback_persists_restart_required_until_process_changes(tmp_path: Path) -> None:
    ud = tmp_path / "arman_ud"
    ud.mkdir()
    (ud / "config.json").write_text(
        json.dumps({"version": 2, "routing": {"enabled": True, "region": "", "direct": []}, "system_proxy": {"mode": "tun"}}),
        encoding="utf-8",
    )
    ad = ArmanVpnAdapter(user_data_dir=ud)

    with (
        patch.object(ad, "_api_request", return_value=None),
        patch("vpn_bypass_manager.adapters.arman_vpn.find_running_pids", return_value={"arman-vpn-core.exe": [4242], "arman-vpn.exe": []}),
    ):
        res = ad.apply_rules([DomainRule(domain="sbu.ac.ir")], set())
        assert res.success is True
        assert res.restart_required is True

        # While PID 4242 is still running, get_status() MUST honestly keep restart_required=True!
        st_dirty = ad.get_status(managed_domains={"sbu.ac.ir"})
        assert st_dirty.restart_required is True

    # Once PID changes (core restarted), restart_required clears automatically!
    with (
        patch.object(ad, "_api_request", return_value=None),
        patch("vpn_bypass_manager.adapters.arman_vpn.find_running_pids", return_value={"arman-vpn-core.exe": [9999], "arman-vpn.exe": []}),
    ):
        st_clean = ad.get_status(managed_domains={"sbu.ac.ir"})
        assert st_clean.restart_required is False


# ── Security & Reliability: Elevation TOCTOU, PID Reuse, Multi-PID, Cache ─


def test_elevation_validates_private_ipc_dir_and_blocks_traversal() -> None:
    temp_root = Path(tempfile.gettempdir()).resolve()
    ipc_dir = Path(tempfile.mkdtemp(prefix="vbm_uac_"))
    try:
        good = ipc_dir / "vbm_uac_result.json"
        assert elevation._validate_temp_json_path(good, "vbm_uac_") == good.resolve()
        bad = temp_root.parent / "vbm_uac_evil.json"
        assert elevation._validate_temp_json_path(bad, "vbm_uac_") is None
    finally:
        import shutil

        shutil.rmtree(ipc_dir, ignore_errors=True)


def test_elevation_skips_unreadable_path_and_reused_pid(tmp_path: Path) -> None:
    v2 = tmp_path / "v2"
    (v2 / "guiConfigs").mkdir(parents=True)
    (v2 / "v2rayN.exe").write_bytes(b"MZ" + b"\x00" * 32)
    (v2 / "guiConfigs" / "guiNDB.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 32)

    killed: list[str] = []

    def _fake_run(cmd, **_kw):
        if "taskkill" in str(cmd[0]).lower():
            killed.append(" ".join(str(x) for x in cmd))
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    with (
        patch("vpn_bypass_manager.adapters.elevation.find_running_pids", return_value={"v2rayn.exe": [1001]}),
        patch("vpn_bypass_manager.adapters.elevation._get_process_executable_path", return_value=""),
        patch("vpn_bypass_manager.adapters.elevation.subprocess.run", side_effect=_fake_run),
        patch("vpn_bypass_manager.adapters.elevation.subprocess.Popen") as mock_popen,
    ):
        mock_popen.return_value.pid = 2002
        mock_popen.return_value.poll.return_value = None
        elevation.restart_v2rayn_elevated_worker(v2, exe_name="v2rayN.exe")
    # Unreadable executable path MUST NOT be blind-killed!
    assert killed == []


def test_verifier_queries_all_pids_not_first_one() -> None:
    seen_cmd: list[str] = []

    def _fake_run(cmd, **_kw):
        seen_cmd.append(str(cmd[-1]))
        return type("R", (), {"stdout": "[]"})()

    with patch("vpn_bypass_manager.core.verifier.subprocess.run", side_effect=_fake_run):
        _get_process_sockets_for_port("arman-vpn-core", port=443)
    assert seen_cmd
    assert "Select-Object -First 1" not in seen_cmd[0]
    assert "$pids" in seen_cmd[0]


def test_residential_vpn_invalidate_meta_cache() -> None:
    residential_vpn._META_CACHE = (time.monotonic(), {"old": "desc"})
    residential_vpn.invalidate_meta_cache()
    assert residential_vpn._META_CACHE is None
