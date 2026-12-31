"""Targeted regression tests for confirmed findings from the independent red-team review."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
from pathlib import Path
from unittest.mock import patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from vpn_bypass_manager.adapters.v2rayn import MANAGED_POLICY_ID_PREFIX, V2RayNAdapter
from vpn_bypass_manager.core.discovery import _read_pe_file_version
from vpn_bypass_manager.core.logger import redact_text, setup_logger
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.traffic_monitor import AdapterInfo, classify_interface


def _make_v2rayn_env(base: Path, bin_rules: list[dict], db_rules: list[dict]) -> V2RayNAdapter:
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
    con.execute(
        "CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT, Enabled INTEGER, RuleNum INTEGER, RuleSet TEXT, IsActive INTEGER)"
    )
    con.execute(
        "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?)",
        ("r1", "Global", 1, len(db_rules), json.dumps(db_rules), 1),
    )
    con.commit()
    con.close()
    return V2RayNAdapter(base)


def test_redact_text_covers_basic_digest_and_proxy_userinfo() -> None:
    assert "dXNlcjpzdXBlcnNlY3JldA" not in redact_text("Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==")
    assert "response123" not in redact_text("Authorization: Digest response123")
    assert "hunter2" not in redact_text("proxy=http://alice:hunter2@127.0.0.1:8080")
    assert "s3cr3t" not in redact_text("socks5://bob:s3cr3t@127.0.0.1:1080")


def test_setup_logger_redacts_exception_tracebacks(tmp_path: Path) -> None:
    lg = setup_logger(tmp_path / "logs")
    try:
        raise RuntimeError("vless://550e8400-e29b-41d4-a716-446655440000@evil:443 token=MY_SUPER_TOKEN")
    except RuntimeError:
        lg.exception("sync failure")
    for h in list(lg.handlers):
        h.flush()
        h.close()
        lg.removeHandler(h)
    txt = (tmp_path / "logs" / "app.log").read_text(encoding="utf-8")
    assert "550e8400-e29b-41d4-a716-446655440000" not in txt
    assert "MY_SUPER_TOKEN" not in txt
    assert "vless://550e" not in txt
    assert "vless://<REDACTED>" in txt


def test_registry_rolls_back_in_memory_mutations_when_save_fails(tmp_path: Path) -> None:
    reg = DomainRegistry(tmp_path / "data")
    r = reg.add_rule("alpha.ir", include_subdomains=True, label="A")
    p = reg.add_policy("P1", "domain", ["x.example"], "US-1")

    with patch("vpn_bypass_manager.core.registry.atomic_write_json", side_effect=PermissionError("locked")):
        with pytest.raises(PermissionError):
            reg.add_rule("beta.ir")
        assert [x.domain for x in reg.rules] == ["alpha.ir"]

        with pytest.raises(PermissionError):
            reg.update_rule(r.id, "changed.ir", False, "B", False)
        assert reg.get_rule(r.id).domain == "alpha.ir"
        assert reg.get_rule(r.id).include_subdomains is True
        assert reg.get_rule(r.id).enabled is True

        with pytest.raises(PermissionError):
            reg.toggle_rule(r.id, False)
        assert reg.get_rule(r.id).enabled is True

        with pytest.raises(PermissionError):
            reg.remove_rule(r.id)
        assert [x.domain for x in reg.rules] == ["alpha.ir"]

        with pytest.raises(PermissionError):
            reg.add_policy("P2", "domain", ["y.example"], "US-2")
        assert [x.id for x in reg.routing_policies] == [p.id]

        with pytest.raises(PermissionError):
            reg.update_policy(p.id, "Renamed", "domain", ["z.example"], "US-3", enabled=False)
        assert reg.get_policy(p.id).name == "P1"
        assert reg.get_policy(p.id).targets == ["x.example"]
        assert reg.get_policy(p.id).enabled is True

        with pytest.raises(PermissionError):
            reg.toggle_policy(p.id, False)
        assert reg.get_policy(p.id).enabled is True

        with pytest.raises(PermissionError):
            reg.remove_policy(p.id)
        assert [x.id for x in reg.routing_policies] == [p.id]

    # Corrupt external edit also must not leak new rule into memory
    time.sleep(0.02)
    reg.registry_path.write_text("{corrupt json", encoding="utf-8")
    with pytest.raises(RuntimeError):
        reg.add_rule("gamma.ir")
    assert [x.domain for x in reg.rules] == ["alpha.ir"]


def test_v2rayn_detects_domain_vs_full_mode_mismatch(tmp_path: Path) -> None:
    ad = _make_v2rayn_env(
        tmp_path / "mode",
        bin_rules=[
            {"type": "field", "outboundTag": "direct", "domain": ["full:sbu.ac.ir"]},
            {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
        ],
        db_rules=[
            {"Id": "9400000000000000001", "OutboundTag": "direct", "Domain": ["domain:sbu.ac.ir"], "Enabled": True},
            {"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True},
        ],
    )
    with patch.object(ad, "_is_running_info", return_value=(True, True, False)):
        st = ad.get_status(managed_domains={"sbu.ac.ir"})
    assert st.restart_required is True


def test_v2rayn_detects_policy_network_mismatch_without_false_positive_on_omitted_default(tmp_path: Path) -> None:
    pol_id = f"{MANAGED_POLICY_ID_PREFIX}net1"
    ad_stale = _make_v2rayn_env(
        tmp_path / "net_stale",
        bin_rules=[
            {"type": "field", "ruleTag": pol_id, "outboundTag": "direct", "network": "tcp", "process": ["Connect.exe"]},
            {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
        ],
        db_rules=[
            {
                "Id": pol_id,
                "Remarks": "VPNBypassManager Policy: Adobe",
                "OutboundTag": "direct",
                "Network": "tcp,udp",
                "Process": ["Connect.exe"],
                "Enabled": True,
            },
            {"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True},
        ],
    )
    with patch.object(ad_stale, "_is_running_info", return_value=(True, True, False)):
        assert ad_stale.get_status(managed_domains=set()).restart_required is True

    # Omitted network in Xray config means tcp+udp -> must NOT falsely flag restart_required
    ad_ok = _make_v2rayn_env(
        tmp_path / "net_ok",
        bin_rules=[
            {"type": "field", "ruleTag": pol_id, "outboundTag": "direct", "process": ["Connect.exe"]},
            {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
        ],
        db_rules=[
            {
                "Id": pol_id,
                "Remarks": "VPNBypassManager Policy: Adobe",
                "OutboundTag": "direct",
                "Network": "tcp,udp",
                "Process": ["Connect.exe"],
                "Enabled": True,
            },
            {"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True},
        ],
    )
    with patch.object(ad_ok, "_is_running_info", return_value=(True, True, False)):
        assert ad_ok.get_status(managed_domains=set()).restart_required is False


def test_classify_interface_avoids_substring_false_positives_on_physical_nics() -> None:
    assert classify_interface("Wi-Fi", AdapterInfo("Wi-Fi", "Realtek Fortune Wireless LAN Adapter", False, True)) == "physical"
    assert classify_interface("Ethernet 2", AdapterInfo("Ethernet 2", "Neptune USB Gigabit Ethernet", False, True)) == "physical"
    assert classify_interface("Ethernet 3", AdapterInfo("Ethernet 3", "Apple iTunes USB Ethernet", False, True)) == "physical"
    assert classify_interface("Ethernet 5", AdapterInfo("Ethernet 5", "DataPilot Bridge Adapter", False, True)) == "physical"

    # Real VPN/TUN adapters must still classify as "vpn"
    assert classify_interface("xray_tun", AdapterInfo("xray_tun", "Wintun Userspace Tunnel", True, False)) == "vpn"
    assert classify_interface("Local Area Connection", AdapterInfo("Local Area Connection", "WireSock Virtual Miniport", True, False)) == "vpn"
    assert classify_interface("tun0", AdapterInfo("tun0", "", True, False)) == "vpn"
    assert classify_interface("tap-win", AdapterInfo("tap-win", "TAP-Windows Adapter V9", True, False)) == "vpn"
    assert classify_interface("VPN - VPN Client", AdapterInfo("VPN - VPN Client", "VPN Client Adapter", True, False)) == "vpn"


def test_read_pe_file_version_64bit_safe() -> None:
    notepad = Path(r"C:\Windows\System32\notepad.exe")
    if notepad.is_file():
        ver = _read_pe_file_version(notepad)
        parts = ver.split(".")
        assert len(parts) == 4 and all(p.isdigit() for p in parts)


def test_v2rayn_resolves_prefixed_proxy_tag_and_deduplicates_tagless_copy(tmp_path: Path) -> None:
    from vpn_bypass_manager.core.models import DomainRule, RoutingPolicy

    base = tmp_path / "prefixed"
    (base / "guiConfigs").mkdir(parents=True)
    (base / "binConfigs").mkdir(parents=True)
    (base / "v2rayN.exe").write_bytes(b"MZ" + b"\x00" * 32)
    (base / "guiConfigs" / "guiNConfig.json").write_text(
        json.dumps({"SystemProxyItem": {"SysProxyType": 0}, "TunModeItem": {"EnableTun": True}}),
        encoding="utf-8",
    )
    (base / "binConfigs" / "config.json").write_text(
        json.dumps(
            {
                "dns": {"servers": ["localhost"]},
                "outbounds": [
                    {"tag": "proxy", "protocol": "vless"},
                    {"tag": "direct", "protocol": "freedom"},
                    {"tag": "99999-proxy-US-Policy", "protocol": "vless"},
                ],
                "routing": {
                    "rules": [
                        {"type": "field", "domain": ["domain:overlap.test", "domain:prefixed.test"], "outboundTag": "99999-proxy-US-Policy"},
                        {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    con = sqlite3.connect(str(base / "guiConfigs" / "guiNDB.db"))
    con.execute("CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT, Enabled INTEGER, RuleNum INTEGER, RuleSet TEXT, IsActive INTEGER)")
    con.execute("CREATE TABLE ProfileItem (IndexId TEXT PRIMARY KEY, Remarks TEXT, ConfigType INTEGER, Subid TEXT)")
    con.execute("CREATE TABLE SubItem (Id TEXT PRIMARY KEY, Remarks TEXT, Sort INTEGER)")
    con.execute("INSERT INTO SubItem VALUES ('s1', 'Sub1', 1)")
    con.execute("INSERT INTO ProfileItem VALUES ('99999', 'US-Policy', 1, 's1')")
    con.execute(
        "INSERT INTO RoutingItem VALUES ('r1', 'Global', 1, 1, ?, 1)",
        (json.dumps([{"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True}]),),
    )
    con.commit()
    con.close()

    ad = V2RayNAdapter(base)
    res = ad.apply_rules(
        enabled_rules=[DomainRule(domain="overlap.test", include_subdomains=True)],
        previously_managed=set(),
        routing_policies=[
            RoutingPolicy(
                id="p_pref",
                name="Prefixed",
                match_type="domain",
                targets=["overlap.test", "prefixed.test"],
                outbound_remark="US-Policy",
                target_client="v2rayn",
                enabled=True,
            )
        ],
    )
    assert res.success is True
    cfg = ad._read_bin_config()
    matching = [
        r for r in cfg["routing"]["rules"]
        if r.get("outboundTag") == "99999-proxy-US-Policy"
    ]
    assert len(matching) == 1
    assert matching[0].get("ruleTag") == f"{MANAGED_POLICY_ID_PREFIX}p_pref"


def test_v2rayn_preserves_user_direct_rules_with_inbound_or_source(tmp_path: Path) -> None:
    ad = _make_v2rayn_env(
        tmp_path / "user_keep",
        bin_rules=[{"type": "field", "port": "0-65535", "outboundTag": "proxy"}],
        db_rules=[
            {"Id": "user_inbound", "InboundTag": ["custom-dns"], "OutboundTag": "direct", "Enabled": True},
            {"Id": "user_source", "Domain": ["old.ir"], "Source": ["10.0.0.5"], "OutboundTag": "direct", "Enabled": True},
            {"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True},
        ],
    )
    res = ad.apply_rules(enabled_rules=[], previously_managed={"old.ir"})
    assert res.success is True
    kept_ids = {r.get("Id") for r in ad._read_active_routing_row()[3]}
    assert "user_inbound" in kept_ids
    assert "user_source" in kept_ids


def test_v2rayn_reports_locked_db_honestly(tmp_path: Path) -> None:
    from vpn_bypass_manager.core.models import DomainRule

    ad = _make_v2rayn_env(
        tmp_path / "locked",
        bin_rules=[{"type": "field", "port": "0-65535", "outboundTag": "proxy"}],
        db_rules=[{"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True}],
    )
    holder = sqlite3.connect(str(ad.db_path), isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        res = ad.apply_rules(enabled_rules=[DomainRule(domain="lock.ir")], previously_managed=set())
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert res.success is False
    assert "قفل" in res.message or "locked" in res.message.lower()


def test_sync_engine_detects_include_subdomains_drift(tmp_path: Path) -> None:
    from vpn_bypass_manager.core.backup_manager import BackupManager
    from vpn_bypass_manager.core.registry import DomainRegistry
    from vpn_bypass_manager.core.sync_engine import SyncEngine

    ad = _make_v2rayn_env(
        tmp_path / "mode_drift",
        bin_rules=[
            {"type": "field", "outboundTag": "direct", "domain": ["full:sbu.ac.ir"]},
            {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
        ],
        db_rules=[
            {"Id": "9400000000000000001", "OutboundTag": "direct", "Domain": ["full:sbu.ac.ir"], "Enabled": True},
            {"Id": "ca", "Port": "0-65535", "OutboundTag": "proxy", "Enabled": True},
        ],
    )
    reg = DomainRegistry(tmp_path / "reg")
    reg.add_rule("sbu.ac.ir", include_subdomains=True)
    reg.set_managed_tokens("v2rayn", ["sbu.ac.ir"])
    bm = BackupManager(reg.data_dir)
    se = SyncEngine(reg, bm, adapters=[ad])
    with patch.object(ad, "_is_running_info", return_value=(False, False, False)):
        _statuses, drifts = se.get_all_statuses_and_drift()
    assert any(d.client_id == "v2rayn" and "sbu.ac.ir" in d.missing_domains for d in drifts)
