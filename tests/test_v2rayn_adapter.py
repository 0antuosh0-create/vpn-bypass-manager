import json
import sqlite3
from pathlib import Path

from vpn_bypass_manager.adapters.v2rayn import MANAGED_RULE_ID, V2RayNAdapter
from vpn_bypass_manager.core.models import DomainRule


def _build_isolated_v2rayn(base: Path) -> None:
    (base / "guiConfigs").mkdir(parents=True)
    (base / "binConfigs").mkdir(parents=True)

    gui_cfg = {
        "SystemProxyItem": {
            "SysProxyType": 0,
            "SystemProxyExceptions": "localhost;127.*;192.168.*",
        },
        "TunModeItem": {"EnableTun": False},
        "SimpleDNSItem": {"DirectDNS": "119.29.29.29"},
    }
    (base / "guiConfigs" / "guiNConfig.json").write_text(json.dumps(gui_cfg), encoding="utf-8")

    bin_cfg = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["https://cloudflare-dns.com/dns-query"]},
        "inbounds": [{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "mixed"}],
        "outbounds": [
            {"tag": "proxy", "protocol": "freedom"},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "port": "443", "network": "udp", "outboundTag": "block"},
                {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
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
    inactive_rules = [{"Id": "x1", "Port": "0-65535", "OutboundTag": "direct", "Enabled": True}]
    db.execute(
        "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?)",
        ("active1", "Global", 1, 2, json.dumps(active_rules), 1),
    )
    db.execute(
        "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?)",
        ("inactive1", "Whitelist", 1, 1, json.dumps(inactive_rules), 0),
    )
    db.commit()
    db.close()


def test_v2rayn_rule_priority_and_inactive_preservation(tmp_path, monkeypatch):
    v2_dir = tmp_path / "v2rayN"
    _build_isolated_v2rayn(v2_dir)

    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    monkeypatch.setattr(adapter, "_is_running_info", lambda: (False, False, False))

    rules = [
        DomainRule(domain="ems.sbu.ac.ir", include_subdomains=True),
        DomainRule(domain="exact.sbu.ac.ir", include_subdomains=False),
    ]
    res = adapter.apply_rules(rules, previously_managed=set())
    assert res.success
    assert not res.restart_required

    # Active RoutingItem updated BEFORE catch-all proxy rule
    db = sqlite3.connect(str(v2_dir / "guiConfigs" / "guiNDB.db"))
    act_rules = json.loads(db.execute("SELECT ruleSet FROM RoutingItem WHERE id='active1'").fetchone()[0])
    inact_rules = json.loads(db.execute("SELECT ruleSet FROM RoutingItem WHERE id='inactive1'").fetchone()[0])
    db.close()

    ids = [r["Id"] for r in act_rules]
    assert ids.index(MANAGED_RULE_ID) < ids.index("r2")
    assert act_rules[ids.index(MANAGED_RULE_ID)]["Domain"] == ["domain:ems.sbu.ac.ir", "full:exact.sbu.ac.ir"]
    # Inactive profile completely untouched
    assert inact_rules == [{"Id": "x1", "Port": "0-65535", "OutboundTag": "direct", "Enabled": True}]

    # SystemProxyExceptions updated when stopped
    gui_cfg = json.loads((v2_dir / "guiConfigs" / "guiNConfig.json").read_text(encoding="utf-8"))
    exc = gui_cfg["SystemProxyItem"]["SystemProxyExceptions"]
    assert "ems.sbu.ac.ir;*.ems.sbu.ac.ir;exact.sbu.ac.ir" in exc


def test_v2rayn_protects_in_memory_gui_config_when_running(tmp_path, monkeypatch):
    v2_dir = tmp_path / "v2rayN"
    _build_isolated_v2rayn(v2_dir)

    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    monkeypatch.setattr(adapter, "_is_running_info", lambda: (True, True, False))

    orig_gui = (v2_dir / "guiConfigs" / "guiNConfig.json").read_text(encoding="utf-8")
    res = adapter.apply_rules([DomainRule(domain="ems.sbu.ac.ir", include_subdomains=True)], set())
    assert res.success
    assert res.restart_required
    # guiNConfig.json must NOT be overwritten while v2rayN is running
    assert (v2_dir / "guiConfigs" / "guiNConfig.json").read_text(encoding="utf-8") == orig_gui
