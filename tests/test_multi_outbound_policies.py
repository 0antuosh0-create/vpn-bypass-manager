"""Unit & regression tests for Multi-Outbound / Policy-Based Routing."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from vpn_bypass_manager.adapters.pattn import PattNAdapter
from vpn_bypass_manager.adapters.v2rayn import (
    MANAGED_DNS_TAG,
    MANAGED_DOWNLOAD_APPS_RULE_ID,
    MANAGED_POLICY_ID_PREFIX,
    MANAGED_RULE_ID,
    V2RayNAdapter,
)
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import (
    ClientStatus,
    DomainRule,
    DownloadAppRule,
    ProfileSummary,
    RoutingPolicy,
)
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.topology import build_topology_snapshot
from vpn_bypass_manager.ui.widgets.dialogs import PolicyDialog
from vpn_bypass_manager.ui.widgets.topology_view import NetworkTopologyView


def _make_fake_fork_install(
    base_dir: Path,
    profiles: list[tuple[str, str, int, str, str]],
    *,
    is_pattn: bool = False,
    outbounds: list[dict] | None = None,
    with_bin_config: bool = True,
    tun_on: bool = True,
) -> Path:
    """Create an isolated fake v2rayN/PattN directory with realistic schema.

    profiles tuples: (IndexId, Remarks, ConfigType, Subid, SecretPassword)
    """
    cfg_dir = base_dir / "guiConfigs"
    bin_dir = base_dir / "binConfigs"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)

    exe_name = "PattN.exe" if is_pattn else "v2rayN.exe"
    (base_dir / exe_name).write_bytes(b"")

    gui_cfg = {
        "SystemProxyItem": {"SysProxyType": 0, "SystemProxyExceptions": "localhost;127.0.0.1"},
        "TunModeItem": {"EnableTun": tun_on},
        "SimpleDNSItem": {"DirectDNS": "119.29.29.29"},
    }
    (cfg_dir / "guiNConfig.json").write_text(json.dumps(gui_cfg), encoding="utf-8")

    db_path = cfg_dir / "guiNDB.db"
    conn = sqlite3.connect(str(db_path))
    if is_pattn:
        conn.execute(
            """
            CREATE TABLE RoutingItem (
                Id TEXT PRIMARY KEY,
                Remarks TEXT,
                RuleNum INTEGER,
                RuleSet TEXT,
                IsActive INTEGER,
                RuleVersion INTEGER,
                FinalOutboundTag TEXT
            )
            """
        )
    else:
        conn.execute(
            """
            CREATE TABLE RoutingItem (
                Id TEXT PRIMARY KEY,
                Remarks TEXT,
                RuleNum INTEGER,
                RuleSet TEXT,
                IsActive INTEGER,
                Locked INTEGER
            )
            """
        )
    conn.execute(
        """
        CREATE TABLE ProfileItem (
            IndexId TEXT PRIMARY KEY,
            Remarks TEXT,
            ConfigType INTEGER,
            Subid TEXT,
            Address TEXT,
            Password TEXT
        )
        """
    )

    initial_rules = [
        {
            "Id": "block-quic",
            "OutboundTag": "block",
            "Port": "443",
            "Network": "udp",
            "Enabled": True,
            "Remarks": "Block QUIC",
        },
        {
            "Id": "catchall-proxy",
            "OutboundTag": "proxy",
            "Port": "0-65535",
            "Enabled": True,
            "Remarks": "Default Proxy",
        },
    ]
    if is_pattn:
        conn.execute(
            "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("r1", "Default", len(initial_rules), json.dumps(initial_rules), 1, 2, "proxy"),
        )
    else:
        conn.execute(
            "INSERT INTO RoutingItem VALUES (?, ?, ?, ?, ?, ?)",
            ("r1", "Default", len(initial_rules), json.dumps(initial_rules), 1, 0),
        )

    for idx_id, remarks, ctype, sub_id, secret in profiles:
        conn.execute(
            "INSERT INTO ProfileItem VALUES (?, ?, ?, ?, ?, ?)",
            (idx_id, remarks, ctype, sub_id, "secret.example.invalid", secret),
        )
    conn.commit()
    conn.close()

    if with_bin_config:
        bin_cfg = {
            "dns": {
                "servers": [
                    {"address": "1.1.1.1", "tag": "remote-dns"},
                ]
            },
            "outbounds": outbounds
            or [
                {"tag": "proxy", "protocol": "vless"},
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
                {"tag": "dns", "protocol": "dns"},
            ],
            "routing": {
                "rules": [
                    {
                        "type": "field",
                        "outboundTag": "block",
                        "port": "443",
                        "network": "udp",
                    },
                    {
                        "type": "field",
                        "outboundTag": "proxy",
                        "port": "0-65535",
                    },
                ]
            },
        }
        (bin_dir / "config.json").write_text(json.dumps(bin_cfg), encoding="utf-8")

    return base_dir


def _read_routing_rules(db_path: Path) -> list[dict]:
    conn = sqlite3.connect(str(db_path))
    row = conn.execute("SELECT RuleSet FROM RoutingItem WHERE IsActive=1").fetchone()
    conn.close()
    return json.loads(row[0])


def test_list_available_profiles_is_secret_free_and_counts_duplicates(tmp_path: Path) -> None:
    install = _make_fake_fork_install(
        tmp_path / "v2rayN",
        [
            ("1", "DE-Gaming", 5, "sub1", "SUPER-SECRET-UUID-1"),
            ("2", "NL-Work", 5, "sub1", "SUPER-SECRET-UUID-2"),
            ("3", "NL-Work", 3, "sub2", "SUPER-SECRET-PASS-3"),
            ("4", "   ", 5, "sub1", "SHOULD-SKIP-EMPTY"),
        ],
    )
    adapter = V2RayNAdapter(v2rayn_dir=install)
    profs = adapter.list_available_profiles()
    assert len(profs) == 3

    by_id = {p.index_id: p for p in profs}
    assert by_id["1"].protocol_label == "VLESS"
    assert by_id["1"].duplicate_count == 1
    assert not by_id["1"].is_duplicate
    assert by_id["2"].duplicate_count == 2
    assert by_id["2"].is_duplicate
    assert by_id["3"].protocol_label == "Shadowsocks"
    assert by_id["3"].duplicate_count == 2

    # Ensure zero credential fields leaked anywhere on ProfileSummary
    for p in profs:
        blob = repr(p)
        assert "SUPER-SECRET" not in blob
        assert "secret.example.invalid" not in blob


def test_duplicate_remarks_guard_pattn_skips_v2rayn_warns(tmp_path: Path) -> None:
    profiles = [
        ("1", "Dup-Server", 5, "sub1", "s1"),
        ("2", "Dup-Server", 5, "sub2", "s2"),
        ("3", "Unique-Server", 5, "sub1", "s3"),
    ]
    v2_dir = _make_fake_fork_install(tmp_path / "v2", profiles, is_pattn=False)
    pt_dir = _make_fake_fork_install(tmp_path / "pt", profiles, is_pattn=True)
    v2 = V2RayNAdapter(v2rayn_dir=v2_dir)
    pt = PattNAdapter(pattn_dir=pt_dir)

    pol_dup = RoutingPolicy(
        name="Dup Policy",
        match_type="domain",
        targets=["example.org"],
        outbound_remark="Dup-Server",
        target_client="both",
    )

    v2_res = v2.apply_rules([], set(), routing_policies=[pol_dup])
    assert v2_res.success
    assert any("تکرار" in w for w in v2_res.warnings)
    v2_rules = _read_routing_rules(v2.db_path)
    assert any(r.get("OutboundTag") == "Dup-Server" for r in v2_rules)

    pt_res = pt.apply_rules([], set(), routing_policies=[pol_dup])
    assert pt_res.success
    assert any("رد شد" in w and "تکراری" in w for w in pt_res.warnings)
    pt_rules = _read_routing_rules(pt.db_path)
    assert not any(r.get("OutboundTag") == "Dup-Server" for r in pt_rules)
    assert pt.read_managed_policy_ids() == []


def test_missing_server_fallback_no_dangling_outbound_tag(tmp_path: Path) -> None:
    v2_dir = _make_fake_fork_install(
        tmp_path / "v2",
        [("1", "Alive-Server", 5, "sub1", "s1")],
    )
    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    # Isolate test from any live v2rayN.exe running on the developer machine
    adapter._is_running_info = lambda process_snapshot=None: (False, False, False)  # type: ignore[method-assign]

    reg = DomainRegistry(tmp_path / "data")
    pol = reg.add_policy(
        name="Deleted Server",
        match_type="domain",
        targets=["ai.example.com"],
        outbound_remark="Gone-Server",
    )
    # Also test existing-in-DB server that is NOT yet in binConfigs/config.json outbounds
    pol_pending = reg.add_policy(
        name="Alive Not Loaded",
        match_type="domain",
        targets=["work.example.com"],
        outbound_remark="Alive-Server",
    )

    bm = BackupManager(tmp_path / "data" / "backups")
    engine = SyncEngine(reg, bm, adapters=[adapter])
    _bak, results = engine.sync_all("test missing")
    assert results[0].success
    assert any("یافت نشد" in w for w in results[0].warnings)

    # Registry keeps the policy for visibility/later repair
    assert reg.get_policy(pol.id) is not None
    assert reg.get_policy(pol_pending.id) is not None

    # DB has Alive-Server only, NEVER Gone-Server
    db_rules = _read_routing_rules(adapter.db_path)
    tags_db = [r.get("OutboundTag") for r in db_rules]
    assert "Alive-Server" in tags_db
    assert "Gone-Server" not in tags_db

    # binConfigs/config.json has NO dangling outboundTag for either Gone-Server or unloaded Alive-Server
    bin_cfg = json.loads(adapter.bin_config_path.read_text(encoding="utf-8"))
    outbound_tags = {o["tag"] for o in bin_cfg["outbounds"]}
    for r in bin_cfg["routing"]["rules"]:
        assert r["outboundTag"] in outbound_tags

    # Drift detection must NOT loop forever on missing server
    _statuses, drifts = engine.get_all_statuses_and_drift()
    assert not any(d.policy_drift for d in drifts)


def test_rule_ordering_and_dns_leak_prevention(tmp_path: Path) -> None:
    v2_dir = _make_fake_fork_install(
        tmp_path / "v2",
        [
            ("1", "DE-Game", 5, "sub1", "s1"),
            ("2", "NL-AI", 5, "sub1", "s2"),
        ],
        outbounds=[
            {"tag": "proxy", "protocol": "vless"},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "dns", "protocol": "dns"},
            {"tag": "DE-Game", "protocol": "vless"},
            {"tag": "NL-AI", "protocol": "vless"},
        ],
    )
    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    # Isolate test from any live v2rayN.exe running on the developer machine
    adapter._is_running_info = lambda process_snapshot=None: (False, False, False)  # type: ignore[method-assign]

    direct_rules = [
        DomainRule(domain="sbu.ac.ir", include_subdomains=True, enabled=True),
        DomainRule(domain="openai.com", include_subdomains=True, enabled=True),  # overlaps policy!
    ]
    dl_apps = [
        DownloadAppRule(exe_name="IDMan.exe", display_name="IDM", enabled=True),
        DownloadAppRule(exe_name="game.exe", display_name="Game", enabled=True),  # overlaps policy!
    ]
    policies = [
        RoutingPolicy(
            name="Game Route",
            match_type="process",
            targets=["game.exe"],
            outbound_remark="DE-Game",
            network="tcp,udp",
        ),
        RoutingPolicy(
            name="AI Route",
            match_type="domain",
            targets=["openai.com"],
            outbound_remark="NL-AI",
        ),
    ]

    res = adapter.apply_rules(
        direct_rules,
        set(),
        download_apps=dl_apps,
        routing_policies=policies,
    )
    assert res.success

    # Verify DB ordering: process policy BEFORE udp:443 block and BEFORE direct download apps;
    # domain policy BEFORE VPNBypassManager Direct
    db_rules = _read_routing_rules(adapter.db_path)
    idx_proc_pol = next(i for i, r in enumerate(db_rules) if r.get("OutboundTag") == "DE-Game")
    idx_udp_block = next(i for i, r in enumerate(db_rules) if r.get("OutboundTag") == "block")
    idx_dl_direct = next(i for i, r in enumerate(db_rules) if r.get("Id") == MANAGED_DOWNLOAD_APPS_RULE_ID)
    idx_dom_pol = next(i for i, r in enumerate(db_rules) if r.get("OutboundTag") == "NL-AI")
    idx_dom_direct = next(i for i, r in enumerate(db_rules) if r.get("Id") == MANAGED_RULE_ID)

    assert idx_proc_pol < idx_udp_block
    assert idx_proc_pol < idx_dl_direct
    assert db_rules[idx_proc_pol]["Network"] == "tcp,udp"
    assert idx_dom_pol < idx_dom_direct
    # Overlapping domain removed from Direct rule so Policy cleanly wins
    assert "domain:openai.com" not in db_rules[idx_dom_direct]["Domain"]
    assert "domain:sbu.ac.ir" in db_rules[idx_dom_direct]["Domain"]

    # Verify binConfigs/config.json ordering AND zero DNS leak into direct-dns-vbm
    bin_cfg = json.loads(adapter.bin_config_path.read_text(encoding="utf-8"))
    direct_dns = [s for s in bin_cfg["dns"]["servers"] if s.get("tag") == MANAGED_DNS_TAG]
    assert len(direct_dns) == 1
    assert "domain:sbu.ac.ir" in direct_dns[0]["domains"]
    assert "domain:openai.com" not in direct_dns[0]["domains"]

    b_rules = bin_cfg["routing"]["rules"]
    b_proc_pol = next(i for i, r in enumerate(b_rules) if r.get("outboundTag") == "DE-Game")
    b_udp_block = next(i for i, r in enumerate(b_rules) if r.get("outboundTag") == "block")
    b_dom_pol = next(i for i, r in enumerate(b_rules) if r.get("outboundTag") == "NL-AI")
    b_dom_direct = next(
        i for i, r in enumerate(b_rules)
        if r.get("outboundTag") == "direct" and "domain:sbu.ac.ir" in (r.get("domain") or [])
    )
    assert b_proc_pol < b_udp_block
    assert b_dom_pol < b_dom_direct
    assert b_rules[b_proc_pol]["ruleTag"].startswith(MANAGED_POLICY_ID_PREFIX)

    # Verify SystemProxyExceptions excludes policy-claimed domain
    gui_cfg = json.loads(adapter.gui_config_path.read_text(encoding="utf-8"))
    exc_str = gui_cfg["SystemProxyItem"]["SystemProxyExceptions"]
    assert "sbu.ac.ir" in exc_str
    assert "openai.com" not in exc_str

    # Re-syncing identical state MUST be a no-op (no writes, no restart nag)
    res2 = adapter.apply_rules(
        direct_rules,
        {"sbu.ac.ir", "openai.com"},
        download_apps=dl_apps,
        previously_managed_apps={"idman.exe", "game.exe"},
        routing_policies=policies,
    )
    assert res2.success
    assert res2.modified_files == []
    assert res2.restart_required is False


def test_overlap_detection_and_sync_engine_no_false_drift(tmp_path: Path) -> None:
    v2_dir = _make_fake_fork_install(tmp_path / "v2", [("1", "NL-AI", 5, "sub1", "s1")])
    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    # Isolate test from any live v2rayN.exe running on the developer machine
    adapter._is_running_info = lambda process_snapshot=None: (False, False, False)  # type: ignore[method-assign]
    reg = DomainRegistry(tmp_path / "data")
    reg.add_rule("openai.com", include_subdomains=True)
    reg.set_download_mode("direct")
    # Explicitly enable IDMan.exe so test is deterministic on clean CI runners without IDM installed
    idm_app = next(a for a in reg.download_routing.apps if a.exe_name.lower() == "idman.exe")
    reg.toggle_download_app(idm_app.id, enabled=True)
    pol_dom = reg.add_policy("AI", "domain", ["openai.com"], "NL-AI")
    pol_app = reg.add_policy("IDM Second VPN", "process", ["IDMan.exe"], "NL-AI")

    assert reg.find_policy_direct_overlaps(pol_dom) == ["openai.com"]
    assert reg.find_policy_direct_overlaps(pol_app) == ["IDMan.exe"]

    bm = BackupManager(tmp_path / "data" / "backups")
    engine = SyncEngine(reg, bm, adapters=[adapter])
    _bak, results = engine.sync_all("sync overlap")
    assert results[0].success
    assert results[0].verified is True

    statuses, drifts = engine.get_all_statuses_and_drift()
    assert statuses[0].in_sync is True
    assert statuses[0].restart_required is False
    assert drifts == []


def test_topology_secondary_outbound_and_zero_layout_shift(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path / "data")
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
            in_sync=True,
        )
    ]

    # Without policies -> no path:policy node
    snap_empty = build_topology_snapshot(statuses, {}, None, reg)
    assert "path:policy" not in snap_empty.node_map()

    # With enabled policy -> path:policy node rendered and connected from v2rayN
    reg.add_policy("AI Route", "domain", ["openai.com"], "NL-AI", target_client="v2rayn")
    snap_pol = build_topology_snapshot(statuses, {}, None, reg)
    nmap = snap_pol.node_map()
    assert "path:policy" in nmap
    assert nmap["path:policy"].title == "خروجی دوم"
    assert nmap["path:policy"].subtitle == "NL-AI"
    assert any(e.source_id == "client:v2rayn" and e.target_id == "path:policy" for e in snap_pol.edges)

    # Zero-layout-shift check on NetworkTopologyView with 5 nodes stacked in column 0
    view = NetworkTopologyView()
    view.resize(1080, 440)
    view.show()
    view.set_snapshot(snap_pol)
    app.processEvents()
    base_size = view._inspector.size()
    base_canvas_h = view._canvas.height()
    assert base_size.width() == 264
    assert base_size.height() == 408

    for nid in ("host", "client:v2rayn", "path:policy", "dns", ""):
        view._on_node_selected(nid)
        app.processEvents()
        assert view._inspector.size() == base_size
        assert view._canvas.height() == base_canvas_h

    # Ensure every card in column 0 fits cleanly inside the canvas bounds without clipping
    for nid, rect in view._canvas._node_rects.items():
        assert rect.top() >= 28.0, f"{nid} clipped top: {rect.top()}"
        assert rect.bottom() <= view._canvas.height() - 18.0, f"{nid} clipped bottom: {rect.bottom()}"

    view.close()


def test_policy_dialog_blocks_pattn_duplicate_and_warns_overlap(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path / "data")
    reg.add_rule("openai.com", include_subdomains=True)
    profiles = {
        "v2rayn": [
            ProfileSummary("1", "Dup-Srv", 5, "s1", "v2rayn", duplicate_count=2),
            ProfileSummary("2", "Clean-Srv", 5, "s1", "v2rayn", duplicate_count=1),
        ],
        "pattn": [
            ProfileSummary("1", "Dup-Srv", 5, "s1", "pattn", duplicate_count=2),
            ProfileSummary("2", "Clean-Srv", 5, "s1", "pattn", duplicate_count=1),
        ],
    }
    dlg = PolicyDialog(reg, profiles)
    dlg.targets_edit.setPlainText("openai.com")
    dlg._select_remark_or_keep("Dup-Srv")
    app.processEvents()
    assert not dlg.save_btn.isEnabled()
    assert not dlg.overlap_banner.isHidden()

    dlg._select_remark_or_keep("Clean-Srv")
    app.processEvents()
    assert dlg.save_btn.isEnabled()
    assert not dlg.overlap_banner.isHidden()
    dlg.close()


def test_policy_lifecycle_disable_switch_type_rename_delete_restores_direct(tmp_path: Path) -> None:
    v2_dir = _make_fake_fork_install(
        tmp_path / "v2",
        [("1", "🇩🇪 Germany ⚡", 5, "sub1", "s1")],
        outbounds=[
            {"tag": "proxy", "protocol": "vless"},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "dns", "protocol": "dns"},
            {"tag": "🇩🇪 Germany ⚡", "protocol": "vless"},
        ],
    )
    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    adapter._is_running_info = lambda process_snapshot=None: (False, False, False)  # type: ignore[method-assign]

    reg = DomainRegistry(tmp_path / "data")
    reg.add_rule("openai.com", include_subdomains=True)
    reg.add_rule("sbu.ac.ir", include_subdomains=True)
    pol = reg.add_policy("AI", "domain", ["openai.com"], "🇩🇪 Germany ⚡")

    bm = BackupManager(tmp_path / "data" / "backups")
    engine = SyncEngine(reg, bm, adapters=[adapter])

    # 1. Enabled domain policy claims openai.com out of Direct & direct-dns-vbm
    _bak, res = engine.sync_all("enable")
    assert res[0].success and res[0].verified is True
    db_rules = _read_routing_rules(adapter.db_path)
    direct_r = next(r for r in db_rules if r.get("Id") == MANAGED_RULE_ID)
    assert "domain:openai.com" not in direct_r["Domain"]
    bin_cfg = json.loads(adapter.bin_config_path.read_text(encoding="utf-8"))
    dns_doms = next(s["domains"] for s in bin_cfg["dns"]["servers"] if s.get("tag") == MANAGED_DNS_TAG)
    assert "domain:openai.com" not in dns_doms

    # 2. Disable policy -> openai.com cleanly restored to Direct & direct-dns-vbm, zero drift
    reg.toggle_policy(pol.id, enabled=False)
    _bak, res = engine.sync_all("disable")
    assert res[0].success and res[0].verified is True
    db_rules = _read_routing_rules(adapter.db_path)
    direct_r = next(r for r in db_rules if r.get("Id") == MANAGED_RULE_ID)
    assert "domain:openai.com" in direct_r["Domain"]
    bin_cfg = json.loads(adapter.bin_config_path.read_text(encoding="utf-8"))
    dns_doms = next(s["domains"] for s in bin_cfg["dns"]["servers"] if s.get("tag") == MANAGED_DNS_TAG)
    assert "domain:openai.com" in dns_doms
    _statuses, drifts = engine.get_all_statuses_and_drift()
    assert drifts == []

    # 3. Switch domain -> process (comma/Unicode path) & rename
    comma_path = r"E:\MovedFromC\god, please\REPO.exe"
    reg.update_policy(
        pol.id,
        name="بازی REPO",
        match_type="process",
        targets=[comma_path],
        outbound_remark="🇩🇪 Germany ⚡",
        enabled=True,
    )
    _bak, res = engine.sync_all("switch to process")
    assert res[0].success and res[0].verified is True
    db_rules = _read_routing_rules(adapter.db_path)
    proc_r = next(r for r in db_rules if r.get("OutboundTag") == "🇩🇪 Germany ⚡")
    assert proc_r["Process"] == ["E:/MovedFromC/god, please/REPO.exe"]
    assert "بازی REPO" in proc_r["Remarks"]
    direct_r = next(r for r in db_rules if r.get("Id") == MANAGED_RULE_ID)
    assert "domain:openai.com" in direct_r["Domain"]

    # 4. Delete policy -> removed completely, zero drift
    reg.remove_policy(pol.id)
    _bak, res = engine.sync_all("delete")
    assert res[0].success and res[0].verified is True
    assert adapter.read_managed_policy_ids() == []
    _statuses, drifts = engine.get_all_statuses_and_drift()
    assert drifts == []


def test_subdomain_overlap_and_policy_dialog_ux_edge_cases(tmp_path: Path) -> None:
    from vpn_bypass_manager.ui.pages.domains_page import DomainsPage

    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path / "data")
    reg.add_rule("sbu.ac.ir", include_subdomains=True)
    pol_sub = RoutingPolicy("Sub", "domain", ["ems.sbu.ac.ir"], "Srv")
    assert reg.find_policy_direct_overlaps(pol_sub) == ["ems.sbu.ac.ir"]

    # 0 profiles -> calm empty note + manual fallback, no crash
    dlg_empty = PolicyDialog(reg, {"v2rayn": [], "pattn": []})
    assert not dlg_empty.empty_profiles_lbl.isHidden()
    assert not dlg_empty.manual_remark_edit.isHidden()
    assert dlg_empty.profile_list.isHidden()
    dlg_empty.btn_type_process.setChecked(True)
    dlg_empty._on_type_changed()
    dlg_empty.targets_edit.setPlainText(r"E:\MovedFromC\god, please\REPO.exe")
    dlg_empty.manual_remark_edit.setText("Manual-Server")
    app.processEvents()
    name, mtype, targets, remark, _client, _en = dlg_empty.values()
    assert name == "REPO.exe"  # auto-filled from path basename
    assert mtype == "process"
    assert targets == [r"E:\MovedFromC\god, please\REPO.exe"]  # comma preserved!
    assert remark == "Manual-Server"
    dlg_empty.close()

    # 185 profiles only in v2rayN -> smart default client is v2rayn; live QListWidget filtering works
    many = [ProfileSummary(str(i), f"Server-{i:03d}", 5, "s1", "v2rayn", duplicate_count=1) for i in range(185)]
    dlg_many = PolicyDialog(reg, {"v2rayn": many, "pattn": []})
    assert dlg_many.empty_profiles_lbl.isHidden()
    assert dlg_many.client_combo.currentData() == "v2rayn"
    assert not dlg_many.profile_list.isHidden()
    assert dlg_many.unique_only_btn.isHidden()  # no duplicates -> chip stays hidden
    dlg_many.profile_search.setText("184")
    app.processEvents()
    assert dlg_many.profile_list.count() == 1
    assert dlg_many.profile_list.item(0).data(Qt.ItemDataRole.UserRole) == "Server-184"
    dlg_many.profile_list.setCurrentRow(0)
    app.processEvents()
    assert dlg_many._current_raw_remark() == "Server-184"
    dlg_many.close()

    # Both clients present with duplicates -> "فقط نام‌های یکتا" defaults OFF so nothing is hidden;
    # toggling ON hides dupes and shows "نمایش X از Y"; clicking a v2rayN-only server auto-selects v2rayn
    mixed = {
        "v2rayn": [
            ProfileSummary("1", "Only-V2", 5, "s1", "v2rayn", duplicate_count=1),
            ProfileSummary("2", "Shared-Srv", 3, "s1", "v2rayn", duplicate_count=1),
            ProfileSummary("3", "Dup-Srv", 5, "s2", "v2rayn", duplicate_count=2),
        ],
        "pattn": [
            ProfileSummary("1", "Shared-Srv", 3, "s1", "pattn", duplicate_count=1),
        ],
    }
    dlg_mix = PolicyDialog(reg, mixed)
    assert dlg_mix.client_combo.currentData() == "both"
    assert not dlg_mix.unique_only_btn.isChecked()
    all_srv = [
        dlg_mix.profile_list.item(i).data(Qt.ItemDataRole.UserRole)
        for i in range(dlg_mix.profile_list.count())
        if dlg_mix.profile_list.item(i).flags() & Qt.ItemFlag.ItemIsSelectable
    ]
    assert all_srv == ["Only-V2", "Shared-Srv", "Dup-Srv"]
    dlg_mix.unique_only_btn.setChecked(True)
    app.processEvents()
    visible_names = [
        dlg_mix.profile_list.item(i).data(Qt.ItemDataRole.UserRole)
        for i in range(dlg_mix.profile_list.count())
        if dlg_mix.profile_list.item(i).flags() & Qt.ItemFlag.ItemIsSelectable
    ]
    assert visible_names == ["Only-V2", "Shared-Srv"]
    assert "نمایش" in dlg_mix.selected_server_lbl.text()
    # First selectable server row (skips non-selectable group header)
    first_srv_row = next(
        i for i in range(dlg_mix.profile_list.count())
        if dlg_mix.profile_list.item(i).flags() & Qt.ItemFlag.ItemIsSelectable
    )
    dlg_mix.profile_list.setCurrentRow(first_srv_row)  # click Only-V2
    app.processEvents()
    assert dlg_mix.client_combo.currentData() == "v2rayn"
    assert dlg_mix.status_banner.isHidden()  # no spurious PattN warning!
    dlg_mix.unique_only_btn.setChecked(False)
    app.processEvents()
    srv_after = [
        i for i in range(dlg_mix.profile_list.count())
        if dlg_mix.profile_list.item(i).flags() & Qt.ItemFlag.ItemIsSelectable
    ]
    assert len(srv_after) == 3
    dlg_mix.close()

    # DomainsPage badge stays neutral when profiles map is empty (locked/missing DB)
    page = DomainsPage(reg)
    txt, kind, _tip = page._policy_status_badge(pol_sub, {"v2rayn": [], "pattn": []})
    assert txt == "بررسی‌نشده"
    assert kind == "neutral"
    page.close()


def test_subitem_grouping_orphans_duplicates_unicode_and_secret_free(tmp_path: Path) -> None:
    from vpn_bypass_manager.adapters.v2rayn import UNGROUPED_SUB_LABEL, UNNAMED_SUB_LABEL

    v2_dir = _make_fake_fork_install(
        tmp_path / "v2_sub",
        [
            ("1", "DE-Fast", 5, "s_a", "SECRET-P1"),
            ("2", "US-Work", 5, "s_b", "SECRET-P2"),
            ("3", "NL-Backup", 3, "s_c", "SECRET-P3"),
            ("4", "Orphan-Srv", 5, "deleted_sub_id", "SECRET-P4"),
            ("5", "Manual-Srv", 5, "", "SECRET-P5"),
            ("6", "NoName-Srv", 5, "s_empty", "SECRET-P6"),
        ],
    )
    # Add SubItem table with secret Url/Headers columns, duplicate Remarks, emoji, and empty Remarks
    conn = sqlite3.connect(str(v2_dir / "guiConfigs" / "guiNDB.db"))
    conn.execute(
        """
        CREATE TABLE SubItem (
            Id TEXT PRIMARY KEY,
            Remarks TEXT,
            Sort INTEGER,
            Url TEXT,
            MoreUrl TEXT,
            RequestHeaders TEXT,
            UserAgent TEXT
        )
        """
    )
    conn.executemany(
        "INSERT INTO SubItem VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            ("s_a", "🇩🇪 MySub", 1, "https://secret.invalid/sub-a?token=XYZ", "https://more.invalid", "Authorization: Bearer SECRET", "CustomUA"),
            ("s_b", "🇩🇪 MySub", 2, "https://secret.invalid/sub-b?token=ABC", "", "", ""),
            ("s_c", "Fast-Nodes", 3, "https://secret.invalid/sub-c", "", "", ""),
            ("s_empty", "   ", 4, "https://secret.invalid/sub-empty", "", "", ""),
        ],
    )
    conn.commit()
    conn.close()

    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    groups = adapter.list_subscription_groups()
    assert len(groups) == 4
    # Duplicate SubItem.Remarks disambiguated by Id order without collapsing distinct groups
    assert groups[0].sub_id == "s_a" and groups[0].remarks == "🇩🇪 MySub (1)"
    assert groups[1].sub_id == "s_b" and groups[1].remarks == "🇩🇪 MySub (2)"
    assert groups[2].sub_id == "s_c" and groups[2].remarks == "Fast-Nodes"
    assert groups[3].sub_id == "s_empty" and groups[3].remarks == UNNAMED_SUB_LABEL
    for g in groups:
        assert "secret.invalid" not in repr(g)
        assert "Bearer" not in repr(g)

    profs = adapter.list_available_profiles()
    by_id = {p.index_id: p for p in profs}
    assert by_id["1"].sub_name == "🇩🇪 MySub (1)"
    assert by_id["2"].sub_name == "🇩🇪 MySub (2)"
    assert by_id["3"].sub_name == "Fast-Nodes"
    assert by_id["4"].sub_name == UNGROUPED_SUB_LABEL and by_id["4"].sub_id == ""
    assert by_id["5"].sub_name == UNGROUPED_SUB_LABEL and by_id["5"].sub_id == ""
    assert by_id["6"].sub_name == UNNAMED_SUB_LABEL
    for p in profs:
        assert "SECRET" not in repr(p)
        assert "secret.invalid" not in repr(p)

    # Verify grouped PolicyDialog UI: non-selectable headers, group chips, progressive disclosure
    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path / "data")
    dlg = PolicyDialog(reg, {"v2rayn": profs, "pattn": []})
    assert dlg.more_panel.isHidden()  # collapsed by default
    assert not dlg.group_scroll.isHidden()
    assert len(dlg._group_buttons) == 1 + 5  # "همه" + 4 subs + ungrouped

    # Quick example chip appends domain cleanly
    dlg._append_target("spotify.com")
    assert "spotify.com" in dlg.targets_edit.toPlainText()

    # Headers must be non-selectable (ItemFlag.NoItemFlags)
    header_count = 0
    server_count = 0
    for i in range(dlg.profile_list.count()):
        it = dlg.profile_list.item(i)
        if it.flags() & Qt.ItemFlag.ItemIsSelectable:
            server_count += 1
        else:
            header_count += 1
    assert header_count == 5
    assert server_count == 6

    # Group chip filtering narrows cleanly to Fast-Nodes (1 server, no header)
    dlg._on_group_chip_clicked("sub:s_c")
    app.processEvents()
    assert dlg.profile_list.count() == 1
    assert dlg.profile_list.item(0).data(Qt.ItemDataRole.UserRole) == "NL-Backup"

    # Toggle "تنظیمات بیشتر"
    dlg.more_btn.setChecked(True)
    app.processEvents()
    assert not dlg.more_panel.isHidden()
    dlg.close()


def test_restore_pre_policy_snapshot_clears_stale_policies(tmp_path: Path) -> None:
    reg = DomainRegistry(tmp_path / "data")
    reg.add_rule("sbu.ac.ir", include_subdomains=True)
    pre_policy_snapshot = reg.to_dict()
    pre_policy_snapshot.pop("routing_policies", None)

    reg.add_policy("Stale Policy", "domain", ["openai.com"], "NL-AI")
    assert len(reg.routing_policies) == 1

    reg.load_snapshot(pre_policy_snapshot)
    assert reg.routing_policies == []
    assert [r.domain for r in reg.rules] == ["sbu.ac.ir"]


def test_subscription_keeps_all_10_servers_including_duplicates_and_mixed_types(tmp_path: Path) -> None:
    profiles = [
        # Sub-A (4 servers, shares "DE-Node" with Sub-B)
        ("a1", "DE-Node", 5, "sub_a", "s"),
        ("a2", "US-Alpha", 5, "sub_a", "s"),
        ("a3", "FI-Alpha", 6, "sub_a", "s"),
        ("a4", "UK-Alpha", 7, "sub_a", "s"),
        # Sub-B (10 servers: 3 dup of Sub-A, 3 identical within Sub-B, 4 unique mixed ConfigTypes)
        ("b1", "DE-Node", 5, "sub_b", "s"),
        ("b2", "DE-Node", 6, "sub_b", "s"),
        ("b3", "DE-Node", 5, "sub_b", "s"),
        ("b4", "NL-Same", 5, "sub_b", "s"),
        ("b5", "NL-Same", 5, "sub_b", "s"),
        ("b6", "NL-Same", 5, "sub_b", "s"),
        ("b7", "HY2-Unique", 7, "sub_b", "s"),
        ("b8", "WG-Unique", 9, "sub_b", "s"),
        ("b9", "Trojan-Unique", 6, "sub_b", "s"),
        ("b10", "Custom-Unique", 2, "sub_b", "s"),
    ]
    v2_dir = _make_fake_fork_install(tmp_path / "v2_10", profiles)
    conn = sqlite3.connect(str(v2_dir / "guiConfigs" / "guiNDB.db"))
    conn.execute("CREATE TABLE SubItem (Id TEXT PRIMARY KEY, Remarks TEXT, Sort INTEGER)")
    conn.executemany(
        "INSERT INTO SubItem VALUES (?, ?, ?)",
        [("sub_a", "Sub-A", 1), ("sub_b", "Sub-B", 2)],
    )
    conn.commit()
    conn.close()

    adapter = V2RayNAdapter(v2rayn_dir=v2_dir)
    loaded = adapter.list_available_profiles()
    assert len(loaded) == 14
    assert sum(1 for p in loaded if p.sub_id == "sub_b") == 10

    app = QApplication.instance() or QApplication([])
    reg = DomainRegistry(tmp_path / "data")
    dlg = PolicyDialog(reg, {"v2rayn": loaded, "pattn": []})
    assert not dlg.unique_only_btn.isChecked()
    chip_texts = [b.text() for b in dlg._group_buttons]
    assert any("۱۴" in t for t in chip_texts)
    assert any("Sub-B" in t and "۱۰" in t for t in chip_texts)

    # Filter to Sub-B -> ALL 10 servers must be rendered (none dropped!)
    dlg._on_group_chip_clicked("sub:sub_b")
    app.processEvents()
    sub_b_rows = [
        dlg.profile_list.item(i).data(Qt.ItemDataRole.UserRole)
        for i in range(dlg.profile_list.count())
        if dlg.profile_list.item(i).flags() & Qt.ItemFlag.ItemIsSelectable
    ]
    assert len(sub_b_rows) == 10

    # Turning "فقط نام‌های یکتا" ON filters to the 4 unique servers with clear count indicator
    dlg.unique_only_btn.setChecked(True)
    app.processEvents()
    unique_rows = [
        dlg.profile_list.item(i).data(Qt.ItemDataRole.UserRole)
        for i in range(dlg.profile_list.count())
        if dlg.profile_list.item(i).flags() & Qt.ItemFlag.ItemIsSelectable
    ]
    assert sorted(unique_rows) == ["Custom-Unique", "HY2-Unique", "Trojan-Unique", "WG-Unique"]
    assert "۴ از ۱۰" in dlg.selected_server_lbl.text()
    dlg.close()


def test_direct_builtin_outbound_process_policy_order_and_route_tester(tmp_path: Path) -> None:
    from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
    from vpn_bypass_manager.core.route_tester import explain_route

    v2_dir = _make_fake_fork_install(tmp_path / "v2", [])
    arman_dir = tmp_path / "arman"
    arman_dir.mkdir(parents=True)
    (arman_dir / "config.json").write_text(json.dumps({"tun": {"programs": []}}), encoding="utf-8")

    v2 = V2RayNAdapter(v2rayn_dir=v2_dir)
    v2._is_running_info = lambda process_snapshot=None: (False, False, False)  # type: ignore[method-assign]
    arman = ArmanVpnAdapter(user_data_dir=arman_dir)
    arman.is_running = lambda: False  # type: ignore[method-assign]

    reg = DomainRegistry(tmp_path / "data")
    reg.set_download_mode("vpn")  # Keep download mode VPN!
    reg.add_policy(
        name="Direct App Rule",
        match_type="process",
        targets=["Connect.exe", "ConnectDetector.exe"],
        outbound_remark="direct",
        target_client="both",
        enabled=True,
        network="tcp,udp",
    )

    bm = BackupManager(tmp_path / "data" / "backups")
    eng = SyncEngine(reg, bm, adapters=[v2, arman])
    _bak, results = eng.sync_all("direct app policy")
    assert all(r.success and r.verified for r in results)

    # v2rayN: direct tcp,udp rule strictly BEFORE udp:443 block
    row = v2._read_active_routing_row()
    assert row is not None
    rules = row[3]
    pol_idx = next(i for i, r in enumerate(rules) if r.get("Remarks") == "VPNBypassManager Policy: Direct App Rule")
    udp_idx = next(i for i, r in enumerate(rules) if str(r.get("Port")) == "443" and str(r.get("Network", "")).lower() == "udp")
    assert rules[pol_idx]["OutboundTag"] == "direct"
    assert rules[pol_idx]["Network"] == "tcp,udp"
    assert pol_idx < udp_idx

    # Arman VPN: merged cleanly into tun.programs even with download_mode == "vpn"
    assert set(arman.read_bypass_programs()) >= {"connect.exe", "connectdetector.exe"}

    # No false drift on re-check
    _statuses, drifts = eng.get_all_statuses_and_drift()
    assert drifts == []

    # Route tester reports direct with zero warnings
    dec = explain_route("Connect.exe", reg, profiles_by_client={"v2rayn": []})
    assert dec.route == "direct"
    assert dec.warnings == []


def test_v2rayn_resync_replaces_tagless_regenerated_direct_policy_without_duplicate(tmp_path: Path) -> None:
    v2_dir = _make_fake_fork_install(tmp_path / "v2", [])
    v2 = V2RayNAdapter(v2rayn_dir=v2_dir)
    pol_procs = ["Connect.exe", "ConnectDetector.exe"]
    # Simulate v2rayN regenerating binConfigs/config.json from guiNDB.db without ruleTag
    bin_cfg = {
        "outbounds": [{"tag": "proxy"}, {"tag": "direct"}, {"tag": "block"}],
        "dns": {"servers": ["https://cloudflare-dns.com/dns-query"]},
        "routing": {
            "rules": [
                {"type": "field", "outboundTag": "direct", "network": "tcp,udp", "process": pol_procs},
                {"type": "field", "port": "443", "network": "udp", "outboundTag": "block"},
                {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
            ]
        },
    }
    policy_rules = [
        {
            "Id": "940000000000001abc123",
            "OutboundTag": "direct",
            "Network": "tcp,udp",
            "Process": pol_procs,
        }
    ]
    updated = v2._build_updated_bin_config(
        bin_cfg=bin_cfg,
        desired_tokens=[],
        tokens_to_remove=set(),
        desired_process_tokens=[],
        apps_to_remove=set(),
        route_bittorrent_direct=False,
        previously_managed_bittorrent=False,
        policy_rules=policy_rules,
    )
    rules = updated["routing"]["rules"]
    matching = [r for r in rules if r.get("outboundTag") == "direct" and r.get("process") == pol_procs]
    assert len(matching) == 1
    assert matching[0]["ruleTag"] == "940000000000001abc123"
    udp_idx = next(i for i, r in enumerate(rules) if str(r.get("port")) == "443" and str(r.get("network", "")).lower() == "udp")
    assert rules.index(matching[0]) < udp_idx

    # Also check tagless direct domain policy deduplication
    bin_cfg_dom = {
        "outbounds": [{"tag": "proxy"}, {"tag": "direct"}, {"tag": "block"}],
        "dns": {"servers": ["https://cloudflare-dns.com/dns-query"]},
        "routing": {
            "rules": [
                {"type": "field", "outboundTag": "direct", "domain": ["domain:example.org"]},
                {"type": "field", "port": "0-65535", "outboundTag": "proxy"},
            ]
        },
    }
    dom_policy_rules = [
        {"Id": "940000000000001def456", "OutboundTag": "direct", "Domain": ["domain:example.org"]}
    ]
    updated_dom = v2._build_updated_bin_config(
        bin_cfg=bin_cfg_dom,
        desired_tokens=[],
        tokens_to_remove=set(),
        desired_process_tokens=[],
        apps_to_remove=set(),
        route_bittorrent_direct=False,
        previously_managed_bittorrent=False,
        policy_rules=dom_policy_rules,
    )
    dom_matching = [
        r for r in updated_dom["routing"]["rules"]
        if r.get("outboundTag") == "direct" and r.get("domain") == ["domain:example.org"]
    ]
    assert len(dom_matching) == 1
    assert dom_matching[0]["ruleTag"] == "940000000000001def456"


