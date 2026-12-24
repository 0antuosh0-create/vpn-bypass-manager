"""Adversarial regression tests for SQLite WAL backup safety, null JSON keys, partial sync status, and concurrency."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from vpn_bypass_manager.adapters.elevation import _apply_pending_exceptions_file
from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.models import ClientStatus, DomainRule
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine


def test_backup_manager_captures_uncheckpointed_sqlite_wal_rows(tmp_path: Path) -> None:
    special_dir = tmp_path / "v2ray #1, 100%"
    special_dir.mkdir()
    db_path = special_dir / "guiNDB.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT)")
    conn.execute("INSERT INTO RoutingItem VALUES ('1', 'base')")
    conn.commit()
    # Second write stays in -wal until checkpointed
    conn.execute("INSERT INTO RoutingItem VALUES ('2', 'wal-only')")
    conn.commit()

    bm = BackupManager(tmp_path / "backups_data")
    rec = bm.create_backup("wal test", [("v2rayn", db_path)], registry_snapshot={})
    conn.close()

    restored_target = tmp_path / "restored.db"
    rec.files[0].original_path = str(restored_target)
    bm.save_record(rec)
    bm.restore_backup(rec.backup_id, client_id="v2rayn")

    rconn = sqlite3.connect(str(restored_target))
    rows = sorted(rconn.execute("SELECT Id, Remarks FROM RoutingItem").fetchall())
    rconn.close()
    assert rows == [("1", "base"), ("2", "wal-only")]


def test_v2rayn_and_elevation_tolerate_null_json_sections(tmp_path: Path) -> None:
    base = tmp_path / "v2rayN"
    (base / "guiConfigs").mkdir(parents=True)
    (base / "binConfigs").mkdir(parents=True)
    (base / "guiConfigs" / "guiNConfig.json").write_text(
        json.dumps({"SystemProxyItem": None, "SimpleDNSItem": None}), encoding="utf-8"
    )
    (base / "binConfigs" / "config.json").write_text(
        json.dumps({"dns": None, "routing": None}), encoding="utf-8"
    )
    db = sqlite3.connect(str(base / "guiConfigs" / "guiNDB.db"))
    db.execute(
        "CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, Remarks TEXT, RuleSet TEXT, RuleNum INTEGER, IsActive INTEGER)"
    )
    db.execute("INSERT INTO RoutingItem VALUES ('1', 'Global', '[]', 0, 1)")
    db.commit()
    db.close()

    ad = V2RayNAdapter(v2rayn_dir=base)
    res = ad.apply_rules([DomainRule(domain="sbu.ac.ir")], previously_managed=set())
    assert res.success is True
    ver = ad.verify_domain(DomainRule(domain="sbu.ac.ir"))
    assert ver.saved_in_config is True

    # Elevation helper handles SystemProxyItem: null cleanly
    exc_file = tmp_path / "vbm_exc_test.json"
    exc_file.write_text(
        json.dumps({"enabled_exceptions": ["sbu.ac.ir"], "domains_to_clean": []}), encoding="utf-8"
    )
    note = _apply_pending_exceptions_file(base, exc_file)
    assert "SystemProxyExceptions" in note
    updated_gui = json.loads((base / "guiConfigs" / "guiNConfig.json").read_text(encoding="utf-8"))
    assert "sbu.ac.ir" in updated_gui["SystemProxyItem"]["SystemProxyExceptions"]


def test_sync_all_reports_partial_when_one_adapter_status_throws(tmp_path: Path) -> None:
    from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
    from vpn_bypass_manager.adapters.base import VpnClientAdapter
    from vpn_bypass_manager.core.models import ClientSyncResult

    ud = tmp_path / "arman"
    ud.mkdir()
    (ud / "config.json").write_text(
        json.dumps({"version": 2, "routing": {"enabled": True, "region": "", "direct": []}}),
        encoding="utf-8",
    )

    class ExplodingAdapter(VpnClientAdapter):
        client_id = "boom"
        display_name = "Boom VPN"
        supports_domain_bypass = True

        def get_backup_targets(self):
            return []

        def get_status(self, managed_domains=None, process_snapshot=None) -> ClientStatus:
            raise RuntimeError("simulated disk timeout")

        def read_rules(self, managed_domains=None):
            return []

        def apply_rules(self, *args, **kwargs) -> ClientSyncResult:
            raise RuntimeError("should not run")

        def verify_domain(self, rule, check_live_route=False):
            raise RuntimeError("should not run")

        def can_restart_safely(self):
            return (False, "")

        def restart_client(self):
            return (False, "")

    reg = DomainRegistry(data_dir=tmp_path / "data")
    reg.add_rule("digikala.com")
    bm = BackupManager(reg.data_dir)
    engine = SyncEngine(reg, bm, adapters=[ArmanVpnAdapter(user_data_dir=ud), ExplodingAdapter()])
    _bak, _results = engine.sync_all("partial test")
    assert reg.operations[-1].status == "partial"


def test_registry_concurrent_crud_thread_safety(tmp_path: Path) -> None:
    reg = DomainRegistry(data_dir=tmp_path)
    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            r = reg.add_rule(f"sub{idx}.example.ir", include_subdomains=True)
            reg.toggle_rule(r.id, False)
            _ = reg.to_dict()
            _ = reg.enabled_rules()
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(reg.rules) == 12
