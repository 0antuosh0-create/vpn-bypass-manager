import json
from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine


def test_migration_sync_rollback_and_undo(tmp_path):
    ud = tmp_path / "arman"
    ud.mkdir()
    (ud / "config.json").write_text(
        json.dumps({
            "routing": {
                "enabled": True,
                "region": "",
                "direct": ["geoip:private", "domain:ems.sbu.ac.ir", "domain:lms1.sbu.ac.ir"],
            },
            "system_proxy": {"mode": "tun"},
        }),
        encoding="utf-8",
    )

    reg = DomainRegistry(data_dir=tmp_path / "app")
    bm = BackupManager(reg.data_dir)
    arman = ArmanVpnAdapter(user_data_dir=ud)
    engine = SyncEngine(reg, bm, adapters=[arman])

    migrated = engine.migrate_existing_rules_if_needed()
    assert migrated
    assert {r.domain for r in reg.rules} == {"ems.sbu.ac.ir", "lms1.sbu.ac.ir"}
    assert len(bm.list_backups()) == 1
    assert bm.list_backups()[0].is_baseline

    # Capture pre-change registry snapshot, add a new domain and sync
    pre_snap = reg.to_dict()
    reg.add_rule("example.com", include_subdomains=True, label="Test")
    bak, results = engine.sync_all("افزودن example.com", pre_registry_snapshot=pre_snap)
    assert bak is not None and results[0].success
    assert "domain:example.com" in json.loads((ud / "config.json").read_text())["routing"]["direct"]

    # Undo latest -> reverts both config.json and registry
    undone, restored, _ = engine.undo_latest()
    assert undone is not None and len(restored) == 1
    assert "domain:example.com" not in json.loads((ud / "config.json").read_text())["routing"]["direct"]
    assert {r.domain for r in reg.rules} == {"ems.sbu.ac.ir", "lms1.sbu.ac.ir"}

def test_two_undos_restore_exact_state_across_reopen(tmp_path, monkeypatch):
    from vpn_bypass_manager.core.models import ClientSyncResult

    reg = DomainRegistry(tmp_path / "app")
    reg.add_rule("initial.example", label="اولیه", include_subdomains=False)
    bm = BackupManager(reg.data_dir)
    adapter = ArmanVpnAdapter(user_data_dir=tmp_path)
    config = tmp_path / "config.json"
    config.write_bytes(b'{"routing": {"direct": []}}\r\n')
    extra = tmp_path / "generated.json"
    monkeypatch.setattr(adapter, "_api_request", lambda *args, **kwargs: None)
    monkeypatch.setattr(adapter, "get_backup_targets", lambda: [(adapter.client_id, p) for p in (config, extra)])
    def apply(rules, managed):
        data = json.dumps({"routing": {"direct": [r.domain for r in rules]}}).encode()
        config.write_bytes(data)
        extra.write_bytes(data)
        return ClientSyncResult(adapter.client_id, "test", True, modified_files=[str(config), str(extra)])
    from types import SimpleNamespace
    monkeypatch.setattr(adapter, "get_status", lambda *args, **kwargs: SimpleNamespace(installed=True))
    monkeypatch.setattr(adapter, "apply_rules", apply)
    engine = SyncEngine(reg, bm, adapters=[adapter])
    def state():
        return (config.read_bytes(), extra.read_bytes() if extra.exists() else None,
                DomainRegistry(reg.data_dir).to_dict()["rules"])
    initial = state()
    snapshots = []
    for domain in ("first.example", "second.example"):
        snapshots.append(state())
        before = reg.to_dict()
        reg.add_rule(domain)
        engine.sync_all(pre_registry_snapshot=before)
    for expected in reversed(snapshots):
        engine = SyncEngine(DomainRegistry(reg.data_dir), BackupManager(reg.data_dir), [adapter])
        assert engine.undo_latest()[0] is not None
        assert state() == expected
    assert state() == initial
    assert engine.undo_latest()[0] is None


def test_baseline_failure_retries_after_restart(tmp_path, monkeypatch):
    import pytest
    reg = DomainRegistry(tmp_path / "app")
    bm = BackupManager(reg.data_dir)
    adapter = ArmanVpnAdapter(user_data_dir=tmp_path)
    (tmp_path / "config.json").write_text('{"routing":{"direct":["domain:example.org"]}}')
    engine = SyncEngine(reg, bm, [adapter])
    with monkeypatch.context() as patch:
        def fail(**kwargs):
            raise OSError("disk full")
        patch.setattr(bm, "create_backup", fail)
        with pytest.raises(OSError):
            engine.migrate_existing_rules_if_needed()
    reg = DomainRegistry(reg.data_dir)
    assert not reg.migrated_initial
    assert SyncEngine(reg, bm, [adapter]).migrate_existing_rules_if_needed()
    assert DomainRegistry(reg.data_dir).migrated_initial
    assert bm.list_backups()[0].is_baseline
