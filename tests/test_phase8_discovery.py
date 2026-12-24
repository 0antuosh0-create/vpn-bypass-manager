"""Phase 8 regression & integration tests for discovery, safe setup, legacy migration, and wizard UI."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from vpn_bypass_manager.core.discovery import (
    DiscoveredClient,
    DiscoveryReport,
    OsEnvironmentInfo,
    apply_safe_setup,
    export_diagnostic_report,
    run_system_discovery,
)
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.ui.widgets.setup_wizard import SetupWizardDialog


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["pytest-phase8"])
        app.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
    return app


def test_legacy_registry_defaults_setup_completed_true(tmp_path: Path) -> None:
    """Pre-Phase-8 registry.json with migrated_initial=True must not re-trigger first-run wizard."""
    reg_file = tmp_path / "registry.json"
    reg_file.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "migrated_initial": True,
                "settings": {"theme": "dark", "auto_sync": True},
                "rules": [],
            }
        ),
        encoding="utf-8",
    )
    reg = DomainRegistry(data_dir=tmp_path)
    assert reg.migrated_initial is True
    assert reg.settings.setup_completed is True


def test_fresh_registry_requires_setup(tmp_path: Path) -> None:
    """A brand-new install starts with setup_completed=False so the wizard greets the user once."""
    reg = DomainRegistry(data_dir=tmp_path)
    assert reg.migrated_initial is False
    assert reg.settings.setup_completed is False


def test_apply_safe_setup_is_idempotent_and_preserves_user_paths(tmp_path: Path) -> None:
    reg = DomainRegistry(data_dir=tmp_path)
    reg.settings.arman_user_data_dir = str(tmp_path / "custom-arman")

    report = DiscoveryReport(
        os_info=OsEnvironmentInfo(os_name="Windows", build_number=26100, data_dir_writable=True),
        clients=[
            DiscoveredClient(
                client_id="arman_vpn",
                display_name="Arman VPN",
                status="ready",
                confidence="high",
                installed=True,
                compatible=True,
                install_dir=str(tmp_path / "auto-arman"),
            ),
            DiscoveredClient(
                client_id="v2rayn",
                display_name="v2rayN",
                status="ready",
                confidence="high",
                installed=True,
                compatible=True,
                install_dir=str(tmp_path / "auto-v2rayn"),
            ),
        ],
    )

    notes1 = apply_safe_setup(reg, report)
    # Existing user Arman path MUST be preserved; empty v2rayN path gets populated
    assert reg.settings.arman_user_data_dir == str(tmp_path / "custom-arman")
    assert reg.settings.v2rayn_dir == str(tmp_path / "auto-v2rayn")
    assert reg.settings.setup_completed is True
    assert len(notes1) == 1

    # Running again must be a strict no-op on paths
    notes2 = apply_safe_setup(reg, report)
    assert notes2 == []
    assert reg.settings.arman_user_data_dir == str(tmp_path / "custom-arman")
    assert reg.settings.v2rayn_dir == str(tmp_path / "auto-v2rayn")


def test_discovery_reports_progress_and_exports_secret_free_json(tmp_path: Path) -> None:
    reg = DomainRegistry(data_dir=tmp_path)
    steps: list[tuple[int, int, str]] = []

    with (
        patch("vpn_bypass_manager.core.discovery._discover_arman") as m_arman,
        patch("vpn_bypass_manager.core.discovery._discover_v2rayn_and_xray") as m_v2,
        patch("vpn_bypass_manager.core.discovery._discover_pattn") as m_pattn,
        patch("vpn_bypass_manager.core.discovery.get_readonly_adapters", return_value=[]),
        patch("vpn_bypass_manager.core.discovery.snapshot_running_processes", return_value={}),
        patch("vpn_bypass_manager.core.discovery.query_windows_adapter_metadata", return_value={}),
    ):
        m_arman.return_value = DiscoveredClient(
            client_id="arman_vpn",
            display_name="Arman VPN",
            status="not_detected",
            confidence="none",
        )
        m_pattn.return_value = DiscoveredClient(
            client_id="pattn",
            display_name="PattN",
            status="not_detected",
            confidence="none",
        )
        m_v2.return_value = (
            DiscoveredClient(
                client_id="v2rayn",
                display_name="v2rayN",
                status="not_detected",
                confidence="none",
            ),
            DiscoveredClient(
                client_id="xray",
                display_name="Xray Core",
                status="not_detected",
                confidence="none",
            ),
        )
        report = run_system_discovery(reg, progress_cb=lambda c, t, m: steps.append((c, t, m)))

    assert len(steps) == 5
    assert [s[0] for s in steps] == [1, 2, 3, 4, 5]
    assert all(s[1] == 5 for s in steps)
    assert not report.is_ready
    assert report.warnings  # warns that no compatible client was found

    out_file = tmp_path / "diag.json"
    export_diagnostic_report(report, out_file)
    raw = out_file.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    assert parsed["os_info"]["data_dir_writable"] is True
    assert "token" not in raw.lower() or "local_api_token_present" in raw.lower()
    assert "password" not in raw.lower()
    assert "uuid" not in raw.lower()


def test_setup_wizard_dialog_full_flow_offscreen(tmp_path: Path) -> None:
    app = _ensure_qapp()
    reg = DomainRegistry(data_dir=tmp_path)

    fake_report = DiscoveryReport(
        os_info=OsEnvironmentInfo(
            os_name="Windows",
            os_version="10.0.26100",
            build_number=26100,
            architecture="AMD64",
            is_admin=False,
            free_disk_mb=40960,
            data_dir=str(tmp_path),
            data_dir_writable=True,
        ),
        clients=[
            DiscoveredClient(
                client_id="v2rayn",
                display_name="v2rayN",
                status="ready",
                confidence="high",
                installed=True,
                compatible=True,
                install_dir=str(tmp_path / "v2rayN"),
                signals=["exe_valid_pe", "guindb_present", "active_routing_profile"],
            )
        ],
    )

    with patch("vpn_bypass_manager.ui.widgets.setup_wizard.run_system_discovery", return_value=fake_report):
        dlg = SetupWizardDialog(reg, auto_start_scan=False, theme_name="dark")
        assert dlg.stack.currentIndex() == 0
        dlg._on_next()  # starts discovery worker
        dlg.wait_for_worker(5000)
        app.processEvents()
        assert dlg.stack.currentIndex() == 2
        assert dlg._report is not None
        assert dlg.btn_export.isHidden() is False

        dlg._on_next()  # applies safe setup -> summary
        assert dlg.stack.currentIndex() == 3
        assert reg.settings.setup_completed is True
        assert reg.settings.v2rayn_dir == str(tmp_path / "v2rayN")
        dlg.close()
        dlg.deleteLater()
        app.processEvents()


def test_backup_manifest_traversal_rejected(tmp_path: Path) -> None:
    """Phase 8 audit fix: tampered manifest.json filenames must not escape backup directory."""
    from vpn_bypass_manager.core.backup_manager import BackupManager

    bm = BackupManager(tmp_path / "data")
    snap_dir = bm.backups_dir / "fake_snap"
    snap_dir.mkdir(parents=True)
    secret = tmp_path / "outside.txt"
    secret.write_text("sensitive", encoding="utf-8")
    manifest = {
        "backup_id": "fake_snap",
        "created_at": "2026-01-01T00:00:00+00:00",
        "operation": "test",
        "clients": ["arman_vpn"],
        "registry_snapshot_file": "../../outside.txt",
        "files": [
            {
                "client_id": "arman_vpn",
                "original_path": str(tmp_path / "target.txt"),
                "backup_filename": "../../outside.txt",
                "sha256": "0" * 64,
                "existed": True,
            }
        ],
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError):
        bm.load_registry_snapshot("fake_snap")
    with pytest.raises(ValueError):
        bm.restore_backup("fake_snap")

