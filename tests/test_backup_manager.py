import zipfile
import pytest
from vpn_bypass_manager.core.backup_manager import BackupManager


def test_backup_restore_and_tamper_detection(tmp_path):
    data_dir = tmp_path / "app_data"
    bm = BackupManager(data_dir)

    f1 = tmp_path / "arman" / "config.json"
    f2 = tmp_path / "v2rayn" / "guiNConfig.json"
    f1.parent.mkdir(parents=True)
    f2.parent.mkdir(parents=True)
    f1.write_text('{"v": 1}', encoding="utf-8")
    f2.write_text('{"v": 2}', encoding="utf-8")

    rec = bm.create_backup(
        "test op",
        [("arman_vpn", f1), ("v2rayn", f2)],
        {"rules": [{"domain": "ems.sbu.ac.ir"}]},
    )

    # Modify originals
    f1.write_text('{"v": 99}', encoding="utf-8")
    f2.write_text('{"v": 99}', encoding="utf-8")

    # Restore only arman_vpn
    restored = bm.restore_backup(rec.backup_id, client_id="arman_vpn")
    assert len(restored) == 1
    assert f1.read_text(encoding="utf-8") == '{"v": 1}'
    assert f2.read_text(encoding="utf-8") == '{"v": 99}'

    # Restore all
    bm.restore_backup(rec.backup_id)
    assert f2.read_text(encoding="utf-8") == '{"v": 2}'

    # Export ZIP archive
    zpath = bm.export_archive(tmp_path / "out.zip")
    with zipfile.ZipFile(zpath, "r") as zf:
        names = zf.namelist()
        assert any("manifest.json" in n for n in names)

    # Tamper with backup file and verify SHA-256 rejection
    bak_file = data_dir / "backups" / rec.backup_id / rec.files[0].backup_filename
    bak_file.write_text("corrupted", encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256"):
        bm.restore_backup(rec.backup_id, client_id="arman_vpn")

def test_external_edit_blocks_removal_before_other_files_change(tmp_path):
    bm = BackupManager(tmp_path / "app")
    existing = tmp_path / "config"
    generated = tmp_path / "generated"
    existing.write_bytes(b"before")
    record = bm.create_backup("sync", [("vpn", existing), ("vpn", generated)], {})
    existing.write_bytes(b"after")
    generated.write_bytes(b"created")
    bm.record_created_files(record, "vpn", [str(generated)])
    generated.write_bytes(b"external")
    with pytest.raises(ValueError, match="حذف"):
        bm.restore_backup(record.backup_id)
    assert existing.read_bytes() == b"after"
    assert generated.read_bytes() == b"external"
