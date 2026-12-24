"""Timestamped backup creation, integrity verification, undo, and restore."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from vpn_bypass_manager.core.models import BackupFileEntry, BackupRecord, utc_now_iso
from vpn_bypass_manager.core.registry import atomic_write_json


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_copy_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(dst.parent), prefix=f".{dst.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "wb") as dst_fh, open(src, "rb") as src_fh:
            shutil.copyfileobj(src_fh, dst_fh, length=65536)
            dst_fh.flush()
            os.fsync(dst_fh.fileno())
        try:
            shutil.copystat(src, tmp_name)
        except OSError:
            pass
        last_err: Exception | None = None
        for attempt in range(4):
            try:
                os.replace(tmp_name, dst)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.05 * (attempt + 1))
        if last_err is not None:
            raise PermissionError(
                f"فایل {dst.name} توسط برنامه دیگری قفل است و قابل بازنویسی نیست. "
                "کلاینت VPN مربوطه را ببندید و دوباره تلاش کنید."
            ) from last_err
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _copy_sqlite_consistent(src: Path, dst: Path) -> None:
    """Copy a SQLite DB consistently (capturing WAL pages) with shutil.copy2 fallback."""
    src_conn: sqlite3.Connection | None = None
    dst_conn: sqlite3.Connection | None = None
    try:
        src_uri = f"file:{src.resolve().as_posix()}?mode=ro"
        src_conn = sqlite3.connect(src_uri, uri=True, timeout=5.0)
        dst_conn = sqlite3.connect(str(dst), timeout=5.0)
        src_conn.backup(dst_conn)
        dst_conn.commit()
    except (sqlite3.Error, OSError):
        if dst_conn is not None:
            dst_conn.close()
            dst_conn = None
        if src_conn is not None:
            src_conn.close()
            src_conn = None
        shutil.copy2(src, dst)
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()


class BackupManager:
    """Manages timestamped snapshots of VPN client config files and app registry."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.backups_dir = data_dir / "backups"
        self.backups_dir.mkdir(parents=True, exist_ok=True)

    def create_backup(
        self,
        operation: str,
        targets: list[tuple[str, Path]],
        registry_snapshot: dict[str, Any],
        is_baseline: bool = False,
        undoable: bool = True,
    ) -> BackupRecord:
        """
        Copy all target files into a timestamped backup directory with SHA-256 hashes.
        Cleans up partial snapshot directory if any copy fails.
        """
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        suffix = "baseline" if is_baseline else "snapshot"
        backup_id = f"{stamp}_{suffix}"
        snap_dir = self._safe_backup_dir(backup_id)
        if snap_dir is None:
            raise ValueError(f"شناسه پشتیبان نامعتبر است: {backup_id}")
        snap_dir.mkdir(parents=True, exist_ok=False)

        try:
            entries: list[BackupFileEntry] = []
            clients_seen: list[str] = []

            for idx, (client_id, orig_path) in enumerate(targets):
                if client_id not in clients_seen:
                    clients_seen.append(client_id)

                safe_name = f"{idx:02d}_{client_id}_{orig_path.name}"
                if orig_path.exists() and orig_path.is_file():
                    dst = snap_dir / safe_name
                    if orig_path.suffix.lower() == ".db":
                        _copy_sqlite_consistent(orig_path, dst)
                    else:
                        shutil.copy2(orig_path, dst)
                    digest = _sha256_file(dst)
                    entries.append(
                        BackupFileEntry(
                            client_id=client_id,
                            original_path=str(orig_path),
                            backup_filename=safe_name,
                            sha256=digest,
                            existed=True,
                        )
                    )
                else:
                    entries.append(
                        BackupFileEntry(
                            client_id=client_id,
                            original_path=str(orig_path),
                            backup_filename="",
                            sha256="",
                            existed=False,
                        )
                    )

            reg_file = snap_dir / "registry_snapshot.json"
            atomic_write_json(reg_file, registry_snapshot)

            record = BackupRecord(
                backup_id=backup_id,
                created_at=utc_now_iso(),
                operation=operation,
                clients=clients_seen,
                files=entries,
                registry_snapshot_file="registry_snapshot.json",
                is_baseline=is_baseline,
                undoable=undoable,
            )
            atomic_write_json(snap_dir / "manifest.json", record.to_dict())
            return record
        except Exception:
            shutil.rmtree(snap_dir, ignore_errors=True)
            raise

    def save_record(self, record: BackupRecord) -> None:
        snap_dir = self._safe_backup_dir(record.backup_id)
        if snap_dir is None:
            raise ValueError(f"شناسه پشتیبان نامعتبر است: {record.backup_id}")
        atomic_write_json(snap_dir / "manifest.json", record.to_dict())

    def record_created_files(self, record: BackupRecord, client_id: str, modified_files: list[str]) -> None:
        updated = False
        for entry in record.files:
            path = Path(entry.original_path)
            if entry.client_id == client_id and not entry.existed and str(path) in modified_files and path.is_file():
                entry.created_sha256 = _sha256_file(path)
                updated = True
        if updated:
            self.save_record(record)

    def list_backups(self) -> list[BackupRecord]:
        """Return all backup records ordered newest-first."""
        records: list[BackupRecord] = []
        if not self.backups_dir.exists():
            return records
        for child in sorted(self.backups_dir.iterdir(), reverse=True):
            manifest = child / "manifest.json"
            if child.is_dir() and manifest.exists():
                try:
                    with open(manifest, "r", encoding="utf-8-sig") as fh:
                        records.append(BackupRecord.from_dict(json.load(fh)))
                except Exception:
                    continue
        return records

    def _safe_backup_dir(self, backup_id: str) -> Path | None:
        if not backup_id or any(ch in backup_id for ch in ("/", "\\", "\x00")) or ".." in backup_id:
            return None
        candidate = (self.backups_dir / backup_id).resolve()
        if candidate.parent != self.backups_dir.resolve():
            return None
        return candidate

    def get_backup(self, backup_id: str) -> BackupRecord | None:
        snap_dir = self._safe_backup_dir(backup_id)
        if snap_dir is None:
            return None
        manifest = snap_dir / "manifest.json"
        if not manifest.exists():
            return None
        with open(manifest, "r", encoding="utf-8-sig") as fh:
            return BackupRecord.from_dict(json.load(fh))

    def _safe_child_file(self, snap_dir: Path, filename: str) -> Path:
        if not filename or any(ch in filename for ch in ("/", "\\", "\x00")) or ".." in filename:
            raise ValueError(f"نام فایل پشتیبان نامعتبر است: {filename}")
        candidate = (snap_dir / filename).resolve()
        if candidate.parent != snap_dir.resolve():
            raise ValueError(f"مسیر فایل پشتیبان خارج از پوشه مجاز است: {filename}")
        return candidate

    def load_registry_snapshot(self, backup_id: str) -> dict[str, Any] | None:
        record = self.get_backup(backup_id)
        if not record:
            return None
        snap_dir = self._safe_backup_dir(backup_id)
        if snap_dir is None:
            return None
        snap_path = self._safe_child_file(snap_dir, record.registry_snapshot_file)
        if not snap_path.exists():
            return None
        with open(snap_path, "r", encoding="utf-8-sig") as fh:
            return json.load(fh)

    def restore_backup(
        self, backup_id: str, client_id: str | None = None
    ) -> list[str]:
        """
        Restore files from backup_id (all clients or filtered by client_id).
        Verifies SHA-256 before writing. Returns list of restored paths.
        """
        record = self.get_backup(backup_id)
        if not record:
            raise FileNotFoundError(f"نسخه پشتیبان {backup_id} یافت نشد.")

        snap_dir = self._safe_backup_dir(backup_id)
        if snap_dir is None:
            raise ValueError(f"شناسه پشتیبان نامعتبر است: {backup_id}")
        selected = [
            f for f in record.files if client_id is None or f.client_id == client_id
        ]
        if not selected:
            if client_id is None and not record.files:
                return []
            raise ValueError("فایلی برای بازیابی کلاینت انتخاب‌شده در این پشتیبان وجود ندارد.")

        # Verify integrity of all selected files before touching any target
        for entry in selected:
            if entry.existed:
                src = self._safe_child_file(snap_dir, entry.backup_filename)
                if not src.exists():
                    raise FileNotFoundError(f"فایل پشتیبان گم شده است: {src.name}")
                if _sha256_file(src) != entry.sha256:
                    raise ValueError(f"خطای یکپارچگی (SHA-256) برای فایل پشتیبان {src.name}")
            elif Path(entry.original_path).exists():
                dst = Path(entry.original_path)
                if not entry.created_sha256 or not dst.is_file() or _sha256_file(dst) != entry.created_sha256:
                    raise ValueError(f"بازیابی متوقف شد؛ حذف این فایل نیاز به بررسی دارد: {dst}")

        restored: list[str] = []
        for entry in selected:
            dst = Path(entry.original_path)
            if entry.existed:
                src = self._safe_child_file(snap_dir, entry.backup_filename)
                _atomic_copy_file(src, dst)
                restored.append(str(dst))
            elif dst.exists():
                dst.unlink()
                restored.append(str(dst))
        return restored

    def latest_undoable_backup(self) -> BackupRecord | None:
        """Return the most recent unconsumed change snapshot."""
        records = self.list_backups()
        for rec in records:
            if rec.undoable and not rec.is_baseline:
                return rec
        return None

    def prune_old_backups(self, keep_latest: int = 50) -> int:
        """Remove oldest non-baseline, non-latest-undoable snapshots beyond keep_latest. Returns deleted count."""
        records = self.list_backups()
        if keep_latest < 1 or len(records) <= keep_latest:
            return 0
        latest_undo = self.latest_undoable_backup()
        protected_id = latest_undo.backup_id if latest_undo else ""
        non_baseline = [r for r in records if not r.is_baseline]
        to_prune = non_baseline[keep_latest:]
        deleted = 0
        for rec in to_prune:
            if rec.backup_id == protected_id:
                continue
            target_dir = self._safe_backup_dir(rec.backup_id)
            if target_dir is not None and target_dir.is_dir():
                shutil.rmtree(target_dir, ignore_errors=True)
                deleted += 1
        return deleted

    def export_archive(self, dest_zip: Path) -> Path:
        """Export registry and all backup snapshots into a portable ZIP archive using POSIX paths."""
        dest_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            reg_file = self.data_dir / "registry.json"
            if reg_file.exists():
                zf.write(reg_file, arcname="registry.json")
            if self.backups_dir.exists():
                for file_path in self.backups_dir.rglob("*"):
                    if file_path.is_file():
                        rel = file_path.relative_to(self.data_dir)
                        zf.write(file_path, arcname=rel.as_posix())
        return dest_zip
