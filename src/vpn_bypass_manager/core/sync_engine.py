"""Synchronization orchestrator with pre-change backups, rollback, crash journal, and download routing."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.adapters.base import VpnClientAdapter, snapshot_running_processes
from vpn_bypass_manager.adapters.catalog import get_readonly_adapters
from vpn_bypass_manager.adapters.pattn import PattNAdapter
from vpn_bypass_manager.adapters.residential_vpn import ResidentialVpnAdapter
from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter, _policy_rule_id
from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.download_routing import compute_effective_rules
from vpn_bypass_manager.core.models import (
    BackupRecord,
    ClientDriftInfo,
    ClientStatus,
    ClientSyncResult,
    DomainRule,
    DownloadAppRule,
    utc_now_iso,
)
from vpn_bypass_manager.core.registry import DomainRegistry, atomic_write_json

logger = logging.getLogger("vpn_bypass_manager.sync")


def detect_dual_tun_conflicts(statuses: list[ClientStatus]) -> list[str]:
    """Return display names of clients simultaneously connected in TUN mode (empty if < 2)."""
    active_tun = [
        s.display_name
        for s in statuses
        if s.installed and s.connected and (s.active_mode or "").upper() == "TUN"
    ]
    return active_tun if len(active_tun) >= 2 else []


class SyncEngine:
    """Coordinates registry state, backups, crash recovery journal, download routing, and adapters."""

    def __init__(
        self,
        registry: DomainRegistry,
        backup_manager: BackupManager,
        adapters: list[VpnClientAdapter] | None = None,
    ) -> None:
        self.registry = registry
        self.backup_manager = backup_manager
        self._custom_adapters = adapters
        self._cached_adapters: list[VpnClientAdapter] | None = None
        self._journal_path = registry.data_dir / "pending_op.json"
        self.refresh_adapters()

    def refresh_adapters(self) -> None:
        if self._custom_adapters is not None:
            self._cached_adapters = self._custom_adapters
            return
        arman_dir = Path(self.registry.settings.arman_user_data_dir) if self.registry.settings.arman_user_data_dir else None
        v2_dir = Path(self.registry.settings.v2rayn_dir) if self.registry.settings.v2rayn_dir else None
        pattn_dir = Path(self.registry.settings.pattn_dir) if self.registry.settings.pattn_dir else None
        self._cached_adapters = [
            ArmanVpnAdapter(user_data_dir=arman_dir),
            V2RayNAdapter(v2rayn_dir=v2_dir),
            PattNAdapter(pattn_dir=pattn_dir),
            ResidentialVpnAdapter(),
            *get_readonly_adapters(),
        ]

    @property
    def adapters(self) -> list[VpnClientAdapter]:
        if self._cached_adapters is None:
            self.refresh_adapters()
        return self._cached_adapters or []

    def get_adapter(self, client_id: str) -> VpnClientAdapter | None:
        for adapter in self.adapters:
            if adapter.client_id == client_id:
                return adapter
        return None

    # ── Crash-Recovery Journal ─────────────────────────────────────────────

    def _write_journal(self, operation: str, backup_id: str) -> None:
        try:
            atomic_write_json(
                self._journal_path,
                {
                    "started_at": utc_now_iso(),
                    "operation": operation,
                    "backup_id": backup_id,
                },
            )
        except OSError as exc:
            logger.warning("Could not write crash-recovery journal: %s", exc)

    def _clear_journal(self) -> None:
        try:
            if self._journal_path.exists():
                self._journal_path.unlink()
        except OSError as exc:
            logger.warning("Could not clear crash-recovery journal: %s", exc)

    def check_interrupted_operation(self) -> dict[str, Any] | None:
        """Return journal metadata if a previous sync/restore ended unexpectedly."""
        if not self._journal_path.exists():
            return None
        try:
            with open(self._journal_path, "r", encoding="utf-8-sig") as fh:
                return json.load(fh)
        except Exception:
            return {"operation": "عملیات ناشناخته", "backup_id": ""}

    def dismiss_interrupted_operation(self) -> None:
        self._clear_journal()

    # ── Status & Migration ─────────────────────────────────────────────────

    def _apps_for_adapter(
        self,
        adapter: VpnClientAdapter,
        effective_apps: list[DownloadAppRule],
    ) -> list[DownloadAppRule]:
        """Include always-on direct process policies in Arman VPN tun.programs.

        v2rayN and PattN already inject those policies before udp:443 block via
        ``routing_policies``, so only non-V2RayN process-capable adapters need them merged.
        """
        if isinstance(adapter, V2RayNAdapter) or not adapter.supports_process_bypass:
            return effective_apps
        merged = list(effective_apps)
        seen = {a.exe_name.lower() for a in merged}
        for pol in self.registry.enabled_policies(adapter.client_id):
            if pol.match_type != "process" or pol.outbound_remark.strip().lower() != "direct":
                continue
            for target in pol.targets:
                exe = Path(target.replace("\\", "/")).name
                key = exe.lower()
                if exe and key.endswith(".exe") and key not in seen:
                    seen.add(key)
                    merged.append(
                        DownloadAppRule(
                            exe_name=exe,
                            display_name=pol.name,
                            enabled=True,
                            custom_path=target if (":/" in target or ":\\" in target) else "",
                            is_builtin=False,
                        )
                    )
        return merged

    def get_all_statuses_and_drift(self) -> tuple[list[ClientStatus], list[ClientDriftInfo]]:
        """Single-pass scan returning (statuses, drifts) without duplicating process/DB/API queries."""
        proc_snapshot = snapshot_running_processes()
        effective_domains, effective_apps, _bt = compute_effective_rules(
            self.registry.rules, self.registry.download_routing
        )
        effective_domain_set = {r.domain for r in effective_domains}
        disabled_clients = set(self.registry.settings.disabled_clients)

        statuses: list[ClientStatus] = []
        drifts: list[ClientDriftInfo] = []
        for adapter in self.adapters:
            try:
                managed = self.registry.get_managed_tokens(adapter.client_id)
                claimed_domains: set[str] = set()
                expected_pol_ids: set[str] = set()
                client_policies = []
                if isinstance(adapter, V2RayNAdapter):
                    client_policies = self.registry.enabled_policies(adapter.client_id)
                    if client_policies:
                        profiles = adapter.list_available_profiles()
                        expected_pol_ids = set(adapter.resolvable_policy_ids(client_policies, profiles))
                        for pol in client_policies:
                            if pol.match_type == "domain" and _policy_rule_id(pol.id) in expected_pol_ids:
                                claimed_domains.update(t.strip().lower() for t in pol.targets)
                expected_direct_for_client = {
                    d for d in effective_domain_set
                    if d not in claimed_domains and not any(d.endswith(f".{c}") for c in claimed_domains)
                }
                expected = set(expected_direct_for_client) if adapter.supports_domain_bypass else set()
                if isinstance(adapter, V2RayNAdapter):
                    st = adapter.get_status(
                        managed_domains=expected or managed,
                        process_snapshot=proc_snapshot,
                        persisted_signatures=self.registry.get_managed_signatures(adapter.client_id),
                    )
                else:
                    st = adapter.get_status(
                        managed_domains=expected or managed,
                        process_snapshot=proc_snapshot,
                    )
                adapter_apps = self._apps_for_adapter(adapter, effective_apps)
                adapter_app_set = {a.exe_name.lower() for a in adapter_apps}
                if adapter.supports_domain_bypass and st.installed:
                    configured_progs: set[str] = set()
                    if st.supports_process_bypass and hasattr(adapter, "read_bypass_programs"):
                        configured_progs = {p.lower() for p in adapter.read_bypass_programs()}
                        st.managed_download_app_count = sum(
                            1 for name in adapter_app_set if name in configured_progs
                        )
                        prev_apps = self.registry.get_managed_apps(adapter.client_id)
                        if adapter_app_set:
                            st.download_in_sync = adapter_app_set.issubset(configured_progs)
                        else:
                            st.download_in_sync = not bool(prev_apps & configured_progs)
                        bt_drift = False
                        if adapter.client_id in ("v2rayn", "pattn") and hasattr(adapter, "has_bittorrent_rule"):
                            has_bt = bool(adapter.has_bittorrent_rule())
                            has_managed_bt = (
                                bool(adapter.has_managed_bittorrent_rule())
                                if hasattr(adapter, "has_managed_bittorrent_rule")
                                else has_bt
                            )
                            prev_bt = self.registry.get_managed_bittorrent(adapter.client_id)
                            if _bt and not has_bt:
                                st.download_in_sync = False
                                bt_drift = True
                            elif not _bt and prev_bt and has_managed_bt:
                                st.download_in_sync = False
                                bt_drift = True
                    else:
                        bt_drift = False
                        st.download_in_sync = True

                    if adapter.client_id not in disabled_clients:
                        current_entries = adapter.read_rules()
                        current_domains = {e.domain for e in current_entries}
                        current_modes = {(e.domain, bool(e.include_subdomains)) for e in current_entries}
                        expected_modes = {
                            (r.domain, bool(r.include_subdomains))
                            for r in effective_domains
                            if r.domain in expected_direct_for_client
                        }
                        policy_drift = False
                        if isinstance(adapter, V2RayNAdapter):
                            actual_pol_ids = set(adapter.read_managed_policy_ids())
                            policy_drift = expected_pol_ids != actual_pol_ids
                        mode_drift_domains = {d for d, _ in (expected_modes - current_modes)}
                        missing_domains = sorted((expected_direct_for_client - current_domains) | mode_drift_domains)
                        stale_domains = sorted((managed - expected_direct_for_client) & current_domains)
                        missing_apps: list[str] = []
                        stale_apps: list[str] = []
                        if st.supports_process_bypass:
                            prev_apps = self.registry.get_managed_apps(adapter.client_id)
                            missing_apps = sorted(adapter_app_set - configured_progs)
                            stale_apps = sorted((prev_apps - adapter_app_set) & configured_progs)
                        info = ClientDriftInfo(
                            client_id=adapter.client_id,
                            display_name=adapter.display_name,
                            missing_domains=missing_domains,
                            stale_managed_domains=stale_domains,
                            missing_apps=missing_apps,
                            stale_managed_apps=stale_apps,
                            bittorrent_drift=bt_drift,
                            policy_drift=policy_drift,
                            needs_restart=bool(st.restart_required),
                            elevated=bool(st.elevated),
                        )
                        if info.has_any_issue:
                            drifts.append(info)
                statuses.append(st)
            except Exception as exc:
                logger.exception("Failed reading status for %s", adapter.client_id)
                statuses.append(
                    ClientStatus(
                        client_id=adapter.client_id,
                        display_name=adapter.display_name,
                        installed=False,
                        running=False,
                        connected=False,
                        supports_domain_bypass=adapter.supports_domain_bypass,
                        warnings=[f"خطا در خواندن وضعیت کلاینت: {exc}"],
                        notes="خواندن پیکربندی این کلاینت با خطا مواجه شد.",
                    )
                )
        return statuses, drifts

    def get_all_statuses(self) -> list[ClientStatus]:
        statuses, _drifts = self.get_all_statuses_and_drift()
        return statuses

    def migrate_existing_rules_if_needed(self) -> bool:
        """
        On first launch, inspect Arman VPN & v2rayN for existing bypass rules,
        import them safely into the registry, and capture a baseline backup
        without altering live configs.
        """
        if self.registry.migrated_initial:
            return False

        discovered: dict[str, bool] = {}
        backup_targets: list[tuple[str, Path]] = []

        for adapter in self.adapters:
            if not adapter.supports_domain_bypass:
                continue
            backup_targets.extend(adapter.get_backup_targets())
            try:
                existing = adapter.read_rules()
            except Exception as exc:
                logger.warning("Skipping rule read for %s during migration: %s", adapter.client_id, exc)
                existing = []
            for entry in existing:
                if entry.domain not in discovered:
                    discovered[entry.domain] = entry.include_subdomains
                else:
                    discovered[entry.domain] = discovered[entry.domain] or entry.include_subdomains

            if existing:
                self.registry.managed_domains[adapter.client_id] = sorted(
                    {e.domain for e in existing}
                )

        existing_domains = {r.domain for r in self.registry.rules}
        imported_count = 0
        for dom, inc_sub in discovered.items():
            if dom in existing_domains:
                continue
            label = "دانشگاه شهید بهشتی" if dom.endswith(".sbu.ac.ir") or dom == "sbu.ac.ir" else ""
            self.registry.rules.append(
                DomainRule(
                    domain=dom,
                    include_subdomains=inc_sub,
                    enabled=True,
                    label=label,
                )
            )
            imported_count += 1

        # Capture baseline backup before any future edits
        existing_targets = [(cid, p) for cid, p in backup_targets if p.exists()]
        if existing_targets:
            rec = self.backup_manager.create_backup(
                operation="نسخه پشتیبان پایه اولیه (پیش از تغییرات برنامه)",
                targets=existing_targets,
                registry_snapshot={**self.registry.to_dict(), "migrated_initial": True},
                is_baseline=True,
            )
            self.registry.record_operation(
                action="initial_migration",
                status="success",
                summary=f"پشتیبانی پایه و شناسایی {imported_count} قانون موجود انجام شد.",
                backup_id=rec.backup_id,
            )
        self.registry.migrated_initial = True
        self.registry.save()
        logger.info("Initial migration complete: imported %d rules", imported_count)
        return True

    # ── Drift Detection & Post-Sync Verification ───────────────────────────

    def detect_sync_drift(self) -> list[ClientDriftInfo]:
        """Compare registry.json effective rules/apps against every installed supported client."""
        _statuses, drifts = self.get_all_statuses_and_drift()
        return drifts

    def verify_client_sync(
        self,
        adapter: VpnClientAdapter,
        expected_domains: set[str],
        expected_apps: set[str],
        expected_bt: bool | None = None,
        expected_policy_ids: set[str] | None = None,
    ) -> tuple[bool, str]:
        """Re-read a client's persisted rules after sync to confirm convergence."""
        current_domains = {e.domain for e in adapter.read_rules()}
        missing = sorted(expected_domains - current_domains)
        parts: list[str] = []
        if missing:
            parts.append(f"دامنه‌های جاافتاده: {', '.join(missing[:5])}")
        if adapter.supports_process_bypass and hasattr(adapter, "read_bypass_programs"):
            current_apps = {p.lower() for p in adapter.read_bypass_programs()}
            missing_apps = sorted(expected_apps - current_apps)
            if missing_apps:
                parts.append(f"برنامه‌های جاافتاده: {', '.join(missing_apps[:5])}")
        if (
            expected_bt is not None
            and adapter.client_id in ("v2rayn", "pattn")
            and hasattr(adapter, "has_bittorrent_rule")
        ):
            has_bt = bool(adapter.has_bittorrent_rule())
            has_managed_bt = (
                bool(adapter.has_managed_bittorrent_rule())
                if hasattr(adapter, "has_managed_bittorrent_rule")
                else has_bt
            )
            if expected_bt and not has_bt:
                parts.append("قانون BitTorrent منطبق نیست")
            elif not expected_bt and has_managed_bt:
                parts.append("قانون BitTorrent مدیریت‌شده حذف نشد")
        if expected_policy_ids is not None and isinstance(adapter, V2RayNAdapter):
            actual_pol_ids = set(adapter.read_managed_policy_ids())
            if actual_pol_ids != expected_policy_ids:
                parts.append("سیاست‌های چندخروجی منطبق نیستند")
        if parts:
            return (False, "؛ ".join(parts))
        return (True, "همگام‌سازی پس از اعمال تأیید شد.")

    # ── Sync & Rollback ────────────────────────────────────────────────────

    def sync_all(
        self,
        operation_label: str = "همگام‌سازی قوانین با کلاینت‌های VPN",
        client_ids: list[str] | None = None,
        pre_registry_snapshot: dict | None = None,
    ) -> tuple[BackupRecord | None, list[ClientSyncResult]]:
        """
        Back up target files first, write crash journal, then synchronize effective
        domain + download routing rules to supported VPN clients.
        Automatically rolls back any client whose apply step fails.
        """
        effective_domains, effective_apps, bt_direct = compute_effective_rules(
            self.registry.rules, self.registry.download_routing
        )
        disabled_clients = set(self.registry.settings.disabled_clients)

        target_adapters: list[VpnClientAdapter] = []
        skipped_results: list[ClientSyncResult] = []
        backup_targets: list[tuple[str, Path]] = []

        proc_snapshot = snapshot_running_processes()
        for adapter in self.adapters:
            if not adapter.supports_domain_bypass:
                continue
            if adapter.client_id in disabled_clients:
                continue
            if client_ids is not None and adapter.client_id not in client_ids:
                continue
            try:
                status = adapter.get_status(
                    self.registry.get_managed_tokens(adapter.client_id),
                    process_snapshot=proc_snapshot,
                )
            except Exception as exc:
                skipped_results.append(
                    ClientSyncResult(
                        client_id=adapter.client_id,
                        display_name=adapter.display_name,
                        success=False,
                        skipped=True,
                        message=f"خطا در بررسی وضعیت کلاینت: {exc}",
                    )
                )
                continue
            if not status.installed:
                # Never silently skip a client that was previously managed or explicitly requested!
                was_managed = bool(
                    self.registry.get_managed_tokens(adapter.client_id)
                    or self.registry.get_managed_apps(adapter.client_id)
                )
                if was_managed or (client_ids is not None and adapter.client_id in client_ids):
                    skipped_results.append(
                        ClientSyncResult(
                            client_id=adapter.client_id,
                            display_name=adapter.display_name,
                            success=True,
                            skipped=True,
                            message="کلاینت در این لحظه در دسترس یا نصب‌شده یافت نشد؛ همگام‌سازی برای این کلاینت رد شد.",
                            warnings=[
                                "اگر این کلاینت روی درایو خارجی (مثل E:) نصب است، مطمئن شوید مسیر آن در تنظیمات درست و درایو متصل است."
                            ],
                        )
                    )
                continue
            target_adapters.append(adapter)
            backup_targets.extend(adapter.get_backup_targets())

        backup_record: BackupRecord | None = None
        if target_adapters and (backup_targets or pre_registry_snapshot is not None):
            backup_record = self.backup_manager.create_backup(
                operation=operation_label,
                targets=backup_targets,
                registry_snapshot=pre_registry_snapshot or self.registry.to_dict(),
                is_baseline=False,
            )
            self._write_journal(operation_label, backup_record.backup_id)

        results: list[ClientSyncResult] = []
        any_fail = False
        any_verify_fail = False
        any_ok = False

        try:
            for adapter in target_adapters:
                prev_managed = self.registry.get_managed_tokens(adapter.client_id)
                prev_apps = self.registry.get_managed_apps(adapter.client_id)
                prev_bt = self.registry.get_managed_bittorrent(adapter.client_id)
                client_policies = (
                    self.registry.enabled_policies(adapter.client_id)
                    if isinstance(adapter, V2RayNAdapter)
                    else []
                )
                adapter_apps = self._apps_for_adapter(adapter, effective_apps)
                try:
                    if isinstance(adapter, V2RayNAdapter):
                        res = adapter.apply_rules(
                            effective_domains,
                            prev_managed,
                            download_apps=adapter_apps,
                            previously_managed_apps=prev_apps,
                            route_bittorrent_direct=bt_direct,
                            previously_managed_bittorrent=prev_bt,
                            routing_policies=client_policies,
                            previously_managed_signatures=self.registry.get_managed_signatures(adapter.client_id),
                        )
                    else:
                        res = adapter.apply_rules(
                            effective_domains,
                            prev_managed,
                            download_apps=adapter_apps,
                            previously_managed_apps=prev_apps,
                            route_bittorrent_direct=bt_direct,
                            previously_managed_bittorrent=prev_bt,
                        )
                except Exception as exc:
                    logger.exception("Adapter %s failed during sync", adapter.client_id)
                    res = ClientSyncResult(
                        client_id=adapter.client_id,
                        display_name=adapter.display_name,
                        success=False,
                        message=f"خطای غیرمنتظره هنگام اعمال تنظیمات: {exc}",
                    )

                if backup_record and not res.skipped:
                    self.backup_manager.record_created_files(
                        backup_record, adapter.client_id, res.modified_files
                    )

                if res.success and not res.skipped:
                    expected_dom_set = {r.domain for r in effective_domains}
                    expected_pol_ids: set[str] | None = None
                    if isinstance(adapter, V2RayNAdapter):
                        profs = adapter.list_available_profiles() if client_policies else []
                        expected_pol_ids = set(adapter.resolvable_policy_ids(client_policies, profs))
                        claimed_doms: set[str] = set()
                        for pol in client_policies:
                            if pol.match_type == "domain" and _policy_rule_id(pol.id) in expected_pol_ids:
                                claimed_doms.update(t.strip().lower() for t in pol.targets)
                        expected_dom_set = {
                            d for d in expected_dom_set
                            if d not in claimed_doms and not any(d.endswith(f".{c}") for c in claimed_doms)
                        }
                    expected_app_set = {a.exe_name.lower() for a in adapter_apps}
                    supports_bt = adapter.client_id in ("v2rayn", "pattn")
                    # Post-sync verification BEFORE updating managed_* tracking so unverified state
                    # never masks drift or reports a false "success".
                    ver_ok = False
                    try:
                        expected_bt_flag = (bt_direct and supports_bt) if supports_bt else None
                        ver_ok, ver_msg = self.verify_client_sync(
                            adapter,
                            expected_dom_set,
                            expected_app_set,
                            expected_bt=expected_bt_flag,
                            expected_policy_ids=expected_pol_ids,
                        )
                        res.verified = ver_ok
                        res.verification_summary = ver_msg
                        if not ver_ok:
                            res.warnings.append(f"بررسی پس از همگام‌سازی: {ver_msg}")
                    except Exception as ver_exc:
                        res.verified = False
                        res.verification_summary = str(ver_exc)
                        res.warnings.append(f"خطا در بررسی پس از همگام‌سازی: {ver_exc}")

                    if ver_ok:
                        any_ok = True
                        self.registry.set_managed_tokens(
                            adapter.client_id, sorted(expected_dom_set)
                        )
                        if adapter.supports_process_bypass:
                            self.registry.set_managed_apps(
                                adapter.client_id, [a.exe_name for a in adapter_apps]
                            )
                        self.registry.set_managed_bittorrent(
                            adapter.client_id,
                            bt_direct and supports_bt,
                        )
                        if isinstance(adapter, V2RayNAdapter):
                            self.registry.set_managed_signatures(
                                adapter.client_id,
                                adapter._last_generated_signatures,
                            )
                    else:
                        any_verify_fail = True
                elif not res.success and not res.skipped:
                    any_fail = True
                    if backup_record:
                        try:
                            self.backup_manager.restore_backup(
                                backup_record.backup_id, client_id=adapter.client_id
                            )
                            res.warnings.append("تنظیمات این کلاینت به وضعیت پیش از تغییر بازگردانده شد.")
                        except Exception as rb_exc:
                            res.warnings.append(f"خطا در بازگردانی خودکار: {rb_exc}")

                results.append(res)
        finally:
            if backup_record is not None:
                self._clear_journal()

        all_results = results + skipped_results
        skipped_failed = any(not r.success for r in skipped_results)
        if (any_fail or skipped_failed or any_verify_fail) and any_ok:
            status_str = "partial"
        elif any_fail or skipped_failed or any_verify_fail:
            status_str = "failed"
        else:
            status_str = "success"

        if any_ok and not any_fail:
            try:
                self.backup_manager.prune_old_backups(keep_latest=50)
            except OSError:
                pass

        any_modified = any(bool(r.modified_files) for r in results)
        if any_modified or any_fail or skipped_failed or any_verify_fail:
            self.registry.record_operation(
                action="sync",
                status=status_str,
                summary=operation_label,
                backup_id=backup_record.backup_id if backup_record else "",
                details=" | ".join(f"{r.display_name}: {r.message}" for r in all_results),
            )
        elif backup_record is not None:
            # Clean up redundant snapshot when every client was already identical (no-op sync)
            try:
                snap_dir = self.backup_manager._safe_backup_dir(backup_record.backup_id)
                if snap_dir is not None and snap_dir.is_dir():
                    import shutil
                    shutil.rmtree(snap_dir, ignore_errors=True)
                backup_record = None
            except OSError:
                pass
        return backup_record, all_results

    def restore_snapshot(
        self,
        backup_id: str,
        client_id: str | None = None,
    ) -> tuple[list[str], list[str]]:
        """
        Restore backed-up config files (and registry when client_id is None).
        Returns (restored_paths, notices).
        """
        current_targets: list[tuple[str, Path]] = []
        for adapter in self.adapters:
            if adapter.supports_domain_bypass and (client_id is None or adapter.client_id == client_id):
                current_targets.extend(adapter.get_backup_targets())

        existing = [(cid, p) for cid, p in current_targets if p.exists()]
        if existing:
            safety_rec = self.backup_manager.create_backup(
                operation=f"پیش از بازیابی از {backup_id}",
                targets=existing,
                undoable=False,
                registry_snapshot=self.registry.to_dict(),
            )
            self._write_journal(f"بازیابی از {backup_id}", safety_rec.backup_id)

        try:
            restored_paths = self.backup_manager.restore_backup(backup_id, client_id=client_id)
            notices: list[str] = []

            if client_id is None:
                snap = self.backup_manager.load_registry_snapshot(backup_id)
                if snap:
                    self.registry.load_snapshot(snap)
                    notices.append("فهرست قوانین برنامه نیز به وضعیت همان پشتیبان بازگردانده شد.")

            # If Arman VPN is running and its config was restored, push restored config via API so memory matches disk
            if client_id in (None, "arman_vpn"):
                arman = self.get_adapter("arman_vpn")
                if isinstance(arman, ArmanVpnAdapter):
                    disk_cfg = arman._read_config_disk()
                    if disk_cfg and arman._api_request("GET", "/api/status", timeout=1.5) is not None:
                        res = arman._api_request(
                            "PUT",
                            "/api/settings",
                            payload={"config": disk_cfg, "dashboard_password": None},
                            timeout=5.0,
                        )
                        if res and res.get("saved"):
                            notices.append("تنظیمات بازیابی‌شده Arman VPN به‌صورت زنده در هسته اعمال شد.")
                        else:
                            notices.append(
                                "⚠ فایل config.json بازیابی شد، اما اعمال زنده از طریق API محلی Arman VPN ناموفق بود؛ Arman VPN را دستی راه‌اندازی مجدد کنید."
                            )

            for cid in ("v2rayn", "pattn"):
                if client_id in (None, cid):
                    ad = self.get_adapter(cid)
                    if isinstance(ad, V2RayNAdapter):
                        st = ad.get_status()
                        if st.running:
                            notices.append(f"{ad.display_name} در حال اجراست؛ برای بارگذاری فایل بازیابی‌شده، {ad.display_name} را مجدداً راه‌اندازی کنید.")
        finally:
            self._clear_journal()

        self.registry.record_operation(
            action="restore",
            status="success",
            summary=f"بازیابی نسخه پشتیبان {backup_id}" + (f" ({client_id})" if client_id else ""),
            backup_id=backup_id,
        )
        return restored_paths, notices

    def undo_latest(self) -> tuple[BackupRecord | None, list[str], list[str]]:
        """Undo the most recent non-baseline snapshot."""
        rec = self.backup_manager.latest_undoable_backup()
        if not rec:
            return None, [], ["نسخه پشتیبانی برای بازگردانی یافت نشد."]
        restored, notices = self.restore_snapshot(rec.backup_id, client_id=None)
        rec.undoable = False
        self.backup_manager.save_record(rec)
        return rec, restored, notices
