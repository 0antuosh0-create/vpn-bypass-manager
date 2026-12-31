"""Source-of-truth local registry for bypass domain rules, download routing, settings, and managed tracking."""

from __future__ import annotations

import json
import logging
import os
import shutil
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from vpn_bypass_manager.core.download_routing import (
    build_default_download_apps,
    ensure_default_apps,
    validate_exe_name_or_path,
)
from vpn_bypass_manager.core.models import (
    AppSettings,
    DomainRule,
    DownloadAppRule,
    DownloadRoutingConfig,
    OperationLogEntry,
    RoutingPolicy,
    utc_now_iso,
)
from vpn_bypass_manager.core.validator import find_rule_conflict, normalize_and_validate_domain

logger = logging.getLogger("vpn_bypass_manager.registry")


def default_data_dir() -> Path:
    """Return %LOCALAPPDATA%\\VPNBypassManager on Windows (or home fallback)."""
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    return Path(base) / "VPNBypassManager"


def atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    """Write JSON atomically via temp file + fsync + os.replace with transient Windows lock retry."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        last_err: Exception | None = None
        for attempt in range(4):
            try:
                os.replace(tmp_name, path)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.05 * (attempt + 1))
        if last_err is not None:
            raise last_err
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _sanitize_managed_signatures(raw_map: object) -> dict[str, list[dict[str, Any]]]:
    """Validate persisted managed_rule_signatures safely (handles older/corrupt schemas)."""
    if not isinstance(raw_map, dict):
        return {}
    out: dict[str, list[dict[str, Any]]] = {}
    for cid, items in raw_map.items():
        if not isinstance(items, list):
            continue
        cleaned: list[dict[str, Any]] = []
        for entry in items:
            if not isinstance(entry, dict) or not entry.get("sha256"):
                continue
            cleaned.append(dict(entry))
        if cleaned:
            out[str(cid)] = cleaned
    return out


def _rule_cmp_key(rule: DomainRule | dict[str, Any]) -> tuple[str, bool, bool, str]:
    if isinstance(rule, DomainRule):
        return (rule.domain.strip().lower(), bool(rule.include_subdomains), bool(rule.enabled), rule.label.strip())
    return (
        str(rule.get("domain") or "").strip().lower(),
        bool(rule.get("include_subdomains", True)),
        bool(rule.get("enabled", True)),
        str(rule.get("label") or "").strip(),
    )


def _policy_cmp_key(pol: RoutingPolicy | dict[str, Any]) -> tuple[str, str, tuple[str, ...], str, str, bool, str]:
    if isinstance(pol, RoutingPolicy):
        return (
            pol.name.strip(),
            pol.match_type.strip().lower(),
            tuple(sorted(str(t).strip().lower() for t in pol.targets)),
            pol.outbound_remark.strip(),
            pol.target_client.strip().lower(),
            bool(pol.enabled),
            pol.network.strip().lower() or "tcp,udp",
        )
    return (
        str(pol.get("name") or "").strip(),
        str(pol.get("match_type") or "domain").strip().lower(),
        tuple(sorted(str(t).strip().lower() for t in (pol.get("targets") or []))),
        str(pol.get("outbound_remark") or "").strip(),
        str(pol.get("target_client") or "both").strip().lower(),
        bool(pol.get("enabled", True)),
        str(pol.get("network") or "tcp,udp").strip().lower() or "tcp,udp",
    )


class DomainRegistry:
    """Persistent JSON-backed registry of domain rules, download routing, managed tokens, and settings."""

    SCHEMA_VERSION = 2

    def __init__(self, data_dir: Path | None = None) -> None:
        self._lock = threading.RLock()
        self.data_dir = data_dir or default_data_dir()
        self.registry_path = self.data_dir / "registry.json"
        self.rules: list[DomainRule] = []
        self.routing_policies: list[RoutingPolicy] = []
        self.settings: AppSettings = AppSettings()
        self.download_routing: DownloadRoutingConfig = DownloadRoutingConfig(
            apps=build_default_download_apps()
        )
        # Tracks normalized domains/apps/bittorrent owned by this app per client_id
        self.managed_domains: dict[str, list[str]] = {}
        self.managed_download_apps: dict[str, list[str]] = {}
        self.managed_bittorrent: dict[str, bool] = {}
        self.managed_rule_signatures: dict[str, list[dict[str, Any]]] = {}
        self.operations: list[OperationLogEntry] = []
        self.migrated_initial: bool = False
        self.load_warning: str = ""
        self.external_conflict_warning: str = ""
        self.external_conflicts: list[dict[str, str]] = []
        self._disk_stat_key: tuple[int, int] | None = None
        self._known_rule_ids: set[str] = set()
        self._known_policy_ids: set[str] = set()
        self._disk_rules_by_id: dict[str, tuple[str, bool, bool, str]] = {}
        self._disk_policies_by_id: dict[str, tuple[str, str, tuple[str, ...], str, str, bool, str]] = {}
        self.load()

    def _current_stat_key(self) -> tuple[int, int] | None:
        try:
            st = self.registry_path.stat()
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def _record_disk_state(self) -> None:
        self._disk_stat_key = self._current_stat_key()
        self._known_rule_ids = {r.id for r in self.rules}
        self._known_policy_ids = {p.id for p in self.routing_policies}
        self._disk_rules_by_id = {r.id: _rule_cmp_key(r) for r in self.rules}
        self._disk_policies_by_id = {p.id: _policy_cmp_key(p) for p in self.routing_policies}

    def has_external_change(self) -> bool:
        """Return True if registry.json on disk differs in (mtime_ns, size) from last load/save."""
        with self._lock:
            if self._disk_stat_key is None:
                return self.registry_path.exists()
            cur = self._current_stat_key()
            return cur is not None and cur != self._disk_stat_key

    def reload_if_changed(self) -> bool:
        """Reload registry.json from disk if an external modification was detected."""
        with self._lock:
            if not self.has_external_change():
                return False
            self._load_locked()
            return True

    def load(self) -> None:
        with self._lock:
            self._load_locked()

    def _load_locked(self) -> None:
        self.load_warning = ""
        if not self.registry_path.exists():
            self.rules = []
            self.routing_policies = []
            self.settings = AppSettings()
            self.download_routing = DownloadRoutingConfig(apps=build_default_download_apps())
            self.managed_domains = {}
            self.managed_download_apps = {}
            self.managed_bittorrent = {}
            self.managed_rule_signatures = {}
            self.operations = []
            self.migrated_initial = False
            self._record_disk_state()
            return

        try:
            with open(self.registry_path, "r", encoding="utf-8-sig") as fh:
                raw = json.load(fh)
            if not isinstance(raw, dict):
                raise ValueError("ساختار فایل registry.json نامعتبر است.")
        except Exception as exc:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            corrupt_copy = self.registry_path.with_name(f"registry.corrupt.{stamp}.json")
            try:
                shutil.copy2(self.registry_path, corrupt_copy)
            except OSError:
                pass
            self.load_warning = (
                f"فایل registry.json آسیب دیده بود و با نام {corrupt_copy.name} ذخیره شد. "
                f"جزئیات: {exc}"
            )
            logger.error("Corrupt registry.json backed up to %s: %s", corrupt_copy, exc)
            self.rules = []
            self.routing_policies = []
            self.settings = AppSettings()
            self.download_routing = DownloadRoutingConfig(apps=build_default_download_apps())
            self.managed_domains = {}
            self.managed_download_apps = {}
            self.managed_bittorrent = {}
            self.managed_rule_signatures = {}
            self.operations = []
            self.migrated_initial = False
            self._record_disk_state()
            return

        self.rules = [DomainRule.from_dict(r) for r in raw.get("rules", []) if isinstance(r, dict) and r.get("domain")]
        raw_policies = raw.get("routing_policies", [])
        self.routing_policies = [
            RoutingPolicy.from_dict(p)
            for p in (raw_policies if isinstance(raw_policies, list) else [])
            if isinstance(p, dict) and p.get("outbound_remark") and p.get("targets")
        ]
        raw_settings = raw.get("settings", {})
        self.settings = AppSettings.from_dict(raw_settings)
        self.migrated_initial = bool(raw.get("migrated_initial", False))
        # Preserve backward compatibility for pre-Phase-8 installs so existing users are not nagged by first-run wizard
        if (
            self.migrated_initial
            and isinstance(raw_settings, dict)
            and "setup_completed" not in raw_settings
        ):
            self.settings.setup_completed = True
        if "download_routing" in raw:
            self.download_routing = DownloadRoutingConfig.from_dict(raw.get("download_routing"))
            ensure_default_apps(self.download_routing)
        else:
            self.download_routing = DownloadRoutingConfig(apps=build_default_download_apps())
        self.managed_domains = {
            str(k): [str(x) for x in v]
            for k, v in raw.get("managed_domains", {}).items()
            if isinstance(v, list)
        }
        self.managed_download_apps = {
            str(k): [str(x) for x in v]
            for k, v in raw.get("managed_download_apps", {}).items()
            if isinstance(v, list)
        }
        self.managed_bittorrent = {
            str(k): bool(v)
            for k, v in raw.get("managed_bittorrent", {}).items()
        }
        self.managed_rule_signatures = _sanitize_managed_signatures(raw.get("managed_rule_signatures"))
        self.operations = [
            OperationLogEntry.from_dict(op)
            for op in raw.get("operations", [])
            if isinstance(op, dict) and op.get("timestamp")
        ]
        self._record_disk_state()

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schema_version": self.SCHEMA_VERSION,
                "migrated_initial": self.migrated_initial,
                "settings": self.settings.to_dict(),
                "download_routing": self.download_routing.to_dict(),
                "rules": [r.to_dict() for r in self.rules],
                "routing_policies": [p.to_dict() for p in self.routing_policies],
                "managed_domains": {k: list(v) for k, v in self.managed_domains.items()},
                "managed_download_apps": {k: list(v) for k, v in self.managed_download_apps.items()},
                "managed_bittorrent": dict(self.managed_bittorrent),
                "managed_rule_signatures": {k: [dict(x) for x in v] for k, v in self.managed_rule_signatures.items()},
                "operations": [op.to_dict() for op in self.operations[-200:]],
            }

    def _merge_external_disk_additions(self) -> None:
        """3-way merge external registry.json changes without silently overwriting user edits/deletions."""
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        ext_copy = self.registry_path.with_name(f"registry.external.{stamp}.json")
        try:
            shutil.copy2(self.registry_path, ext_copy)
        except OSError:
            pass
        try:
            raw = json.loads(self.registry_path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            self.external_conflict_warning = (
                f"فایل registry.json بیرون از برنامه تغییر کرده اما خواندن آن ناموفق بود "
                f"(نسخه خارجی در {ext_copy.name} ذخیره شد): {exc}"
            )
            self.external_conflicts = [
                {"kind": "file", "id": "registry.json", "label": "registry.json", "detail": str(exc)}
            ]
            logger.warning("External registry.json conflict (unreadable): %s", exc)
            raise RuntimeError(self.external_conflict_warning) from exc

        if not isinstance(raw, dict):
            return

        new_conflicts: list[dict[str, str]] = []
        disk_rules_raw = [item for item in (raw.get("rules") or []) if isinstance(item, dict) and item.get("domain")]
        disk_rules_by_id = {str(item.get("id") or ""): item for item in disk_rules_raw if item.get("id")}
        mem_rules_by_id = {r.id: r for r in self.rules}

        merged_rules = 0
        adopted_rule_edits = 0
        adopted_rule_deletes = 0

        # 1. External edits & deletions on known baseline rule IDs
        for rid, base_key in list(self._disk_rules_by_id.items()):
            mem_rule = mem_rules_by_id.get(rid)
            disk_item = disk_rules_by_id.get(rid)
            if disk_item is None:
                if mem_rule is not None and _rule_cmp_key(mem_rule) == base_key:
                    # Unmodified in memory -> adopt external deletion
                    self.rules = [r for r in self.rules if r.id != rid]
                    adopted_rule_deletes += 1
                elif mem_rule is not None:
                    # Modified in memory AND deleted on disk -> preserve in memory and flag conflict
                    new_conflicts.append({
                        "kind": "rule",
                        "id": rid,
                        "label": mem_rule.domain,
                        "detail": "بیرون از برنامه حذف شده اما داخل برنامه ویرایش شده است.",
                    })
                continue
            disk_key = _rule_cmp_key(disk_item)
            if disk_key == base_key:
                continue
            if mem_rule is None:
                # Deleted in memory AND edited on disk -> keep disk item to avoid silent data loss
                self.rules.append(DomainRule.from_dict(disk_item))
                new_conflicts.append({
                    "kind": "rule",
                    "id": rid,
                    "label": str(disk_item.get("domain") or rid),
                    "detail": "داخل برنامه حذف شده اما بیرون از برنامه ویرایش شده است (نسخه دیسک حفظ شد).",
                })
            elif _rule_cmp_key(mem_rule) == base_key:
                # Unmodified in memory -> adopt external edit cleanly
                idx = self.rules.index(mem_rule)
                self.rules[idx] = DomainRule.from_dict(disk_item)
                adopted_rule_edits += 1
            elif _rule_cmp_key(mem_rule) != disk_key:
                # True 3-way edit conflict -> preserve disk version and report conflict explicitly
                idx = self.rules.index(mem_rule)
                self.rules[idx] = DomainRule.from_dict(disk_item)
                new_conflicts.append({
                    "kind": "rule",
                    "id": rid,
                    "label": str(disk_item.get("domain") or mem_rule.domain),
                    "detail": "هم داخل برنامه و هم بیرون از برنامه تغییر کرده است (نسخه دیسک حفظ شد).",
                })

        # 2. External rule additions
        existing_doms = {r.domain.lower() for r in self.rules}
        for item in disk_rules_raw:
            rid = str(item.get("id") or "")
            dom = str(item.get("domain")).strip().lower()
            if rid in self._known_rule_ids or dom in existing_doms:
                continue
            self.rules.append(DomainRule.from_dict(item))
            existing_doms.add(dom)
            merged_rules += 1

        # 3. External policy edits, deletions & additions
        raw_pols = raw.get("routing_policies", [])
        disk_pols_raw = [
            item for item in (raw_pols if isinstance(raw_pols, list) else [])
            if isinstance(item, dict) and item.get("outbound_remark") and item.get("targets")
        ]
        disk_pols_by_id = {str(item.get("id") or ""): item for item in disk_pols_raw if item.get("id")}
        mem_pols_by_id = {p.id: p for p in self.routing_policies}

        merged_policies = 0
        adopted_pol_edits = 0
        adopted_pol_deletes = 0
        for pid, base_key in list(self._disk_policies_by_id.items()):
            mem_pol = mem_pols_by_id.get(pid)
            disk_item = disk_pols_by_id.get(pid)
            if disk_item is None:
                if mem_pol is not None and _policy_cmp_key(mem_pol) == base_key:
                    self.routing_policies = [p for p in self.routing_policies if p.id != pid]
                    adopted_pol_deletes += 1
                elif mem_pol is not None:
                    new_conflicts.append({
                        "kind": "policy",
                        "id": pid,
                        "label": mem_pol.name,
                        "detail": "بیرون از برنامه حذف شده اما داخل برنامه ویرایش شده است.",
                    })
                continue
            disk_key = _policy_cmp_key(disk_item)
            if disk_key == base_key:
                continue
            if mem_pol is None:
                self.routing_policies.append(RoutingPolicy.from_dict(disk_item))
                new_conflicts.append({
                    "kind": "policy",
                    "id": pid,
                    "label": str(disk_item.get("name") or pid),
                    "detail": "داخل برنامه حذف شده اما بیرون از برنامه ویرایش شده است (نسخه دیسک حفظ شد).",
                })
            elif _policy_cmp_key(mem_pol) == base_key:
                idx = self.routing_policies.index(mem_pol)
                self.routing_policies[idx] = RoutingPolicy.from_dict(disk_item)
                adopted_pol_edits += 1
            elif _policy_cmp_key(mem_pol) != disk_key:
                idx = self.routing_policies.index(mem_pol)
                self.routing_policies[idx] = RoutingPolicy.from_dict(disk_item)
                new_conflicts.append({
                    "kind": "policy",
                    "id": pid,
                    "label": str(disk_item.get("name") or mem_pol.name),
                    "detail": "هم داخل برنامه و هم بیرون از برنامه تغییر کرده است (نسخه دیسک حفظ شد).",
                })

        existing_pids = {p.id for p in self.routing_policies}
        for item in disk_pols_raw:
            pid = str(item.get("id") or "")
            if pid in self._known_policy_ids or pid in existing_pids:
                continue
            self.routing_policies.append(RoutingPolicy.from_dict(item))
            existing_pids.add(pid)
            merged_policies += 1

        if new_conflicts:
            self.external_conflicts.extend(new_conflicts)
            names = "، ".join(c["label"] for c in self.external_conflicts[:4])
            extra = f" و {len(self.external_conflicts) - 4} مورد دیگر" if len(self.external_conflicts) > 4 else ""
            self.external_conflict_warning = (
                f"تعارض با تغییر خارجی در registry.json ({names}{extra})؛ "
                f"نسخه خارجی در {ext_copy.name} ذخیره شد و داده‌های دیسک حفظ گردید."
            )
        else:
            parts: list[str] = []
            if merged_rules:
                parts.append(f"{merged_rules} دامنه جدید")
            if adopted_rule_edits:
                parts.append(f"{adopted_rule_edits} ویرایش دامنه")
            if adopted_rule_deletes:
                parts.append(f"{adopted_rule_deletes} حذف دامنه")
            if merged_policies:
                parts.append(f"{merged_policies} سیاست جدید")
            if adopted_pol_edits:
                parts.append(f"{adopted_pol_edits} ویرایش سیاست")
            if adopted_pol_deletes:
                parts.append(f"{adopted_pol_deletes} حذف سیاست")
            detail_txt = "، ".join(parts) if parts else "تغییر فراداده"
            self.external_conflict_warning = (
                f"فایل registry.json بیرون از برنامه تغییر کرده بود؛ "
                f"نسخه خارجی در {ext_copy.name} ذخیره و تغییرات با امنیت اعمال شدند ({detail_txt})."
            )
        logger.warning(
            "External registry.json change detected; backup=%s merged=%d/%d adopted_edits=%d/%d adopted_deletes=%d/%d conflicts=%d",
            ext_copy.name,
            merged_rules,
            merged_policies,
            adopted_rule_edits,
            adopted_pol_edits,
            adopted_rule_deletes,
            adopted_pol_deletes,
            len(new_conflicts),
        )

    def resolve_external_conflicts(self, action: str = "reload_disk") -> None:
        """Clear external conflict warning only after verified reload or save."""
        with self._lock:
            if action == "reload_disk":
                self._load_locked()
                if self.load_warning:
                    raise RuntimeError(self.load_warning)
                self.external_conflicts = []
                self.external_conflict_warning = ""
                return
            if action == "acknowledge":
                atomic_write_json(self.registry_path, self.to_dict())
                self._record_disk_state()
                self.external_conflicts = []
                self.external_conflict_warning = ""
                return
            raise ValueError(f"Unknown conflict resolution action: {action}")

    def save(self) -> None:
        with self._lock:
            if self.has_external_change():
                self._merge_external_disk_additions()
            atomic_write_json(self.registry_path, self.to_dict())
            self._record_disk_state()

    def load_snapshot(self, raw: dict[str, Any]) -> None:
        """Restore registry state from a backup snapshot dictionary."""
        with self._lock:
            self.rules = [DomainRule.from_dict(r) for r in raw.get("rules", []) if isinstance(r, dict) and r.get("domain")]
            if "routing_policies" in raw and isinstance(raw.get("routing_policies"), list):
                self.routing_policies = [
                    RoutingPolicy.from_dict(p)
                    for p in raw["routing_policies"]
                    if isinstance(p, dict) and p.get("outbound_remark") and p.get("targets")
                ]
            else:
                # Restoring a pre-policy backup must clear stale policies so drift/sync stays honest
                self.routing_policies = []
            self.settings = AppSettings.from_dict(raw.get("settings", self.settings.to_dict()))
            if "download_routing" in raw:
                self.download_routing = DownloadRoutingConfig.from_dict(raw.get("download_routing"))
                ensure_default_apps(self.download_routing)
            self.managed_domains = {
                str(k): [str(x) for x in v]
                for k, v in raw.get("managed_domains", {}).items()
                if isinstance(v, list)
            }
            if "managed_download_apps" in raw:
                self.managed_download_apps = {
                    str(k): [str(x) for x in v]
                    for k, v in raw.get("managed_download_apps", {}).items()
                    if isinstance(v, list)
                }
            if "managed_bittorrent" in raw:
                self.managed_bittorrent = {
                    str(k): bool(v)
                    for k, v in raw.get("managed_bittorrent", {}).items()
                }
            if "managed_rule_signatures" in raw:
                self.managed_rule_signatures = _sanitize_managed_signatures(raw.get("managed_rule_signatures"))
            else:
                self.managed_rule_signatures = {}
            self.migrated_initial = bool(raw.get("migrated_initial", True))
            self.save()

    # ── User Domain Rules CRUD ─────────────────────────────────────────────

    def get_rule(self, rule_id: str) -> DomainRule | None:
        with self._lock:
            for rule in self.rules:
                if rule.id == rule_id:
                    return rule
            return None

    def add_rule(
        self,
        raw_domain: str,
        include_subdomains: bool = True,
        label: str = "",
        enabled: bool = True,
        allow_overlap: bool = True,
    ) -> DomainRule:
        with self._lock:
            val = normalize_and_validate_domain(raw_domain)
            if not val.valid:
                raise ValueError(val.error)

            conflict_type, msg = find_rule_conflict(
                val.normalized, include_subdomains, self.rules
            )
            if conflict_type == "duplicate":
                raise ValueError(msg)
            if conflict_type in ("covered", "covers") and not allow_overlap:
                raise ValueError(msg)

            rule = DomainRule(
                domain=val.normalized,
                include_subdomains=include_subdomains,
                enabled=enabled,
                label=label.strip(),
            )
            self.rules.append(rule)
            try:
                self.save()
            except Exception:
                self.rules = [r for r in self.rules if r.id != rule.id]
                raise
            return rule

    def update_rule(
        self,
        rule_id: str,
        raw_domain: str,
        include_subdomains: bool,
        label: str,
        enabled: bool,
    ) -> DomainRule:
        with self._lock:
            rule = self.get_rule(rule_id)
            if not rule:
                raise KeyError("قانون موردنظر پیدا نشد.")

            val = normalize_and_validate_domain(raw_domain)
            if not val.valid:
                raise ValueError(val.error)

            conflict_type, msg = find_rule_conflict(
                val.normalized, include_subdomains, self.rules, ignore_rule_id=rule_id
            )
            if conflict_type == "duplicate":
                raise ValueError(msg)

            prev = (rule.domain, rule.include_subdomains, rule.label, rule.enabled, rule.updated_at)
            rule.domain = val.normalized
            rule.include_subdomains = include_subdomains
            rule.label = label.strip()
            rule.enabled = enabled
            rule.updated_at = utc_now_iso()
            try:
                self.save()
            except Exception:
                rule.domain, rule.include_subdomains, rule.label, rule.enabled, rule.updated_at = prev
                raise
            return rule

    def toggle_rule(self, rule_id: str, enabled: bool | None = None) -> DomainRule:
        with self._lock:
            rule = self.get_rule(rule_id)
            if not rule:
                raise KeyError("قانون موردنظر پیدا نشد.")
            prev_enabled, prev_updated = rule.enabled, rule.updated_at
            rule.enabled = (not rule.enabled) if enabled is None else enabled
            rule.updated_at = utc_now_iso()
            try:
                self.save()
            except Exception:
                rule.enabled, rule.updated_at = prev_enabled, prev_updated
                raise
            return rule

    def remove_rule(self, rule_id: str) -> DomainRule:
        with self._lock:
            for idx, rule in enumerate(self.rules):
                if rule.id == rule_id:
                    removed = self.rules.pop(idx)
                    try:
                        self.save()
                    except Exception:
                        self.rules.insert(idx, removed)
                        raise
                    return removed
            raise KeyError("قانون موردنظر پیدا نشد.")

    def enabled_rules(self) -> list[DomainRule]:
        with self._lock:
            return [r for r in self.rules if r.enabled]

    # ── Multi-Outbound Routing Policies CRUD ───────────────────────────────

    def _normalize_policy_targets(self, match_type: str, raw_targets: list[str]) -> list[str]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in raw_targets:
            tok = raw.strip()
            if not tok:
                continue
            if match_type == "domain":
                val = normalize_and_validate_domain(tok)
                if not val.valid:
                    raise ValueError(val.error)
                norm = val.normalized
            else:
                norm = tok.replace("\\", "/")
                if not norm.lower().endswith(".exe") and "/" not in norm:
                    norm = f"{norm}.exe"
            key = norm.lower()
            if key not in seen:
                seen.add(key)
                cleaned.append(norm)
        if not cleaned:
            raise ValueError("حداقل یک دامنه یا نام برنامه معتبر وارد کنید.")
        return cleaned

    def get_policy(self, policy_id: str) -> RoutingPolicy | None:
        with self._lock:
            for p in self.routing_policies:
                if p.id == policy_id:
                    return p
            return None

    def enabled_policies(self, client_id: str | None = None) -> list[RoutingPolicy]:
        with self._lock:
            out: list[RoutingPolicy] = []
            for p in self.routing_policies:
                if not p.enabled:
                    continue
                if client_id is not None and p.target_client not in ("both", client_id):
                    continue
                out.append(p)
            return out

    def add_policy(
        self,
        name: str,
        match_type: str,
        targets: list[str],
        outbound_remark: str,
        target_client: str = "both",
        enabled: bool = True,
        network: str = "tcp,udp",
    ) -> RoutingPolicy:
        mtype = match_type.lower().strip()
        if mtype not in ("domain", "process"):
            raise ValueError("نوع سیاست باید دامنه یا برنامه باشد.")
        tclient = target_client.lower().strip()
        if tclient not in ("both", "v2rayn", "pattn"):
            raise ValueError("کلاینت هدف نامعتبر است.")
        remark = outbound_remark.strip()
        if not remark:
            raise ValueError("انتخاب سرور خروجی (Remarks) الزامی است.")
        norm_targets = self._normalize_policy_targets(mtype, targets)
        with self._lock:
            pol = RoutingPolicy(
                name=name.strip() or remark,
                match_type=mtype,
                targets=norm_targets,
                outbound_remark=remark,
                target_client=tclient,
                enabled=bool(enabled),
                network=network.strip() or "tcp,udp",
            )
            self.routing_policies.append(pol)
            try:
                self.save()
            except Exception:
                self.routing_policies = [p for p in self.routing_policies if p.id != pol.id]
                raise
            return pol

    def update_policy(
        self,
        policy_id: str,
        name: str,
        match_type: str,
        targets: list[str],
        outbound_remark: str,
        target_client: str = "both",
        enabled: bool = True,
        network: str = "tcp,udp",
    ) -> RoutingPolicy:
        mtype = match_type.lower().strip()
        if mtype not in ("domain", "process"):
            raise ValueError("نوع سیاست باید دامنه یا برنامه باشد.")
        tclient = target_client.lower().strip()
        if tclient not in ("both", "v2rayn", "pattn"):
            raise ValueError("کلاینت هدف نامعتبر است.")
        remark = outbound_remark.strip()
        if not remark:
            raise ValueError("انتخاب سرور خروجی (Remarks) الزامی است.")
        norm_targets = self._normalize_policy_targets(mtype, targets)
        with self._lock:
            pol = self.get_policy(policy_id)
            if not pol:
                raise KeyError("سیاست مسیریابی موردنظر پیدا نشد.")
            prev = (
                pol.name,
                pol.match_type,
                list(pol.targets),
                pol.outbound_remark,
                pol.target_client,
                pol.enabled,
                pol.network,
                pol.updated_at,
            )
            pol.name = name.strip() or remark
            pol.match_type = mtype
            pol.targets = norm_targets
            pol.outbound_remark = remark
            pol.target_client = tclient
            pol.enabled = bool(enabled)
            pol.network = network.strip() or "tcp,udp"
            pol.updated_at = utc_now_iso()
            try:
                self.save()
            except Exception:
                (
                    pol.name,
                    pol.match_type,
                    pol.targets,
                    pol.outbound_remark,
                    pol.target_client,
                    pol.enabled,
                    pol.network,
                    pol.updated_at,
                ) = prev
                raise
            return pol

    def toggle_policy(self, policy_id: str, enabled: bool | None = None) -> RoutingPolicy:
        with self._lock:
            pol = self.get_policy(policy_id)
            if not pol:
                raise KeyError("سیاست مسیریابی موردنظر پیدا نشد.")
            prev_enabled, prev_updated = pol.enabled, pol.updated_at
            pol.enabled = (not pol.enabled) if enabled is None else bool(enabled)
            pol.updated_at = utc_now_iso()
            try:
                self.save()
            except Exception:
                pol.enabled, pol.updated_at = prev_enabled, prev_updated
                raise
            return pol

    def remove_policy(self, policy_id: str) -> RoutingPolicy:
        with self._lock:
            for idx, pol in enumerate(self.routing_policies):
                if pol.id == policy_id:
                    removed = self.routing_policies.pop(idx)
                    try:
                        self.save()
                    except Exception:
                        self.routing_policies.insert(idx, removed)
                        raise
                    return removed
            raise KeyError("سیاست مسیریابی موردنظر پیدا نشد.")

    def find_policy_direct_overlaps(self, policy: RoutingPolicy) -> list[str]:
        """Return targets in *policy* that also overlap enabled Direct domain or download-app rules.

        Precedence contract: an enabled RoutingPolicy wins over Direct bypass rules so
        traffic explicitly pinned to a secondary server never silently leaks Direct.
        Handles exact domain matches as well as parent/subdomain coverage.
        """
        with self._lock:
            if policy.match_type == "domain":
                direct_rules: list[tuple[str, bool]] = [
                    (r.domain.lower(), bool(r.include_subdomains))
                    for r in self.rules
                    if r.enabled
                ]
                if self.download_routing.mode == "direct":
                    direct_rules.extend(
                        (d.domain.lower(), bool(d.include_subdomains))
                        for d in self.download_routing.download_domains
                        if d.enabled
                    )
                overlaps: list[str] = []
                for t in policy.targets:
                    t_low = t.lower()
                    hit = False
                    for d_low, inc_sub in direct_rules:
                        if t_low == d_low:
                            hit = True
                            break
                        if inc_sub and t_low.endswith(f".{d_low}"):
                            hit = True
                            break
                        if d_low.endswith(f".{t_low}"):
                            hit = True
                            break
                    if hit and t not in overlaps:
                        overlaps.append(t)
                return overlaps
            direct_apps = (
                {a.exe_name.lower() for a in self.download_routing.apps if a.enabled}
                if self.download_routing.mode == "direct"
                else set()
            )
            return [
                t for t in policy.targets
                if Path(t.replace("\\", "/")).name.lower() in direct_apps
            ]

    # ── Download Routing CRUD ──────────────────────────────────────────────

    def set_download_mode(self, mode: str) -> None:
        if mode not in ("vpn", "direct"):
            raise ValueError("حالت مسیریابی دانلود نامعتبر است.")
        with self._lock:
            self.download_routing.mode = mode
            self.save()

    def set_bittorrent_direct(self, enabled: bool) -> None:
        with self._lock:
            self.download_routing.route_bittorrent_direct = bool(enabled)
            self.save()

    def toggle_download_app(self, app_id: str, enabled: bool | None = None) -> DownloadAppRule:
        with self._lock:
            for app in self.download_routing.apps:
                if app.id == app_id:
                    app.enabled = (not app.enabled) if enabled is None else bool(enabled)
                    self.save()
                    return app
            raise KeyError("برنامه دانلود موردنظر پیدا نشد.")

    def add_download_app(self, raw_exe_or_path: str, display_name: str = "") -> DownloadAppRule:
        ok, exe_name, resolved_path, err = validate_exe_name_or_path(raw_exe_or_path)
        if not ok:
            raise ValueError(err)
        with self._lock:
            for existing in self.download_routing.apps:
                if existing.exe_name.lower() == exe_name.lower():
                    raise ValueError(f"برنامه {exe_name} قبلاً در فهرست ثبت شده است.")
            app = DownloadAppRule(
                exe_name=exe_name,
                display_name=display_name.strip() or exe_name,
                enabled=True,
                custom_path=resolved_path,
                is_builtin=False,
            )
            self.download_routing.apps.append(app)
            self.save()
            return app

    def remove_download_app(self, app_id: str) -> DownloadAppRule:
        with self._lock:
            for idx, app in enumerate(self.download_routing.apps):
                if app.id == app_id:
                    removed = self.download_routing.apps.pop(idx)
                    self.save()
                    return removed
            raise KeyError("برنامه دانلود موردنظر پیدا نشد.")

    def add_download_domain(
        self, raw_domain: str, include_subdomains: bool = True, label: str = ""
    ) -> DomainRule:
        val = normalize_and_validate_domain(raw_domain)
        if not val.valid:
            raise ValueError(val.error)
        with self._lock:
            for existing in self.download_routing.download_domains:
                if existing.domain == val.normalized:
                    raise ValueError(f"دامنه دانلود {val.normalized} قبلاً ثبت شده است.")
            rule = DomainRule(
                domain=val.normalized,
                include_subdomains=include_subdomains,
                enabled=True,
                label=label.strip(),
            )
            self.download_routing.download_domains.append(rule)
            self.save()
            return rule

    def toggle_download_domain(self, rule_id: str, enabled: bool | None = None) -> DomainRule:
        with self._lock:
            for rule in self.download_routing.download_domains:
                if rule.id == rule_id:
                    rule.enabled = (not rule.enabled) if enabled is None else bool(enabled)
                    rule.updated_at = utc_now_iso()
                    self.save()
                    return rule
            raise KeyError("دامنه دانلود موردنظر پیدا نشد.")

    def remove_download_domain(self, rule_id: str) -> DomainRule:
        with self._lock:
            for idx, rule in enumerate(self.download_routing.download_domains):
                if rule.id == rule_id:
                    removed = self.download_routing.download_domains.pop(idx)
                    self.save()
                    return removed
            raise KeyError("دامنه دانلود موردنظر پیدا نشد.")

    # ── Operation Log & Managed Tracking ───────────────────────────────────

    def record_operation(
        self,
        action: str,
        status: str,
        summary: str,
        backup_id: str = "",
        details: str = "",
    ) -> OperationLogEntry:
        with self._lock:
            entry = OperationLogEntry(
                timestamp=utc_now_iso(),
                action=action,
                status=status,
                summary=summary,
                backup_id=backup_id,
                details=details,
            )
            self.operations.append(entry)
            self.operations = self.operations[-200:]
            self.save()
            return entry

    def get_managed_tokens(self, client_id: str) -> set[str]:
        with self._lock:
            return set(self.managed_domains.get(client_id, []))

    def set_managed_tokens(self, client_id: str, tokens: list[str]) -> None:
        with self._lock:
            self.managed_domains[client_id] = sorted(set(tokens))
            self.save()

    def get_managed_apps(self, client_id: str) -> set[str]:
        with self._lock:
            return set(self.managed_download_apps.get(client_id, []))

    def set_managed_apps(self, client_id: str, exe_names: list[str]) -> None:
        with self._lock:
            self.managed_download_apps[client_id] = sorted({x.lower() for x in exe_names})
            self.save()

    def get_managed_bittorrent(self, client_id: str) -> bool:
        with self._lock:
            return bool(self.managed_bittorrent.get(client_id, False))

    def set_managed_bittorrent(self, client_id: str, enabled: bool) -> None:
        with self._lock:
            self.managed_bittorrent[client_id] = bool(enabled)
            self.save()

    def get_managed_signatures(self, client_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self.managed_rule_signatures.get(client_id, [])]

    def set_managed_signatures(self, client_id: str, signatures: list[dict[str, Any]]) -> None:
        with self._lock:
            cleaned = _sanitize_managed_signatures({client_id: signatures}).get(client_id, [])
            if cleaned:
                self.managed_rule_signatures[client_id] = cleaned
            else:
                self.managed_rule_signatures.pop(client_id, None)
            self.save()

    def export_rules_json(self) -> str:
        payload = {
            "exported_at": utc_now_iso(),
            "rules": [
                {
                    "domain": r.domain,
                    "include_subdomains": r.include_subdomains,
                    "enabled": r.enabled,
                    "label": r.label,
                }
                for r in self.rules
            ],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)

    def export_rules_text(self) -> str:
        return "\n".join(r.domain for r in self.rules)

    def export_portable_bundle(self) -> str:
        """Export a strictly secret-free, path-free, PII-free portable JSON bundle."""
        with self._lock:
            payload = {
                "format": "vpn-bypass-manager-bundle",
                "schema_version": 1,
                "exported_at": utc_now_iso(),
                "rules": [
                    {
                        "domain": r.domain,
                        "include_subdomains": bool(r.include_subdomains),
                        "enabled": bool(r.enabled),
                        "label": r.label,
                    }
                    for r in self.rules
                ],
                "download_routing": {
                    "mode": self.download_routing.mode if self.download_routing.mode in ("vpn", "direct") else "vpn",
                    "route_bittorrent_direct": bool(self.download_routing.route_bittorrent_direct),
                    # Intentionally strip custom_path to prevent leaking local usernames/paths
                    "apps": [
                        {
                            "exe_name": a.exe_name,
                            "display_name": a.display_name,
                            "enabled": bool(a.enabled),
                            "is_builtin": bool(a.is_builtin),
                        }
                        for a in self.download_routing.apps
                    ],
                    "download_domains": [
                        {
                            "domain": d.domain,
                            "include_subdomains": bool(d.include_subdomains),
                            "enabled": bool(d.enabled),
                            "label": d.label,
                        }
                        for d in self.download_routing.download_domains
                    ],
                },
                "routing_policies": [
                    {
                        "name": p.name,
                        "match_type": p.match_type,
                        "targets": list(p.targets),
                        "outbound_remark": p.outbound_remark,
                        "target_client": p.target_client,
                        "enabled": bool(p.enabled),
                        "network": p.network,
                    }
                    for p in self.routing_policies
                ],
            }
            return json.dumps(payload, indent=2, ensure_ascii=False)

    def import_portable_bundle(self, content: str) -> tuple[int, int, bool]:
        """Validate and merge a secret-free portable JSON bundle atomically.

        Never mutates existing state if validation fails.
        Returns (added_rules, added_policies, download_updated).
        """
        text = (content or "").strip().lstrip("\ufeff")
        if not text:
            raise ValueError("فایل انتخاب‌شده خالی است.")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"ساختار JSON معتبر نیست: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("فرمت فایل پشتیبان قوانین نامعتبر است.")
        fmt = data.get("format")
        if fmt is not None and fmt != "vpn-bypass-manager-bundle":
            raise ValueError("این فایل مربوط به بسته قوانین VPN Bypass Manager نیست.")
        if fmt is None and not any(k in data for k in ("rules", "routing_policies", "download_routing")):
            raise ValueError("فایل هیچ داده قانونی (rules / routing_policies / download_routing) ندارد.")

        # Validate rules first
        raw_rules = data.get("rules") or []
        if not isinstance(raw_rules, list) or len(raw_rules) > 2000:
            raise ValueError("فهرست rules نامعتبر یا بیش از حد بزرگ است.")
        parsed_rules: list[tuple[str, bool, bool, str]] = []
        for item in raw_rules:
            if not isinstance(item, dict) or not item.get("domain"):
                raise ValueError("یک آیتم نامعتبر در بخش rules یافت شد.")
            val = normalize_and_validate_domain(str(item["domain"]))
            if not val.valid:
                raise ValueError(f"دامنه نامعتبر در فایل: {item['domain']}")
            parsed_rules.append((
                val.normalized,
                bool(item.get("include_subdomains", True)),
                bool(item.get("enabled", True)),
                str(item.get("label") or "").strip(),
            ))

        # Validate routing_policies first
        raw_policies = data.get("routing_policies") or []
        if not isinstance(raw_policies, list) or len(raw_policies) > 500:
            raise ValueError("فهرست routing_policies نامعتبر یا بیش از حد بزرگ است.")
        parsed_policies: list[tuple[str, str, list[str], str, str, bool, str]] = []
        for item in raw_policies:
            if not isinstance(item, dict):
                raise ValueError("یک آیتم نامعتبر در بخش routing_policies یافت شد.")
            mtype = str(item.get("match_type") or "domain").lower().strip()
            if mtype not in ("domain", "process"):
                raise ValueError(f"نوع سیاست نامعتبر: {mtype}")
            tclient = str(item.get("target_client") or "both").lower().strip()
            if tclient not in ("both", "v2rayn", "pattn"):
                raise ValueError(f"کلاینت هدف نامعتبر: {tclient}")
            remark = str(item.get("outbound_remark") or "").strip()
            if not remark:
                raise ValueError("یک سیاست فاقد نام سرور خروجی (outbound_remark) است.")
            raw_t = item.get("targets")
            if not isinstance(raw_t, list) or not raw_t:
                raise ValueError("یک سیاست فاقد مقاصد معتبر است.")
            norm_t = self._normalize_policy_targets(mtype, [str(x) for x in raw_t])
            parsed_policies.append((
                str(item.get("name") or remark).strip(),
                mtype,
                norm_t,
                remark,
                tclient,
                bool(item.get("enabled", True)),
                str(item.get("network") or "tcp,udp").strip() or "tcp,udp",
            ))

        # Validate download_routing if present
        raw_dl = data.get("download_routing")
        dl_update: dict[str, Any] | None = None
        if raw_dl is not None:
            if not isinstance(raw_dl, dict):
                raise ValueError("بخش download_routing نامعتبر است.")
            dl_mode = str(raw_dl.get("mode") or "vpn")
            if dl_mode not in ("vpn", "direct"):
                raise ValueError("حالت download_routing نامعتبر است.")
            dl_bt = bool(raw_dl.get("route_bittorrent_direct", True))
            dl_apps_raw = raw_dl.get("apps") or []
            dl_doms_raw = raw_dl.get("download_domains") or []
            if not isinstance(dl_apps_raw, list) or not isinstance(dl_doms_raw, list):
                raise ValueError("ساختار apps یا download_domains نامعتبر است.")
            clean_dl_apps: list[DownloadAppRule] = []
            for a in dl_apps_raw:
                if not isinstance(a, dict) or not a.get("exe_name"):
                    continue
                ok, exe_name, _p, _err = validate_exe_name_or_path(str(a["exe_name"]))
                if ok:
                    clean_dl_apps.append(
                        DownloadAppRule(
                            exe_name=exe_name,
                            display_name=str(a.get("display_name") or exe_name).strip(),
                            enabled=bool(a.get("enabled", True)),
                            custom_path="",
                            is_builtin=bool(a.get("is_builtin", False)),
                        )
                    )
            clean_dl_doms: list[DomainRule] = []
            for d in dl_doms_raw:
                if not isinstance(d, dict) or not d.get("domain"):
                    continue
                val = normalize_and_validate_domain(str(d["domain"]))
                if not val.valid:
                    raise ValueError(f"دامنه دانلود نامعتبر: {d['domain']}")
                clean_dl_doms.append(
                    DomainRule(
                        domain=val.normalized,
                        include_subdomains=bool(d.get("include_subdomains", True)),
                        enabled=bool(d.get("enabled", True)),
                        label=str(d.get("label") or "").strip(),
                    )
                )
            dl_update = {
                "mode": dl_mode,
                "route_bittorrent_direct": dl_bt,
                "apps": clean_dl_apps,
                "doms": clean_dl_doms,
            }

        # All validation passed -> merge cleanly inside lock with a single atomic save
        added_rules = 0
        added_policies = 0
        dl_updated = False
        with self._lock:
            existing_doms = {r.domain.lower() for r in self.rules}
            for dom, inc_sub, enabled, label in parsed_rules:
                if dom.lower() in existing_doms:
                    continue
                self.rules.append(
                    DomainRule(domain=dom, include_subdomains=inc_sub, enabled=enabled, label=label)
                )
                existing_doms.add(dom.lower())
                added_rules += 1

            existing_pol_sigs = {
                (p.match_type, tuple(sorted(t.lower() for t in p.targets)), p.outbound_remark, p.target_client)
                for p in self.routing_policies
            }
            for name, mtype, targets, remark, tclient, enabled, network in parsed_policies:
                sig = (mtype, tuple(sorted(t.lower() for t in targets)), remark, tclient)
                if sig in existing_pol_sigs:
                    continue
                self.routing_policies.append(
                    RoutingPolicy(
                        name=name,
                        match_type=mtype,
                        targets=targets,
                        outbound_remark=remark,
                        target_client=tclient,
                        enabled=enabled,
                        network=network,
                    )
                )
                existing_pol_sigs.add(sig)
                added_policies += 1

            if dl_update is not None:
                self.download_routing.mode = dl_update["mode"]
                self.download_routing.route_bittorrent_direct = dl_update["route_bittorrent_direct"]
                known_apps = {a.exe_name.lower() for a in self.download_routing.apps}
                for a in dl_update["apps"]:
                    if a.exe_name.lower() not in known_apps:
                        self.download_routing.apps.append(a)
                        known_apps.add(a.exe_name.lower())
                known_dd = {d.domain.lower() for d in self.download_routing.download_domains}
                for d in dl_update["doms"]:
                    if d.domain.lower() not in known_dd:
                        self.download_routing.download_domains.append(d)
                        known_dd.add(d.domain.lower())
                ensure_default_apps(self.download_routing)
                dl_updated = True

            self.save()
        return added_rules, added_policies, dl_updated

    def import_rules(self, content: str) -> tuple[int, int, list[str]]:
        """Import JSON or newline/comma-separated domain list. Returns (added, skipped, errors)."""
        text = content.strip().lstrip("\ufeff")
        items: list[dict[str, Any]] = []
        if text.startswith("{") or text.startswith("["):
            parsed = json.loads(text)
            raw_list = parsed.get("rules", []) if isinstance(parsed, dict) else parsed
            for entry in raw_list:
                if isinstance(entry, str):
                    items.append({"domain": entry})
                elif isinstance(entry, dict) and "domain" in entry:
                    items.append(entry)
        else:
            from vpn_bypass_manager.core.validator import parse_domain_batch

            for token in parse_domain_batch(text):
                items.append({"domain": token})

        added = 0
        skipped = 0
        errors: list[str] = []
        for item in items:
            try:
                self.add_rule(
                    raw_domain=str(item["domain"]),
                    include_subdomains=bool(item.get("include_subdomains", True)),
                    label=str(item.get("label", "")),
                    enabled=bool(item.get("enabled", True)),
                )
                added += 1
            except ValueError as exc:
                msg = str(exc)
                if "قبلاً" in msg:
                    skipped += 1
                else:
                    errors.append(f"{item.get('domain')}: {msg}")
        return added, skipped, errors
