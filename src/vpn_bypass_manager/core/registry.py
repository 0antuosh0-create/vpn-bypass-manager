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
        self.operations: list[OperationLogEntry] = []
        self.migrated_initial: bool = False
        self.load_warning: str = ""
        self.load()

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
            self.operations = []
            self.migrated_initial = False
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
            self.operations = []
            self.migrated_initial = False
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
        self.operations = [
            OperationLogEntry.from_dict(op)
            for op in raw.get("operations", [])
            if isinstance(op, dict) and op.get("timestamp")
        ]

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
                "operations": [op.to_dict() for op in self.operations[-200:]],
            }

    def save(self) -> None:
        with self._lock:
            atomic_write_json(self.registry_path, self.to_dict())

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
            self.migrated_initial = bool(raw.get("migrated_initial", True))
            self.save()

    # ── User Domain Rules CRUD ─────────────────────────────────────────────

    def get_rule(self, rule_id: str) -> DomainRule | None:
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
            self.save()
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

            rule.domain = val.normalized
            rule.include_subdomains = include_subdomains
            rule.label = label.strip()
            rule.enabled = enabled
            rule.updated_at = utc_now_iso()
            self.save()
            return rule

    def toggle_rule(self, rule_id: str, enabled: bool | None = None) -> DomainRule:
        with self._lock:
            rule = self.get_rule(rule_id)
            if not rule:
                raise KeyError("قانون موردنظر پیدا نشد.")
            rule.enabled = (not rule.enabled) if enabled is None else enabled
            rule.updated_at = utc_now_iso()
            self.save()
            return rule

    def remove_rule(self, rule_id: str) -> DomainRule:
        with self._lock:
            for idx, rule in enumerate(self.rules):
                if rule.id == rule_id:
                    removed = self.rules.pop(idx)
                    self.save()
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
            self.save()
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
            pol.name = name.strip() or remark
            pol.match_type = mtype
            pol.targets = norm_targets
            pol.outbound_remark = remark
            pol.target_client = tclient
            pol.enabled = bool(enabled)
            pol.network = network.strip() or "tcp,udp"
            pol.updated_at = utc_now_iso()
            self.save()
            return pol

    def toggle_policy(self, policy_id: str, enabled: bool | None = None) -> RoutingPolicy:
        with self._lock:
            pol = self.get_policy(policy_id)
            if not pol:
                raise KeyError("سیاست مسیریابی موردنظر پیدا نشد.")
            pol.enabled = (not pol.enabled) if enabled is None else bool(enabled)
            pol.updated_at = utc_now_iso()
            self.save()
            return pol

    def remove_policy(self, policy_id: str) -> RoutingPolicy:
        with self._lock:
            for idx, pol in enumerate(self.routing_policies):
                if pol.id == policy_id:
                    removed = self.routing_policies.pop(idx)
                    self.save()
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
