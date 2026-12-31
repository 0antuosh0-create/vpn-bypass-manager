"""Arman VPN adapter using local REST API when running and config.json when stopped."""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from vpn_bypass_manager.adapters.base import (
    VpnClientAdapter,
    find_running_pids,
    is_service_running,
)
from vpn_bypass_manager.core.models import (
    ClientRuleEntry,
    ClientStatus,
    ClientSyncResult,
    DomainRule,
    DomainVerifyResult,
    DownloadAppRule,
    VerificationStage,
)
from vpn_bypass_manager.core.registry import atomic_write_json

logger = logging.getLogger("vpn_bypass_manager.adapters.arman")

_MANAGED_PREFIXES = ("domain:", "full:")


def _default_arman_user_data() -> Path:
    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local_app) / "Programs" / "Arman VPN" / "user-data"


def _rule_token(rule: DomainRule) -> str:
    prefix = "domain:" if rule.include_subdomains else "full:"
    return f"{prefix}{rule.domain}"


def _parse_arman_entry(raw: str, managed_domains: set[str]) -> ClientRuleEntry | None:
    text = raw.strip()
    low = text.lower()
    if low.startswith("domain:"):
        dom = text[7:].strip().lower()
        return ClientRuleEntry(dom, True, text, is_managed=(dom in managed_domains))
    if low.startswith("full:"):
        dom = text[5:].strip().lower()
        return ClientRuleEntry(dom, False, text, is_managed=(dom in managed_domains))
    return None


def _extract_program_name(entry: Any) -> str:
    """Extract normalized exe filename from a tun.programs entry (string or dict)."""
    if isinstance(entry, str):
        return Path(entry.strip()).name.lower()
    if isinstance(entry, dict):
        for key in ("program", "name", "exe", "path"):
            val = entry.get(key)
            if isinstance(val, str) and val.strip():
                return Path(val.strip()).name.lower()
    return ""


class ArmanVpnAdapter(VpnClientAdapter):
    """Modular adapter for Arman VPN (v1.0.x) supporting domain and tun.programs bypass."""

    client_id = "arman_vpn"
    display_name = "Arman VPN"
    supports_domain_bypass = True
    supports_process_bypass = True

    def __init__(self, user_data_dir: Path | None = None, api_base: str | None = None) -> None:
        self.user_data_dir = user_data_dir or _default_arman_user_data()
        self.api_base_override = api_base
        self._last_api_error: str = ""
        self._dirty_core_pids: frozenset[int] | None = None

    @property
    def config_path(self) -> Path:
        return self.user_data_dir / "config.json"

    @property
    def token_path(self) -> Path:
        return self.user_data_dir / "local-api.token"

    def _read_config_disk(self) -> dict[str, Any] | None:
        if not self.config_path.exists():
            return None
        try:
            with open(self.config_path, "r", encoding="utf-8-sig") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            logger.warning("Failed reading Arman VPN config.json: %s", exc)
            return None

    def _get_api_base(self, cfg: dict[str, Any] | None = None) -> str:
        if self.api_base_override:
            return self.api_base_override.rstrip("/")
        listen = "127.0.0.1:10820"
        if cfg and isinstance(cfg.get("dashboard"), dict):
            listen = str(cfg["dashboard"].get("listen") or listen).strip()
        if listen.startswith(":"):
            listen = f"127.0.0.1{listen}"
        elif listen.startswith("0.0.0.0:"):
            listen = f"127.0.0.1:{listen.split(':', 1)[1]}"
        elif listen.startswith("[::]:"):
            listen = f"127.0.0.1:{listen.split(']:', 1)[1]}"
        return f"http://{listen}"

    def _api_request(
        self,
        method: str,
        endpoint: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 2.0,
        cfg: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Query Arman VPN local API using token in memory only (strictly loopback)."""
        from urllib.parse import urlparse

        self._last_api_error = ""
        if not self.token_path.exists():
            self._last_api_error = "فایل توکن API محلی یافت نشد."
            return None
        try:
            token = self.token_path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            self._last_api_error = f"خطا در خواندن توکن API محلی: {exc}"
            return None
        if not token:
            self._last_api_error = "توکن API محلی خالی است."
            return None

        if cfg is None and not self.api_base_override:
            cfg = self._read_config_disk()
        url = f"{self._get_api_base(cfg)}{endpoint}"
        parsed_url = urlparse(url)
        host = (parsed_url.hostname or "").lower()
        if parsed_url.scheme.lower() != "http" or host not in ("127.0.0.1", "localhost", "::1"):
            self._last_api_error = "آدرس API محلی غیر-loopback یا غیر-HTTP رد شد."
            logger.warning("Refused to send Arman VPN local token to unsafe URL: %s://%s", parsed_url.scheme, host)
            return None
        headers = {"X-Local-Token": token}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        # Never route loopback API requests through Windows system proxy
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8")
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="ignore").strip()
            except Exception:
                pass
            self._last_api_error = f"HTTP {exc.code}" + (f": {err_body[:240]}" if err_body else "")
            return None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            self._last_api_error = str(exc)
            return None

    def get_backup_targets(self) -> list[tuple[str, Path]]:
        return [(self.client_id, self.config_path)]

    def read_bypass_programs(self) -> list[str]:
        """Return normalized exe filenames currently listed in tun.programs."""
        cfg = self._read_config_disk()
        if not cfg:
            return []
        tun = cfg.get("tun")
        if not isinstance(tun, dict):
            return []
        progs = tun.get("programs") or []
        if not isinstance(progs, list):
            return []
        names: list[str] = []
        for entry in progs:
            name = _extract_program_name(entry)
            if name:
                names.append(name)
        return names

    def get_status(
        self,
        managed_domains: set[str] | None = None,
        process_snapshot: dict[str, list[int]] | None = None,
    ) -> ClientStatus:
        managed = managed_domains or set()
        cfg = self._read_config_disk()
        installed = self.config_path.exists()
        pids = find_running_pids(
            ["arman-vpn.exe", "arman-vpn-core.exe", "arman-vpn-tun.exe"],
            process_snapshot=process_snapshot,
        )
        running = bool(pids.get("arman-vpn-core.exe") or pids.get("arman-vpn.exe"))
        tun_svc_running = bool(pids.get("arman-vpn-tun.exe")) or is_service_running("ArmanVPNTun")

        connected = False
        active_mode = ""
        warnings: list[str] = []
        notes = ""

        if installed and cfg is None:
            warnings.append("فایل config.json موجود است اما ساختار JSON آن قابل خواندن نیست.")

        if cfg:
            active_mode = str(cfg.get("system_proxy", {}).get("mode", "tun")).upper()
        api_status = self._api_request("GET", "/api/status", timeout=1.0, cfg=cfg) if running else None
        api_routing = self._api_request("GET", "/api/routing", timeout=1.0, cfg=cfg) if api_status else None

        if api_status:
            running = True
            phase = api_status.get("state", {}).get("phase", "")
            connected = phase == "running"
            mode_val = api_status.get("system_proxy") or active_mode or "tun"
            active_mode = str(mode_val).upper()

        raw_list = cfg.get("routing", {}).get("direct", []) if cfg else []
        entries = [
            parsed
            for item in (raw_list or [])
            if (parsed := _parse_arman_entry(str(item), managed)) is not None
        ]
        managed_count = sum(1 for e in entries if e.is_managed)
        in_sync = False

        if cfg:
            routing = cfg.get("routing", {})
            routing_enabled = bool(routing.get("enabled", False))
            if managed and not routing_enabled:
                warnings.append("موتور مسیریابی در تنظیمات Arman VPN غیرفعال است.")
            if routing.get("region") == "ir" and routing_enabled:
                warnings.append("منطقه مسیریابی روی ir تنظیم شده است؛ ممکن است سایر سایت‌های ایرانی هم مستقیم باز شوند.")
            if api_routing and routing_enabled and not api_routing.get("active", False):
                err = api_routing.get("error") or "فایل‌های مسیریابی هنوز بارگذاری نشده‌اند."
                warnings.append(f"مسیریابی در کلاینت فعال نشده است: {err}")

            if not managed:
                in_sync = True
            else:
                configured_domains = {e.domain for e in entries}
                in_sync = routing_enabled and managed.issubset(configured_domains)

        if installed and not running and tun_svc_running:
            self._dirty_core_pids = None
            notes = "کلاینت Arman VPN خاموش است (سرویس ArmanVPNTun در پس‌زمینه آماده است)."
        elif not installed:
            self._dirty_core_pids = None
            notes = "فایل config.json یافت نشد."
        elif not running:
            self._dirty_core_pids = None
            notes = "کلاینت نصب شده است؛ تغییرات در فایل پیکربندی ذخیره می‌شوند."
        elif running and not api_status:
            notes = "فرآیند در حال اجراست اما API محلی پاسخ نمی‌دهد."
        elif connected:
            notes = "متصل و آماده همگام‌سازی زنده از طریق API محلی."
        else:
            notes = "کلاینت نصب شده است؛ تغییرات در فایل پیکربندی ذخیره می‌شوند."

        restart_required = False
        if self._dirty_core_pids is not None:
            cur_pids = frozenset(pids.get("arman-vpn-core.exe", []) + pids.get("arman-vpn.exe", []))
            if not cur_pids or not (cur_pids & self._dirty_core_pids):
                # Process exited or restarted -> dirty disk config is now loaded (or offline)
                self._dirty_core_pids = None
            else:
                restart_required = True
                warnings.append(
                    "تنظیمات در config.json ذخیره شده‌اند اما Arman VPN هنوز با فرآیند قبلی فعال است؛ برای اعمال زنده راه‌اندازی مجدد کنید."
                )

        return ClientStatus(
            client_id=self.client_id,
            display_name=self.display_name,
            installed=installed,
            running=running,
            connected=connected,
            supports_domain_bypass=True,
            supports_process_bypass=True,
            active_mode=active_mode,
            install_path=str(self.user_data_dir.parent),
            config_path=str(self.config_path),
            managed_rule_count=managed_count,
            total_direct_rule_count=len(raw_list or []),
            in_sync=in_sync,
            restart_required=restart_required,
            warnings=warnings,
            notes=notes,
        )

    def read_rules(self, managed_domains: set[str] | None = None) -> list[ClientRuleEntry]:
        managed = managed_domains or set()
        cfg = self._read_config_disk()
        if not cfg:
            return []
        raw_list = cfg.get("routing", {}).get("direct") or []
        results: list[ClientRuleEntry] = []
        for item in raw_list:
            parsed = _parse_arman_entry(str(item), managed)
            if parsed:
                results.append(parsed)
        return results

    def apply_rules(
        self,
        enabled_rules: list[DomainRule],
        previously_managed: set[str],
        download_apps: list[DownloadAppRule] | None = None,
        previously_managed_apps: set[str] | None = None,
        route_bittorrent_direct: bool = False,
        previously_managed_bittorrent: bool = False,
    ) -> ClientSyncResult:
        if not self.config_path.exists():
            return ClientSyncResult(
                client_id=self.client_id,
                display_name=self.display_name,
                success=False,
                skipped=True,
                message="Arman VPN روی سیستم پیدا نشد.",
            )

        # Prefer live GET /api/settings when core is running so we never overwrite in-memory settings
        live_settings = self._api_request("GET", "/api/settings", timeout=2.5)
        used_api = live_settings is not None and isinstance(live_settings.get("config"), dict)
        cfg = live_settings["config"] if used_api else self._read_config_disk()
        if not cfg:
            return ClientSyncResult(
                client_id=self.client_id,
                display_name=self.display_name,
                success=False,
                message="خواندن تنظیمات Arman VPN ممکن نشد.",
            )

        if not isinstance(cfg.get("routing"), dict):
            cfg["routing"] = {}
        routing = cfg["routing"]
        existing_direct = [str(x).strip() for x in (routing.get("direct") or []) if str(x).strip()]

        # If routing was previously disabled and defaulted to "ir" country-wide list,
        # switch region to "" (None - only private networks) so unrelated .ir sites remain on VPN.
        was_enabled = bool(routing.get("enabled", False))
        if not was_enabled and routing.get("region") == "ir" and enabled_rules:
            routing["region"] = ""
            existing_direct = [
                x for x in existing_direct
                if x not in ("geosite:ir", "ext:iran.dat:ir", "geoip:ir")
            ]

        desired_tokens = [_rule_token(r) for r in enabled_rules]
        desired_domains = {r.domain for r in enabled_rules}
        tokens_to_remove = previously_managed | desired_domains

        preserved: list[str] = []
        for entry in existing_direct:
            parsed = _parse_arman_entry(entry, tokens_to_remove)
            if parsed and parsed.domain in tokens_to_remove:
                continue
            if entry not in preserved:
                preserved.append(entry)

        new_direct = preserved + [t for t in desired_tokens if t not in preserved]
        routing["direct"] = new_direct
        if enabled_rules:
            routing["enabled"] = True

        # Update tun.programs for download manager bypass (TCP + UDP)
        warnings: list[str] = []
        desired_apps = download_apps or []
        prev_app_names = {x.lower() for x in (previously_managed_apps or set())}
        desired_app_names = {a.exe_name.lower() for a in desired_apps}
        apps_to_remove = prev_app_names | desired_app_names

        if not isinstance(cfg.get("tun"), dict):
            cfg["tun"] = {}
        tun = cfg["tun"]
        existing_programs = tun.get("programs") if isinstance(tun.get("programs"), list) else []
        try:
            cfg_version = int(cfg.get("version", 1) or 1)
        except (TypeError, ValueError):
            cfg_version = 1
        use_program_objects = cfg_version >= 2 or any(isinstance(e, dict) for e in existing_programs)

        preserved_programs: list[Any] = []
        seen_names: set[str] = set()
        for entry in existing_programs:
            ename = _extract_program_name(entry)
            if not ename or ename in apps_to_remove or ename in seen_names:
                continue
            seen_names.add(ename)
            if use_program_objects and isinstance(entry, str):
                # Auto-migrate legacy string entries to Arman VPN v2 TunProgram objects
                preserved_programs.append({"name": entry.strip()})
            else:
                preserved_programs.append(entry)

        new_programs = list(preserved_programs)
        for app in desired_apps:
            if app.exe_name.lower() in seen_names:
                continue
            new_programs.append({"name": app.exe_name} if use_program_objects else app.exe_name)
            seen_names.add(app.exe_name.lower())

        if existing_programs or desired_apps or prev_app_names:
            tun["programs"] = new_programs

        if route_bittorrent_direct:
            warnings.append(
                "Arman VPN از قانون پروتکل BitTorrent به‌صورت بومی پشتیبانی نمی‌کند؛ "
                "برای ترافیک تورنت، برنامه تورنت (مثل qBittorrent) در فهرست برنامه‌های دانلود فعال باشد."
            )

        active_mode = str(cfg.get("system_proxy", {}).get("mode", "tun")).lower()
        if desired_apps and active_mode != "tun":
            warnings.append(
                "Arman VPN در حالت TUN نیست؛ استثنای برنامه‌های دانلود (tun.programs) فقط در حالت TUN عمل می‌کند."
            )

        restart_required = False

        if used_api:
            res = self._api_request(
                "PUT",
                "/api/settings",
                payload={"config": cfg, "dashboard_password": None},
                timeout=6.0,
            )
            if res is None or not res.get("saved"):
                err_detail = f" ({self._last_api_error})" if self._last_api_error else ""
                return ClientSyncResult(
                    client_id=self.client_id,
                    display_name=self.display_name,
                    success=False,
                    message=f"ذخیره تنظیمات از طریق API محلی Arman VPN ناموفق بود{err_detail}.",
                )
            proxy_restarted = bool(res.get("proxy_restarted", False))
            self._dirty_core_pids = None
            restart_required = False
            for _ in range(4):
                rt = self._api_request("GET", "/api/routing", timeout=1.5, cfg=cfg)
                if rt and (rt.get("active") or not rt.get("updating")):
                    if routing.get("enabled") and not rt.get("active"):
                        warnings.append(rt.get("error") or "فهرست‌های مسیریابی در حال بارگذاری هستند.")
                    break
                time.sleep(0.15)
            msg = (
                "تنظیمات به‌صورت زنده روی Arman VPN اعمال شد و هسته آن به‌صورت خودکار مجدداً راه‌اندازی شد."
                if proxy_restarted
                else "تنظیمات به‌صورت زنده روی Arman VPN اعمال و ذخیره شد."
            )
        else:
            atomic_write_json(self.config_path, cfg)
            pids = find_running_pids(["arman-vpn.exe", "arman-vpn-core.exe"])
            running_pids = frozenset(pids.get("arman-vpn.exe", []) + pids.get("arman-vpn-core.exe", []))
            if running_pids:
                self._dirty_core_pids = running_pids
                restart_required = True
                err_hint = f" ({self._last_api_error})" if self._last_api_error else ""
                warnings.append(
                    f"Arman VPN در حال اجراست اما API محلی پاسخ نداد{err_hint}؛ تغییرات در فایل ذخیره شدند و برای اعمال زنده باید Arman VPN را مجدداً راه‌اندازی کنید."
                )
                msg = "تنظیمات در config.json ذخیره شد؛ به‌دلیل عدم پاسخ API محلی، راه‌اندازی مجدد Arman VPN لازم است."
            else:
                self._dirty_core_pids = None
                msg = "تنظیمات در فایل config.json ذخیره شد (در راه‌اندازی بعدی Arman VPN اعمال می‌شود)."

        logger.info(
            "Arman VPN synced %d domain rules and %d download apps (via_api=%s)",
            len(enabled_rules),
            len(desired_apps),
            used_api,
        )
        return ClientSyncResult(
            client_id=self.client_id,
            display_name=self.display_name,
            success=True,
            restart_required=restart_required,
            message=msg,
            warnings=warnings,
            modified_files=[str(self.config_path)],
        )

    def test_routing_target(self, target: str) -> dict[str, Any] | None:
        """Call Arman VPN's POST /api/routing/test to confirm how the core classifies a host."""
        return self._api_request("POST", "/api/routing/test", payload={"target": target}, timeout=3.0)

    def test_dns_target(self, domain: str) -> dict[str, Any] | None:
        """Call Arman VPN's POST /api/dns/test when available."""
        return self._api_request("POST", "/api/dns/test", payload={"domain": domain}, timeout=3.0)

    def get_active_connections(self) -> list[dict[str, Any]]:
        res = self._api_request("GET", "/api/connections", timeout=2.5)
        if not res:
            return []
        return list(res.get("connections", []))

    def verify_domain(
        self,
        rule: DomainRule,
        check_live_route: bool = False,
    ) -> DomainVerifyResult:
        cfg = self._read_config_disk()
        if not cfg:
            return DomainVerifyResult(
                domain=rule.domain,
                client_id=self.client_id,
                stage=VerificationStage.FAILED,
                summary="فایل پیکربندی Arman VPN یافت نشد یا قابل خواندن نیست.",
            )

        routing = cfg.get("routing", {})
        expected = _rule_token(rule)
        expected_low = expected.lower()
        direct_list_low = [str(x).strip().lower() for x in (routing.get("direct") or [])]
        saved = bool(routing.get("enabled")) and expected_low in direct_list_low

        if not saved:
            return DomainVerifyResult(
                domain=rule.domain,
                client_id=self.client_id,
                stage=VerificationStage.FAILED if rule.enabled else VerificationStage.NOT_CHECKED,
                saved_in_config=False,
                summary="قانون در پیکربندی Arman VPN ثبت نشده است.",
            )

        rt = self._api_request("GET", "/api/routing", timeout=2.0)
        if rt is None:
            return DomainVerifyResult(
                domain=rule.domain,
                client_id=self.client_id,
                stage=VerificationStage.SAVED_ONLY,
                saved_in_config=True,
                loaded_by_client=None,
                summary="در فایل ذخیره شده است؛ برای بررسی زنده، Arman VPN باید در حال اجرا باشد.",
            )

        if not rt.get("active"):
            return DomainVerifyResult(
                domain=rule.domain,
                client_id=self.client_id,
                stage=VerificationStage.SAVED_ONLY,
                saved_in_config=True,
                loaded_by_client=False,
                summary="در فایل ذخیره شده، اما موتور مسیریابی هنوز فعال نیست.",
                details=str(rt.get("error") or ""),
            )

        test_main = self.test_routing_target(rule.domain)
        loaded_ok = bool(test_main and test_main.get("route") == "direct")
        sub_matched: bool | None = None
        if rule.include_subdomains:
            test_sub = self.test_routing_target(f"sub-check.{rule.domain}")
            sub_matched = bool(test_sub and test_sub.get("route") == "direct")

        test_ctrl = self.test_routing_target("example.com")
        unrelated_via_vpn = bool(test_ctrl and test_ctrl.get("route") == "proxy")

        if not loaded_ok or (rule.include_subdomains and sub_matched is False):
            return DomainVerifyResult(
                domain=rule.domain,
                client_id=self.client_id,
                stage=VerificationStage.FAILED,
                saved_in_config=True,
                loaded_by_client=False,
                subdomain_matched=sub_matched,
                unrelated_via_vpn=unrelated_via_vpn,
                summary="قانون ذخیره شده اما Arman VPN آن را به‌عنوان مسیر مستقیم شناسایی نکرد.",
                details=json.dumps(test_main or {}, ensure_ascii=False),
            )

        return DomainVerifyResult(
            domain=rule.domain,
            client_id=self.client_id,
            stage=VerificationStage.LOADED_BY_CLIENT,
            saved_in_config=True,
            loaded_by_client=True,
            subdomain_matched=sub_matched,
            unrelated_via_vpn=unrelated_via_vpn,
            summary="قانون در موتور مسیریابی Arman VPN بارگذاری و تأیید شد.",
            details=f"rule={test_main.get('rule', expected)}",
        )

    def can_restart_safely(self) -> tuple[bool, str]:
        if self._api_request("GET", "/api/status", timeout=2.0) is not None:
            return (True, "سرویس هسته Arman VPN از طریق API محلی قابل راه‌اندازی مجدد است.")
        return (False, "API محلی Arman VPN در دسترس نیست.")

    def restart_client(self) -> tuple[bool, str]:
        res = self._api_request("POST", "/api/proxy/restart", payload={}, timeout=5.0)
        if res is not None:
            return (True, "درخواست راه‌اندازی مجدد هسته Arman VPN ارسال شد.")
        err = f" ({self._last_api_error})" if self._last_api_error else ""
        return (False, f"ارسال درخواست راه‌اندازی مجدد به Arman VPN ناموفق بود{err}.")
