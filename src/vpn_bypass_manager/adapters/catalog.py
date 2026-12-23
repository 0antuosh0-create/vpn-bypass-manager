"""Honest detection-only adapters for other installed VPN clients on Windows 11."""

from __future__ import annotations

import os
from pathlib import Path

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
    DownloadAppRule,
)


class _ReadOnlyClientAdapter(VpnClientAdapter):
    """Base for clients whose detection works accurately, without modifying their config."""

    supports_domain_bypass = False

    def __init__(
        self,
        client_id: str,
        display_name: str,
        detect_paths: list[Path],
        process_names: list[str],
        service_names: list[str],
        note: str,
    ) -> None:
        self.client_id = client_id
        self.display_name = display_name
        self._detect_paths = detect_paths
        self._process_names = process_names
        self._service_names = service_names
        self._note = note

    def get_backup_targets(self) -> list[tuple[str, Path]]:
        return []

    def read_rules(self, managed_domains: set[str] | None = None) -> list[ClientRuleEntry]:
        return []

    def apply_rules(
        self,
        enabled_rules: list[DomainRule],
        previously_managed: set[str],
        download_apps: list[DownloadAppRule] | None = None,
        previously_managed_apps: set[str] | None = None,
        route_bittorrent_direct: bool = False,
        previously_managed_bittorrent: bool = False,
    ) -> ClientSyncResult:
        return ClientSyncResult(
            client_id=self.client_id,
            display_name=self.display_name,
            success=True,
            skipped=True,
            message=f"{self.display_name} در حالت شناسایی فقط‌خواندنی است و تغییری در تنظیمات آن داده نشد.",
        )

    def get_status(
        self,
        managed_domains: set[str] | None = None,
        process_snapshot: dict[str, list[int]] | None = None,
    ) -> ClientStatus:
        found_path = next((p for p in self._detect_paths if p.exists()), None)
        installed = found_path is not None
        pids = find_running_pids(self._process_names, process_snapshot=process_snapshot)
        proc_running = any(bool(v) for v in pids.values())
        svc_running = any(is_service_running(s) for s in self._service_names)
        running = proc_running or svc_running

        return ClientStatus(
            client_id=self.client_id,
            display_name=self.display_name,
            installed=installed,
            running=running,
            connected=False,
            supports_domain_bypass=False,
            active_mode="فقط‌خواندنی",
            install_path=str(found_path) if found_path else "",
            config_path="",
            managed_rule_count=0,
            total_direct_rule_count=0,
            in_sync=True,
            notes=self._note if installed else "نصب‌شده یافت نشد.",
        )


def get_readonly_adapters() -> list[VpnClientAdapter]:
    """Return detection-only adapters for Happ, Karing, Lantern, V2RayDAR, and WireSock."""
    local_app = Path(os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local"))
    roaming_app = Path(os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming"))

    return [
        _ReadOnlyClientAdapter(
            client_id="happ",
            display_name="Happ",
            detect_paths=[local_app / "Happ", Path("C:/Program Files/Happ")],
            process_names=["happ.exe", "happd.exe"],
            service_names=["HappService"],
            note="شناسایی شد (پیکربندی sing-box) — هنوز برای همگام‌سازی خودکار فعال نشده و دست‌نخورده است.",
        ),
        _ReadOnlyClientAdapter(
            client_id="karing",
            display_name="Karing",
            detect_paths=[Path("C:/Program Files/Karing"), roaming_app / "karing" / "karing"],
            process_names=["karing.exe", "karingService.exe"],
            service_names=["karingService"],
            note="شناسایی شد — همگام‌سازی خودکار برای Karing در این نسخه غیرفعال است.",
        ),
        _ReadOnlyClientAdapter(
            client_id="lantern",
            display_name="Lantern",
            detect_paths=[Path("C:/Program Files/Lantern"), roaming_app / "Lantern"],
            process_names=["LanternSvc.exe", "lantern.exe"],
            service_names=[],
            note="شناسایی شد — Lantern لیست استثنای دامنه کاربرمحور پشتیبانی‌شده ندارد؛ دست‌نخورده است.",
        ),
        _ReadOnlyClientAdapter(
            client_id="v2raydar",
            display_name="V2RayDAR",
            detect_paths=[local_app / "V2RayDAR"],
            process_names=["V2RayDAR.exe"],
            service_names=[],
            note="شناسایی شد — همگام‌سازی خودکار برای V2RayDAR در این نسخه غیرفعال است.",
        ),
        _ReadOnlyClientAdapter(
            client_id="wiresock",
            display_name="WireSock Secure Connect",
            detect_paths=[
                Path("C:/Program Files/WireSock Secure Connect"),
                local_app / "WireSock Foundation" / "WireSock Secure Connect",
            ],
            process_names=["wiresock-client.exe", "WireSockUI.exe"],
            service_names=[],
            note="شناسایی شد — WireSock بر پایه AllowedIPs/پروسه کار می‌کند و مسیریابی دامنه‌ای بومی ندارد.",
        ),
    ]
