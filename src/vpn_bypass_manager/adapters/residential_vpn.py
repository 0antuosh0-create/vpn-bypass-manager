"""Read-only, Dual-TUN-conflict-aware adapter for Residential VPN (Flutter + Rust SDK).

Strictly never reads, parses, or modifies ``sdk.db`` / ``sdk-id.db`` or ``settings.json``
until ``bypassHosts`` element format and live reload behavior are explicitly verified.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from vpn_bypass_manager.adapters.base import VpnClientAdapter, find_running_pids
from vpn_bypass_manager.core.models import (
    ClientRuleEntry,
    ClientStatus,
    ClientSyncResult,
    DomainRule,
    DownloadAppRule,
)
from vpn_bypass_manager.core.traffic_monitor import _IGNORE_KEYWORDS

# Keywords identifying adapters owned by OTHER VPN clients (never claim these as Residential VPN)
_OTHER_CLIENT_TUN_KEYWORDS = (
    "xray",
    "sing",
    "v2ray",
    "pattn",
    "aether",
    "arman",
    "happ",
    "karing",
    "hiddify",
    "wiresock",
    "lantern",
    "v2raydar",
    "openvpn",
    "tap-windows",
    "tailscale",
    "zerotier",
    "warp",
    "cloudflare",
    "proton",
    "nord",
    "mullvad",
    "expressvpn",
    "surfshark",
    "cyberghost",
    "anyconnect",
    "fortinet",
    "clash",
    "nekobox",
)

_RESIDENTIAL_EXACT_KEYWORDS = ("residential", "rvpn", "zeus")
# Strict word-boundary regex so OS adapters like "Microsoft Teredo Tunneling Adapter" never match "tun"
_GENERIC_TUN_RE = re.compile(r"\b(?:wintun|wireguard|tun\d*)\b", re.IGNORECASE)
_COUNTRY_RE = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{1,4})?$")

_META_CACHE: tuple[float, dict[str, str]] | None = None
_META_CACHE_TTL_S = 10.0


def _default_install_exe() -> Path:
    local_app = Path(os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local"))
    return local_app / "ResidentialVpn" / "current" / "residential_vpn.exe"


def _default_settings_path() -> Path:
    roaming_app = Path(os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming"))
    return roaming_app / "Residential VPN" / "Residential VPN" / "settings.json"


def invalidate_meta_cache() -> None:
    """Clear the cached winreg adapter descriptions so rapid adapter changes are observed immediately."""
    global _META_CACHE
    _META_CACHE = None


def _cached_adapter_descriptions() -> dict[str, str]:
    """Briefly cache winreg adapter descriptions so idle sdk-agent polling stays <3 ms."""
    global _META_CACHE
    now = time.monotonic()
    if _META_CACHE is not None and (now - _META_CACHE[0]) < _META_CACHE_TTL_S:
        return _META_CACHE[1]
    from vpn_bypass_manager.core.traffic_monitor import query_windows_adapter_metadata

    meta = query_windows_adapter_metadata(timeout_s=2.0)
    desc_map = {name: info.description for name, info in meta.items()}
    _META_CACHE = (now, desc_map)
    return desc_map


def _detect_residential_tun_iface(active_ifaces: list[tuple[str, str]] | None = None) -> str:
    """Return the active Wintun/WireGuard adapter alias belonging to Residential VPN, if any.

    Each item in ``active_ifaces`` is ``(alias, description)`` for currently UP adapters.
    Explicitly ignores Windows pseudo/virtual adapters (Teredo, WSL, Hyper-V, VMware, etc.)
    and adapters owned by other VPN clients so an idle ``sdk-agent.exe`` never triggers a
    false Dual-TUN conflict.
    """
    if active_ifaces is None:
        try:
            import psutil

            stats = psutil.net_if_stats() or {}
            desc_map = _cached_adapter_descriptions()
            active_ifaces = [
                (name, desc_map.get(name, ""))
                for name, st in stats.items()
                if st.isup
            ]
        except Exception:
            return ""

    filtered: list[tuple[str, str, str]] = []
    for alias, desc in active_ifaces:
        combined = f"{alias} {desc}".lower()
        if any(k in combined for k in _IGNORE_KEYWORDS):
            continue
        filtered.append((alias, desc, combined))

    # First pass: explicit Residential VPN adapter match
    for alias, _desc, combined in filtered:
        if any(k in combined for k in _RESIDENTIAL_EXACT_KEYWORDS):
            return alias

    # Second pass: generic Wintun/WireGuard/tunN adapter not owned by another known VPN client
    for alias, _desc, combined in filtered:
        if any(k in combined for k in _OTHER_CLIENT_TUN_KEYWORDS):
            continue
        if _GENERIC_TUN_RE.search(combined):
            return alias
    return ""


class ResidentialVpnAdapter(VpnClientAdapter):
    """Detection and Dual-TUN conflict-aware adapter for Residential VPN (v1.0.13+).

    Kept strictly read-only because:
      1. ``sdk.db`` / ``sdk-id.db`` are opaque Rust SDK databases (never touched).
      2. ``sdk-agent.exe`` exposes no user-configurable local SOCKS5/HTTP proxy port.
      3. ``settings.json`` ``bypassHosts`` element format is not yet verified with a live rule.
    """

    client_id = "residential_vpn"
    display_name = "Residential VPN"
    supports_domain_bypass = False
    supports_process_bypass = False

    def __init__(
        self,
        install_exe: Path | None = None,
        settings_path: Path | None = None,
    ) -> None:
        self._install_exe = install_exe
        self._settings_path = settings_path

    @property
    def install_exe(self) -> Path:
        return self._install_exe if self._install_exe is not None else _default_install_exe()

    @property
    def settings_path(self) -> Path:
        return self._settings_path if self._settings_path is not None else _default_settings_path()

    def _read_last_country(self) -> str:
        """Read non-secret ``lastCountry`` hint from settings.json (never writes, never reads SDK DBs)."""
        sp = self.settings_path
        if not sp.exists():
            return ""
        try:
            data = json.loads(sp.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict):
                raw = data.get("lastCountry")
                if isinstance(raw, str):
                    country = raw.strip().upper()
                    if _COUNTRY_RE.fullmatch(country):
                        return country
        except (OSError, json.JSONDecodeError, ValueError):
            pass
        return ""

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
            message=(
                "Residential VPN در حالت شناسایی و پایش تداخل TUN است؛ "
                "تا تأیید قالب bypassHosts تغییری در تنظیمات آن اعمال نمی‌شود."
            ),
        )

    def get_status(
        self,
        managed_domains: set[str] | None = None,
        process_snapshot: dict[str, list[int]] | None = None,
        active_ifaces: list[tuple[str, str]] | None = None,
    ) -> ClientStatus:
        exe = self.install_exe
        installed = exe.exists()
        pids = find_running_pids(
            ["residential_vpn.exe", "sdk-agent.exe"],
            process_snapshot=process_snapshot,
        )
        ui_running = bool(pids.get("residential_vpn.exe"))
        agent_running = bool(pids.get("sdk-agent.exe"))
        running = ui_running or agent_running

        tun_iface = ""
        if installed and running:
            tun_iface = _detect_residential_tun_iface(active_ifaces=active_ifaces)
        connected = bool(tun_iface)

        last_country = self._read_last_country() if installed else ""
        if installed:
            if connected:
                notes = (
                    f"تونل فعال روی رابط {tun_iface} شناسایی شد. "
                    "برای جلوگیری از تداخل مسیر و نشت DNS، هم‌زمان با v2rayN/PattN/Arman VPN متصل نکنید."
                )
            elif running:
                notes = (
                    "فرآیند Residential VPN / sdk-agent در حال اجراست (بدون تونل فعال). "
                    "فرمت bypassHosts هنوز تأیید نشده و sdk.db دست‌نخورده می‌ماند."
                )
            else:
                notes = (
                    "شناسایی شد (Flutter + Rust SDK، حالت فقط‌خواندنی و پایش تداخل TUN). "
                    "پروکسی محلی SOCKS5/HTTP مستقل و مسیریابی برنامه‌ای ندارد؛ sdk.db دست‌نخورده است."
                )
        else:
            notes = "نصب‌شده یافت نشد."

        return ClientStatus(
            client_id=self.client_id,
            display_name=self.display_name,
            installed=installed,
            running=running,
            connected=connected,
            supports_domain_bypass=False,
            supports_process_bypass=False,
            active_mode="TUN" if connected else "فقط‌خواندنی",
            install_path=str(exe.parent) if installed else "",
            config_path=str(self.settings_path) if (installed and self.settings_path.exists()) else "",
            active_profile_name=last_country,
            managed_rule_count=0,
            total_direct_rule_count=0,
            in_sync=True,
            notes=notes,
        )
