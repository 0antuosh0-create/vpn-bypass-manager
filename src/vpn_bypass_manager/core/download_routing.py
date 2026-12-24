"""Download manager discovery, validation, and preset catalog for download traffic routing."""

from __future__ import annotations

import os
import re
from pathlib import Path

from vpn_bypass_manager.core.models import DomainRule, DownloadAppRule, DownloadRoutingConfig

_EXE_NAME_RE = re.compile(r"^[A-Za-z0-9._ -]+\.exe$", re.IGNORECASE)

# Processes that should never be added as download managers because bypassing them affects the whole OS or browser
_DANGEROUS_OR_BROWSER_EXES = {
    "explorer.exe",
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "wininit.exe",
    "system",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "xray.exe",
    "p-xray-p.exe",
    "aether.exe",
    "sing-box.exe",
    "v2rayn.exe",
    "pattn.exe",
    "arman-vpn.exe",
    "arman-vpn-core.exe",
    "arman-vpn-tun.exe",
}


def _env_path(key: str, fallback: str) -> Path:
    return Path(os.environ.get(key) or fallback)


def _builtin_catalog_defs() -> list[tuple[str, str, bool, list[Path]]]:
    """Return (exe_name, display_name, default_enabled, candidate_paths)."""
    pf = _env_path("ProgramFiles", r"C:\Program Files")
    pfx86 = _env_path("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local_app = _env_path("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
    roaming_app = _env_path("APPDATA", str(Path.home() / "AppData" / "Roaming"))
    win_sys = _env_path("SystemRoot", r"C:\Windows") / "System32"

    return [
        (
            "IDMan.exe",
            "Internet Download Manager (IDM)",
            True,
            [
                pfx86 / "Internet Download Manager" / "IDMan.exe",
                pf / "Internet Download Manager" / "IDMan.exe",
            ],
        ),
        (
            "fdm.exe",
            "Free Download Manager (FDM)",
            True,
            [
                pf / "Softdeluxe" / "Free Download Manager" / "fdm.exe",
                local_app / "Programs" / "Softdeluxe" / "Free Download Manager" / "fdm.exe",
            ],
        ),
        (
            "qbittorrent.exe",
            "qBittorrent",
            True,
            [
                pf / "qBittorrent" / "qbittorrent.exe",
                pfx86 / "qBittorrent" / "qbittorrent.exe",
            ],
        ),
        (
            "JDownloader2.exe",
            "JDownloader 2",
            True,
            [
                local_app / "JDownloader 2.0" / "JDownloader2.exe",
                pfx86 / "JDownloader" / "JDownloader2.exe",
                pf / "JDownloader" / "JDownloader2.exe",
            ],
        ),
        (
            "aria2c.exe",
            "aria2 (CLI)",
            True,
            [
                pf / "aria2" / "aria2c.exe",
                local_app / "Microsoft" / "WinGet" / "Links" / "aria2c.exe",
            ],
        ),
        (
            "Motrix.exe",
            "Motrix",
            True,
            [
                local_app / "Programs" / "Motrix" / "Motrix.exe",
                pf / "Motrix" / "Motrix.exe",
            ],
        ),
        (
            "uTorrent.exe",
            "uTorrent",
            True,
            [
                roaming_app / "uTorrent" / "uTorrent.exe",
                pfx86 / "uTorrent" / "uTorrent.exe",
            ],
        ),
        (
            "BitTorrent.exe",
            "BitTorrent",
            True,
            [
                roaming_app / "BitTorrent" / "BitTorrent.exe",
                pfx86 / "BitTorrent" / "BitTorrent.exe",
            ],
        ),
        (
            "xdm.exe",
            "Xtreme Download Manager (XDM)",
            True,
            [
                pf / "Xtreme Download Manager" / "xdm.exe",
                pfx86 / "Xtreme Download Manager" / "xdm.exe",
            ],
        ),
        (
            "EagleGet.exe",
            "EagleGet",
            True,
            [
                pfx86 / "EagleGet" / "EagleGet.exe",
                pf / "EagleGet" / "EagleGet.exe",
            ],
        ),
        (
            "curl.exe",
            "curl (CLI — اختیاری)",
            False,
            [
                pf / "curl" / "bin" / "curl.exe",
                win_sys / "curl.exe",
            ],
        ),
        (
            "wget.exe",
            "wget (CLI — اختیاری)",
            False,
            [
                pf / "GnuWin32" / "bin" / "wget.exe",
                local_app / "Microsoft" / "WinGet" / "Links" / "wget.exe",
            ],
        ),
    ]


# Optional Iranian/common download sites (NEVER auto-enabled; user chooses explicitly)
OPTIONAL_DOWNLOAD_DOMAIN_PRESETS: list[tuple[str, str]] = [
    ("soft98.ir", "سافت ۹۸"),
    ("p30download.ir", "پی‌سی دانلود"),
    ("downloadha.com", "دانلودها"),
    ("yasdl.com", "یاس دانلود"),
    ("sarzamindownload.com", "سرزمین دانلود"),
    ("download.ir", "دانلود دات آی‌آر"),
    ("par30games.net", "پارسی گیمز"),
    ("dlfox.com", "دی‌ال فاکس"),
]


_PATH_CACHE: dict[str, tuple[float, str]] = {}
_PATH_CACHE_TTL_S = 60.0


def discover_installed_path(exe_name: str, custom_path: str = "", use_cache: bool = True) -> str:
    """Return existing absolute path for a download manager executable, cached briefly for UI smoothness."""
    import time

    cache_key = f"{exe_name.lower()}|{custom_path}"
    now = time.monotonic()
    if use_cache:
        cached = _PATH_CACHE.get(cache_key)
        if cached and (now - cached[0]) < _PATH_CACHE_TTL_S:
            return cached[1]

    result = ""
    if custom_path:
        cp = Path(custom_path)
        if cp.exists() and cp.is_file():
            result = str(cp)
    if not result:
        exe_lower = exe_name.lower()
        for name, _disp, _en, paths in _builtin_catalog_defs():
            if name.lower() == exe_lower:
                for p in paths:
                    if p.exists() and p.is_file():
                        result = str(p)
                        break
                break
    _PATH_CACHE[cache_key] = (now, result)
    return result


def build_default_download_apps() -> list[DownloadAppRule]:
    """Build initial list of known download managers with auto-detected paths."""
    apps: list[DownloadAppRule] = []
    for exe_name, display_name, default_enabled, paths in _builtin_catalog_defs():
        found = next((str(p) for p in paths if p.exists() and p.is_file()), "")
        apps.append(
            DownloadAppRule(
                exe_name=exe_name,
                display_name=display_name,
                enabled=default_enabled and bool(found),
                custom_path=found,
                is_builtin=True,
            )
        )
    return apps


def ensure_default_apps(config: DownloadRoutingConfig) -> bool:
    """Merge any newly supported built-in download apps into config without overwriting user choices."""
    existing = {a.exe_name.lower(): a for a in config.apps}
    changed = False
    for exe_name, display_name, default_enabled, paths in _builtin_catalog_defs():
        found = next((str(p) for p in paths if p.exists() and p.is_file()), "")
        key = exe_name.lower()
        if key not in existing:
            config.apps.append(
                DownloadAppRule(
                    exe_name=exe_name,
                    display_name=display_name,
                    enabled=default_enabled and bool(found),
                    custom_path=found,
                    is_builtin=True,
                )
            )
            changed = True
        elif not existing[key].custom_path and found:
            existing[key].custom_path = found
            changed = True
    return changed


def validate_exe_name_or_path(raw: str) -> tuple[bool, str, str, str]:
    """
    Validate user-supplied executable name or path.
    Returns (valid, exe_name, resolved_path, error_or_warning).
    """
    text = (raw or "").strip().strip('"')
    if not text:
        return (False, "", "", "نام یا مسیر فایل اجرایی (.exe) را وارد کنید.")

    resolved_path = ""
    if ("\\" in text) or ("/" in text):
        p = Path(text)
        exe_name = p.name
        if p.exists() and p.is_file():
            resolved_path = str(p)
    else:
        exe_name = text

    if not exe_name.lower().endswith(".exe"):
        exe_name = f"{exe_name}.exe"

    if not _EXE_NAME_RE.match(exe_name):
        return (
            False,
            "",
            "",
            "نام فایل اجرایی نامعتبر است (مثال: IDMan.exe یا fdm.exe).",
        )

    if exe_name.lower() in _DANGEROUS_OR_BROWSER_EXES:
        return (
            False,
            "",
            "",
            f"فایل {exe_name} مرورگر یا فرآیند سیستمی/VPN است؛ افزودن آن کل ترافیک مرورگر یا سیستم را منحرف می‌کند. "
            "برای دانلودهای مرورگر از دانلود منیجر (مثل IDM) یا فهرست دامنه‌های دانلود استفاده کنید.",
        )

    return (True, exe_name, resolved_path, "")


def compute_effective_rules(
    user_rules: list[DomainRule],
    download_cfg: DownloadRoutingConfig,
) -> tuple[list[DomainRule], list[DownloadAppRule], bool]:
    """
    Compute effective routing targets without ever letting download routing override
    explicit user domain bypass rules.

    Returns (effective_direct_domains, effective_direct_apps, route_bittorrent_direct).
    """
    enabled_user_rules = [r for r in user_rules if r.enabled]
    user_domain_set = {r.domain for r in enabled_user_rules}

    effective_domains: list[DomainRule] = list(enabled_user_rules)
    effective_apps: list[DownloadAppRule] = []
    bt_direct = False

    if download_cfg.mode == "direct":
        for d in download_cfg.download_domains:
            if d.enabled and d.domain not in user_domain_set:
                effective_domains.append(d)
        effective_apps = [a for a in download_cfg.apps if a.enabled]
        bt_direct = bool(download_cfg.route_bittorrent_direct)

    return effective_domains, effective_apps, bt_direct
