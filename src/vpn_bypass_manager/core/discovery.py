"""Intelligent, multi-signal, read-only Windows system and VPN discovery engine."""

from __future__ import annotations

import os
import shutil
import struct
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import psutil

from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter, _default_arman_user_data
from vpn_bypass_manager.adapters.base import find_running_pids, snapshot_running_processes
from vpn_bypass_manager.adapters.catalog import get_readonly_adapters
from vpn_bypass_manager.adapters.elevation import is_current_process_admin
from vpn_bypass_manager.adapters.pattn import PattNAdapter, _discover_pattn_dir
from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter, _discover_v2rayn_dir
from vpn_bypass_manager.core.download_routing import (
    build_default_download_apps,
    discover_installed_path,
)
from vpn_bypass_manager.core.models import utc_now_iso
from vpn_bypass_manager.core.registry import DomainRegistry, atomic_write_json
from vpn_bypass_manager.core.traffic_monitor import (
    AdapterInfo,
    classify_interface,
    query_windows_adapter_metadata,
)


def _is_valid_pe_exe(path: Path) -> bool:
    """Return True if path is an existing file starting with the Windows PE 'MZ' signature."""
    try:
        if not path.is_file():
            return False
        with open(path, "rb") as fh:
            return fh.read(2) == b"MZ"
    except OSError:
        return False


def _read_pe_file_version(path: Path) -> str:
    """Best-effort Windows FileVersion reader via version.dll (zero subprocess)."""
    if sys.platform != "win32" or not path.is_file():
        return ""
    try:
        import ctypes
        from ctypes import wintypes

        ver = ctypes.WinDLL("version", use_last_error=True)
        ver.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        ver.GetFileVersionInfoSizeW.restype = wintypes.DWORD
        ver.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
        ver.GetFileVersionInfoW.restype = wintypes.BOOL
        ver.VerQueryValueW.argtypes = [
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.UINT),
        ]
        ver.VerQueryValueW.restype = wintypes.BOOL
        dummy = wintypes.DWORD(0)
        size = ver.GetFileVersionInfoSizeW(str(path), ctypes.byref(dummy))
        if not size:
            return ""
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(str(path), 0, size, buf):
            return ""
        lp_buf = ctypes.c_void_p()
        u_len = wintypes.UINT(0)
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(lp_buf), ctypes.byref(u_len)):
            return ""
        if not lp_buf.value or u_len.value < 16:
            return ""
        raw = ctypes.string_at(lp_buf.value, min(u_len.value, 52))
        _sig, _struc_ver, ms, ls = struct.unpack_from("<IIII", raw, 0)
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    except Exception:
        return ""


def _find_uninstall_registry_dirs(keywords: tuple[str, ...]) -> list[Path]:
    """Read standard HKLM/HKCU Uninstall registry keys for matching app install locations."""
    if sys.platform != "win32":
        return []
    import winreg

    roots = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    found: list[Path] = []
    for hive, sub_path in roots:
        try:
            with winreg.OpenKey(hive, sub_path) as root:
                count = winreg.QueryInfoKey(root)[0]
                for i in range(count):
                    try:
                        name = winreg.EnumKey(root, i)
                        with winreg.OpenKey(root, name) as ak:
                            disp = ""
                            loc = ""
                            try:
                                disp = str(winreg.QueryValueEx(ak, "DisplayName")[0])
                            except OSError:
                                pass
                            if not any(k in disp.lower() for k in keywords):
                                continue
                            try:
                                loc = str(winreg.QueryValueEx(ak, "InstallLocation")[0]).strip().strip('"')
                            except OSError:
                                loc = ""
                            if loc:
                                p = Path(loc)
                                if p.is_dir() and p not in found:
                                    found.append(p)
                    except OSError:
                        continue
        except OSError:
            continue
    return found


@dataclass
class OsEnvironmentInfo:
    os_name: str = ""
    os_version: str = ""
    build_number: int = 0
    architecture: str = ""
    is_admin: bool = False
    free_disk_mb: int = 0
    install_dir: str = ""
    data_dir: str = ""
    data_dir_writable: bool = False
    python_frozen: bool = False


@dataclass
class DiscoveredAdapter:
    name: str
    description: str
    category: str  # "vpn" | "physical" | "virtual_other"
    is_up: bool


@dataclass
class DiscoveredDownloadApp:
    exe_name: str
    display_name: str
    installed: bool
    path: str = ""
    running: bool = False


@dataclass
class DiscoveredClient:
    client_id: str
    display_name: str
    status: str  # "ready" | "running" | "needs_config" | "needs_verify" | "readonly" | "not_detected"
    confidence: str  # "high" | "medium" | "low" | "none"
    installed: bool = False
    running: bool = False
    connected: bool = False
    compatible: bool = False
    install_dir: str = ""
    exe_path: str = ""
    config_path: str = ""
    version: str = ""
    active_mode: str = ""
    signals: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    guidance: str = ""


@dataclass
class DiscoveryReport:
    timestamp: str = field(default_factory=utc_now_iso)
    os_info: OsEnvironmentInfo = field(default_factory=OsEnvironmentInfo)
    clients: list[DiscoveredClient] = field(default_factory=list)
    adapters: list[DiscoveredAdapter] = field(default_factory=list)
    download_apps: list[DiscoveredDownloadApp] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    manual_actions: list[str] = field(default_factory=list)

    @property
    def is_ready(self) -> bool:
        return any(
            c.client_id in ("arman_vpn", "v2rayn", "pattn")
            and c.compatible
            and c.status in ("ready", "running")
            for c in self.clients
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _discover_os_info(data_dir: Path) -> OsEnvironmentInfo:
    # Use instant sys.getwindowsversion() + env vars instead of slow platform.uname() (~84 ms savings)
    build = 0
    os_name = "Windows" if sys.platform == "win32" else sys.platform
    os_ver = ""
    if hasattr(sys, "getwindowsversion"):
        try:
            wv = sys.getwindowsversion()
            build = int(wv.build)
            os_ver = f"{wv.major}.{wv.minor}.{wv.build}"
        except Exception:
            build = 0
    arch = os.environ.get("PROCESSOR_ARCHITECTURE") or ("AMD64" if struct.calcsize("P") == 8 else "x86")
    free_mb = 0
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        free_mb = int(shutil.disk_usage(data_dir).free // (1024 * 1024))
    except OSError:
        free_mb = 0

    writable = False
    try:
        probe = data_dir / ".vbm_write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        writable = True
    except OSError:
        writable = False

    install_dir = (
        str(Path(sys.executable).resolve().parent)
        if getattr(sys, "frozen", False)
        else str(Path(__file__).resolve().parents[3])
    )
    return OsEnvironmentInfo(
        os_name=os_name,
        os_version=os_ver or os_name,
        build_number=build,
        architecture=arch,
        is_admin=is_current_process_admin(),
        free_disk_mb=free_mb,
        install_dir=install_dir,
        data_dir=str(data_dir),
        data_dir_writable=writable,
        python_frozen=bool(getattr(sys, "frozen", False)),
    )


def _discover_arman(
    override_user_data: str,
    proc_snap: dict[str, list[int]],
) -> DiscoveredClient:
    signals: list[str] = []
    missing: list[str] = []
    candidates: list[Path] = []
    if override_user_data:
        candidates.append(Path(override_user_data))
    candidates.append(_default_arman_user_data())
    for reg_dir in _find_uninstall_registry_dirs(("arman",)):
        candidates.append(reg_dir / "user-data")
        candidates.append(reg_dir)
        signals.append("registry_entry")

    user_data_dir: Path | None = None
    for cand in candidates:
        if (cand / "config.json").is_file():
            user_data_dir = cand
            break
    if user_data_dir is None:
        for cand in candidates:
            if cand.is_dir():
                user_data_dir = cand
                break

    pids = find_running_pids(
        ["arman-vpn.exe", "arman-vpn-core.exe", "arman-vpn-tun.exe"],
        process_snapshot=proc_snap,
    )
    running = bool(pids.get("arman-vpn.exe") or pids.get("arman-vpn-core.exe"))
    if running:
        signals.append("process_running")

    exe_path = ""
    if user_data_dir is not None:
        for probe in (user_data_dir.parent / "arman-vpn.exe", user_data_dir / "arman-vpn.exe"):
            if _is_valid_pe_exe(probe):
                exe_path = str(probe)
                signals.append("exe_valid_pe")
                break

    if user_data_dir is None or not (user_data_dir / "config.json").is_file():
        return DiscoveredClient(
            client_id="arman_vpn",
            display_name="Arman VPN",
            status="needs_config" if (running or exe_path) else "not_detected",
            confidence="low" if (running or exe_path) else "none",
            installed=bool(exe_path),
            running=running,
            exe_path=exe_path,
            signals=signals,
            missing=["user-data/config.json"],
            guidance=(
                "اگر Arman VPN را در مسیر سفارشی نصب کرده‌اید، پوشه user-data آن را به‌صورت دستی انتخاب کنید."
                if (running or exe_path)
                else "نصب Arman VPN در مسیرهای پیش‌فرض شناسایی نشد."
            ),
        )

    cfg_path = user_data_dir / "config.json"
    signals.append("config_json_found")
    ad = ArmanVpnAdapter(user_data_dir=user_data_dir)
    st = ad.get_status(process_snapshot=proc_snap)
    if (user_data_dir / "local-api.token").is_file():
        signals.append("local_api_token_present")
    cfg_valid = ad._read_config_disk() is not None
    if cfg_valid:
        signals.append("config_json_valid")
    else:
        missing.append("ساختار JSON معتبر در config.json")

    version = _read_pe_file_version(Path(exe_path)) if exe_path else ""
    if cfg_valid:
        status = "running" if st.running else "ready"
        confidence = "high" if len(signals) >= 3 else "medium"
        guidance = ""
    else:
        status = "needs_verify"
        confidence = "low"
        guidance = "فایل config.json یافت شد اما قابل خواندن نیست؛ یک‌بار Arman VPN را اجرا کنید یا مسیر درست را انتخاب نمایید."

    return DiscoveredClient(
        client_id="arman_vpn",
        display_name="Arman VPN",
        status=status,
        confidence=confidence,
        installed=True,
        running=st.running,
        connected=st.connected,
        compatible=cfg_valid,
        install_dir=str(user_data_dir),
        exe_path=exe_path,
        config_path=str(cfg_path),
        version=version,
        active_mode=st.active_mode,
        signals=signals,
        missing=missing,
        guidance=guidance,
    )


def _discover_v2rayn_and_xray(
    override_dir: str,
    proc_snap: dict[str, list[int]],
) -> tuple[DiscoveredClient, DiscoveredClient]:
    signals: list[str] = []
    missing: list[str] = []
    base: Path | None = None
    if override_dir and Path(override_dir).is_dir():
        base = Path(override_dir)
        signals.append("user_override")
    if base is None:
        base = _discover_v2rayn_dir()
        if base is not None:
            signals.append("auto_discovered")

    pids = find_running_pids(
        ["v2rayN.exe", "xray.exe", "sing-box.exe"],
        process_snapshot=proc_snap,
    )
    v2_running = bool(pids.get("v2rayn.exe"))
    xray_running = bool(pids.get("xray.exe"))
    if v2_running:
        signals.append("process_running")

    if base is None or not base.is_dir():
        v2_client = DiscoveredClient(
            client_id="v2rayn",
            display_name="v2rayN",
            status="needs_config" if v2_running else "not_detected",
            confidence="low" if v2_running else "none",
            running=v2_running,
            signals=signals,
            missing=["پوشه نصب v2rayN"],
            guidance=(
                "v2rayN در حال اجراست اما پوشه آن به‌صورت خودکار پیدا نشد؛ مسیر پوشه حاوی v2rayN.exe را انتخاب کنید."
                if v2_running
                else "نصب v2rayN در مسیرهای پیش‌فرض شناسایی نشد."
            ),
        )
        xray_client = DiscoveredClient(
            client_id="xray",
            display_name="Xray Core",
            status="needs_verify" if xray_running else "not_detected",
            confidence="low" if xray_running else "none",
            running=xray_running,
            signals=["process_running"] if xray_running else [],
            missing=["bin/xray/xray.exe"] if xray_running else [],
            guidance="اگر Xray را همراه v2rayN استفاده می‌کنید، مسیر پوشه v2rayN را مشخص کنید.",
        )
        return v2_client, xray_client

    exe = base / "v2rayN.exe"
    db = base / "guiConfigs" / "guiNDB.db"
    gui_cfg = base / "guiConfigs" / "guiNConfig.json"
    if _is_valid_pe_exe(exe):
        signals.append("exe_valid_pe")
    else:
        missing.append("v2rayN.exe")
    if db.is_file():
        signals.append("guindb_present")
    else:
        missing.append("guiConfigs/guiNDB.db")
    if gui_cfg.is_file():
        signals.append("guinconfig_present")
    else:
        missing.append("guiConfigs/guiNConfig.json")

    ad = V2RayNAdapter(v2rayn_dir=base)
    st = ad.get_status(process_snapshot=proc_snap)
    active_row_ok = ad._read_active_routing_row() is not None
    if active_row_ok:
        signals.append("active_routing_profile")
    elif db.is_file():
        missing.append("پروفایل مسیریابی فعال (isActive=1)")

    compatible = bool(db.is_file() and gui_cfg.is_file() and active_row_ok)
    if compatible:
        status = "running" if st.running else "ready"
        confidence = "high" if len(signals) >= 4 else "medium"
        guidance = (
            "کلاینت v2rayN با دسترسی Administrator در حال اجراست؛ برای اعمال زنده تغییرات از دکمه راه‌اندازی مجدد (UAC) استفاده کنید."
            if (st.running and st.elevated)
            else ""
        )
    elif db.is_file() or _is_valid_pe_exe(exe):
        status = "needs_verify"
        confidence = "medium"
        guidance = "پوشه v2rayN پیدا شد اما ساختار پیکربندی ناقص است؛ مطمئن شوید یک پروفایل مسیریابی فعال دارید."
    else:
        status = "needs_config"
        confidence = "low"
        guidance = "پوشه انتخاب‌شده حاوی فایل‌های معتبر v2rayN نیست."

    v2_client = DiscoveredClient(
        client_id="v2rayn",
        display_name="v2rayN",
        status=status,
        confidence=confidence,
        installed=bool(_is_valid_pe_exe(exe) or db.is_file()),
        running=st.running,
        connected=st.connected,
        compatible=compatible,
        install_dir=str(base),
        exe_path=str(exe) if exe.is_file() else "",
        config_path=str(db) if db.is_file() else "",
        version=_read_pe_file_version(exe) if exe.is_file() else "",
        active_mode=st.active_mode,
        signals=signals,
        missing=missing,
        guidance=guidance,
    )

    xray_exe = base / "bin" / "xray" / "xray.exe"
    xray_cfg = base / "binConfigs" / "config.json"
    x_signals: list[str] = []
    if _is_valid_pe_exe(xray_exe):
        x_signals.append("xray_exe_valid")
    if xray_cfg.is_file():
        x_signals.append("binconfig_present")
    if xray_running:
        x_signals.append("process_running")
    xray_client = DiscoveredClient(
        client_id="xray",
        display_name="Xray Core",
        status="running" if xray_running else ("ready" if _is_valid_pe_exe(xray_exe) else "not_detected"),
        confidence="high" if len(x_signals) >= 2 else ("medium" if x_signals else "none"),
        installed=_is_valid_pe_exe(xray_exe),
        running=xray_running,
        connected=st.connected and xray_running,
        compatible=_is_valid_pe_exe(xray_exe) and xray_cfg.is_file(),
        install_dir=str(xray_exe.parent) if xray_exe.is_file() else "",
        exe_path=str(xray_exe) if xray_exe.is_file() else "",
        config_path=str(xray_cfg) if xray_cfg.is_file() else "",
        signals=x_signals,
        missing=([] if _is_valid_pe_exe(xray_exe) else ["bin/xray/xray.exe"]),
    )
    return v2_client, xray_client


def _discover_pattn(
    override_dir: str,
    proc_snap: dict[str, list[int]],
) -> DiscoveredClient:
    """Discover PattN cleanly without ever colliding with v2rayN."""
    signals: list[str] = []
    missing: list[str] = []
    base: Path | None = None
    if override_dir and Path(override_dir).is_dir():
        base = Path(override_dir)
        signals.append("user_override")
    if base is None:
        base = _discover_pattn_dir()
        if base is not None:
            signals.append("auto_discovered")

    pids = find_running_pids(["PattN.exe", "aether.exe", "p-xray-p.exe"], process_snapshot=proc_snap)
    pattn_running = bool(pids.get("pattn.exe"))
    if pattn_running:
        signals.append("process_running")

    if base is None or not base.is_dir():
        return DiscoveredClient(
            client_id="pattn",
            display_name="PattN",
            status="needs_config" if pattn_running else "not_detected",
            confidence="low" if pattn_running else "none",
            running=pattn_running,
            signals=signals,
            missing=["پوشه نصب PattN"] if pattn_running else [],
            guidance=(
                "PattN در حال اجراست اما پوشه آن به‌صورت خودکار پیدا نشد؛ مسیر پوشه حاوی PattN.exe را انتخاب کنید."
                if pattn_running
                else "نصب PattN در مسیرهای پیش‌فرض شناسایی نشد."
            ),
        )

    exe = base / "PattN.exe"
    db = base / "guiConfigs" / "guiNDB.db"
    gui_cfg = base / "guiConfigs" / "guiNConfig.json"
    if _is_valid_pe_exe(exe):
        signals.append("exe_valid_pe")
    else:
        missing.append("PattN.exe")
    if db.is_file():
        signals.append("guindb_present")
    else:
        missing.append("guiConfigs/guiNDB.db")
    if gui_cfg.is_file():
        signals.append("guinconfig_present")
    if (base / "bin" / "aether" / "aether.exe").is_file():
        signals.append("aether_core_present")

    ad = PattNAdapter(pattn_dir=base)
    st = ad.get_status(process_snapshot=proc_snap)
    active_row_ok = ad._read_active_routing_row() is not None
    if active_row_ok:
        signals.append("active_routing_profile")
    elif db.is_file():
        missing.append("پروفایل مسیریابی فعال (isActive=1)")

    compatible = bool(db.is_file() and active_row_ok)
    if compatible:
        status = "running" if st.running else "ready"
        confidence = "high" if len(signals) >= 4 else "medium"
        guidance = (
            "کلاینت PattN با دسترسی Administrator در حال اجراست؛ برای اعمال زنده تغییرات از دکمه راه‌اندازی مجدد (UAC) استفاده کنید."
            if (st.running and st.elevated)
            else ""
        )
    elif db.is_file() or _is_valid_pe_exe(exe):
        status = "needs_verify"
        confidence = "medium"
        guidance = "پوشه PattN پیدا شد؛ یک‌بار برنامه را اجرا کنید تا guiNDB.db و پروفایل مسیریابی فعال ساخته شوند."
    else:
        status = "needs_config"
        confidence = "low"
        guidance = "پوشه انتخاب‌شده حاوی فایل‌های معتبر PattN نیست."

    return DiscoveredClient(
        client_id="pattn",
        display_name="PattN",
        status=status,
        confidence=confidence,
        installed=bool(_is_valid_pe_exe(exe) or db.is_file()),
        running=st.running,
        connected=st.connected,
        compatible=compatible,
        install_dir=str(base),
        exe_path=str(exe) if exe.is_file() else "",
        config_path=str(db) if db.is_file() else "",
        version=_read_pe_file_version(exe) if exe.is_file() else "",
        active_mode=st.active_mode,
        signals=signals,
        missing=missing,
        guidance=guidance,
    )


def run_system_discovery(
    registry: DomainRegistry,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> DiscoveryReport:
    """
    Execute a safe, read-only, multi-signal discovery pass (intended to run in a QThread).
    Never modifies VPN client configs, Windows routes, DNS, firewall rules, or registry keys.
    """
    total_steps = 5
    report = DiscoveryReport()

    def _step(idx: int, label: str) -> None:
        if progress_cb is not None:
            progress_cb(idx, total_steps, label)

    _step(1, "بررسی مشخصات سیستم‌عامل و دسترسی‌ها…")
    report.os_info = _discover_os_info(registry.data_dir)
    if not report.os_info.data_dir_writable:
        report.warnings.append("پوشه داده‌های برنامه قابل نوشتن نیست؛ مجوز دسترسی را بررسی کنید.")
    if report.os_info.free_disk_mb and report.os_info.free_disk_mb < 100:
        report.warnings.append("فضای خالی دیسک کمتر از ۱۰۰ مگابایت است.")

    proc_snap = snapshot_running_processes()

    _step(2, "شناسایی کارت‌های شبکه، Wintun و WireSock…")
    meta_map: dict[str, AdapterInfo] = query_windows_adapter_metadata()
    try:
        if_stats = psutil.net_if_stats() or {}
    except Exception:
        if_stats = {}
    for name, st in sorted(if_stats.items()):
        meta = meta_map.get(name)
        cat = classify_interface(name, meta)
        if cat == "ignore":
            continue
        report.adapters.append(
            DiscoveredAdapter(
                name=name,
                description=meta.description if meta else "",
                category=cat,
                is_up=bool(st.isup),
            )
        )

    _step(3, "بررسی Arman VPN…")
    arman = _discover_arman(registry.settings.arman_user_data_dir, proc_snap)
    report.clients.append(arman)

    _step(4, "بررسی v2rayN، PattN، هسته Xray و سایر کلاینت‌های VPN…")
    v2, xray = _discover_v2rayn_and_xray(registry.settings.v2rayn_dir, proc_snap)
    report.clients.append(v2)
    report.clients.append(xray)
    pattn = _discover_pattn(registry.settings.pattn_dir, proc_snap)
    report.clients.append(pattn)

    for ro_ad in get_readonly_adapters():
        st = ro_ad.get_status(process_snapshot=proc_snap)
        if st.installed or st.running:
            report.clients.append(
                DiscoveredClient(
                    client_id=st.client_id,
                    display_name=st.display_name,
                    status="readonly",
                    confidence="medium" if st.installed else "low",
                    installed=st.installed,
                    running=st.running,
                    compatible=False,
                    install_dir=st.install_path,
                    signals=(["install_path_found"] if st.installed else [])
                    + (["process_running"] if st.running else []),
                    guidance="این کلاینت فقط شناسایی می‌شود و تغییر خودکار روی آن اعمال نمی‌گردد.",
                )
            )

    _step(5, "شناسایی دانلود منیجرها و تکمیل گزارش…")
    for app_rule in build_default_download_apps():
        path = discover_installed_path(app_rule.exe_name, app_rule.custom_path, use_cache=False)
        running = bool(find_running_pids([app_rule.exe_name], process_snapshot=proc_snap).get(app_rule.exe_name.lower()))
        report.download_apps.append(
            DiscoveredDownloadApp(
                exe_name=app_rule.exe_name,
                display_name=app_rule.display_name,
                installed=bool(path),
                path=path,
                running=running,
            )
        )

    for c in report.clients:
        if c.status in ("needs_config", "needs_verify") and c.guidance:
            report.manual_actions.append(f"{c.display_name}: {c.guidance}")
    if not report.is_ready:
        report.warnings.append(
            "هیچ کلاینت VPN سازگار و آماده همگام‌سازی شناسایی نشد؛ می‌توانید مسیر Arman VPN، v2rayN یا PattN را دستی انتخاب کنید."
        )
    return report


def apply_safe_setup(registry: DomainRegistry, report: DiscoveryReport) -> list[str]:
    """
    Idempotently apply ONLY safe, non-destructive settings discovered during first-run setup.
    Never overwrites existing user paths, domain rules, or Windows network settings.
    """
    notes: list[str] = []
    for c in report.clients:
        if c.client_id == "arman_vpn" and c.compatible and c.install_dir:
            if not registry.settings.arman_user_data_dir:
                registry.settings.arman_user_data_dir = c.install_dir
                notes.append("مسیر user-data کلاینت Arman VPN به‌صورت خودکار ثبت شد.")
        elif c.client_id == "v2rayn" and c.compatible and c.install_dir:
            if not registry.settings.v2rayn_dir:
                registry.settings.v2rayn_dir = c.install_dir
                notes.append("مسیر پوشه نصب v2rayN به‌صورت خودکار ثبت شد.")
        elif c.client_id == "pattn" and c.compatible and c.install_dir:
            if not registry.settings.pattn_dir:
                registry.settings.pattn_dir = c.install_dir
                notes.append("مسیر پوشه نصب PattN به‌صورت خودکار ثبت شد.")
    registry.settings.setup_completed = True
    registry.save()
    return notes


def export_diagnostic_report(report: DiscoveryReport, dest_path: Path) -> Path:
    """Export a secret-free diagnostic JSON snapshot (no tokens, passwords, or VPN keys)."""
    atomic_write_json(dest_path, report.to_dict())
    return dest_path
