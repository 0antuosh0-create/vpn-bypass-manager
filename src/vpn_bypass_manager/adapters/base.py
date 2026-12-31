"""Base adapter interface and Windows process inspection utilities."""

from __future__ import annotations

import ctypes
import os
import subprocess
from abc import ABC, abstractmethod
from ctypes import wintypes
from pathlib import Path

from vpn_bypass_manager.core.models import (
    ClientRuleEntry,
    ClientStatus,
    ClientSyncResult,
    DomainRule,
    DomainVerifyResult,
    DownloadAppRule,
)


def system_exe(name: str, sub_path: str = "") -> str:
    """Resolve a Windows system executable under SystemRoot\\System32 to avoid PATH/CWD hijacking."""
    sys_root = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    candidate = sys_root / "System32" / sub_path / name if sub_path else sys_root / "System32" / name
    return str(candidate) if candidate.is_file() else name

_PROCESS_QUERY_INFORMATION = 0x0400
_PROCESS_VM_READ = 0x0010
_TH32CS_SNAPPROCESS = 0x00000002
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_STATUS = 0x0004
_SERVICE_RUNNING = 0x00000004


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]


def snapshot_running_processes() -> dict[str, list[int]]:
    """Fast (~6 ms) native Windows process snapshot using CreateToolhelp32Snapshot."""
    result: dict[str, list[int]] = {}
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
        kernel32.Process32FirstW.restype = wintypes.BOOL
        kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
        kernel32.Process32NextW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = wintypes.BOOL

        snap = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if not snap or snap == _INVALID_HANDLE_VALUE:
            raise OSError("CreateToolhelp32Snapshot failed")
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                exe = entry.szExeFile.lower()
                result.setdefault(exe, []).append(int(entry.th32ProcessID))
                ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
            return result
        finally:
            kernel32.CloseHandle(snap)
    except Exception:
        # Fallback to tasklist if Win32 API fails
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            res = subprocess.run(
                [system_exe("tasklist.exe"), "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=creationflags,
            )
            for line in res.stdout.splitlines():
                line = line.strip()
                if not line or not line.startswith('"'):
                    continue
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 2:
                    try:
                        result.setdefault(parts[0].lower(), []).append(int(parts[1]))
                    except ValueError:
                        pass
        except Exception:
            pass
        return result


def find_running_pids(
    image_names: list[str],
    process_snapshot: dict[str, list[int]] | None = None,
) -> dict[str, list[int]]:
    """Return mapping of process image name -> list of PIDs (reusing snapshot when given)."""
    wanted = {name.lower(): [] for name in image_names}
    if not wanted:
        return wanted
    snap = process_snapshot if process_snapshot is not None else snapshot_running_processes()
    for name_lower in wanted:
        if name_lower in snap:
            wanted[name_lower] = list(snap[name_lower])
    return wanted


def get_process_start_time(pid: int) -> float | None:
    """Return process creation time as a Unix epoch float using GetProcessTimes (best-effort)."""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        kernel32.GetProcessTimes.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
        ]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return None
        try:
            creation = wintypes.FILETIME()
            exit_t = wintypes.FILETIME()
            kernel_t = wintypes.FILETIME()
            user_t = wintypes.FILETIME()
            if not kernel32.GetProcessTimes(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exit_t),
                ctypes.byref(kernel_t),
                ctypes.byref(user_t),
            ):
                return None
            # FILETIME is 100-ns intervals since 1601-01-01 UTC
            ft = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
            return (ft - 116444736000000000) / 10_000_000.0
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None


def is_pid_elevated_or_inaccessible(pid: int) -> bool:
    """Return True only when ERROR_ACCESS_DENIED confirms higher privilege (not exited PIDs)."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.OpenProcess(_PROCESS_VM_READ | _PROCESS_QUERY_INFORMATION, False, int(pid))
        if handle:
            kernel32.CloseHandle(handle)
            return False
        err = ctypes.get_last_error()
        # ERROR_ACCESS_DENIED (5) means protected/elevated; ERROR_INVALID_PARAMETER (87) means PID exited
        return err == 5
    except Exception:
        return False


def is_service_running(service_name: str) -> bool:
    """Fast (<0.5ms) Windows service state check via advapi32 QueryServiceStatus."""
    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.OpenSCManagerW.restype = ctypes.c_void_p
        advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        advapi32.OpenServiceW.restype = ctypes.c_void_p
        advapi32.OpenServiceW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.DWORD]
        advapi32.QueryServiceStatus.restype = wintypes.BOOL
        advapi32.QueryServiceStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(_SERVICE_STATUS)]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        advapi32.CloseServiceHandle.argtypes = [ctypes.c_void_p]

        scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
        if not scm:
            raise OSError("OpenSCManagerW failed")
        try:
            svc = advapi32.OpenServiceW(scm, service_name, _SERVICE_QUERY_STATUS)
            if not svc:
                return False
            try:
                status = _SERVICE_STATUS()
                if advapi32.QueryServiceStatus(svc, ctypes.byref(status)):
                    return status.dwCurrentState == _SERVICE_RUNNING
                return False
            finally:
                advapi32.CloseServiceHandle(svc)
        finally:
            advapi32.CloseServiceHandle(scm)
    except Exception:
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            res = subprocess.run(
                [system_exe("sc.exe"), "query", service_name],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                creationflags=creationflags,
            )
            return "RUNNING" in res.stdout
        except Exception:
            return False


class VpnClientAdapter(ABC):
    """Abstract base class for modular VPN client integrations."""

    client_id: str = ""
    display_name: str = ""
    supports_domain_bypass: bool = False
    supports_process_bypass: bool = False

    @abstractmethod
    def get_status(
        self,
        managed_domains: set[str] | None = None,
        process_snapshot: dict[str, list[int]] | None = None,
    ) -> ClientStatus:
        """Inspect installation, running state, active mode, and sync state."""

    @abstractmethod
    def get_backup_targets(self) -> list[tuple[str, Path]]:
        """Return (client_id, file_path) tuples that must be backed up before changes."""

    @abstractmethod
    def read_rules(self, managed_domains: set[str] | None = None) -> list[ClientRuleEntry]:
        """Read current domain bypass rules from the client configuration."""

    @abstractmethod
    def apply_rules(
        self,
        enabled_rules: list[DomainRule],
        previously_managed: set[str],
        download_apps: list[DownloadAppRule] | None = None,
        previously_managed_apps: set[str] | None = None,
        route_bittorrent_direct: bool = False,
        previously_managed_bittorrent: bool = False,
    ) -> ClientSyncResult:
        """Safely apply domain bypass and download-routing rules while preserving unrelated settings."""

    def read_bypass_programs(self) -> list[str]:
        """Return executable names currently configured for direct TUN bypass (if supported)."""
        return []

    def verify_domain(
        self,
        rule: DomainRule,
        check_live_route: bool = False,
    ) -> DomainVerifyResult:
        """Verify rule status on this client."""
        from vpn_bypass_manager.core.models import VerificationStage

        return DomainVerifyResult(
            domain=rule.domain,
            client_id=self.client_id,
            stage=VerificationStage.UNSUPPORTED,
            summary="این کلاینت در نسخه فعلی پشتیبانی نمی‌شود.",
        )

    def can_restart_safely(self) -> tuple[bool, str]:
        """Return whether this adapter can restart its client without elevation issues."""
        return (False, "راه‌اندازی مجدد برای این کلاینت پیاده‌سازی نشده است.")

    def restart_client(self) -> tuple[bool, str]:
        """Restart the VPN client/proxy service (only called after user confirmation)."""
        return (False, "راه‌اندازی مجدد پشتیبانی نمی‌شود.")
