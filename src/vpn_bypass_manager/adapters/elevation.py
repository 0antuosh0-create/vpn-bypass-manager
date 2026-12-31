"""Safe Windows UAC elevation helper for managing elevated VPN clients (never bypasses UAC)."""

from __future__ import annotations

import ctypes
import json
import logging
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from vpn_bypass_manager.adapters.base import find_running_pids, get_process_start_time, system_exe
from vpn_bypass_manager.core.registry import atomic_write_json

logger = logging.getLogger("vpn_bypass_manager.elevation")

_SW_SHOWNORMAL = 1


def is_current_process_admin() -> bool:
    """Return True if the current process has Windows Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _get_process_executable_path(pid: int) -> str:
    """Return full executable path for a PID using QueryFullProcessImageNameW (best-effort)."""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.QueryFullProcessImageNameW.restype = ctypes.c_int
        kernel32.QueryFullProcessImageNameW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_ulong),
        ]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return ""
        try:
            buf_len = ctypes.c_ulong(1024)
            buf = ctypes.create_unicode_buffer(buf_len.value)
            if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
                return buf.value
            return ""
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return ""


def _apply_pending_exceptions_file(v2rayn_dir: Path, exceptions_file: Path | None) -> str:
    """Safely update guiNConfig.json SystemProxyExceptions during the clean stopped window."""
    if exceptions_file is None or not exceptions_file.exists():
        return ""
    gui_cfg_path = v2rayn_dir / "guiConfigs" / "guiNConfig.json"
    if not gui_cfg_path.exists():
        return ""
    try:
        payload = json.loads(exceptions_file.read_text(encoding="utf-8-sig"))
        enabled_exc = [str(x).strip() for x in payload.get("enabled_exceptions", []) if str(x).strip()]
        clean_domains = {str(x).strip().lower() for x in payload.get("domains_to_clean", []) if str(x).strip()}

        gui_cfg = json.loads(gui_cfg_path.read_text(encoding="utf-8-sig"))
        if not isinstance(gui_cfg, dict):
            return ""
        if not isinstance(gui_cfg.get("SystemProxyItem"), dict):
            gui_cfg["SystemProxyItem"] = {}
        sys_item = gui_cfg["SystemProxyItem"]
        raw_exc = str(sys_item.get("SystemProxyExceptions") or "")
        items = [x.strip() for x in raw_exc.split(";") if x.strip()]

        cleaned: list[str] = []
        for entry in items:
            bare = entry[2:] if entry.startswith("*.") else entry
            if bare.lower() in clean_domains:
                continue
            if entry not in cleaned:
                cleaned.append(entry)
        for tok in enabled_exc:
            if tok not in cleaned:
                cleaned.append(tok)

        sys_item["SystemProxyExceptions"] = ";".join(cleaned)
        atomic_write_json(gui_cfg_path, gui_cfg)
        return "استثناهای SystemProxyExceptions نیز با امنیت به‌روز شدند."
    except Exception as exc:
        logger.warning("Failed updating SystemProxyExceptions during stopped window: %s", exc)
        return f"هشدار: به‌روزرسانی SystemProxyExceptions ناموفق بود ({exc})."


def _validate_temp_json_path(path: Path | None, expected_prefix: str) -> Path | None:
    """Restrict elevated helper JSON inputs/outputs strictly to %TEMP% (or private %TEMP%/vbm_uac_*) with expected prefix."""
    if path is None:
        return None
    try:
        resolved = path.resolve()
        temp_root = Path(tempfile.gettempdir()).resolve()
        parent_ok = (
            resolved.parent == temp_root
            or (resolved.parent.parent == temp_root and resolved.parent.name.startswith("vbm_uac_"))
        )
        if not parent_ok:
            logger.warning("Refused elevated helper path outside TEMP: %s", resolved)
            return None
        if not resolved.name.startswith(expected_prefix) or resolved.suffix.lower() != ".json":
            logger.warning("Refused elevated helper path with unexpected name: %s", resolved.name)
            return None
        return resolved
    except OSError:
        return None


_ALLOWED_FORK_EXES = {"v2rayN.exe", "PattN.exe"}


def _is_valid_v2rayn_dir(v2rayn_dir: Path, exe_name: str = "v2rayN.exe") -> bool:
    """Verify target directory is a genuine v2rayN/PattN installation before elevated actions."""
    if exe_name not in _ALLOWED_FORK_EXES:
        return False
    try:
        if not v2rayn_dir.is_dir():
            return False
        exe = v2rayn_dir / exe_name
        db = v2rayn_dir / "guiConfigs" / "guiNDB.db"
        if not (exe.is_file() and db.is_file()):
            return False
        # Verify PE header ('MZ') so a non-executable spoof is rejected
        with open(exe, "rb") as fh:
            return fh.read(2) == b"MZ"
    except OSError:
        return False


def restart_v2rayn_elevated_worker(
    v2rayn_dir: Path,
    result_file: Path | None = None,
    exceptions_file: Path | None = None,
    exe_name: str = "v2rayN.exe",
    display_name: str = "v2rayN",
    extra_core_imgs: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """
    Strictly scoped restart routine executed directly (when already Admin) or via UAC helper.
    Validates v2rayN/PattN installation and TEMP-scoped JSON paths before performing any privileged action.
    """
    safe_result = _validate_temp_json_path(result_file, "vbm_uac_")
    safe_exc = _validate_temp_json_path(exceptions_file, "vbm_exc_")

    if exe_name not in _ALLOWED_FORK_EXES:
        res = (False, f"نام فایل اجرایی مجاز نیست: {exe_name}")
        _write_result(safe_result, res)
        return res

    resolved_dir = v2rayn_dir.resolve()
    if not _is_valid_v2rayn_dir(resolved_dir, exe_name=exe_name):
        res = (False, f"مسیر انتخاب‌شده یک نصب معتبر {display_name} نیست (فایل {exe_name} یا guiNDB.db یافت نشد).")
        _write_result(safe_result, res)
        return res
    exe = resolved_dir / exe_name

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    dir_prefix = str(resolved_dir).lower().rstrip("\\") + "\\"
    exe_low = exe_name.lower()
    old_v2_targets: dict[int, float | None] = {}
    for pid in find_running_pids([exe_name]).get(exe_low, []):
        p = _get_process_executable_path(pid).lower()
        # Never blind-kill an unrelated process when its executable path cannot be read
        if not p or not p.startswith(dir_prefix):
            continue
        old_v2_targets[pid] = get_process_start_time(pid)
    old_v2_pids = set(old_v2_targets.keys())

    def _same_pid_instance(pid: int, expected_start: float | None) -> bool:
        if expected_start is None:
            return True
        cur_start = get_process_start_time(pid)
        return cur_start is not None and abs(cur_start - expected_start) <= 1.0

    taskkill_exe = system_exe("taskkill.exe")
    for pid, start_ts in old_v2_targets.items():
        if not _same_pid_instance(pid, start_ts):
            continue
        subprocess.run(
            [taskkill_exe, "/PID", str(pid), "/T"],
            capture_output=True,
            timeout=6,
            creationflags=creationflags,
        )

    # Allow graceful exit for ONLY the target folder's PIDs (don't wait on unrelated installs)
    for _ in range(16):
        alive_target = [
            pid
            for pid in find_running_pids([exe_name]).get(exe_low, [])
            if pid in old_v2_targets and _same_pid_instance(pid, old_v2_targets[pid])
        ]
        if not alive_target:
            break
        time.sleep(0.25)

    # Force-kill only lingering GUI/core processes belonging to this folder
    kill_imgs = tuple(dict.fromkeys((exe_name, "xray.exe", "sing-box.exe", "mihomo.exe", *extra_core_imgs)))
    for img in kill_imgs:
        for pid in find_running_pids([img]).get(img.lower(), []):
            path = _get_process_executable_path(pid).lower()
            if not path or not path.startswith(dir_prefix):
                continue
            if img.lower() == exe_low and pid in old_v2_targets and not _same_pid_instance(pid, old_v2_targets[pid]):
                continue
            subprocess.run(
                [taskkill_exe, "/PID", str(pid), "/F"],
                capture_output=True,
                timeout=6,
                creationflags=creationflags,
            )

    time.sleep(0.4)
    exc_note = _apply_pending_exceptions_file(resolved_dir, safe_exc)

    try:
        detached_flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
        proc = subprocess.Popen(
            [str(exe)],
            cwd=str(resolved_dir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=detached_flags,
        )
    except OSError as exc:
        res = (False, f"اجرای مجدد {display_name} ناموفق بود: {exc}")
        _write_result(safe_result, res)
        return res

    # Verify the new process stays alive (up to 6s)
    new_alive = False
    for _ in range(12):
        time.sleep(0.5)
        cur_pids = set(find_running_pids([exe_name]).get(exe_low, []))
        if proc.pid in cur_pids or (cur_pids - old_v2_pids):
            new_alive = True
            break
        if proc.poll() is not None and not (cur_pids - old_v2_pids):
            break

    if not new_alive:
        res = (
            False,
            f"{display_name} بسته شد اما فرآیند جدید آن پس از اجرا فعال باقی نماند. لطفاً {display_name} را بررسی کنید.",
        )
        _write_result(safe_result, res)
        return res

    msg = f"{display_name} با موفقیت بسته و مجدداً راه‌اندازی شد."
    if exc_note:
        msg = f"{msg} {exc_note}"
    res = (True, msg)
    _write_result(safe_result, res)
    return res


def _write_result(result_file: Path | None, res: tuple[bool, str]) -> None:
    if result_file is None:
        return
    try:
        atomic_write_json(result_file, {"ok": res[0], "message": res[1]})
    except OSError:
        pass


def _build_helper_command(
    v2rayn_dir: Path,
    result_file: Path,
    exceptions_file: Path | None = None,
    exe_name: str = "v2rayN.exe",
) -> tuple[str, str, str]:
    """Build (executable, arguments, cwd) for invoking our strictly scoped elevated helper."""
    extra_args = [
        "--elevated-restart-v2rayn",
        str(v2rayn_dir),
        "--result-file",
        str(result_file),
    ]
    if exe_name != "v2rayN.exe":
        extra_args.extend(["--exe-name", exe_name])
    if exceptions_file is not None:
        extra_args.extend(["--exceptions-file", str(exceptions_file)])

    if getattr(sys, "frozen", False):
        exe = sys.executable
        args = subprocess.list2cmdline(extra_args)
        cwd = str(Path(exe).parent)
    else:
        exe = sys.executable
        candidate = Path(exe).with_name("pythonw.exe")
        if candidate.exists():
            exe = str(candidate)
        args = subprocess.list2cmdline(["-m", "vpn_bypass_manager", *extra_args])
        cwd = str(Path(__file__).resolve().parents[3])
    return exe, args, cwd


def _shell_execute_runas(exe: str, args: str, cwd: str) -> int:
    """Invoke Windows ShellExecuteW('runas') with explicit 64-bit-safe HINSTANCE signature."""
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = ctypes.c_void_p
    return int(shell32.ShellExecuteW(None, "runas", exe, args, cwd, _SW_SHOWNORMAL) or 0)


def launch_elevated_v2rayn_restart(
    v2rayn_dir: Path,
    timeout_s: float = 30.0,
    pending_exceptions: dict | None = None,
    exe_name: str = "v2rayN.exe",
    display_name: str = "v2rayN",
) -> tuple[bool, str]:
    """
    Request legitimate Windows UAC elevation (ShellExecuteW 'runas') to restart elevated v2rayN/PattN.
    Optionally updates SystemProxyExceptions cleanly during the stopped window.
    Never bypasses UAC; returns a clear Persian error if the user declines the prompt.
    """
    extra_cores = ("aether.exe", "p-xray-p.exe") if exe_name == "PattN.exe" else ()
    exc_path: Path | None = None
    if pending_exceptions is not None:
        fd_e, tmp_exc = tempfile.mkstemp(prefix="vbm_exc_", suffix=".json")
        os.close(fd_e)
        exc_path = Path(tmp_exc)
        atomic_write_json(exc_path, pending_exceptions)

    try:
        if is_current_process_admin():
            return restart_v2rayn_elevated_worker(
                v2rayn_dir,
                exceptions_file=exc_path,
                exe_name=exe_name,
                display_name=display_name,
                extra_core_imgs=extra_cores,
            )

        ipc_dir = Path(tempfile.mkdtemp(prefix="vbm_uac_"))
        result_path = ipc_dir / "vbm_uac_result.json"
        try:
            exe, args, cwd = _build_helper_command(
                v2rayn_dir, result_path, exceptions_file=exc_path, exe_name=exe_name
            )
            rc = _shell_execute_runas(exe, args, cwd)
            if rc <= 32:
                if rc == 5:
                    return (
                        False,
                        f"درخواست دسترسی مدیر (UAC) توسط کاربر لغو یا رد شد؛ {display_name} راه‌اندازی مجدد نشد.",
                    )
                return (
                    False,
                    f"اجرای فرآیند راه‌اندازی مجدد با دسترسی مدیر ناموفق بود (کد {rc}).",
                )

            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                if result_path.exists():
                    try:
                        data = json.loads(result_path.read_text(encoding="utf-8-sig"))
                        return (bool(data.get("ok")), str(data.get("message") or ""))
                    except (OSError, json.JSONDecodeError):
                        time.sleep(0.1)
                        continue
                time.sleep(0.2)

            return (
                False,
                f"پاسخ فرآیند راه‌اندازی مجدد (UAC) در زمان مقرر دریافت نشد. وضعیت {display_name} را بررسی کنید.",
            )
        except Exception as exc:
            logger.exception("UAC restart launch failed")
            return (False, f"خطا در درخواست دسترسی مدیر (UAC): {exc}")
        finally:
            try:
                import shutil

                shutil.rmtree(ipc_dir, ignore_errors=True)
            except OSError:
                pass
    finally:
        if exc_path is not None:
            try:
                exc_path.unlink(missing_ok=True)
            except OSError:
                pass
