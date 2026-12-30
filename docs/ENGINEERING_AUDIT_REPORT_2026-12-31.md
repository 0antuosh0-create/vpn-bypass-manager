# Engineering Audit Report — VPN Bypass Manager (`v1.0.5`)

**Date:** 2026-12-31  
**Repository:** `C:\Users\ALL DIGITAL\vpn-bypass-manager` (resolved from `Desktop\VPN Bypass Manager.lnk` → `launch_vpn_bypass_manager.vbs`)  
**Baseline Commit:** `8ce86cb` (`chore(release): bump version to 1.0.5`)  
**Environment:** Windows 11 (`10.0.26100`, AMD64), Python `3.14.2`, PySide6 `6.11.1`, psutil `7.2.2`, PyInstaller `6.22.3`, Inno Setup `6.7.3`  
**Live Processes Observed (never terminated/restarted):** `v2rayN`, `xray`, `arman-vpn-tun`, `IDMan`, `IDMIntegrator64`

---

## 1. Overall Project Health Assessment

**Strong, actively engineered Windows desktop utility** with clean separation between core logic, VPN client adapters, and PySide6 RTL UI. Existing baseline already included atomic JSON writes, SHA-256-verified backups with crash-recovery journaling, zero-subprocess `winreg` adapter metadata reads, single-instance `QLockFile`, secret-redacting logging, and loopback-only Arman VPN API token checks.

Before this audit, however, two **Critical** test/smoke-check isolation defects allowed routine CI/verification (`--smoke-check` and the soak test) to silently mutate the user's real `%LOCALAPPDATA%\VPNBypassManager`, `v2rayN`, and `PattN` files. This audit also uncovered **High** and **Medium** defects in Xray `binConfigs/config.json` orphan tracking, 64-bit Win32 `HANDLE` truncation, sleep/resume rate deltas, `route print -4` persistent-route parsing, failed-verification audit logging, and exception-arg log redaction.

All confirmed code defects were fixed at their root causes, regression tests were added, and validation proved **`MUTATED_LIVE_FILES=0`** across both the full pytest suite and the isolated release EXE smoke-check.

---

## 2. Architecture Assessment

- **Stack:** Python 3.14 + PySide6 6.11.1 (Widgets + QtSvg, RTL Persian UI with `Vazirmatn`) + `psutil` 7.2.2 + SQLite (`guiNDB.db`) + local HTTP API (Arman VPN).
- **Layers:**
  - `src/vpn_bypass_manager/adapters/`: Modular adapters (`ArmanVpnAdapter`, `V2RayNAdapter`, `PattNAdapter`, `ResidentialVpnAdapter`, read-only catalog), Win32 process/service helpers (`base.py`), scoped UAC restart helper (`elevation.py`).
  - `src/vpn_bypass_manager/core/`: `DomainRegistry`, `SyncEngine`, `BackupManager`, `RoutingVerifier`, `TrafficMonitor`, `discovery`, `topology`, `route_tester`, `validator`, `download_routing`, `logger`, `models`.
  - `src/vpn_bypass_manager/ui/`: `MainWindow` + 7 pages (`Overview`, `Domains`, `Downloads`, `Clients`, `Logs`, `Backups`, `Settings`) + owner-drawn `PolicyDialog` server picker and cached 4-column `NetworkTopologyView` with fixed-size Inspector drawer.
- **Strengths:** Clean dependency direction; honest separation of confirmed vs. inferred topology edges; non-double-counting adapter telemetry (`physical - vpn` residual); zero-idle-timer polling when hidden/minimized/off Overview; stat-cached SQLite reads; pre-write `xray.exe run -test` validation.
- **Architectural note:** `adapters/v2rayn.py` (`1,780` lines) handles discovery, `.lnk` binary parsing, SQLite/SubItem/ProfileItem reads, `binConfigs` synthesis, DNS-leak scrubbing, policy resolution, drift/staleness detection, and verification. Functional and well-tested, but a natural candidate for future modular split.

---

## 3. Confirmed Bugs & Root Causes

### Critical

| # | Location | Root Cause & Impact | Status |
| --- | --- | --- | --- |
| C1 | `src/vpn_bypass_manager/app.py` (`--smoke-check`) | `--smoke-check` opened the **real** `%LOCALAPPDATA%\VPNBypassManager` directory with `auto_sync_on_startup=True` and live adapters instead of an isolated temp directory. Verified live at `2026-12-31 01:59:20` when running `dist\VPNBypassManager\VPNBypassManager.exe --smoke-check` triggered live sync writes to `registry.json`, `v2rayN/guiConfigs/guiNDB.db`, `v2rayN/binConfigs/config.json`, and `PattN/guiConfigs/guiNDB.db`. | **Fixed** (isolated `TemporaryDirectory`, `adapters=[]`, `auto_sync=False`, `auto_sync_on_startup=False`). Verified `MUTATED_LIVE_FILES=0`. |
| C2 | `tests/test_ux_soak_stress.py` + `src/vpn_bypass_manager/ui/main_window.py` (`_scan_complete`) | `test_heavy_soak_stress_latency_memory_and_threads` instantiated `SyncEngine(reg, bm)` with **unmocked live adapters** and `download_routing.mode="direct"`, while `MainWindow._scan_complete()` did not check `self._closing` before launching `auto_sync_on_startup`. During the baseline pytest run, it wrote `ems.sbu.ac.ir`, `IDMan.exe`, and `protocol: ["bittorrent"]` rules into the user's real `v2rayN` and `PattN` databases/configs (running `xray.exe` memory was **not** interrupted or restarted). | **Fixed** (`adapters=[]` in `test_ux_soak_stress.py` and `scripts/benchmark_suite.py`; guarded `auto_sync_on_startup` and modal dialogs in `MainWindow` when `self._closing` is `True`). Verified `MUTATED_LIVE_FILES=0`. |

> **Important Transparency Note on Baseline Side-Effect (Unchanged Active Session):**
> Before discovering C1/C2, running the repository's original `pytest` suite and original `dist\...\VPNBypassManager.exe --smoke-check` modified the **on-disk** files of `v2rayN` and `PattN` (active `xray.exe` was never stopped/restarted). The subsequent `--smoke-check` auto-synced the real 26 domains and policies back into `guiNDB.db`, leaving **two orphaned tagless rules** on disk in `E:\MovedFromC\god, please\v2rayN-windows-64\binConfigs\config.json` (`IDMan.exe` direct and `protocol: ["bittorrent"]` direct). Per strict rules not to modify active VPN configurations without confirmation, we did **not** rewrite or restore those live files. The clean pre-audit snapshot is preserved intact at:
> `%LOCALAPPDATA%\VPNBypassManager\backups\20261230-182305-329421_snapshot` (also `03_v2rayn_config.json`, `01_v2rayn_guiNDB.db`, `04_pattn_guiNDB.db`).

### High

| # | Location | Root Cause & Impact | Status |
| --- | --- | --- | --- |
| H1 | `src/vpn_bypass_manager/adapters/v2rayn.py` (`_build_updated_bin_config`) | Managed domain, download-app, and BitTorrent rules emitted into `binConfigs/config.json` lacked `ruleTag`. If `managed_download_apps` / `managed_bittorrent` ever drifted out of sync (crash, restore, cross-instance), `guiNDB.db` was cleaned while `binConfigs/config.json` retained orphaned `direct` rules permanently (confirmed live with `IDMan.exe` and `bittorrent`). | **Fixed** (emits `ruleTag` using `MANAGED_RULE_ID`, `MANAGED_DOWNLOAD_APPS_RULE_ID`, `MANAGED_BITTORRENT_RULE_ID`; strips tagged orphans regardless of tracking state; compares semantics ignoring `ruleTag` via `_canonical_bin_semantics()` so v2rayN-regenerated tagless rules never cause spurious writes or restart nags). Validated with real `xray.exe run -test` (`Configuration OK`). |
| H2 | `src/vpn_bypass_manager/adapters/v2rayn.py` (`_has_stale_policy_in_bin_config`) | Only checked enabled policies in `guiNDB.db` against `binConfigs/config.json`, missing orphaned managed policy `ruleTag` rules left in `binConfigs/config.json` after a policy was disabled or deleted in `guiNDB.db`. | **Fixed** (flags staleness if any `MANAGED_POLICY_ID_PREFIX` ruleTag in `binConfigs/config.json` is absent from enabled DB policies). |
| H3 | `src/vpn_bypass_manager/core/sync_engine.py` (`sync_all`) | Post-sync verification failure (`any_verify_fail`) was omitted from `if any_modified or any_fail or skipped_failed:`, causing failed verifications with zero `modified_files` to skip audit logging and delete the snapshot as a no-op. | **Fixed** (`or any_verify_fail` added). |

### Medium

| # | Location | Root Cause & Impact | Status |
| --- | --- | --- | --- |
| M1 | `src/vpn_bypass_manager/adapters/base.py` (`get_process_start_time`) & `adapters/elevation.py` (`_get_process_executable_path`) | Missing `restype = ctypes.c_void_p` and `argtypes` on `OpenProcess`, `GetProcessTimes`, `QueryFullProcessImageNameW`, and `CloseHandle` risked 64-bit `HANDLE` truncation to signed 32-bit `c_int` on 64-bit Windows. | **Fixed** (private `WinDLL("kernel32", use_last_error=True)` with explicit 64-bit pointer/arg signatures). |
| M2 | `src/vpn_bypass_manager/core/traffic_monitor.py` (`sample`) | No upper bound on `dt` after Windows sleep/resume or long tray hides; resuming after hours computed misleading averaged rates over stale counters. | **Fixed** (`valid_dt = 0.05 < dt <= 30.0` resets baseline cleanly). |
| M3 | `src/vpn_bypass_manager/core/verifier.py` (`_parse_ipconfig_dns_and_routes`, `_verify_live_arman_route`) | `route print -4` parser did not stop at `Persistent Routes:`, allowing stale persistent routes to pollute active default gateways. Live Arman connection target match was case-sensitive. | **Fixed** (stops at `Persistent Routes:`; lowercases both sides of `target` match). |
| M4 | `scripts/benchmark_suite.py` | Exited with code `1` and `QThread: Destroyed while thread '' is still running` because it called `win.close()` without `prepare_shutdown()` + `wait_for_workers()` and used unmocked `SyncEngine(reg, bm)`. | **Fixed** (uses `adapters=[]` and calls graceful shutdown; now exits `0`). |

### Low & Informational

| # | Location | Finding | Status |
| --- | --- | --- | --- |
| L1 | `src/vpn_bypass_manager/adapters/base.py`, `elevation.py`, `verifier.py` | Partial executable names (`tasklist`, `sc`, `taskkill`, `ipconfig`, `route`, `powershell`) relied on `PATH`. | **Fixed** (`system_exe()` resolves `SystemRoot\System32`). |
| L2 | `src/vpn_bypass_manager/adapters/arman_vpn.py` | `_api_request()` checked loopback hostname (`127.0.0.1`, `localhost`, `::1`) but not URL scheme (`http`). | **Fixed** (explicit `scheme == "http"` check). |
| L3 | `src/vpn_bypass_manager/core/logger.py` | `RedactingFilter.filter()` only redacted `str` values in `record.args`, missing `Exception` instances containing tokens or proxy URIs. | **Fixed** (redacts `Exception` args and dict args). |
| L4 | Code hygiene (`ruff`) | Unused imports/variables across `v2rayn.py`, `discovery.py`, `sync_engine.py`, `traffic_monitor.py`, `backups_page.py`, `domains_page.py`, `downloads_page.py`, `logs_page.py`, `dialogs.py`; ambiguous `l` loop var in `logs_page.py`; stale editable package metadata (`1.0.0` vs `1.0.5`). | **Fixed** (cleaned up; `pip install -e . --no-build-isolation --no-deps` updated metadata to `1.0.5`). |
| I1 | User `registry.json` | Contains typo domain `estelam.msrt.i` (missing `r` in `.ir`). | **Not modified** (user data preserved). |

---

## 4. Security Findings

- **Good existing posture:** Loopback-only Arman VPN API token handling with `ProxyHandler({})`; strict `%TEMP%` + prefix/filename validation and PE `MZ` header check in `elevation.py`; parameterized SQLite queries and read-only `?mode=ro` URIs; safe path-traversal guards in `BackupManager`; zero shell interpolation in subprocess calls; secret-free `SubItem`/`ProfileItem` reads and portable JSON export.
- **Improvements implemented:**
  - Enforced `scheme == "http"` alongside loopback host check in `ArmanVpnAdapter._api_request()`.
  - Resolved absolute `SystemRoot\System32` paths via `system_exe()` for `tasklist.exe`, `sc.exe`, `taskkill.exe`, `ipconfig.exe`, `route.exe`, and `powershell.exe` (defense-in-depth against PATH/CWD hijacking).
  - Scrubbed `Exception` objects in `RedactingFilter.filter()`.
- **Remaining security notes (documented, not silently weakened):**
  - `VPNBypassManager.spec` enables `upx=True` and is unsigned (standard open-source release; UPX can occasionally increase Defender false positives).
  - `elevation.py` `_validate_temp_json_path` compares against the elevated process's `%TEMP%`, which may fail under split-account UAC (different admin account vs standard user).
  - In `elevation.py`, `old_v2_pids` includes PIDs where `_get_process_executable_path(pid)` returned `""` (could theoretically affect a same-named process from another folder if its path query fails).

---

## 5. Performance Findings & Before/After Measurements

Measured via `scripts/benchmark_suite.py` (isolated temp registry, Windows 11, Python 3.14.2, offscreen Qt):

| Metric | Baseline (Pre-Fix) | Post-Fix | Notes |
| --- | --- | --- | --- |
| Script exit status | `1` (`QThread: Destroyed`) | **`0` (clean)** | Fixed graceful shutdown & adapter isolation |
| `winreg` adapter metadata (14 adapters) | `0.77 ms` | `0.81 ms` | Zero subprocess |
| `TrafficMonitor.sample()` avg / max | `7.05 / 10.08 ms` | **`4.94 / 5.82 ms`** | −30% avg |
| Multi-signal discovery | `87.55 ms` | **`67.55 ms`** | Peak Python alloc `0.51 MB` |
| Cold UI build (`MainWindow`) | `151.91 ms` | **`133.49 ms`** | |
| Page navigation avg / max (7×3 cycles) | `2.66 / 16.59 ms` | **`1.48 / 12.67 ms`** | |
| Idle CPU (2 s window) / threads | `0.8%` / `4` | `0.8%` / `4` | Traffic timer stops when hidden/off Overview |
| Final RSS (after 2nd window build) | `102.20 MB` | **`97.02 MB`** | −5.18 MB |
| Dist EXE `--smoke-check` | `4,325 ms` (mutated live files!) | **`4,169 ms` (`MUTATED_LIVE_FILES=0`)** | Isolated temp dir |

---

## 6. UI/UX & Live Windows Comparison

- **Live Windows verification (read-only):**
  - `Get-NetAdapter` reported `Wi-Fi` (Up, physical), `xray_tun` (Up, Wintun virtual), `vEthernet (WSL (Hyper-V firewall))` (Up, Hyper-V virtual).
  - `winreg` metadata + `classify_interface()` accurately classified `Wi-Fi` as `physical`, `xray_tun` as `vpn`, `vSwitch (WSL ...)` as `ignore`.
  - `_parse_ipconfig_dns_and_routes()` accurately matched `Get-NetRoute` and `Get-DnsClientServerAddress` (`xray_tun`: `1.1.1.1, 8.8.8.8`, `Wi-Fi`: `10.236.83.154` gateway `10.236.83.154`, IP `10.236.83.177`, `has_ipv6_default_route=False`), while cleanly omitting `fec0:0:0:ffff::*` site-local stub DNS entries.
  - `TrafficMonitor.sample()` correctly reported `classification_mode=single_tun`, `overhead_only_rx=True`, `est_dir=0.0` (avoiding double-counting).
- **UI/UX observations (no gratuitous redesign performed):**
  - RTL alignment, Vazirmatn typography, dark/light palettes, grouped sidebar, `؟` help buttons, collapsible offline route tester, owner-drawn server picker, and fixed-size zero-layout-shift topology Inspector are cohesive and polished.
  - Minor polish opportunity: `domains_page._on_toggle()` rebuilds the entire table synchronously inside the `ToggleSwitch.toggled` handler, cutting off the 120 ms thumb animation. Deferring row/badge refresh or updating only the affected row would preserve the animation.

---

## 7. Real-World Functional Coverage Matrix

| Scenario | Verified? | Evidence |
| --- | --- | --- |
| VPN connected (`v2rayN` TUN + `xray_tun`) | **Yes (read-only)** | Live probe matched `Get-NetAdapter`/`Get-NetRoute`/`Get-DnsClientServerAddress` |
| VPN disconnected (`Arman VPN`, `PattN`) | **Yes (read-only)** | Detected accurately as installed, stopped |
| `v2rayN` / `xray` restart or PID change | **Mocked / Unit** | Active VPN not restarted per safety rule |
| `xray.exe run -test` with new `ruleTag` config | **Yes (real `xray.exe`)** | Returned `Configuration OK` on temp copy |
| TUN adapter appearing/disappearing | **Mocked / Unit** | Cache invalidation + topology tests pass |
| IDM running while VPN active | **Yes (read-only)** | `IDMan.exe` / `IDMIntegrator64.exe` detected; untouched |
| Windows sleep/resume delta gap | **Mocked / Unit** | Regression test confirms `dt > 30s` baseline reset |
| Startup/shutdown & single-instance lock | **Yes (real EXE + pytest)** | `dist-audit-v105` `--smoke-check` exit `0`, zero live mutations |
| Clean install/upgrade/uninstall | **Not run locally** | Existing `installer_output/` preserved; Inno Setup script validated in CI workflow |

---

## 8. Tests Executed & Actual Results

- **Baseline `pytest` (before fixes):** `121 passed in 102.88s` *(side effect discovered: `test_ux_soak_stress.py` touched live VPN configs)*.
- **Post-fix `pytest` (including 10 new regression tests in `tests/test_audit_v105_fixes.py`):**
  - **`131 passed in 113.11s`** — `PYTEST_EXIT=0` — **`MUTATED_LIVE_FILES=0`**
- **Static analysis (`ruff check src --select F,E,B,S310,S110,S112,... --ignore E501`):**
  - Reduced from `25` findings to `13` (`0` unused imports, `0` unused variables, `0` `E402`, `0` `E741`). Remaining `13` are intentional fallback `S110`/`S112` guards and the `S310` static-analysis notice on `arman_vpn.py` (which explicitly checks `scheme == "http"` and loopback hosts).
- **Real `xray.exe run -test`:** `Configuration OK` on temp copy containing new `ruleTag` fields.
- **Isolated PyInstaller release build (`dist-audit-v105\VPNBypassManager\VPNBypassManager.exe`):**
  - Built cleanly with PyInstaller `6.22.3` (`5,911,981` bytes EXE, `120.81 MB` bundle).
  - Existing `dist/` and `installer_output/` preserved completely untouched.
  - Smoke check: `EXE_SMOKE_EXIT=0`, `ELAPSED=4169ms`, **`MUTATED_LIVE_FILES=0`**.

---

## 9. Remaining Limitations & Prioritized Roadmap

1. **[High — User Action Recommended]** Review/restore the clean pre-audit `v2rayN` `binConfigs/config.json` from `%LOCALAPPDATA%\VPNBypassManager\backups\20261230-182305-329421_snapshot` (or run a manual sync in the updated app once you confirm you want to clean the two orphaned tagless `IDMan.exe` / `bittorrent` rules left by the pre-fix soak test). Also fix the typo `estelam.msrt.i` in `registry.json` if unintended.
2. **[Medium]** Split `adapters/v2rayn.py` (`1,780` lines) into smaller focused modules (`discovery.py`, `sqlite_store.py`, `bin_config_builder.py`) to reduce change risk.
3. **[Medium]** Harden `elevation.py` so `old_v2_pids` never matches processes whose executable path cannot be read, and consider storing UAC IPC temp files in a user-accessible location verified with ACLs for split-account UAC.
4. **[Low]** Update `domains_page._on_toggle()` to avoid tearing down `ToggleSwitch` mid-signal (preserves smooth 120 ms animation).
5. **[Low]** Exclude unused build-time packages (`setuptools`, `wheel`, `tomli`, `pycparser`) in `VPNBypassManager.spec` and evaluate disabling `upx=True` to reduce AV false-positive risk and shrink the bundle.
6. **[Low]** Add structured debug logging or narrower exception types for the remaining intentional `S110`/`S112` fallback blocks.
7. **[Low]** Build & verify a signed (or checksum-verified) `v1.0.6` Inno Setup installer and portable ZIP once ready to promote `dist-audit-v105` into `dist/` and `installer_output/`.

---

## 10. Release Readiness Verdict

**CONDITIONAL GO (ready for `v1.0.6` promotion after user reviews the live `v2rayN` config backup note).**  
The codebase itself is cleaner, safer, better isolated, and verified (`131/131` tests passing with `MUTATED_LIVE_FILES=0`, `xray.exe run -test` OK, benchmark exit `0`, isolated PyInstaller EXE smoke-check exit `0` with `MUTATED_LIVE_FILES=0`).
