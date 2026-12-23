# Phase 8 Technical Audit, Performance & Verification Report

**Project:** VPN Bypass Manager (`v1.0.0`)  
**Date:** 2026-12-23  
**Platform:** Windows 11 (`10.0.26100`, AMD64), Python `3.14.2`, PySide6, PyInstaller `6.22.3`, Inno Setup `6.7.3`

---

## 1. Confirmed Bugs & Issues Discovered and Fixed in Phase 8

| # | Area | Severity | Issue Found | Fix Applied | Regression Test |
| --- | --- | --- | --- | --- | --- |
| 1 | `core/backup_manager.py` | **High (Security)** | `restore_backup()` and `load_registry_snapshot()` validated `backup_id` against traversal, but joined `entry.backup_filename` and `record.registry_snapshot_file` directly from `manifest.json` without verifying containment inside `snap_dir`. A tampered manifest could read or copy files outside the backup folder. | Added `_safe_child_file(snap_dir, filename)` enforcing no path separators, no `..`, and strict `candidate.parent == snap_dir.resolve()` check in both `load_registry_snapshot()` and `restore_backup()`. | `tests/test_phase8_discovery.py::test_backup_manifest_traversal_rejected` |
| 2 | `pyproject.toml` & `requirements.txt` | **Medium (Build)** | `psutil>=5.9.0` was imported by `traffic_monitor.py` and `discovery.py` but missing from package dependency manifests, causing clean CI/source installs to fail. | Added `psutil>=5.9.0` to both `pyproject.toml` and `requirements.txt`. | Verified in clean import + PyInstaller `hook-psutil.py` + `pytest`. |
| 3 | `core/registry.py` | **Medium (UX/Migration)** | Upgrading existing pre-Phase-8 installs would treat missing `settings.setup_completed` as `False` and unnecessarily show the first-run wizard to existing users. | Defaulted `setup_completed = True` during `_load_locked()` when `migrated_initial` is `True` and `"setup_completed"` is absent from legacy `settings`. | `tests/test_phase8_discovery.py::test_legacy_registry_defaults_setup_completed_true` |
| 4 | `tests/test_download_routing_and_audit.py` | **Medium (Privacy/Git Hygiene)** | `test_real_xray_validates_generated_config` contained a hardcoded local filesystem path referencing a personal directory. | Replaced with portable lookup via `VBM_REAL_XRAY_PATH` env var, `shutil.which("xray")`, and `_discover_v2rayn_dir()`. | Re-ran test against real `xray.exe`: **PASSED (`0.96s`)**. |
| 5 | `ui/widgets/setup_wizard.py` & `core/discovery.py` | **Low (RTL Polish)** | Visual inspection of live screenshots caught (a) clipped footer button `"ادامه و اعمال تنظیمات امن"` on step 2, and (b) mixed Persian/English strings beginning with Latin words rendering LTR paragraph order. | Shortened button to `"ادامه و اعمال امن"` + `setMinimumWidth(148)` + `adjustSize()`; started mixed Persian descriptions with Persian nouns (`کلاینت‌های ...`, `کلاینت ...`) and added RLM `\u200f` + explicit right alignment. | Re-captured & visually inspected Dark/Light screenshots. |

### Noted Non-Blocking Edge Cases / Residual Risks
- **Legacy `load_snapshot()` (`core/registry.py`):** Restoring a pre-Phase-1 `registry_snapshot.json` that predates `download_routing` preserves the user's current `download_routing` rules instead of resetting them to defaults. Intentional conservative behavior, documented here.
- **`RedactingFilter` (`core/logger.py`):** Redacts string messages and string `%s` args; non-string objects (e.g., raw dicts/exceptions containing sensitive text) passed directly as format arguments are converted during formatting after filter execution. All current call sites log formatted/safe messages, but callers should avoid passing raw config dicts to logger args.
- **Unsigned Binaries:** Both `VPNBypassManager.exe` and `VPNBypassManager-Setup-1.0.0.exe` are **unsigned** (no OV/EV code-signing certificate present). Windows SmartScreen may show an unknown-publisher warning on first run from the web. Verify hashes in `installer_output/SHA256SUMS.txt`.
- **`warm_ui_build_ms` contention:** In the benchmark run executed concurrently with `pytest`, `warm_ui_build_ms` spiked to `1085.32 ms` immediately after `win.close()` while Qt/OS serviced background load. Cold build was `426.19 ms`.

---

## 2. Phase 8 Performance Benchmarks (Real Windows Machine)

Executed via `python scripts/benchmark_suite.py` (isolated temp registry, read-only discovery, zero live config writes):

| Metric | Phase 6 Baseline | Phase 8 Measured |
| --- | --- | --- |
| `winreg` adapter metadata (14 adapters, 0 subprocess) | `4.57 ms` | **`2.95 ms`** |
| `TrafficMonitor.sample()` average (10 samples) | `7.82 ms` (idle) / `16.70 ms` (prev) | **`14.16 ms`** (max `16.76 ms`, concurrent load) |
| Multi-signal system discovery (8 clients, 6 adapters) | N/A | **`304.97 ms`** |
| Discovery peak Python allocation (`tracemalloc`) | N/A | **`0.25 MB`** |
| Cold `MainWindow` build | `282.1 ms` (prev) | **`426.19 ms`** (includes new icon/wizard wiring) |
| RSS before / after UI build | `83.3–86.4 MB` | **`62.12 MB` → `82.23 MB`** |
| Page navigation latency (7 pages × 3 cycles) | N/A | **`11.21 ms` avg** (`47.38 ms` max) |
| Idle CPU (2 s window) | `5.4%` (was `8.6%`) | **`1.5%`** |
| Idle thread count | N/A | **`7`** |
| Shutdown time | N/A | **`6.43 ms`** |

---

## 3. Build Artifacts & Checksums

| Artifact | Size (bytes) | SHA-256 |
| --- | --- | --- |
| `dist/VPNBypassManager/VPNBypassManager.exe` | `5,550,146` | *(bundled inside installer & portable ZIP)* |
| `installer_output/VPNBypassManager-Setup-1.0.0.exe` | `37,416,248` | `6d41290d3ca8a56d78db316e752c0e3739d8c4ee0966e6ecef0941960047137a` |
| `installer_output/VPNBypassManager-Portable-1.0.0.zip` | `53,064,374` | `bd6359fb64e18318e2c100926251dfddb37be3fa0b12ec1c4038d65f4adfd96a` |

Bundle checks: `BUNDLED_SVGS=28`, `BUNDLED_LICENSE=True`, `BUNDLED_ICO=True`, `--smoke-check` exit code `0`.

---

## 4. Verification Matrix (Honest Status Breakdown)

### Verified on Real Windows Machine
- Full `pytest` suite: **`58 passed in 69.91s`** (including real `xray.exe run -test` validation and real `winreg` adapter metadata enumeration).
- Standalone EXE rebuild + `--smoke-check` exit code `0` (`dist/VPNBypassManager/VPNBypassManager.exe`).
- `SetupWizardDialog` live desktop Qt rendering captured and visually inspected in Dark & Light themes (`phase8_wizard_welcome_dark.png`, `phase8_wizard_results_dark.png`, `phase8_wizard_results_light.png`, `phase8_wizard_summary_dark.png`).
- `scripts/benchmark_suite.py` read-only performance benchmark run.
- Inno Setup 6.7.3 compilation of `VPNBypassManager-Setup-1.0.0.exe` (127.3 s, exit code `0`).
- Secret & personal-path scan (`SECRET_SCAN_CLEAN=True`).

### Verified via Automated Tests & Mocks
- Legacy `registry.json` `setup_completed` upgrade compatibility.
- Fresh registry first-run setup requirement.
- `apply_safe_setup()` idempotency and preservation of existing user paths.
- 5-stage discovery progress callback and secret-free diagnostic JSON export.
- `SetupWizardDialog` full 4-step flow (offscreen QThread execution).
- Backup manifest filename path-traversal rejection.
- Prior Phase 1–7 unit/adapter/sync/rollback/elevation/traffic-monitor/UI tests.

### Not Verified (Explicitly Disclosed)
- **Clean Windows VM install/upgrade/uninstall test:** Not performed (no clean Windows VM available in this environment).
- **Interactive end-to-end installer GUI walkthrough & uninstall data-prompt test:** Not executed on this host to avoid overwriting/altering the user's live environment.
- **GitHub Actions workflow execution & remote Release publishing:** Not executed yet (no GitHub remote is configured; local Git repository initialized only, awaiting explicit user approval and remote URL before publishing).
- **Digital code signing / SmartScreen reputation:** Unsigned build; no OV/EV certificate available.
- **Long-running 30–60 minute soak test:** Not re-run during Phase 8 (prior Phase 6 40-refresh soak confirmed `clear_table_clean()` flat memory/QObject delta).
