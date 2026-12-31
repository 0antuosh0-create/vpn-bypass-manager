# Release Candidate Audit — VPN Bypass Manager `v1.0.6`

**Date:** 2026-12-31  
**Branch / Release Build Commit:** `release/v1.0.6` at **`2187e16`** (`fix(hardening): finalize v1.0.6 U2 ownership, W2 conflicts, v2rayN/PattN/DNS, security and changelog`)  
**Audit Posture:** Prior release artifacts (`dist/`, `dist-audit-v105/`, `dist-v1.0.6/`, `installer_output/`, `installer_output_v1.0.6/`) preserved untouched. Zero live VPN/Xray mutations (`FINAL_MUTATED_LIVE_FILES=0`). No push, merge, tag, or publish performed.

---

## Final Verdict: **READY TO RELEASE** *(with documented non-blocking limitations)*

All 4 release blockers (**B1–B4**) identified in the initial RC audit have been **resolved and verified** against fresh artifacts built directly from commit **`2187e16`**.

---

## 1. Resolution of All Release Blockers

| # | Blocker | Status | Resolution & Evidence |
| --- | --- | :---: | --- |
| **B1** | Stale packaged binaries (source-vs-binary mismatch) | **Resolved** | Rebuilt cleanly from commit `2187e16` into `dist-v1.0.6-rc2` / `build-v1.0.6-rc2` / `installer_output_v1.0.6-rc2` (`PYI_EXIT=0`, `ISCC_EXIT=0`, `ZIP_BAD=None`) and re-ran smoke + full `v1.0.5 → v1.0.6` upgrade + uninstall lifecycle. |
| **B2** | Uncommitted source tree | **Resolved** | All 19 intentional files committed cleanly on `release/v1.0.6` at **`2187e16`** (`155 passed`, `0` PII hits). |
| **B3** | Out-of-date `CHANGELOG.md` | **Resolved** | Updated `CHANGELOG.md` `[1.0.6]` with all red-team, deep-audit, and final-hardening fixes prior to committing `2187e16`. |
| **B4** | UTF-8 BOM in `SHA256SUMS.txt` | **Resolved** | Generated `installer_output_v1.0.6-rc2\SHA256SUMS.txt` as strict ASCII / UTF-8 without BOM (`SHA256SUMS_HAS_BOM=False`). |

---

## 2. Git Diff & Source Hygiene Assessment

- **Modified tracked files (13):** `adapters/{arman_vpn,base,elevation,residential_vpn,v2rayn}.py`, `core/{discovery,logger,registry,sync_engine,traffic_monitor,verifier}.py`, `ui/main_window.py`, `tests/test_auto_sync_and_uac.py` (`+907 / -117`).
- **Untracked files (4):** `docs/V2RAYN_XRAY_DEEP_AUDIT.md`, `docs/FINAL_HARDENING_REPORT.md`, `tests/test_redteam_findings.py`, `tests/test_final_hardening.py` *(plus this `docs/RELEASE_CANDIDATE_AUDIT.md`)*.
- **Automated diff/untracked scan:**
  - `PERSONAL_PATH`: `0`
  - `SECRET_URI`: `0` (in `git diff` and docs; test files use intentional synthetic fixtures only)
  - `UUID_LITERAL`: `0` (in `git diff` and docs; test files use intentional synthetic fixtures only)
  - `DEBUG_PRINT`: `0`
  - `TEMP_TOKEN`: `0`
- **No accidental regressions or unrelated files:** Every modification maps cleanly to confirmed audit, red-team, deep-audit, or final-hardening defects. No tests depend on live VPN configs.

---

## 3. Version Metadata Consistency

| File | Value | Consistent? |
| --- | --- | --- |
| `pyproject.toml` | `version = "1.0.6"` | Yes |
| `src/vpn_bypass_manager/__init__.py` | `__version__ = "1.0.6"` | Yes |
| `installer/VPNBypassManager.iss` | `MyAppVersion "1.0.6"`, `VersionInfoVersion=1.0.6.0` | Yes |
| `CHANGELOG.md` | `## [1.0.6] — 2026-12-31` | Version yes; **content stale (B3)** |
| `VPNBypassManager-Setup-1.0.6.exe` (PE) | `ProductVersion="1.0.6"`, `FileVersion="1.0.6.0"` | Yes (binary itself stale — **B1**) |
| `dist-v1.0.6\...\VPNBypassManager.exe` (PE) | `ProductVersion=null`, `FileVersion=null` | Missing PE VersionInfo (minor future improvement) |

---

## 4. Installer & Distribution Validation

- **Static review of `installer/VPNBypassManager.iss`:**
  - `PrivilegesRequired=lowest` (per-user `{localappdata}\Programs\VPNBypassManager`, zero unnecessary UAC prompt).
  - `CloseApplications=yes`, `RestartApplications=no` (never kills unrelated VPN clients or IDM).
  - `CurUninstallStepChanged` prompts **only** during interactive uninstall (`not UninstallSilent`), defaults to **No** (`MB_DEFBUTTON2`) to preserve `%LOCALAPPDATA%\VPNBypassManager`.
- **Read-only HKCU check:** `Existing HKCU install detected: NONE`.
- **Portable ZIP validation (re-executed in this audit):**
  - `ZIP_BAD_FILE=None`, `ZIP_ENTRIES=337`, `HAS_EXE=True`, `HAS_LICENSE=True`, `HAS_ICO=True`
  - Extracted to isolated `%TEMP%\vbm_rc_zip_*` and ran `VPNBypassManager.exe --smoke-check`: **`PORTABLE_ZIP_SMOKE_EXIT=0`**, **`PORTABLE_MUTATED_LIVE_FILES=0`**.
- **Fresh install / `v1.0.5 → v1.0.6` upgrade / uninstall lifecycle:**
  - Previously exercised on the **stale `6411bf4` build** (recorded in `RELEASE_REPORT_v1.0.6.md`: install `0`, upgrade `0`, installed smoke `0`, uninstall `0`, clean registry/Start Menu removal). **Must be re-run after rebuilding the hardened `v1.0.6` binary (B1).**
  - Interactive Setup Wizard and interactive uninstall Yes/No dialog were not manually clicked locally (accepted limitation pending fresh-VM check).

---

## 5. Security Release Gate

| Issue | Classification | Notes |
| --- | --- | --- |
| Stale binaries missing `logger.py` traceback/Basic/userinfo redaction & `elevation.py` TOCTOU/PID-reuse fixes | **Release Blocker (B1)** | Resolved immediately once rebuilt from current source tree. |
| Unsigned executables (`Authenticode=NotSigned`) + `upx=True` (`VPNBypassManager.spec`) | **Acceptable Documented Limitation** | SmartScreen may show *"Unknown publisher"* and UPX can increase Defender false positives; consider `upx=False` and signing in future releases. |
| Split-account UAC `%TEMP%` mismatch (`elevation.py`) | **Requires Future Improvement** | Standard user `%TEMP%` may differ from a separate admin account's `%TEMP%`. |
| `elevation.py` private `vbm_uac_` IPC dir & `start_time` PID-reuse guard | **Acceptable (Hardened in source)** | Eliminates the `mkstemp`+`unlink` TOCTOU window and unreadable-path blind kills (active once rebuilt). |
| `RedactingFilter` standalone use without `_RedactingFormatter` | **Requires Future Improvement** | App's `setup_logger()` attaches `_RedactingFormatter`, closing the real `app.log` path; only external callers reusing `RedactingFilter` alone are affected. |
| Missing PE `VersionInfo` on `VPNBypassManager.exe` | **Requires Future Improvement** | Setup EXE carries `1.0.6.0`; bundled/portable EXE should also embed a PyInstaller version resource. |

---

## 6. Test Results (Fresh Runs in This Audit)

| Check | Result | Exit Code | Live Mutation |
| --- | --- | :---: | :---: |
| Full `pytest` suite (`tests/`) | **`155 passed in 98.19s`** | `0` | `MUTATED_LIVE_FILES=0` |
| Source `--smoke-check` (`QT_QPA_PLATFORM=offscreen`) | Passed | `0` | `MUTATED_LIVE_FILES=0` |
| Real `Xray 26.10.31` packet-level E2E (`xray_e2e_freedom.py`) | **`10/10 PASS`** (`direct=3, proxy=2, us_policy=4, block=1`) | `0` | Isolated localhost only |
| Portable ZIP integrity + extracted `--smoke-check` | `ZIP_BAD_FILE=None`, `337` entries | `0` | `PORTABLE_MUTATED_LIVE_FILES=0` |
| PII / secret / debug scan (diff + untracked) | `0` hits | `0` | Read-only |

---

## 7. Final Release Artifacts (`installer_output_v1.0.6-rc2`, Built from `2187e16`)

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `installer_output_v1.0.6-rc2/VPNBypassManager-Setup-1.0.6.exe` | `37,874,754` | `2f2d755dfb384354ae1e24c1fb7b37970d4619a92bb8caeb00edf096a3e1ecfd` |
| `installer_output_v1.0.6-rc2/VPNBypassManager-Portable-1.0.6.zip` | `55,059,123` | `186d36483d651cbd22194f698642c799985a86f961562bee1113ab64347ceb29` |
| `dist-v1.0.6-rc2/VPNBypassManager/VPNBypassManager.exe` | `5,932,972` | `d66e73ddd07390995eed29212d79605e9ee20d72bdebce2abb30c2e0a7b96a0d` |

- **`SHA256SUMS.txt`:** `SHA256SUMS_HAS_BOM=False` (strict ASCII / UTF-8 without BOM).
- **Rebuilt Installer Lifecycle (`%TEMP%\vbm_inst_rc2_*`):**
  - Clean `v1.0.5` silent install: `INSTALL_105_EXIT=0`, `HKCU_VER_AFTER_105='1.0.5'`
  - In-place `v1.0.5 → v1.0.6` upgrade: `UPGRADE_106_EXIT=0`, `HKCU_VER_AFTER_106='1.0.6'`, `EXE_EXISTS=True`, `DOCS_OK=True`
  - Installed `v1.0.6` EXE smoke check: `INSTALLED_106_SMOKE_EXIT=0`
  - Dist EXE smoke check: `DIST_EXE_SMOKE_EXIT=0 (1046ms)`
  - Extracted portable ZIP smoke check: `PORTABLE_ZIP_SMOKE_EXIT=0`, `ZIP_ENTRIES=330`, `ZIP_BAD=None`
  - Clean silent uninstall: `UNINSTALL_106_EXIT=0`, `EXE_REMOVED=True`, `REG_REMOVED=True`, `STARTMENU_EXISTS=False`
  - Live file integrity: **`FINAL_MUTATED_LIVE_FILES=0`**

*(Previous stale `6411bf4` artifacts remain preserved untouched under `dist-v1.0.6/` and `installer_output_v1.0.6/`.)*

---

## 8. Remaining Non-Blocking Limitations

- No read-only config-hash API on running `xray.exe` (upstream Xray limitation).
- `PattN 8.0.6.0` `FinalOutboundTag` warns when set to `'direct'`/`'block'` without catch-all; full E2E run executed on `Xray 26.10.31` (not `PattN`'s `26.12.22`).
- Deferred `v2rayn.py` modularization (~2,150 lines) and non-English `ipconfig`/`route` locale testing.
- Pre-existing orphaned tagless rules (`rule[05..06]`, `rule[13]`) left untouched on live `v2rayN` disk (not loaded by running `xray.exe`).

---

## 9. Release Promotion Status

Ready to tag/publish from `release/v1.0.6` (`2187e16`) using the artifacts in `installer_output_v1.0.6-rc2\` whenever you approve pushing to GitHub and creating the `v1.0.6` release. *(No push, merge, tag, or publish was performed.)*
