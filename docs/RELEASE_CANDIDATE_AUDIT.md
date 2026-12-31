# Release Candidate Audit — VPN Bypass Manager `v1.0.6`

**Date:** 2026-12-31  
**Branch / HEAD:** `release/v1.0.6` at `6411bf4` (+ 13 modified tracked files, + 4 untracked files; **no commits made**)  
**Audit Posture:** Strictly read-only on live VPN/Xray configs, existing release artifacts, and Git history. No rebuilds, overwrites, commits, merges, tags, pushes, or publishes performed.

---

## Final Verdict: **NOT READY**

The **source tree itself is healthy and passes every regression, smoke, E2E, and PII check**, **but the existing `v1.0.6` release artifacts cannot be shipped as-is** because they are **stale** (built from `6411bf4` before all 12 modified `src/` files containing Critical/High security, ownership, and policy-routing fixes were written), `CHANGELOG.md` does not reflect the hardening fixes, and `SHA256SUMS.txt` contains a UTF-8 BOM.

---

## 1. Release Blockers (Must Resolve Before Distribution)

| # | Blocker | Evidence | Required Action |
| --- | --- | --- | --- |
| **B1** | **Stale packaged binaries (source-vs-binary mismatch)** | `dist-v1.0.6\VPNBypassManager\VPNBypassManager.exe` (`2026-12-31 02:16:24`) and `installer_output_v1.0.6\*` (`2026-12-31 02:17:30–41`) predate **all 12 modified `src/` files (+907/-117)** implementing U2, W2, `prefixed-proxy` policy-drop fix, user `direct` rule preservation, locked `guiNDB.db` honesty, `SyncEngine` mode drift, `PattN` `FinalOutboundTag`, DNS shadowing warning, Arman `restart_required`, logger traceback/Basic/userinfo redaction, `elevation.py` TOCTOU/PID-reuse guards, `TrafficMonitor` boundary regex, `verifier.py` multi-PID sockets, and 64-bit `ctypes` hardening. | Commit verified changes on `release/v1.0.6`, then rebuild `VPNBypassManager.exe`, `VPNBypassManager-Setup-1.0.6.exe`, and `VPNBypassManager-Portable-1.0.6.zip` into a fresh output dir (preserving prior artifacts), and re-run isolated install/upgrade/uninstall + smoke checks on the **new** binaries. |
| **B2** | **Uncommitted source tree** | `13` modified tracked files and `4` untracked files remain uncommitted on `release/v1.0.6` (`git_status_lines=17`), so no reproducible release commit SHA exists yet. | Review and commit cleanly before tagging/building final release artifacts. |
| **B3** | **Out-of-date `CHANGELOG.md` & `RELEASE_REPORT_v1.0.6.md`** | `CHANGELOG.md` `[1.0.6]` only lists commit `d6a67d5` fixes and omits every red-team, deep-audit, and final-hardening fix. | Update `CHANGELOG.md` `[1.0.6]` and release notes to accurately match the rebuilt binary. |
| **B4** | **UTF-8 BOM in `installer_output_v1.0.6\SHA256SUMS.txt`** | File begins with `\ufeff`, causing strict hash-check tools (e.g., `sha256sum -c`) to fail on line 1 (`\ufeff81b26ab6...` != `81b26ab6...`) even though the actual hex digest matches. | Regenerate `SHA256SUMS.txt` as UTF-8 **without BOM** (ASCII) during the final rebuild. |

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

## 7. Existing Artifact Hashes (Preserved Untouched — Stale `6411bf4` Build)

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `installer_output_v1.0.6/VPNBypassManager-Setup-1.0.6.exe` | `37,853,313` | `d338f00b0af032f8c42c3de36d7401b7c5e95c8c342033eea7c914b08910a99c` |
| `installer_output_v1.0.6/VPNBypassManager-Portable-1.0.6.zip` | `53,562,335` | `81b26ab69e0e4ab369552e2c2fff3645f1ef40ed8bf62f2da677904390b41a1c` |
| `dist-v1.0.6/VPNBypassManager/VPNBypassManager.exe` | `5,911,981` | `5f264b7b435008173868dea5c87f945389a4166d3df4183133981e81931658d4` |

*(Note: Hex digests match `SHA256SUMS.txt`, but the file begins with a UTF-8 BOM — see **B4**.)*

---

## 8. Remaining Non-Blocking Limitations

- No read-only config-hash API on running `xray.exe` (upstream Xray limitation).
- `PattN 8.0.6.0` `FinalOutboundTag` warns when set to `'direct'`/`'block'` without catch-all; full E2E run executed on `Xray 26.10.31` (not `PattN`'s `26.12.22`).
- Deferred `v2rayn.py` modularization (~2,150 lines) and non-English `ipconfig`/`route` locale testing.
- Pre-existing orphaned tagless rules (`rule[05..06]`, `rule[13]`) left untouched on live `v2rayN` disk (not loaded by running `xray.exe`).

---

## 9. Exact Path to **READY TO RELEASE**

1. Update `CHANGELOG.md` `[1.0.6]` with all red-team, deep-audit, and final-hardening fixes (**B3**).
2. Commit the verified working tree cleanly on `release/v1.0.6` (**B2**).
3. Rebuild `dist-v1.0.6`, `VPNBypassManager-Setup-1.0.6.exe`, and `VPNBypassManager-Portable-1.0.6.zip` from that commit (keeping prior builds archived separately) and write `SHA256SUMS.txt` as UTF-8 **without BOM** (**B1**, **B4**).
4. Re-run isolated install/upgrade/uninstall + `--smoke-check` against the **rebuilt** artifacts, confirming `MUTATED_LIVE_FILES=0`.
