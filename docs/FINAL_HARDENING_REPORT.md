# Final Hardening Report — VPN Bypass Manager `v1.0.6`

**Date:** 2026-12-31  
**Branch:** `release/v1.0.6` (HEAD `6411bf4`, all hardening & audit changes left **uncommitted** for final review — zero commit, merge, tag, push, or publish performed)  
**Live System Impact:** `MUTATED_LIVE_FILES=0` across all tests and smoke checks. No live `v2rayN`, `Xray`, `PattN`, `Arman VPN`, or `IDM` processes were modified, stopped, or restarted.

---

## 1. Status of Every Finding from Previous Audits

| ID | Finding | Final Status | Evidence & Implementation Summary |
| --- | --- | --- | --- |
| **U2** | Deleted managed policy leaves invisible tagless rule after `v2rayN` regeneration | **Fixed & Verified** | Persisted `managed_rule_signatures` (full routing fields + SHA-256 digest) in [registry.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/core/registry.py). Added `build_rule_signature()` and 4-state `classify_tagless_rule()` (`currently_managed`, `previously_managed_deleted`, `ambiguous_conflict`, `user_created`) in [v2rayn.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/adapters/v2rayn.py). Ambiguous rules are preserved and warned explicitly; exact deleted signatures are cleaned idempotently. |
| **W2** | External `registry.json` edits/deletions silently overwritten; `external_conflict_warning` never shown | **Fixed & Verified** | Added baseline 3-way merge (`_disk_rules_by_id`, `_disk_policies_by_id`) + `external_conflicts` list + `resolve_external_conflicts()` in [registry.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/core/registry.py). Untouched external edits/deletions are adopted; 3-way conflicts preserve disk data and keep warnings until explicitly resolved. Added dedicated `conflict_banner` with **«بارگذاری از دیسک»** / **«تأیید و ثبت»** in [main_window.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/ui/main_window.py). |
| **C-P1** | Overlapping policy dropped silently on real `v2rayN` `<IndexId>-proxy-<Remarks>` outbound tags | **Fixed & Verified** | `_resolve_bin_tag()` in [v2rayn.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/adapters/v2rayn.py) resolves exact or unique `-proxy-<tag>` suffix tags and refuses ambiguous duplicates. |
| **H-U1** | User-created `direct` rules with `InboundTag`/`Source`/`SourcePort`/`Network`/`User` deleted | **Fixed & Verified** | Added all 5 matchers to `apply_rules()` cleanup guard in [v2rayn.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/adapters/v2rayn.py). |
| **H-DB1** | Locked `guiNDB.db` misreported as "no active routing profile" | **Fixed & Verified** | Tracked `self._last_db_error` in `_read_active_routing_row()` and returned explicit lock/read error message. |
| **U3** | `SyncEngine` drift check stripped `include_subdomains` (`domain:` vs `full:`) | **Fixed & Verified** | Compares `(domain, include_subdomains)` sets in [sync_engine.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/core/sync_engine.py). |
| **PT-1** | `PattN 8.0.6.0` `RoutingItem.FinalOutboundTag` unchecked without catch-all rule | **Fixed & Verified** | Read-only schema check confirmed real PattN rows use `FinalOutboundTag` (`None`, `'direct'`, `'proxy'`). Added `_read_final_outbound_tag()` via `PRAGMA table_info(RoutingItem)` in [v2rayn.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/adapters/v2rayn.py); emits explicit warning when active profile lacks `0-65535` catch-all and sets `FinalOutboundTag` to `'direct'` or `'block'`. |
| **DNS-1** | `dns.servers[0]` could shadow `direct-dns-vbm` without warning | **Fixed & Verified** | Live shape inspection confirmed `v2rayN` keeps 6 `dns.servers` entries (`DNS[0]` `full:`, `DNS[2]` remote HTTPS DoH, `DNS[3]` `direct-dns-2`). Added `_domain_token_overlaps()` check in `_build_updated_bin_config()` to warn explicitly without reordering user DNS servers. |
| **AR-1** | `ArmanVpnAdapter.get_status()` always returned `restart_required=False` after offline fallback write while running | **Fixed & Verified** | Tracks `_dirty_core_pids` in [arman_vpn.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/adapters/arman_vpn.py); preserves `restart_required=True` until process PIDs exit/change or live API sync succeeds. |
| **S-1** | `elevation.py` `%TEMP%` `mkstemp`+`unlink` TOCTOU window | **Fixed & Verified** | Uses private per-run directory `tempfile.mkdtemp(prefix="vbm_uac_")` cleaned in `finally`; `_validate_temp_json_path()` accepts only `%TEMP%` or `%TEMP%/vbm_uac_*`. |
| **S-2** | `elevation.py` empty-path blind kill & PID reuse on `taskkill` | **Fixed & Verified** | Captures `(pid, start_time)` for matching folder executables only; skips unreadable paths and re-verifies `start_time` before killing. |
| **S-3** | `logger.py` traceback / `Basic` / URL userinfo redaction bypasses | **Fixed & Verified** | Prior red-team fix preserved (`_RedactingFormatter`, `Authorization: Basic/Digest`, `http/socks/ftp` userinfo). |
| **R-1** | `verifier.py` single-PID socket query (`Select-Object -First 1`) | **Fixed & Verified** | Queries `@(...)` array of all matching PIDs in [verifier.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/core/verifier.py). |
| **R-2** | `residential_vpn.py` global `_META_CACHE` lacked invalidation hook | **Fixed & Verified** | Added `invalidate_meta_cache()` in [residential_vpn.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/adapters/residential_vpn.py). |
| **L-1** | Split-account UAC `%TEMP%` mismatch | **Accepted Risk / Documented** | Standard user `%TEMP%` can differ from a separate admin account's `%TEMP%`; requires interactive split-account testing before changing IPC directory permissions. |
| **L-2** | `verifier.py` English-only `ipconfig`/`route` headers | **Accepted Risk / Documented** | Falls back to PowerShell `Get-DnsClientServerAddress` / `Get-NetRoute` when both DNS and routes return empty; partial non-English output untested on localized Windows VMs. |
| **L-3** | `v2rayn.py` file length (~2,150 lines) | **Accepted Risk / Deferred** | Deferred modular split (`discovery`, `sqlite_store`, `xray_config`, `ownership`, `verifier`) until post-`v1.0.6` to avoid unnecessary refactor churn before release. |
| **L-4** | Cross-store atomicity (`guiNDB.db` written before `binConfigs/config.json`) | **Documented Limitation** | `SyncEngine` rolls back from backup when `apply_rules()` returns `success=False`, though direct callers of `apply_rules()` see non-atomic writes if `binConfigs` fails after DB commit. |
| **L-5** | Running Xray config hash has no read-only API | **Accepted Risk (Upstream Limitation)** | Runtime memory activation in `v2rayN`/`Xray` is inferred via `(pid, start_time)` snapshot and content comparison; true egress verification exists natively only for Arman VPN. |
| **L-6** | Unsigned UPX-packed PyInstaller artifact | **Accepted Risk / Documented** | Standard open-source release; evaluating `upx=False` or signing is recommended if Defender false positives arise. |
| **L-7** | Live `v2rayN/binConfigs/config.json` duplicate tagless rules (`rule[05..06]`, orphaned `rule[13]`) | **User Action Required** | Left untouched per strict no-live-edit rule; clean up via intentional sync + restart when ready. |

---

## 2. Files Modified (Complete Uncommitted Set on `release/v1.0.6`)

- `src/vpn_bypass_manager/adapters/base.py` — isolated `WinDLL` + 64-bit `ctypes` signatures; docstring correction
- `src/vpn_bypass_manager/adapters/elevation.py` — `_shell_execute_runas()`, private `vbm_uac_` IPC dir (TOCTOU fix), `start_time` PID-reuse guard, skip unreadable paths
- `src/vpn_bypass_manager/adapters/v2rayn.py` — `_resolve_bin_tag()`, U2 signatures & 4-state classifier, PattN `FinalOutboundTag`, DNS shadowing warning, `full:`/`domain:` & `network` staleness, locked DB error reporting, preserve `InboundTag`/`Source`/`Network`/`User` direct rules
- `src/vpn_bypass_manager/adapters/arman_vpn.py` — `_dirty_core_pids` persistent `restart_required` tracking after offline fallback writes
- `src/vpn_bypass_manager/adapters/residential_vpn.py` — `invalidate_meta_cache()`
- `src/vpn_bypass_manager/core/discovery.py` — isolated `WinDLL("version")` + 64-bit signatures
- `src/vpn_bypass_manager/core/logger.py` — `_RedactingFormatter`, `Basic`/`Digest`, URL userinfo redaction
- `src/vpn_bypass_manager/core/registry.py` — rollback on failed `save()`, U2 `managed_rule_signatures`, W2 3-way external merge + `external_conflicts` + `resolve_external_conflicts()`
- `src/vpn_bypass_manager/core/sync_engine.py` — `(domain, include_subdomains)` drift check, wire `persisted_signatures` & `set_managed_signatures()`
- `src/vpn_bypass_manager/core/traffic_monitor.py` — non-alphanumeric boundary regex for `tun`/`tap`/`vpn`/`warp`/`nord`
- `src/vpn_bypass_manager/core/verifier.py` — multi-PID socket query (`$pids = @(...)`)
- `src/vpn_bypass_manager/ui/main_window.py` — W2 `conflict_banner` with **«بارگذاری از دیسک»** and **«تأیید و ثبت»**
- `tests/test_auto_sync_and_uac.py` — mock `elevation._shell_execute_runas` instead of global `ctypes.windll`
- `tests/test_redteam_findings.py` — 11 targeted regression tests (prior red-team + deep v2rayN audit)
- `tests/test_final_hardening.py` — 13 targeted regression tests (U2, W2, PattN, DNS, Arman, Elevation, Verifier, Residential cache)
- `docs/V2RAYN_XRAY_DEEP_AUDIT.md` — deep architecture, compatibility, and ownership report
- `docs/FINAL_HARDENING_REPORT.md` — this report

---

## 3. Verification Evidence

- **Hardening tests (`tests/test_final_hardening.py`):** `13 passed in 2.89s`
- **Real `Xray 26.10.31` packet-level E2E (`xray_e2e_freedom.py`):** **`10/10 PASS`** (`hits: direct=3, proxy=2, us_policy=4`, `blackhole=1`)
- **DNS precedence check (`xray run -test`):** `rc=0` on overlapping `dns.servers[0]` + `direct-dns-vbm` and minimal single-server config
- **Full regression suite + isolated `--smoke-check`:** **`155 passed in 136.39s`**, `PYTEST_EXIT=0`, `SMOKE_EXIT=0`, **`MUTATED_LIVE_FILES=0`**
- **PII / secret scan (`src/` + both audit reports):** **`0` hits**

---

## 4. Release-Readiness Assessment

### Verdict: **READY WITH DOCUMENTED LIMITATIONS**

**Rationale:**
- Every **Critical** and **High** defect identified across the red-team review, deep v2rayN/Xray audit, and final hardening phase (U2 tagless policy ownership, W2 external conflict overwriting/UI surfacing, silent `prefixed-proxy` policy drop, user `direct` rule deletion, locked DB misreporting, log traceback redaction bypass, and `elevation.py` TOCTOU/PID-reuse hazards) is **fixed and regression-tested**.
- Real `Xray 26.10.31` packet-level routing matches expectations (`10/10 PASS`), and all tests/smoke checks are strictly isolated from live user files (`MUTATED_LIVE_FILES=0`).
- Remaining items (`L-1`–`L-7`) are clearly bounded upstream/environment limitations or deferred maintainability work (`v2rayn.py` split, split-account UAC `%TEMP%`, non-English locale fallback testing, unsigned UPX build) with **zero silent data-loss or silent policy-drop blockers**.
