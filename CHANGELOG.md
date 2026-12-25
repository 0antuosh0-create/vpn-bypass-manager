# Changelog

All notable changes to **VPN Bypass Manager** are documented in this file.

## [1.0.4] — 2026-12-25

### Added
- **Native Multi-Outbound / Policy-Based Routing (`core/models.py`, `core/registry.py`, `adapters/v2rayn.py`, `core/sync_engine.py`, `ui/pages/domains_page.py`, `ui/widgets/dialogs.py`):**
  - Route specific websites/domains or desktop apps (`tcp,udp`) through a secondary saved `v2rayN` or `PattN` server (`OutboundTag = ProfileItem.Remarks`) while all other traffic stays on the default VPN or Direct.
  - Added a minimalist segmented switcher inside **قوانین دامنه** (`استثنای مستقیم | مسیریابی چندخروجی`), keeping the sidebar at 7 items.
  - **2-step Subscription-Grouped `PolicyDialog`:** Reads `SubItem` (`Id, Remarks, Sort`) and `ProfileItem` (`IndexId, Remarks, ConfigType, Subid`) strictly read-only (`?mode=ro`) with **zero credentials/URLs** read, stored, or logged; groups servers under their actual subscription chips (disambiguating duplicate `SubItem.Remarks`, placing orphaned/empty `Subid` under «دستی / بدون اشتراک»); includes live cross-group search, optional `فقط نام‌های یکتا` chip (OFF by default with `نمایش X از Y` counter), quick-example chips, `.exe` browse button (preserving paths containing commas), smart client auto-selection, and collapsible `+ تنظیمات بیشتر`.
  - **Duplicate & Missing-Server Safety:** Strictly skips duplicate `Remarks` on `PattN` (with UI Save guard) and warns on `v2rayN`; skips missing/unloaded servers without writing dangling `outboundTag`s to `binConfigs/config.json`; enforces deterministic precedence (`RoutingPolicy` > Direct bypass > catch-all proxy), excludes policy-claimed domains from all `direct-dns-*` servers and `SystemProxyExceptions`, and shows inline overlap hints (incl. subdomain/parent coverage).
  - **Topology `خروجی دوم` Node (`core/topology.py`, `ui/widgets/topology_view.py`):** Conditionally displays the secondary outbound path in Column 0 with adaptive 5-card spacing and a dedicated upper routing gutter, keeping the `264×408` Inspector locked at `0 px` shift.
- **Contextual `؟` Help Popovers (`ui/widgets/components.py`, all 7 pages):** Subtle circular `؟` button in every page header opening a short, warm, witty Persian help card with a practical tip (zero persistent banners).
- **Instant Offline Route Tester (`core/route_tester.py`, `ui/pages/domains_page.py`):** Collapsible single-line bar («این از کجا رد میشه؟») predicting exact routing path, matched rule/policy, overlaps, and warnings using the same precedence as `v2rayN`/`PattN` sync.
- **One-Click Quick Presets (`core/route_tester.py`, `ui/pages/domains_page.py`):** Compact `پک‌های آماده` menu (**هوش مصنوعی (AI)**, **بانکی و ایرانی**, **گیمینگ و لانچرها**) with smart deduplication on Direct rules and pre-filled `PolicyDialog` on Multi-Outbound.
- **System Tray Quick Actions (`ui/main_window.py`):** Guarded `QSystemTrayIcon` with read-only status line (Sync / Restart pending / Dual-TUN conflict), one-click Sync, conditional `v2rayN`/`PattN` restart, and clean teardown.
- **Secret-Free Portable Export / Import (`core/registry.py`, `ui/pages/settings_page.py`):** Schema-versioned JSON bundle (`vpn-bypass-manager-bundle`) exporting/importing only user rules, download settings (stripping `custom_path`), and `routing_policies` with strict pre-mutation validation and zero credentials/PII/local paths.
- **Regression Suites:** Added `tests/test_multi_outbound_policies.py` (12 tests) and `tests/test_daily_driver_features.py` (4 tests).

### Fixed
- **Duplicate `Remarks` Dropped in `PolicyDialog`:** Keyed cross-client merging by `(sub_id, remarks, config_type, occurrence_index)` so every server row within and across subscriptions stays visible with accurate chip counts (fixed 74 dropped servers on live `v2rayN` DB).
- **Stale Policies on Pre-Policy Backup Restore (`core/registry.py`):** `load_snapshot()` now clears `routing_policies` when restoring older snapshots that lack the `"routing_policies"` key.
- **URL Mistaken for Process Path in Route Tester (`core/route_tester.py`):** `_is_process_query()` now treats `http://` / `https://` inputs as domains rather than Windows file paths.
- **Comma-Containing Windows Paths (`ui/widgets/dialogs.py`):** Preserved drive paths containing commas (e.g., `E:\...\god, please\app.exe`) in `process` mode.
- **Preset `PolicyDialog` Smart Client Default (`ui/widgets/dialogs.py`):** Avoided locking `_user_overrode_client` when opening a pre-filled seed policy with an empty `outbound_remark`.
- **RTL `QListWidget` Width, Qt Mnemonics & Scrollbar Polish (`ui/widgets/dialogs.py`, `ui/theme.py`):** Disabled `setUniformItemSizes(True)` + called `doItemsLayout()` so left-side protocol pills never clip in Dark RTL mode; escaped `&` as `&&` in group chip labels; bumped chip bar height to `38 px` for horizontal scrollbars; replaced `▸`/`▾` with universal `+`/`−`; hid tray icon on `closeEvent()` to avoid ghost icons.

## [1.0.3] — 2026-12-25

### Added
- **Dual-TUN Conflict Warning (`core/sync_engine.py`, `ui/pages/overview_page.py`, `ui/pages/clients_page.py`):** Detects when two or more VPN clients (`Arman VPN`, `v2rayN`, `PattN`) are simultaneously connected in TUN mode and surfaces a clear warning badge/notice to help avoid competing Windows default routes and DNS leaks.
- **Smart Restart Regression Tests (`tests/test_restart_behavior.py`):** Covers no-op syncs, external `guiNDB.db`/`config.json` `mtime` bumps on both `v2rayN` and `PattN`, real diffs staying pending until core reload, auto-clearing on restart, and skipping empty backups.
- **Adversarial Reliability Tests (`tests/test_adversarial_audit.py`):** Covers uncheckpointed SQLite WAL backups (including paths containing `#`, `,`, `%`, and spaces), `null` JSON section resilience, `partial` sync status reporting, and 12-thread concurrent `DomainRegistry` CRUD.

### Fixed
- **Smart Diff-Based Sync & Quiet Restart UX (`adapters/v2rayn.py`, `core/sync_engine.py`, `ui/main_window.py`):**
  - Skips rewriting `guiNDB.db`, `binConfigs/config.json`, and `SystemProxyExceptions` when rules are unchanged — eliminating false-positive restart warnings and redundant backup snapshots.
  - Replaces blind `mtime` checks in `get_status()` with `(pid, start_time)` core-snapshot tracking (plus unreadable elevated `core_running` handling) and content-based rule drift checks that auto-clear once the client restarts or reloads.
  - Softens the restart banner from a loud amber warning to a calm `InfoBanner` with brief `info` toasts so multiple edits can be batched before restarting.
- **WAL-Safe SQLite Backups & `fsync` Copies (`core/backup_manager.py`):** Captures consistent SQLite snapshots via the online `backup()` API using RFC-encoded `Path.as_uri()` read-only URIs, and flushes/`fsync`s atomic restore copies before `os.replace()`.
- **`null` JSON Section Guards (`adapters/v2rayn.py`, `adapters/elevation.py`):** Guards `dns`, `dns.servers`, `routing`, `routing.rules`, `SystemProxyItem`, and `SimpleDNSItem` against explicit `null` values.
- **Thread-Safe `DomainRegistry` CRUD (`core/registry.py`):** Protects mutating rule and download-routing operations under `self._lock` (`RLock`).
- **Accurate Partial Sync Status (`core/sync_engine.py`):** Logs `"partial"` instead of `"success"` when one client succeeds while another fails during `get_status()`.
- **Teardown Safety (`ui/main_window.py`):** Guards queued startup `QTimer.singleShot` callbacks with `if self._closing: return`.

### Changed
- **GitHub Actions Node 24 Upgrade (`.github/workflows/release.yml`):** Upgraded `actions/checkout`, `actions/setup-python`, and `actions/upload-artifact` to `@v7` to resolve Node.js 20 deprecation warnings.

## [1.0.2] — 2026-12-24

### Added
- **Full PattN Support (`adapters/pattn.py`):** Dedicated adapter for **PattN** (v8.0.6-P51+ fork of v2rayN bundling `aether.exe` and `p-xray-p.exe`) with isolated auto-discovery, domain bypass, download routing, BitTorrent drift/verification, backup/restore, topology mapping, Settings folder picker, and allowlisted UAC restart (`--exe-name PattN.exe`).
- **Regression Tests (`tests/test_pattn_adapter.py`, `tests/test_arman_adapter.py`):** Coverage for PattN `RoutingItem` schema (`RuleVersion`/`FinalOutboundTag`), elevated exclusive vs. shared core matching, stopped-vs-connected topology honesty, and Arman VPN v2/v3 `tun.programs` edge cases.

### Fixed
- **Arman VPN v1.0.24 `tun.programs` Schema Crash (`adapters/arman_vpn.py`):** Emitted `{"name": exe}` `config.TunProgram` objects (instead of plain strings) for `version >= 2` configs, auto-migrated legacy string entries, deduplicated mixed string/dict entries, skipped empty/whitespace entries, and guarded against `null` `routing`/`tun` JSON sections.
- **v2rayN vs. PattN Process & Core Isolation (`adapters/v2rayn.py`):** Prevented unreadable elevated `xray.exe` processes from falsely marking a sibling fork as connected while still recognizing fork-exclusive cores (`aether.exe`, `p-xray-p.exe`), and scoped `_config_newer_than_running_core()` to each install's directory.
- **Built-in BitTorrent Rule Verification (`adapters/v2rayn.py`, `core/sync_engine.py`):** Added `has_managed_bittorrent_rule()` so PattN's built-in non-managed BitTorrent rule never triggers a false post-sync verification failure in VPN download mode.
- **Network Topology Dual-Fork Honesty (`core/topology.py`):** Stopped linking idle/stopped clients to another client's active `xray_tun` adapter, and downgraded confidence to `inferred` when both v2rayN and PattN are connected on TUN simultaneously.
- **Consistent Multi-Client Copy & Verification Messages:** Updated hardcoded `v2rayN` messages in `verify_domain()`, restart banner status, Settings, Downloads, Clients, Overview, Discovery, and Setup Wizard to reflect `PattN` accurately.

## [1.0.1] — 2026-12-24

### Changed
- **Calm Minimalist UI Redesign (`ui/theme.py`, `ui/widgets/`, `ui/pages/`):** Quiet monochrome neutral Dark and Light palettes inspired by Geist, Linear, Tailscale, and Mullvad, with a single restrained sage-emerald accent, flat 1px hairlines, crisp bare Fluent icons, and zero ambient glows, gradients, or decorative animations.
- **Interactive Network Topology & Zero-Shift Inspector (`ui/widgets/topology_view.py`):** Fixed 3-row zero-overlap node cards, clean orthogonal/cubic port-anchored edge routing, hover/selection path highlighting, arrow-key navigation, `Esc`/`R` shortcuts, contextual quick-actions (copy value, filter logs, jump to rules/clients), and a locked `264×408` scrollable Inspector with a pinned footer (`0 px` layout shift across all selections).
- **Cohesive Layout & Window Geometry:** Widened default window to `1360×800` (clamped to available screen geometry) so the topology canvas displays cleanly without truncation.

### Fixed
- **Qt6 RTL Mirroring (`ui/widgets/components.py`, all pages & dialogs):** Enforced `Qt.AlignAbsolute` (`ABS_RIGHT` / `ABS_LEFT`) so `QStyle.visualAlignment()` never mirrors Persian text, labels, or table headers to the visual left under `Qt.RightToLeft`.
- **Windows Subprocess UTF-8 Safety (`adapters/base.py`, `adapters/v2rayn.py`, `core/verifier.py`):** Added explicit `encoding="utf-8", errors="replace"` to all `subprocess.run(..., text=True)` calls (`tasklist`, `sc query`, PowerShell `.lnk`/socket/DNS queries, and `xray.exe run -test`) plus null-safe `stdout`/`stderr` handling.
- **Log Viewer Memory & I/O (`ui/pages/logs_page.py`):** Bounded in-memory buffers with `deque(maxlen=300)` and 64 KB log tailing.
- **Sustained Memory Stability (`ui/widgets/topology_view.py`):** Reused a fixed 8-row Inspector widget pool instead of rebuilding rows on each selection, eliminating RSS churn under repeated interaction.

### Added
- **Soak & Regression Suite (`tests/test_ux_soak_stress.py`):** Automated checks covering repeated page switching, timer ticks, RSS flatness, thread counts, and zero-shift Topology Inspector geometry.
- **Bilingual Flagship Documentation (`README.md`, `README.fa.md`):** Updated English and idiomatic RTL Persian guides with optimized Dark/Light screenshots.

## [1.0.0] — 2026-12-23

### Added
- **Intelligent First-Run Setup Wizard (`SetupWizardDialog`):**
  - Read-only, multi-signal system discovery (`core/discovery.py`) checking OS build/architecture/permissions, physical vs. VPN adapters (`winreg` metadata), Arman VPN, v2rayN, Xray Core, read-only VPN clients, and download managers.
  - Genuine 5-stage progress reporting in a background `QThread` (no fake percentages).
  - Manual path selection, validation, retry discovery, and secret-free JSON diagnostic report export.
  - Idempotent `apply_safe_setup()` preserving existing user paths and legacy `registry.json` compatibility.
- **Windows Installer & Portable Distribution:**
  - Inno Setup 6 per-user installer (`installer/VPNBypassManager.iss`) with zero-UAC install/upgrade/uninstall, Start Menu + optional desktop shortcut, and explicit prompt before removing user data.
  - Multi-resolution Windows `app.ico` generated from the official Fluent `shield.svg`.
  - GitHub Actions release workflow (`.github/workflows/release.yml`) producing installer, portable ZIP, and `SHA256SUMS.txt`.
- **Reproducible Benchmark Suite:** `scripts/benchmark_suite.py` measuring discovery, `winreg` metadata, traffic sampling, UI build, navigation latency, idle CPU, RAM, threads, and shutdown time.
- **Documentation & Governance:** `PHASE8_RESEARCH.md`, `PHASE8_AUDIT_REPORT.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `CONTRIBUTING.md`, `.gitignore`, updated `README.md`.

### Fixed
- **Backup Manifest Path Traversal Guard (`core/backup_manager.py`):** Validated `entry.backup_filename` and `record.registry_snapshot_file` inside `snap_dir` via `_safe_child_file()`.
- **Dependency Hygiene:** Added `psutil>=5.9.0` to `pyproject.toml` and `requirements.txt` for clean CI/source installs.
- **Legacy User Upgrade Compatibility (`core/registry.py`):** Pre-Phase-8 `registry.json` files with `migrated_initial=True` automatically set `setup_completed=True`.
