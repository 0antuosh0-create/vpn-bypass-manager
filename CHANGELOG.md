# Changelog

All notable changes to **VPN Bypass Manager** are documented in this file.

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
