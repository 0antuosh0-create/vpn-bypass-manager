# Changelog

All notable changes to **VPN Bypass Manager** are documented in this file.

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
