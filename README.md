<p align="right"><strong>English</strong> | <a href="README.fa.md">فارسی</a></p>

<div align="center">

# VPN Bypass Manager

**A calm, offline-first Windows 10/11 desktop utility for domain-based VPN split-tunneling and download-traffic routing.**

[![Release](https://img.shields.io/github/v/release/0antuosh0-create/vpn-bypass-manager?label=release&color=1E7A5F)](https://github.com/0antuosh0-create/vpn-bypass-manager/releases/latest)
[![CI Status](https://img.shields.io/github/actions/workflow/status/0antuosh0-create/vpn-bypass-manager/release.yml?label=build)](https://github.com/0antuosh0-create/vpn-bypass-manager/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platform: Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?logo=windows&logoColor=white)](https://github.com/0antuosh0-create/vpn-bypass-manager/releases)

</div>

VPN Bypass Manager lets you manage **Arman VPN**, **v2rayN**, and **PattN** (Xray / Aether Core) bypass rules and download-manager routing from a clean, minimalist Persian RTL interface — without manually editing JSON configs or SQLite databases.

## Screenshots

| Overview (Dark) | Overview (Light) |
| :---: | :---: |
| ![Overview Dark](docs/screenshots/overview-dark.png) | ![Overview Light](docs/screenshots/overview-light.png) |

| Domain Rules (Dark) | Download Routing (Dark) |
| :---: | :---: |
| ![Domains Dark](docs/screenshots/domains-dark.png) | ![Downloads Dark](docs/screenshots/downloads-dark.png) |

---

## Key Features

- **Calm Minimalist Interface:** Quiet monochrome Dark & Light themes with crisp 1 px hairlines, restrained sage-emerald accents, bundled **Vazirmatn** typography, and **Microsoft Fluent System Icons** (MIT) — zero decorative glows, gradients, or visual clutter.
- **Interactive Network Topology & Zero-Shift Inspector:** Clean 4-column split-tunnel diagram distinguishing *confirmed* vs. *inferred* links, hover/click path highlighting, arrow-key navigation, `Esc`/`R` shortcuts, contextual quick-actions (copy value, filter logs, jump to rules/clients), and a locked `264×408` scrollable Inspector (`0 px` layout shift).
- **Domain Bypass & Multi-Outbound Routing:** Add, edit, toggle, search, filter, batch-add, and import/export (`JSON` / `.txt`) domain bypass rules, plus native **Multi-Outbound / Policy-Based Routing** directing specific websites or desktop apps (`tcp,udp`) through a secondary saved `v2rayN` or `PattN` server grouped by subscription (`SubItem`, strictly secret-free read-only SQLite). Includes duplicate-`Remarks` guards, DNS-leak exclusion, overlap precedence hints, an instant offline **Route Tester**, and one-click **Quick Presets** (`AI`, `Banking/Iran`, `Gaming`).
- **Contextual Help, System Tray & Portable Rules I/O:** Subtle `؟` help popover on all 7 pages, concise **System Tray** quick actions (live status, Sync Now, conditional `v2rayN`/`PattN` restart), and secret-free **JSON Export / Import** in Settings (zero server credentials, `custom_path`, or PII).
- **Download Traffic Routing:** Explicit **VPN ON / Direct** control for download managers (`IDM`, `FDM`, `qBittorrent`, `JDownloader`, `aria2`, etc.), optional download mirror domains, and BitTorrent protocol routing on v2rayN/PattN without breaking explicit domain bypass rules. See [docs/DOWNLOAD_ROUTING.md](docs/DOWNLOAD_ROUTING.md).
- **Safe Synchronization & Quiet UAC Restart:** Detects drift between `registry.json`, Arman VPN, v2rayN, and PattN; skips no-op writes and empty backups; creates WAL-safe SQLite and SHA-256 verified backups with `fsync` before real writes; validates Xray configs via `xray.exe run -test`; tracks running core snapshots so restart hints auto-clear after reload; surfaces **dual-TUN conflict warnings**; and restarts elevated `v2rayN` or `PattN` via Windows UAC only when you explicitly confirm.
- **Intelligent First-Run Setup Wizard:** Read-only multi-signal system discovery checking OS environment, physical vs. virtual/TUN adapters (`winreg` metadata), installed VPN clients, Xray Core, and download managers, with manual folder selection and secret-free diagnostic export.
- **Live Traffic Monitoring:** Lightweight `psutil` + `winreg` adapter classification clearly distinguishing *measured* tunnel throughput from *estimated* direct throughput.
- **Backups & Crash Recovery:** Timestamped SHA-256 snapshots, baseline preservation, Undo Latest, per-client restore, ZIP export, and interrupted-operation recovery journal. See [docs/BACKUP_AND_RECOVERY.md](docs/BACKUP_AND_RECOVERY.md).
- **Native Persian RTL UX:** Strict Qt6 `AlignAbsolute` RTL layout, LTR-isolated technical values (IPs, domains, paths, speeds), and keyboard shortcuts (`Ctrl+1..7`, `F5`/`Ctrl+R`, `Ctrl+T`).

## Supported Client Matrix

| Client | Domain Bypass | Process / Download Routing | Notes |
| --- | :---: | :---: | --- |
| **Arman VPN** | Yes (REST API / `config.json`) | Yes (`tun.programs` v2 objects) | Keeps `routing.region = ""` so unrelated sites stay on VPN; auto-migrates legacy string entries |
| **v2rayN (Xray Core)** | Yes (`guiNDB.db` active profile) | Yes (process + BitTorrent rules) | Validated via `xray.exe run -test`; restart required for live reload |
| **PattN (Aether / Xray Core)** | Yes (`guiNDB.db` active profile) | Yes (process + BitTorrent rules) | Supports `RuleVersion`/`FinalOutboundTag` schema; isolated from v2rayN when both are installed |
| **Residential VPN** | Read-only detection | Read-only detection | Monitors Dual-TUN conflicts without modifying `sdk.db` or `settings.json` |
| **Happ, Karing, Lantern, V2RayDAR, WireSock** | Read-only detection | Read-only detection | Detected accurately without modifying configs |

---

## Installation (Windows 10/11, x64)

### Option 1: Windows Installer (Recommended)

1. Download **`VPNBypassManager-Setup-1.0.6.exe`** and **`SHA256SUMS.txt`** from the [latest release](https://github.com/0antuosh0-create/vpn-bypass-manager/releases/latest).
2. Verify the SHA-256 checksum in PowerShell:

   ```powershell
   Get-FileHash .\VPNBypassManager-Setup-1.0.6.exe -Algorithm SHA256
   Get-Content .\SHA256SUMS.txt
   ```

3. Run the installer — installs per-user under `%LOCALAPPDATA%\Programs\VPNBypassManager` (no Administrator prompt required).
4. Launch **VPN Bypass Manager** from the Start Menu or optional Desktop shortcut. On first run, the Setup Wizard performs a read-only system scan.

### Option 2: Portable ZIP

Download **`VPNBypassManager-Portable-1.0.6.zip`**, verify its SHA-256 hash against `SHA256SUMS.txt`, extract anywhere, and run `VPNBypassManager.exe`.

> **Windows SmartScreen Note:** Public open-source builds are currently **unsigned** (no OV/EV code-signing certificate). Windows SmartScreen may display an *"Unknown publisher"* prompt on first launch. You can verify the release checksum against `SHA256SUMS.txt`, inspect the GitHub Actions workflow logs, or build directly from source below.

### Uninstallation

Open **Settings → Apps → Installed apps → VPN Bypass Manager → Uninstall**. Your saved rules, settings, logs, and backups under `%LOCALAPPDATA%\VPNBypassManager` are **preserved by default** unless you explicitly choose to remove them. Uninstalling never stops unrelated VPN clients or download managers.

---

## Architecture

```text
src/vpn_bypass_manager/
├── app.py                   # Entry point, QLockFile single-instance guard, --smoke-check
├── adapters/                # Client integrations (base, arman_vpn, v2rayn, pattn, readonly)
├── core/                    # Registry, sync engine, backup manager, topology,
│                            # discovery, traffic monitor, verifier, diagnostics
└── ui/
    ├── theme.py             # Minimalist Dark/Light palettes, QSS, Vazirmatn loader
    ├── main_window.py       # Shell, RTL sidebar, background QThreadPool runner
    ├── pages/               # Overview, Domains, Downloads, Clients, Logs, Backups, Settings
    ├── widgets/             # Topology canvas, telemetry chart, components, dialogs, wizard
    └── assets/              # Bundled fonts, Fluent System Icons (SVG), app.ico
```

---

## Development, Testing & Local Builds

### Run from Source

```powershell
git clone https://github.com/0antuosh0-create/vpn-bypass-manager.git
cd vpn-bypass-manager
pip install -r requirements.txt pyinstaller pytest
pip install -e . --no-build-isolation --no-deps
python -m vpn_bypass_manager
```

### Automated Tests & Smoke Check

The test suite runs completely isolated in temporary directories and never touches live VPN configurations:

```powershell
python -m pytest -v
$env:QT_QPA_PLATFORM = "offscreen"
python -m vpn_bypass_manager --smoke-check
```

### Reproducible Performance Benchmarks

```powershell
python scripts/benchmark_suite.py
```

### Build Installer & Portable Executable Locally

```powershell
python scripts/generate_app_icon.py
pyinstaller VPNBypassManager.spec --noconfirm --clean
"C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\VPNBypassManager.iss
```

---

## Security & Safety Guarantees

- Never modifies Windows DNS, Windows Firewall, `hosts` file, or unrelated system routes/adapters.
- Never stores VPN credentials, API tokens, passwords, UUIDs, or subscription URLs in `registry.json`, logs, or diagnostic exports.
- Never silently restarts or disconnects any VPN client or active download.
- Creates a SHA-256 verified, `fsync`-durable backup (using SQLite's online `backup()` API for `.db` files) before every configuration write and rolls back on failure.
- Guards JSON config updates against explicit `null` sections and protects `DomainRegistry` mutations with a re-entrant `RLock`.
- Enforces UTF-8 replacement decoding on Windows subprocess output and strict path containment for backup restores.

## Known Limitations

- Subtracting VPN/TUN byte counters from physical NIC byte counters produces an **estimate** affected by TLS/VLESS/WireGuard encapsulation overhead (typically 2–8%).
- Per-process real-time byte counters require kernel ETW/WFP tracing (not implemented).
- BitTorrent protocol routing applies to v2rayN/PattN (Xray); Arman VPN routes download managers by executable name.
- Browser-initiated downloads cannot be separated from regular HTTPS browsing solely by process name; use a download manager or optional mirror domains for selective routing.

## Documentation

- [Changelog](CHANGELOG.md)
- [Download Routing Guide](docs/DOWNLOAD_ROUTING.md)
- [Backup & Recovery](docs/BACKUP_AND_RECOVERY.md)
- [Phase 8 Technical Research](docs/PHASE8_RESEARCH.md)
- [Phase 8 Audit Report](docs/PHASE8_AUDIT_REPORT.md)
- [Phase 9 Release Validation Report](docs/PHASE9_RELEASE_VALIDATION_REPORT.md)
- [Phase 11 Engineering Report](docs/PHASE11_ENGINEERING_REPORT.md)
- [Phase 12 Release Report](docs/PHASE12_RELEASE_REPORT.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [Contributing](CONTRIBUTING.md)

## License

Released under the [MIT License](LICENSE). Icons by **Microsoft Fluent System Icons** (MIT) and typography by **Vazirmatn** (SIL OFL).
