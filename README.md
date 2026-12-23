# VPN Bypass Manager (مدیریت استثناهای VPN)

A lightweight, offline-first **Windows 10/11** desktop application (Python + PySide6, Persian RTL with Vazirmatn & Microsoft Fluent System Icons) for managing domain-based VPN split-tunneling rules and download-traffic routing for **Arman VPN** and **v2rayN** without manually editing JSON files or SQLite databases.

---

## Key Features

- **Intelligent First-Run System Discovery & Setup Wizard:** Automatically inspects OS environment, physical vs. virtual/TUN adapters (`winreg` metadata, zero subprocesses), Arman VPN, v2rayN, Xray Core, read-only clients, and installed download managers. Supports manual folder selection, re-discovery, and secret-free JSON diagnostic report export.
- **Domain Bypass Management:** Add, edit, toggle, search, filter, batch-add, and import/export (`JSON` / `.txt`) domain rules with normalization, validation, and duplicate/subdomain-overlap detection.
- **Download Traffic VPN Routing (`مسیریابی دانلود`):** Real ON/OFF routing control for download managers (IDM, FDM, qBittorrent, JDownloader, aria2, etc.), optional download mirror domains, and BitTorrent protocol rules (v2rayN/Xray), without breaking explicit domain bypass rules. See [docs/DOWNLOAD_ROUTING.md](docs/DOWNLOAD_ROUTING.md).
- **Safe Synchronization & UAC Restart:** Detects drift between `registry.json`, Arman VPN, and v2rayN; backs up before every write; validates Xray configs via `xray.exe run -test`; verifies changes after sync; and handles elevated `v2rayN` restarts through a scoped Windows UAC helper only when explicitly confirmed.
- **Live Monitoring & Architecture Diagram:** Restrained Resource Monitor-style traffic chart (`psutil` + `winreg` adapter classification, distinguishing measured tunnel throughput from estimated direct throughput) and orthogonal split-tunnel diagram.
- **Backups & Crash Recovery:** Timestamped SHA-256 verified snapshots, baseline preservation, Undo Latest, per-client restore, ZIP export, and interrupted-operation recovery journal. See [docs/BACKUP_AND_RECOVERY.md](docs/BACKUP_AND_RECOVERY.md).
- **Native Persian RTL UX:** Vazirmatn typography, Dark & Light themes, LTR-isolated technical identifiers, keyboard shortcuts (`Ctrl+1..7`, `F5`/`Ctrl+R`, `Ctrl+T`), and bundled Microsoft Fluent System Icons (MIT).

## Supported Client Matrix

| Client | Domain Bypass | Process / Download Routing | Notes |
| --- | --- | --- | --- |
| **Arman VPN** | Yes (REST API / `config.json`) | Yes (TUN bypass programs) | Keeps `routing.region = ""` so unrelated sites stay on VPN |
| **v2rayN (Xray Core)** | Yes (`guiNDB.db` active profile) | Yes (process + BitTorrent rules) | Validates with `xray.exe run -test`; restart required for live reload |
| **Happ, Karing, Lantern, V2RayDAR, WireSock** | Read-only detection | Read-only detection | Detected accurately without modifying configs |

## Installation (Windows 10/11, 64-bit)

### Option 1: Windows Installer (Recommended)
1. Download `VPNBypassManager-Setup-1.0.0.exe` and verify its hash against `SHA256SUMS.txt`.
2. Run the installer — installs per-user under `%LOCALAPPDATA%\Programs\VPNBypassManager` (no Administrator prompt required).
3. Launch **VPN Bypass Manager** from the Start Menu (or optional Desktop shortcut). On first run, the guided Setup Wizard inspects your system read-only.

> **Code-signing note:** Release builds without an OV/EV certificate are **unsigned** and may display a Windows SmartScreen notice. Verify the SHA-256 checksum before installing.

### Option 2: Portable ZIP
Extract `VPNBypassManager-Portable-1.0.0.zip` anywhere and run `VPNBypassManager.exe`.

### Uninstallation
Use Windows **Settings → Apps → Installed apps → VPN Bypass Manager → Uninstall**. Your rules, settings, and backups under `%LOCALAPPDATA%\VPNBypassManager` are **preserved by default** unless you explicitly confirm removal. Uninstalling never stops unrelated VPN clients or download managers.

## Running from Source & Testing

```powershell
git clone https://github.com/0antuosh0-create/vpn-bypass-manager.git
cd vpn-bypass-manager
pip install -r requirements.txt pytest
pip install -e . --no-build-isolation --no-deps
python -m vpn_bypass_manager
```

Run the isolated automated test suite (never touches live VPN configs):
```powershell
python -m pytest -v
```

Run reproducible read-only performance benchmarks:
```powershell
python scripts/benchmark_suite.py
```

## Building Installer & Portable ZIP Locally

```powershell
python scripts/generate_app_icon.py
pyinstaller VPNBypassManager.spec --noconfirm --clean
"C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\VPNBypassManager.iss
```

## Security & Safety Guarantees
- Never modifies Windows DNS, Windows Firewall, `hosts` file, or unrelated routes/interfaces.
- Never stores VPN credentials, API tokens, passwords, UUIDs, or subscription URLs in `registry.json`, logs, or exported diagnostic reports.
- Never silently restarts or disconnects a VPN client.
- Automatically captures a SHA-256 verified backup before every config write and rolls back on failure.

## Known Limitations
- Subtracting VPN/TUN byte counters from physical NIC byte counters is an **estimate** subject to TLS/VLESS/WireGuard encapsulation overhead (typically 2–8%).
- Per-process real-time byte counters require kernel ETW/WFP tracing (not implemented).
- BitTorrent protocol routing applies to v2rayN/Xray; Arman VPN handles download managers by executable name.
- Browser-initiated downloads cannot be separated from ordinary HTTPS browsing solely by process name; use download managers or optional mirror domains for selective download routing.

## Documentation
- [Phase 8 Technical Research](docs/PHASE8_RESEARCH.md)
- [Phase 8 Audit Report](docs/PHASE8_AUDIT_REPORT.md)
- [Download Routing Guide](docs/DOWNLOAD_ROUTING.md)
- [Backup & Recovery](docs/BACKUP_AND_RECOVERY.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)

## License
Released under the [MIT License](LICENSE). Icons by Microsoft Fluent System Icons (MIT).
