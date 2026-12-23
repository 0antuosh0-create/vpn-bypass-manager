# Phase 8 Technical Research & Architecture Decisions

This document records the primary references consulted, trade-offs evaluated, and implementation decisions made for **VPN Bypass Manager** Phase 8 (Intelligent First-Run Setup, Performance Engineering, Installer, and GitHub Release Automation).

---

## 1. Windows Installation & Deployment

**Sources consulted:**
- Microsoft Learn — Package and deploy Windows apps: https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/
- Microsoft Learn — Choose your distribution path: https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/choose-distribution-path
- Inno Setup Official Documentation: https://jrsoftware.org/isinfo.php
- WiX Toolset Official Documentation: https://wixtoolset.org/

**Comparison:**

| Criterion | Inno Setup (`.exe`) | WiX Toolset (`.msi`) | MSIX (`.msix`) |
| --- | --- | --- | --- |
| PyInstaller `--onedir` integration | Direct (`[Files]`), minimal friction | Verbose XML component harvesting | Manifest + VFS redirection tuning |
| Per-user install without UAC | Native (`PrivilegesRequired=lowest`, `{localappdata}\Programs`) | Supported (`InstallScope="perUser"`) | Native |
| Unsigned GitHub Releases install | Allowed (SmartScreen warning only) | Allowed (SmartScreen warning only) | **Blocked outright by Windows** without trusted code signing |
| Uninstall & user-data control | Full Pascal Script prompt (`%LOCALAPPDATA%\VPNBypassManager`) | Standard MSI properties | Sandboxed container (removes AppData automatically unless managed externally) |
| GitHub Actions CI/CD | Trivial (`winget install JRSoftware.InnoSetup` + `ISCC.exe`) | Moderate (WiX CLI + XML authoring) | Complex (signing cert + `MakeAppx`) |

**Decision:** **Inno Setup 6** (per-user `{localappdata}\Programs\VPNBypassManager`, `PrivilegesRequired=lowest`) as the primary Windows installer, plus a **Portable ZIP** as secondary option.
**Limitations:** Without an OV/EV code-signing certificate, downloaded installers display a Windows SmartScreen prompt. The installer is sign-ready (`SignTool` hook documented) and never falsely claimed as digitally signed.

---

## 2. Windows Network Discovery & Adapter Metadata

**Sources consulted:**
- Microsoft Learn — IP Helper API: https://learn.microsoft.com/en-us/windows/win32/iphlp/
- Microsoft Learn — `GetAdaptersAddresses`: https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses
- Microsoft Learn — `Get-NetAdapter`: https://learn.microsoft.com/en-us/powershell/module/netadapter/get-netadapter
- Microsoft Learn — `Get-NetRoute`: https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netroute
- Microsoft Learn — `Get-DnsClientServerAddress`: https://learn.microsoft.com/en-us/powershell/module/dnsclient/get-dnsclientserveraddress

**Findings & Implementation Decision:**
- PowerShell CIM/WMI cmdlets (`Get-NetAdapter -IncludeHidden`, `Get-DnsClientServerAddress`, `Get-NetRoute`) carry ~1.2–3.3 s startup overhead per invocation and can delay `QThread` shutdown under CPU load.
- Reading adapter metadata (`NetCfgInstanceId`, `DriverDesc`, `Characteristics`: `NCF_VIRTUAL=0x1`, `NCF_PHYSICAL=0x4`) directly from `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}` via Python `winreg` completes in **`~4.5 ms`** with zero subprocesses.
- Pairing `winreg` metadata with `psutil.net_if_stats()` (`isup`) and `psutil.net_io_counters(pernic=True)` prevents generic Windows aliases (e.g., `WireSock Virtual Adapter` named `"Local Area Connection"`) from being misclassified as physical uplinks.
- Default route and DNS inspection uses native `ipconfig /all` + `route print -4/-6` (~300–350 ms), detecting split-default prefixes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`), with PowerShell fallback only if native output cannot be parsed.
- **Limitations:** Per-process byte counters require kernel ETW/WFP tracing. Subtracting TUN throughput from physical uplink throughput (`physical - tunnel`) is always an **estimate** subject to TLS/VLESS/WireGuard encapsulation overhead (2–8%).

---

## 3. PySide6 Deployment, Threading & Lifecycle

**Sources consulted:**
- Qt for Python 6 Documentation: https://doc.qt.io/qtforpython-6/
- PyInstaller Deployment for Qt for Python: https://doc.qt.io/qtforpython-6/deployment/deployment-pyinstaller.html
- PyInstaller Spec Files: https://pyinstaller.org/en/stable/spec-files.html
- Qt 6 Threading Basics: https://doc.qt.io/qt-6/thread-basics.html

**Findings & Implementation Decision:**
- Bundle `--onedir` (fast cold start vs `--onefile` self-extraction every launch), explicitly bundling `src/vpn_bypass_manager/ui/assets` and `hiddenimports=['PySide6.QtSvg']`.
- Never execute subprocesses, filesystem discovery, or network probes on the GUI thread; run them in `QThread` workers tracked in `MainWindow._active_jobs`, cleaned up with `deleteLater()`, and drained cleanly on `closeEvent()`.
- `QSvgRenderer.render(painter, QRectF(0, 0, logical_size, logical_size))` is mandatory for HiDPI `QPixmap` targets with `devicePixelRatio > 1`.
- `QTableWidget.clearContents()` does **not** release `setCellWidget()` widgets; `clear_table_clean()` explicitly calls `removeCellWidget()` + `setParent(None)` + `deleteLater()` to avoid leaking `QObject`s.

---

## 4. Performance & Resource Profiling

**Sources consulted:**
- Python `profile` / `cProfile`: https://docs.python.org/3/library/profile.html
- Python `tracemalloc`: https://docs.python.org/3/library/tracemalloc.html
- `psutil` Documentation: https://psutil.readthedocs.io/

**Findings & Implementation Decision:**
- Traffic polling uses a calm `2.0 s` `QTimer` suspended when minimized, hidden, or outside the Overview page.
- `psutil.net_if_stats()` results are cached for `10 s` inside `TrafficMonitor`.
- Full-page `QGraphicsOpacityEffect` fades are disabled on Windows raster Qt6 widgets to eliminate multi-MB offscreen bitmap allocations and ClearType snapping.
- Reproducible benchmarks live in `scripts/benchmark_suite.py` (measuring cold/warm window build, discovery duration, `TrafficMonitor.sample()`, idle CPU, idle RAM, peak discovery RAM, page navigation latency, and shutdown time).

---

## 5. GitHub Repository, Security & Release Automation

**Sources consulted:**
- GitHub Repositories: https://docs.github.com/en/repositories
- GitHub Releases: https://docs.github.com/en/repositories/releasing-projects-on-github
- GitHub Actions: https://docs.github.com/en/actions
- GitHub Secret Scanning: https://docs.github.com/en/code-security/secret-scanning

**Findings & Implementation Decision:**
- `.github/workflows/release.yml` runs on `v*.*.*` tags (plus `workflow_dispatch`): runs `pytest` on `windows-latest`, builds PyInstaller `--onedir`, installs Inno Setup via `winget`, compiles `VPNBypassManager-Setup-<ver>.exe`, zips `VPNBypassManager-Portable-<ver>.zip`, generates `SHA256SUMS.txt`, and publishes via `softprops/action-gh-release@v3` with minimal `contents: write` permission and **zero hardcoded secrets**.
- `.gitignore` excludes `build/`, `dist/`, `dist-*/`, `installer_output/`, `*.db`, `*.log`, `*.bak`, `registry*.json`, `backups/`, `.pytest_cache/`, `__pycache__/`, and local launch scripts containing absolute user paths.
