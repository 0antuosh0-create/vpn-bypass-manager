# Phase 12 — Performance Optimization, Balanced Network Topology, Fluent 2 Polish & Public Release Report

**Project:** VPN Bypass Manager (`v1.0.0`)  
**Repository:** https://github.com/0antuosh0-create/vpn-bypass-manager (Public, MIT License, unsigned community build)  
**Date:** 2026-12-23  
**Platform:** Windows 11 (`10.0.26100`, AMD64), Python `3.14.2`, PySide6 `6.11.1`, psutil `7.2.2`, PyInstaller `6.22.3`, Inno Setup `6.7.3`

---

## 1. Real Profiling Findings (Before Optimization)

Measured via `cProfile`, `psutil`, and per-page timing before refactoring:
1. **`platform.system()` / `platform.uname()` / `platform.win32_ver()`** inside `_discover_os_info()` consumed **`84 ms` (33%)** of the entire system discovery pass (`258.36 ms`).
2. **`DownloadsPage.refresh()` ran synchronously on every tab switch**, making switching to tab 2 take **`14.74 ms`** (up to `32 ms` cold) even when nothing changed.
3. **`_TopologyCanvas.paintEvent()`** redrew ~1,000 individual `drawEllipse` dot-grid circles, rebuilt cubic Bézier `QPainterPath`s, called `QFontMetrics.elidedText()`, and invoked `QPainter.setOpacity()` (forcing software offscreen layer allocations per card) on every single frame.
4. **2-second live traffic loop** triggered topology repaints even when rounded display strings and structure were unchanged.
5. **RSS breakdown clarified:** Python + PySide6 + psutil imports alone = **`52.30 MB`**, `QApplication` + Vazirmatn = **`56.25 MB`**, `MainWindow` (all 7 pages + Fluent SVGs) = **`75.21 MB`** (`+18.96 MB`), background workers = **`78.54 MB`**.

---

## 2. Optimizations Implemented

- **`core/discovery.py`:** Replaced slow `platform.uname()` / `platform.system()` / `platform.machine()` with instant `sys.getwindowsversion()` + `os.environ.get("PROCESSOR_ARCHITECTURE")` (**`~84 ms` saved**, `40,344 → 23,420` calls). Removed unused `import platform`.
- **`ui/widgets/topology_view.py`:**
  - Cached dot-grid background in a size/theme-keyed `QPixmap` drawn with crisp `2×2` integer rects (`drawPixmap` blit).
  - Precomputed cubic Bézier `QPainterPath` curves (`_CachedEdge`) and elided text (`_CachedNodeText`) inside `_recompute_layout()`.
  - Pre-allocated `QFont` and `QTextOption` instances (zero per-frame font allocation).
  - Replaced per-card `p.setOpacity()` layer composition with alpha-tinted `QColor` strokes/fills (only tinting the 14 px icon pixmap when dimmed).
  - Added `render_key` skip-repaint guard in `set_snapshot()` so idle 2 s traffic ticks emit **zero** redundant repaints.
  - Balanced node spacing & width (`node_w` up to `214 px`, `pad_x = 14`, `col_gap = 20–38`) so dual-rate adapter strings (`↓ 371.1 KB/s ↑ 60.5 KB/s`) never truncate in Light or Dark mode.
- **`ui/main_window.py`:** Added dirty flags (`_dirty_downloads`, `_dirty_logs`, `_dirty_backups`) so switching back to an unchanged tab skips full table rebuilds (**sub-millisecond switching!**).
- **`ui/theme.py`:** Refined Windows 11 / Fluent 2 layered surface hierarchy (`#14161B` / `#181B21` / `#1E222A` / `#242933` Dark, `#F3F4F6` / `#ECEEF2` / `#FFFFFF` / `#F6F7F9` Light), crisp `8px` card radii and `6px` sub-panel radii, with **zero** `QGraphicsDropShadowEffect` or blur compositing lag.

---

## 3. Before / After Benchmarks (Real Windows Machine, Isolated Temp Registry)

| Metric | Phase 11 Baseline | Phase 12 Final | Change |
| --- | --- | --- | --- |
| System discovery (`benchmark_suite.py`) | `184.83 ms` (`317.22 ms` P9) | **`113.16 ms`** | **−39% (−64% vs P9)** |
| Discovery (`cProfile` run) | `258.36 ms` (`40,344` calls) | **`115.69 ms`** (`23,420` calls) | **−55% (−42% calls)** |
| `winreg` adapter metadata (14 adapters) | `2.51 ms` | **`1.39 ms`** | **−45%** |
| `TrafficMonitor.sample()` avg / max | `12.78 / 16.80 ms` | **`11.39 / 12.90 ms`** | **−11%** |
| Warm tab switches (pages 0–6) | `6.27 ms` avg (`14.74 ms` max) | **`0.20–0.99 ms`** | **~16× faster** |
| `benchmark_suite.py` page nav avg | `6.27 ms` | **`5.57 ms`** | **−11%** |
| RSS before → after UI build | `61.83 → 82.70 MB` | **`58.55 → 78.58 MB`** | **−4.12 MB** |
| Idle CPU (2 s window) / threads | `0.0%` / `7` | **`0.0%` / `4`** | **−3 idle threads** |
| Shutdown time | `6.25 ms` | **`4.16 ms`** | **−33%** |

---

## 4. Network Topology Redesign (Balanced Hierarchy)
- Kept full technical depth (**11 real nodes**, **confirmed** vs **inferred** vs **unknown** edge styles, live adapter-level rates, real IPv4 gateway & DNS, clickable **Node Details Inspector**).
- Visually separated primary data-plane cards (`surface` + crisp semantic right accent bar) from calmer secondary branch cards (`surface_alt` for `دانلود منیجرها`, `دروازه پیش‌فرض`, `سرورهای DNS`).
- Added progressive-disclosure toggle («نمای هسته» / «نمای کامل»), snappy `120 ms` focus dimming on click, hover tooltips, and zero-truncation LTR bidi rate formatting in both Dark and Light themes.

---

## 5. Open-Source Release & Clean Windows Runner Verification
- **Public Repository:** https://github.com/0antuosh0-create/vpn-bypass-manager
- **License:** MIT (`LICENSE`) + `THIRD_PARTY_NOTICES.md` (PySide6 LGPLv3, psutil BSD-3, Microsoft Fluent System Icons MIT, Vazirmatn OFL 1.1).
- **Code Signing:** Intentionally **skipped** (standard unsigned public open-source release; `README.md` documents Windows SmartScreen warning and `SHA256SUMS.txt` verification).
- **Clean Windows Verification (`.github/workflows/release.yml`):** Added automated end-to-end silent **clean install → installed EXE `--smoke-check` → silent in-place upgrade (preserving `registry.json`) → silent uninstall (preserving `registry.json`)** step running on GitHub Actions `windows-latest` runners!
- **Automated Tests:** **`72 passed in 38.08s`** (down from `70.40s` in Phase 11).
- **Final Verified Local Build Artifacts:**
  - `dist/VPNBypassManager/VPNBypassManager.exe`: `5,586,209` bytes (desktop & offscreen `--smoke-check` exit `0`)
  - `installer_output/VPNBypassManager-Setup-1.0.0.exe`: `37,444,194` bytes (`SHA-256: 3d25d9d0b65176f3f697d6640b63119639ebf50107a2e36828668d0fd912f2bc`)
  - `installer_output/VPNBypassManager-Portable-1.0.0.zip`: `53,096,531` bytes (`SHA-256: 8611b4c8f3e6dad0f44204dd2545754032d1deeb94a95e839347d90e66bebce9`)
- **Personal Paths & Secrets Scan:** Cleaned local username paths from Phase 9/11 reports; verified zero secrets, tokens, or live placeholders before public push.
