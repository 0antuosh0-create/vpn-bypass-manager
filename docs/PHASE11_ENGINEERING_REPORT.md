# Phase 11 — Deep Bug Hunting, Backend Improvements & Network Topology Redesign Report

**Project:** VPN Bypass Manager (`v1.0.0`)  
**Date:** 2026-12-23  
**Platform:** Windows 11 (`10.0.26100`, AMD64), Python `3.14.2`, PySide6 `6.11.1`, psutil `7.2.2`, PyInstaller `6.22.3`, Inno Setup `6.7.3`  
**Pre-Phase-11 Backup:** `C:\Users\ALL DIGITAL\vpn-bypass-manager-phase11-backup-20261223-172132`

---

## 1. Newly Discovered Bugs & Root-Cause Fixes

| # | Location | Severity | Issue & Root Cause | Fix Implemented | Regression Test |
| --- | --- | --- | --- | --- | --- |
| 1 | `ui/pages/overview_page.py` | **Medium (Stale State)** | `update_traffic()` only updated `_last_vpn_iface` / `_last_direct_iface` when their value was `"—"` or `""`. Switching VPN clients (`arman_tun` ↔ `xray_tun`) or physical uplinks (`Wi-Fi` ↔ `Ethernet`) left the Overview topology stuck displaying the old disconnected adapter. | Replaced conditional pinning with live assignment from each `TrafficSample` feeding `build_topology_snapshot()`. | `test_phase11_topology_and_bugs.py::test_topology_view_interactivity_branches_and_performance` |
| 2 | `core/traffic_monitor.py` & `ui/main_window.py` | **Medium (Freshness)** | `psutil.net_if_stats()` was cached for `10 s` without invalidation on VPN client connect/disconnect transitions, delaying adapter UP/DOWN updates. | Added `TrafficMonitor.invalidate_stats_cache()` and triggered it automatically in `MainWindow._apply_statuses()` whenever any client's `connected` state changes. | `test_phase11_topology_and_bugs.py::test_traffic_monitor_invalidate_stats_cache` |
| 3 | `core/verifier.py` | **Low (Missing Data)** | `_parse_ipconfig_dns_and_routes()` parsed `route print -4` default interface aliases and prefixes but discarded the actual gateway IP (`parts[2]`). | Captured structured `ipv4_gateways` (`alias`, `prefix`, `gateway`, `interface_ip`) with zero additional subprocesses. | `test_phase11_topology_and_bugs.py::test_parse_ipconfig_extracts_ipv4_gateways` |
| 4 | `ui/widgets/telemetry.py` | **Low (Localization)** | Legacy topology line contained Arabic Yeh (`"غيرفعال"`) instead of Persian Yeh (`"غیرفعال"`). | Corrected to `"غیرفعال"`. | Verified by inspection. |
| 5 | `ui/widgets/topology_view.py` | **Low (UI Jitter & RTL Bidi)** | Initial Phase 11 draft (a) called `_on_node_selected()` unconditionally on every 2 s traffic tick (rebuilding inspector labels & clearing text selection), (b) used `QHBoxLayout.setDirection()` under app-level RTL, and (c) rendered ASCII rate strings (`↓ 371.1 KB/s ↑ 60.5 KB/s`) right-to-left inside node cards. | Guarded inspector rebuild with `_last_insp_key`; switched responsive split layout to `QGridLayout`; applied explicit `QTextOption` `LeftToRight` direction for pure technical metrics, monospace paths, and generous status-dot spacing; routed `policy → Wi-Fi` direct edge cleanly beneath col-2 client cards. | Visually verified Dark/Light/Selected/Collapsed screenshots + `test_topology_view_interactivity_branches_and_performance`. |
| 6 | `ui/main_window.py` & `app.py` | **High (Stability / Crash)** | Frozen EXE first `--smoke-check` aborted with `0xc0000409` in `Qt6Core.dll` (confirmed via Windows Event Viewer) because a background `QThread` respawned or stayed running when `window` exited before draining cleanly. | Added `MainWindow.prepare_shutdown()`, guarded `_on_refresh_thread_done()` and `_on_sync_finished()` against respawning workers when `_closing` is `True`, made `wait_for_workers()` drain up to 3 loops, and updated `app.py` `--smoke-check` teardown. | Both desktop & offscreen frozen EXE `--smoke-check` runs exited `0` + `7/7` targeted smoke/topology tests passed. |

---

## 2. Network Topology Redesign Architecture

### Backend Separation (`src/vpn_bypass_manager/core/topology.py`)
All topology relationship mapping is cleanly decoupled from Qt painting:
- **`TopologyNode`:** typed nodes (`host`, `policy`, `download_apps`, `client`, `tun`, `physical`, `gateway`, `dns`, `path_vpn`, `path_direct`) carrying `status`, `confidence` (`confirmed` / `inferred` / `unknown`), Fluent icon name, and structured key-value `details`.
- **`TopologyEdge`:** directed links explicitly labeled with `confidence` — **never** fabricates edges or implies per-process byte counters.
- **`TopologySnapshot`:** carries `structural_key` excluding volatile bps metrics so live 2 s traffic updates mutate node metrics in-place without layout churn or flickering.

### Interactive Visualization (`src/vpn_bypass_manager/ui/widgets/topology_view.py`)
- **4-Column RTL Hybrid Flow:** `سیستم محلی / Split-Tunnel / دانلود منیجرها` (right) → `کلاینت‌های VPN (Arman VPN, v2rayN)` → `آداپتورها (TUN + Physical Carrier)` → `مسیر VPN / مسیر مستقیم (تخمین) / Gateway / DNS` (left).
- **Confidence Encoding:** Solid line = تأییدشده (`confirmed`), Dashed line = استنباط‌شده (`inferred`), Dotted muted = نامشخص (`unknown`).
- **Node Interactions:**
  - Hover highlights border and shows concise tooltip.
  - Click selects node, highlights all connected upstream/downstream edges & neighbor nodes (smooth 150 ms `QVariantAnimation` dimming unrelated nodes — zero idle timer overhead), and populates the **Inspector Details Panel** with real metadata & selectable monospace paths/IPs.
  - Toggle button («جمع‌کردن جزئیات» / «نمایش کامل گره‌ها») expands/collapses secondary branches (`download_apps`, `gateway`, `dns`).
- **Zero Fake Data:** Adapter-level counters only (explicitly documented in node inspector); `multi_vpn_ambiguous` / `virtual_ambiguous` states display `"نامشخص"` honestly rather than subtracting unreliable counters.

### Visual Screenshots (Saved in Session Scratch Directory)
- `phase11_topology_dark_full.png` — Dark theme, 11 real nodes, 10 confirmed + 2 inferred links, clean lower-channel curve.
- `phase11_topology_dark_selected.png` — Dark theme, `xray_tun` selected, upstream/downstream focus dimming, Inspector details panel open.
- `phase11_topology_dark_collapsed.png` — Dark theme, secondary branches collapsed to compact core flow.
- `phase11_topology_light_selected.png` — Light theme, `v2rayN` selected with selectable monospace DB path.
- *(Note: Automated `before` capture via ad-hoc one-liner exited before draining `_net_worker`; before-state description is captured from original static `RoutingTopologyWidget` in `telemetry.py`, which remains preserved for compatibility.)*

---

## 3. Performance Benchmarks (Real Windows Machine, Isolated Temp Registry)

| Metric | Phase 9 | Phase 11 | Change |
| --- | --- | --- | --- |
| `winreg` adapter metadata (14 adapters) | `0.86 ms` | `2.51 ms` | `< 3 ms` (0 subprocess) |
| System discovery (8 clients, 6 adapters) | `317.22 ms` | **`184.83 ms`** | **−42%** |
| `TrafficMonitor.sample()` avg | `8.64 ms` | `12.78 ms` | `< 13 ms` |
| Cold `MainWindow` build (with new Topology View) | `325.16 ms` | **`266.03 ms`** | **−18%** |
| RSS before → after UI build | `61.11 → 81.63 MB` | **`61.83 → 82.70 MB`** | Flat (`+1 MB`) |
| Page navigation avg (7 pages × 3) | `6.66 ms` | **`6.27 ms`** | **−6%** |
| Idle CPU (2 s window) / threads | `0.8%` / `7` | **`0.0%` / `7`** | Minimal |
| Shutdown time | `5.46 ms` | `6.25 ms` | Flat |

---

## 4. Test Results & Verification
- **Full `pytest` Suite:** **`72 passed in 70.40s`** (`5` new Phase 11 topology/gateway/cache/stress tests + all `67` prior tests), followed by **`7 passed in 6.67s`** on targeted smoke/topology tests after the `prepare_shutdown()` fix.
- **40× rapid live topology updates test:** Passed well within threshold with zero leaked threads.
- **Rebuilt Final Artifacts & Checksums:**
  - `dist/VPNBypassManager/VPNBypassManager.exe`: `5,583,103` bytes (desktop & offscreen `--smoke-check` both exit `0`)
  - `installer_output/VPNBypassManager-Setup-1.0.0.exe`: `37,439,668` bytes (`SHA-256: 9f2f453dee64c548bdd9e83cbf0c6f827e6bb738859ee3463dd4758f31910c14`)
  - `installer_output/VPNBypassManager-Portable-1.0.0.zip`: `53,096,438` bytes, `ZIP_ENTRIES=334` (`SHA-256: 71c84ddb8ff303b3073ba76ba8dd11bbe7411d820692161c03bd7a2d71c32987`)
  - `installer_output/SHA256SUMS.txt`: `206` bytes

---

## 5. Remaining Limitations
- Per-process real-time byte counters require kernel ETW/WFP tracing (not implemented; UI explicitly states adapter-level counters only).
- Residual direct throughput (`physical - tunnel`) carries ~2–8% encapsulation overhead uncertainty when `single_tun`, and displays `"نامشخص"` when multiple VPN or unknown virtual adapters are active simultaneously.
- Clean Windows VM interactive install/upgrade/uninstall remains unverified locally (no VM/Sandbox available; see manual plan in `docs/PHASE9_RELEASE_VALIDATION_REPORT.md`).
- Binaries remain **unsigned** (Windows SmartScreen warning expected on downloaded copies).
- GitHub remote & URLs remain local-only until you provide your repository name and visibility.
