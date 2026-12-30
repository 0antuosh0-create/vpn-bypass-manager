# Release Preparation Report — VPN Bypass Manager `v1.0.6`

**Date:** 2026-12-31  
**Branch:** `release/v1.0.6` (branched from `main` @ `d6a67d5`; clean rollback tag `v1.0.5` @ `8ce86cb`)  
**Existing Artifacts Preserved:** `dist/`, `dist-audit-v105/`, and `installer_output/` (`v1.0.0`, `v1.0.5`) were left completely untouched.

---

## 1. Git Preservation & Rollback Point

- **Clean rollback point:** Tag `v1.0.5` → commit `8ce86cb` (`chore(release): bump version to 1.0.5`).
- **Verified audit fixes on `main`:** Commit `d6a67d5` (`fix(audit): isolate smoke-check/tests, tag Xray rules, harden Win32 handles and logging`).
- **Release branch:** `release/v1.0.6` contains the consistent `1.0.6` version bump across `pyproject.toml`, `src/vpn_bypass_manager/__init__.py`, `installer/VPNBypassManager.iss` (with optional `DistDir`/`OutDir` overrides), `.github/workflows/release.yml`, `README.md`, `README.fa.md`, and `CHANGELOG.md`.

---

## 2. Investigation of the Two Orphaned Tagless `v2rayN` Rules (Read-Only)

No live `v2rayN` file was restored, edited, or restarted.

- **Process timestamps vs. disk file:**
  - `v2rayN.exe` (PID `2324`) started: `2026-12-31 00:34:02`
  - `xray.exe` (PID `18340`) started: `2026-12-31 00:34:05`
  - `binConfigs/config.json` mtime: `2026-12-31 01:59:20` (**after** `xray.exe` started)
  - `guiConfigs/guiNDB.db` mtime: `2026-12-31 01:59:20`
- **Current active routing impact:** **None.** The running `xray.exe` has **not** loaded the `01:59:20` `binConfigs/config.json`.
- **Two orphaned tagless rules on disk in `binConfigs/config.json`:**
  - `[06]`: `{'type': 'field', 'outboundTag': 'direct', 'network': 'tcp,udp', 'process': ['IDMan.exe', 'C:/Program Files (x86)/Internet Download Manager/IDMan.exe']}` — sits before `block udp:443` and `proxy` catch-all. If `xray.exe` were launched directly against this stale file without `v2rayN` regenerating it, **IDM TCP/UDP downloads would bypass VPN and go Direct** despite `download_routing.mode == "vpn"`.
  - `[13]`: `{'type': 'field', 'outboundTag': 'direct', 'protocol': ['bittorrent']}` — sits before `proxy` catch-all. Under the same hypothetical direct launch, **BitTorrent traffic would bypass VPN and go Direct**.
- **Comparison against clean backup (`20261230-182305-329421_snapshot`):**
  - `guiConfigs/guiNDB.db` active `RoutingItem` (`V4-全局(Global)`) is **100% identical** between backup and live disk (all 9 rules, IDs, order, domains, processes).
  - `dns.servers`: `direct-dns-2` (backup, 26 domains) was replaced by `direct-dns-vbm` (live, identical `address`, identical 26 domains, identical `skipFallback: True`).
  - `outbounds`: `outbound[0]` (`proxy`) **differs** in `settings` (`flow`, `port`) and `streamSettings` because the user switched active server/settings between `2026-12-30 18:23` and `2026-12-31 00:34`.
- **Exact Recommendation:**
  - **Do NOT restore `03_v2rayn_config.json`** from `20261230-182305-329421_snapshot` — doing so would overwrite your newer `proxy` outbound (`port`, `flow`, `streamSettings`) with Dec 30's server.
  - Instead, **restart `v2rayN` normally (or reconnect/re-apply the active server in `v2rayN`) whenever convenient.** Because `guiNDB.db` is already 100% clean, `v2rayN` will regenerate `binConfigs/config.json` from `guiNDB.db`, automatically dropping both orphaned tagless rules while preserving your current active server.

---

## 3. Isolated `v1.0.6` Release Artifacts & SHA-256 Checksums

Directory: `C:\Users\ALL DIGITAL\vpn-bypass-manager\installer_output_v1.0.6\`

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `VPNBypassManager-Setup-1.0.6.exe` | `37,853,313` | `d338f00b0af032f8c42c3de36d7401b7c5e95c8c342033eea7c914b08910a99c` |
| `VPNBypassManager-Portable-1.0.6.zip` | `53,562,335` | `81b26ab69e0e4ab369552e2c2fff3645f1ef40ed8bf62f2da677904390b41a1c` |
| `SHA256SUMS.txt` | `206` | Contains exact checksums above |

Isolated PyInstaller bundle: `dist-v1.0.6\VPNBypassManager\` (`build-v1.0.6\`).

---

## 4. Verification & Isolated Installer Lifecycle Results

- **Full pytest suite (`release/v1.0.6`):** `131 passed in 79.93s` — `PYTEST_EXIT=0`, **`MUTATED_LIVE_FILES=0`**
- **Isolated `dist-v1.0.6\...\VPNBypassManager.exe --smoke-check`:** `EXE_SMOKE_EXIT=0`, `4226ms`, **`MUTATED_LIVE_FILES=0`**
- **Isolated Installer Validation (`%TEMP%\vbm_inst_test_106`, `/CURRENTUSER /DIR=...`):**
  - Clean silent install of `v1.0.5`: `INSTALL_105_EXIT=0`, `DisplayVersion=1.0.5` *(not launched)*
  - In-place silent upgrade `v1.0.5 → v1.0.6`: `UPGRADE_106_EXIT=0`, `DisplayVersion=1.0.6`, `INSTALLED_EXE_EXISTS=True`, `INSTALLED_DOCS_OK=True`
  - Installed `v1.0.6` EXE `--smoke-check`: `INSTALLED_106_SMOKE_EXIT=0`
  - Silent uninstall of `v1.0.6`: `UNINSTALL_106_EXIT=0`, `EXE_REMOVED_AFTER_UNINSTALL=True`, `REG_REMOVED_AFTER_UNINSTALL=True`, `STARTMENU_AFTER_UNINSTALL=False`
  - Portable ZIP extraction & `--smoke-check`: `PORTABLE_106_SMOKE_EXIT=0`
  - Live data & VPN config integrity check: **`MUTATED_LIVE_FILES=0`** (SHA-256 on `registry.json`, `Arman VPN config.json`, `v2rayN binConfigs/config.json`, `PattN guiNDB.db`; mtime+size on locked `v2rayN guiNDB.db`), `DESKTOP_SHORTCUT_EXISTS=True`.

---

## 5. Unverified Items & Remaining Blockers Before Production Promotion

1. **Interactive first-run GUI Setup Wizard on a fresh Windows VM / clean user profile** was not run locally (`--smoke-check` tests offscreen startup, window build, teardown, and isolation — not interactive clicking through the Setup Wizard or visual SmartScreen behavior).
2. **Code signing:** Artifacts are **unsigned** community builds; Windows SmartScreen may show *"Unknown publisher"*.
3. **Interactive uninstall prompt** (Yes/No dialog asking whether to delete `%LOCALAPPDATA%\VPNBypassManager`) was not interactively clicked (only silent uninstall preservation was exercised).
4. **Live `v2rayN` disk cleanup:** Deferred until the user restarts/reconnects `v2rayN` normally (see Section 2).
5. **User `registry.json` typo:** `estelam.msrt.i` remains untouched pending user decision.
