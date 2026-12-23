# Download Traffic VPN Routing

## Overview

The **Download Routing (`مسیریابی دانلود`)** page gives you an explicit ON/OFF control for whether download traffic uses the VPN or bypasses it directly:

- **VPN ON for Downloads (`vpn`):** Download managers and optional download mirror domains are routed through the VPN.
- **VPN OFF for Downloads (`direct`):** Download managers and optional download mirror domains bypass the VPN and use the direct internet connection (TCP and UDP).

## How It Works (Real Routing, Not a Fake Toggle)

Because HTTPS (TCP 443) and QUIC (UDP 443) are encrypted end-to-end, no VPN client can separate a generic file download inside a browser from ordinary web browsing on the same domain without unsafe TLS interception (MITM).

To route download traffic reliably and safely, VPN Bypass Manager uses **three real mechanisms**:

1. **Per-Process TUN Bypass (TCP + UDP):**
   - Automatically detects installed download managers (e.g., **Internet Download Manager `IDMan.exe`**, Free Download Manager, qBittorrent, JDownloader 2, aria2, Motrix, uTorrent, BitTorrent, XDM, EagleGet, and optional `curl.exe`/`wget.exe`).
   - Browser downloads intercepted by **IDM** run inside `IDMan.exe` sockets, so they are routed accurately.
   - **Arman VPN:** Syncs managed executables to `tun.programs` (preserving any custom user entries already in `tun.programs`).
   - **v2rayN (Xray):** Adds a managed `Process` rule (`Id: 9400000000000000002`, `network: "tcp,udp"`) in the active `RoutingItem` and `binConfigs/config.json` **before** both the `UDP 443 block` rule and the catch-all `0-65535 proxy` rule.
2. **Optional Download Mirror Domains:**
   - Dedicated list of download sites/mirrors that bypass the VPN **only** when **VPN OFF for Downloads** is active.
   - Includes a one-click button for common Iranian download sites (never enabled automatically).
   - **Invariant:** Explicit user rules in **Domain Rules (`قوانین دامنه`)** always take precedence and are never removed when switching download routing ON.
3. **BitTorrent / P2P Protocol Rule (v2rayN / Xray):**
   - Optionally routes `protocol: ["bittorrent"]` directly when **VPN OFF for Downloads** is active.
   - On Arman VPN, protocol-level BitTorrent matching is not natively supported; enable the torrent client executable (e.g., `qbittorrent.exe`) in the download apps list instead.

## Technical Limitations

- Native browser HTTPS/QUIC downloads from general-purpose domains (e.g., `github.com`, `drive.google.com`) cannot be distinguished from normal browsing without TLS MITM (intentionally not used). Use a download manager (such as IDM) or add specific download mirror domains instead.
- Per-process routing requires **TUN mode** in both Arman VPN and v2rayN. If a client is in System Proxy mode, only download domain rules apply.
- When `v2rayN` is running as Administrator, updates are saved safely to `guiNDB.db` and `binConfigs/config.json` (protecting in-memory `guiNConfig.json`), and a restart is required for the live core to load them.
- On Arman VPN, `tun.programs` support is verified via live API validation when Arman VPN is running; if the client rejects a configuration change, the pre-change backup is restored automatically and the exact error message is shown.

## Safety

- Browsers (`chrome.exe`, `msedge.exe`, `firefox.exe`, etc.), system processes (`svchost.exe`, `explorer.exe`), and VPN executables are rejected from the custom download manager list.
- Unrelated user entries in Arman VPN's `tun.programs` and v2rayN's routing profiles are always preserved.
- Pre-change SHA-256 backups and crash-recovery journaling (`pending_op.json`) protect every sync operation.
