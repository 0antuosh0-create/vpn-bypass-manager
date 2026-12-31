# Deep v2rayN / Xray / Arman VPN Integration Audit

**Date:** 2026-12-31  
**Branch / Baseline:** `release/v1.0.6` (`6411bf4` + uncommitted red-team fixes)  
**Environment (Read-Only Observation):**
- `v2rayN` `7.25.6.0` (bundled `Xray 26.10.31`, Go `1.27.3`, `windows/amd64`)
- `PattN` `8.0.6.0` (bundled `Xray 26.12.22`, Go `1.27.5`, `windows/amd64`)
- `Arman VPN` (`config.json` version `2`, `tun.programs` dict elements, `routing.region=''`)
- Python `3.14.2`, Windows 11 (`10.0.26100`, AMD64)

> **Safety Guarantee:** Zero modifications were made to live `v2rayN`, `PattN`, `Arman VPN`, `guiNDB.db`, or `binConfigs/config.json` files. No active VPN/Xray processes were stopped or restarted. All dynamic verification ran in isolated `TemporaryDirectory` fixtures and a separate ephemeral localhost `xray.exe` child process. No secrets, server addresses, UUIDs, tokens, or personal paths appear in this document.

---

## 1. Integration Architecture & Data Flow

```mermaid
flowchart LR
    U[User / UI / Registry] --> R["registry.json\n(Desired State)"]
    R --> SE["SyncEngine\n(effective rules, policies, drift)"]
    SE --> V2["V2RayNAdapter / PattNAdapter"]
    SE --> AR["ArmanVpnAdapter"]

    V2 -->|"1. ?mode=ro"| DB[("guiConfigs/guiNDB.db\n(RoutingItem, ProfileItem, SubItem)")]
    V2 -->|"2. read/synth + run -test"| BC["binConfigs/config.json\n(Xray runtime config)"]
    V2 -->|"3. stopped only / UAC window"| GC["guiConfigs/guiNConfig.json\n(SystemProxyExceptions)"]
    V2 -->|"4. Win32 snapshot / start_time"| XR["Running xray.exe\n(In-memory config)"]

    AR -->|"running: loopback HTTP + X-Local-Token"| API["127.0.0.1:10820\n/api/status, /api/routing, /api/settings"]
    AR -->|"stopped fallback"| AC["user-data/config.json"]
```

### Layer-by-Layer Ownership & Fragile Assumptions

| Layer | Component | Key Fragile Assumption |
| --- | --- | --- |
| Discovery | `adapters/v2rayn.py` (`_discover_v2rayn_dir`) | Relies on `.lnk` parsing, folder globs (`v2rayN*` / `PattN*`), or explicit settings path. Works, but remounted drives invalidate cache only if dir disappears. |
| Process ID | `adapters/base.py` + `elevation.py` | `v2rayN` uses `strict_own_process_only=False` (can treat another Xray fork as its core); `PattN` uses `strict_own_process_only=True`. |
| SQLite Read | `_read_active_routing_row()` | Reads `WHERE isActive=1 LIMIT 1` (ignores duplicate `isActive=1` rows and PattN's `FinalOutboundTag`). |
| Outbound Tags | `_build_updated_bin_config()` vs `guiNDB.db` | **Confirmed bug (fixed):** `guiNDB.db` stores raw profile `Remarks`, whereas real `v2rayN 7.25.6.0` emits `<IndexId>-proxy-<Remarks>` in `binConfigs/config.json`! |
| Rule Tagging | `Id` (DB) / `ruleTag` (Xray JSON) | `v2rayN` strips `ruleTag` on every restart/regeneration from `guiNDB.db`, turning managed rules into **tagless** Xray rules on disk. |
| DNS Scrubbing | `dns.servers` + `direct-dns-vbm` | Inserts managed direct DNS at index `1` (`skipFallback: true`); assumes `dns.servers[0]` does not swallow managed domains first. |
| Arman VPN API | `adapters/arman_vpn.py` | Loopback `http`-only check is sound; `PUT /api/settings` sends `dashboard_password: None`; offline fallback when running sets `restart_required=True` in `apply_rules()`, but `get_status()` always reports `restart_required=False`. |

---

## 2. Xray Routing Semantics — Verified Findings

Executed an isolated **`Xray 26.10.31`** process (`xray_e2e_freedom.py`) using localhost `freedom` redirect outbounds simulating `DIRECT`, `PROXY`, `US_POLICY` (`99999-proxy-US-Policy`), and `BLOCK` (`blackhole`), with `dns.hosts` mapping test hostnames to `127.0.0.1` and `sniffing: {enabled: true, destOverride: ["http", "tls"], routeOnly: true}`:

| Test Case | Rule | Observed Route | Expected | Status |
| --- | --- | --- | --- | --- |
| `direct-sub.test` | `domain:direct-sub.test` → `direct` | `DIRECT` | `DIRECT` | **PASS** |
| `sub.direct-sub.test` | `domain:direct-sub.test` → `direct` | `DIRECT` | `DIRECT` | **PASS** |
| `exact-only.test` | `full:exact-only.test` → `direct` | `DIRECT` | `DIRECT` | **PASS** |
| `sub.exact-only.test` | `full:exact-only.test` → `direct` | `PROXY` | `PROXY` | **PASS** |
| `overlap.test` | `domain:overlap.test` → `99999-proxy-US-Policy` before `direct` | `US_POLICY` | `US_POLICY` | **PASS** |
| `sub.overlap.test` | `domain:overlap.test` → `99999-proxy-US-Policy` before `direct` | `US_POLICY` | `US_POLICY` | **PASS** |
| `tcp-only.test` | `network: "tcp"` → `99999-proxy-US-Policy` | `US_POLICY` | `US_POLICY` | **PASS** |
| `omit-net.test` | omitted `network` → `99999-proxy-US-Policy` | `US_POLICY` | `US_POLICY` | **PASS** |
| `blocked.test` | `domain:blocked.test` → `block` | `BLOCKED(RemoteDisconnected)` | `BLOCKED` | **PASS** |
| `proxy-default.test` | catch-all `port: "0-65535"` → `proxy` | `PROXY` | `PROXY` | **PASS** |

- **Result:** **`10/10 PASS`** (actual HTTP server hit counters: `direct=3`, `proxy=2`, `us_policy=4`, plus 1 dropped by `blackhole`).
- **`ruleTag` semantics:** Verified accepted by `xray run -test` (`rc=0`) and live `xray run`. It is **metadata only** (used for logs/observability, zero routing-decision effect), and `v2rayN` strips it when regenerating `binConfigs/config.json`.
- **QUIC / UDP:443 observation (live config):** Real `v2rayN 7.25.6.0` configures `destOverride: ["http", "tls"]` **without `"quic"`** and `routeOnly: true`. Therefore UDP:443 (HTTP/3) cannot be matched by domain rules — which confirms why:
  1. `block udp:443` exists (to force TCP/TLS fallback), and
  2. process-based rules (`IDMan.exe`, `Connect.exe`, etc.) **must** precede `block udp:443` (live `rule[05..07]` sit correctly before `rule[08]` `block udp:443`).
- **DNS interaction (live config):** Real `v2rayN 7.25.6.0` has 6 `dns.servers` entries (`5` dicts with `skipFallback: true` + `1` fallback string) and **no `fakedns`**. `v2rayn.py` inserts `direct-dns-vbm` at index `1` — if `dns.servers[0]` matches a domain first, `dns.servers[0]` wins DNS routing even though `direct-dns-vbm` has `skipFallback: true`.
- **Domain policies (`full:` vs `domain:`):** `apply_rules()` currently emits `domain:` unconditionally for all policy domain targets (no per-target `include_subdomains` toggle).

---

## 3. `guiNDB.db` Integrity & Concurrency Findings

Read-only inspection of live `v2rayN` and `PattN` databases:

- **Journal mode:** Both `v2rayN 7.25.6.0` and `PattN 8.0.6.0` use SQLite **`journal_mode = delete`** (classic rollback journal, **NOT WAL**). Concurrent writes contend directly on file locks (`timeout=5.0`).
- **Schema versioning:** Both have `PRAGMA user_version = 0`. Compatibility cannot rely on `user_version`; adapters must check table/column existence via `PRAGMA table_info`.
- **Live active rule counts:** Both had `active_routing rows count = 1` and `rule_count == declared_ruleNum == 9`.
- **Confirmed Lock Error Misreporting (`High`, FIXED):** On an isolated temp DB copy held under `BEGIN EXCLUSIVE`, `apply_rules()` waited **7.19 s** and returned the **wrong error message**: *"پروفایل مسیریابی فعال در v2rayN یافت نشد"* ("no active routing profile found") because `_read_active_routing_row()` swallowed `sqlite3.OperationalError: database is locked` and returned `None`.
- **Confirmed User Rule Deletion Bug (`High`, FIXED):** In `apply_rules()`, cleaning managed tokens from `OutboundTag == "direct"` rules dropped any rule lacking `Domain`, `Ip`, `Port`, `Process`, or `Protocol` — silently deleting user rules matching on `InboundTag`, `Source`, `SourcePort`, `Network`, or `User` (reproduced with `user_dns_in` deleted!).
- **Cross-Store Atomicity (`Medium`, Unresolved):** `apply_rules()` writes `guiNDB.db` first and `binConfigs/config.json` second. If the second write fails (`OSError`), `apply_rules()` returns `success=False`, leaving `guiNDB.db` modified until `SyncEngine` rolls back from backup.

---

## 4. Synchronization & Ownership Ambiguity (U2 Analysis & Design)

### Observed Live Evidence

Real live `binConfigs/config.json` currently contains **18 rules**, including **multiple tagless regenerated copies**:
- `rule[05]`, `rule[06]`: tagless `direct` `['network', 'process']` alongside `rule[07]` (`vbm_policy`)!
- `rule[10]`, `rule[14]`: tagless `direct` `['domain']`!
- `rule[11]`, `rule[12]`: tagless `prefixed-proxy` `['domain']`!
- `rule[13]`: tagless `direct` `['protocol']` (orphaned BitTorrent rule from pre-`d6a67d5` smoke-check).

### Why `ruleTag` Alone Fails

1. `v2rayN` strips `ruleTag` whenever it regenerates `binConfigs/config.json` from `guiNDB.db`.
2. Domain matching alone is unsafe — a user might manually create a rule with the same domain or process.
3. Deleting a policy from `registry.json` removes it from `live_*_sigs`, so its tagless copy in `binConfigs/config.json` becomes indistinguishable from a user-authored rule and survives invisibly until restart.

### Recommended Persisted Ownership Model (Next Milestone)

Store a per-client `managed_rule_signatures` table inside `registry.json` (keyed by `client_id` → list of immutable canonical signatures recorded on the last successful write):

```json
{
  "kind": "policy_domain | policy_process | direct_domain | direct_apps | bittorrent",
  "source_id": "<policy_id or managed_rule_id>",
  "outbound_tag_db": "<remark or direct>",
  "outbound_tag_bin": "<resolved binConfig tag>",
  "network": "tcp,udp",
  "domains": ["domain:..."],
  "process": ["..."],
  "protocol": ["..."],
  "sha256": "<canonical JSON digest>"
}
```

**Strict Safety Rules:**
1. **Exact digest match + absent from desired state:** Candidate for automatic removal (still backed up first).
2. **Partial match (e.g., same domains, different outbound/network):** Classify as **`ambiguous_conflict`** — **do NOT delete**; surface a warning badge asking the user to inspect/keep/remove.
3. **Zero match against persisted signatures:** Treat strictly as **user-authored** — never modify or delete.
4. **External DB edit detection:** Hash the previous managed `RoutingItem` entries too; if a user toggled/edited a managed rule directly inside `v2rayN`, surface a conflict prompt instead of silently reverting it on next sync.

---

## 5. Runtime Truth vs. Disk Configuration (5-Layer Model)

A single boolean (`in_sync`) cannot represent networking truth. The pipeline has 5 distinct states:

| Layer | Meaning | Verifiable Today? | Gap |
| --- | --- | --- | --- |
| 1. Desired (`registry.json`) | User's enabled rules & policies | **Yes** | External edits/deletions still overwritten on save (W2 from prior red-team review). |
| 2. Client DB (`guiNDB.db`) | Active `RoutingItem` rules | **Yes** | `SyncEngine` now detects `domain:` vs `full:` drift; `PattN` `FinalOutboundTag` still unchecked. |
| 3. Disk Core Config (`binConfigs/config.json`) | Synthesized Xray JSON on disk | **Yes** | Now resolves `<IndexId>-proxy-<Remarks>`, checks `domain:` vs `full:`, and checks normalized `network`. Deleted tagless policy rules still invisible (U2). |
| 4. Loaded Core Memory (`xray.exe`) | Config parsed at running PID launch | **Indirect only** | Detected heuristically via `(pid, start_time)` snapshot & content diff; Xray exposes no read-only config-hash API over default v2rayN settings. |
| 5. Observed Packet Exit | Actual egress interface / outbound hit | **Arman VPN only** (live API + socket check) | **Not available natively for v2rayN/Xray** without temporary access logging or a separate probe outbound. |

---

## 6. Version Compatibility Matrix

| Client / Core | Observed Version | Schema Differences vs Baseline | Compatibility |
| --- | --- | --- | --- |
| `v2rayN` | `7.25.6.0` | `RoutingItem` has `Locked`; `ProfileItem` has 40 cols; `SubItem` has 17 cols; `journal_mode=delete`; `binConfig` uses `<IndexId>-proxy-<Remarks>` | **Verified** (with prefixed-proxy fix implemented here). |
| `Xray` | `26.10.31` | `ruleTag` accepted; `routeOnly: true`; `destOverride: ["http","tls"]` (no `quic`) | **Verified** (`10/10` real packet E2E PASS). |
| `PattN` | `8.0.6.0` | Replaces `Locked` with `RuleVersion` & **`FinalOutboundTag`**; active routing has **0 `proxy` catch-all rules**; adds extra `ProfileItem`/`SubItem` cols | **Partial** — reads named cols cleanly, but ignores `FinalOutboundTag` semantics (assumes catch-all falls through to `proxy`). |
| `Xray` (PattN) | `26.12.22` | Bundled in `bin/xray/xray.exe` | **Inspected only** (E2E executed on `26.10.31`). |
| `Arman VPN` | config `v2` | `tun.programs` uses dict objects (`{"name": ...}`); `routing.region=""`; loopback API `/api/settings` | **Verified read-only**; `get_status()` strips `include_subdomains` and omits `restart_required` after offline fallback writes. |

---

## 7. Reproduced Defects & Fixes Implemented

| Severity | Finding | Root Cause | Fix & Verification |
| --- | --- | --- | --- |
| **Critical** | **Overlapping policy domain silently dropped from `binConfigs/config.json` (`apply_rules` returned `success=True`!)** | `_build_updated_bin_config()` matched `OutboundTag` via exact string equality, failing on real `v2rayN` `<IndexId>-proxy-<Remarks>` tags. `overlap.test` vanished from both `direct` and policy rules! | Added `_resolve_bin_tag()` (exact match or unique `-proxy-<tag>` suffix match; refuses ambiguous duplicates) and matched tagless regenerated copies against resolved tags in [v2rayn.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/adapters/v2rayn.py). Verified by `test_v2rayn_resolves_prefixed_proxy_tag_and_deduplicates_tagless_copy`. |
| **High** | **User-created `direct` rules with `InboundTag`/`Source` silently deleted** | `apply_rules()` cleanup condition omitted `InboundTag`, `Source`, `SourcePort`, `Network`, `User`. Reproduced `user_dns_in` deleted! | Added all 5 matchers to cleanup guard in [v2rayn.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/adapters/v2rayn.py). Verified by `test_v2rayn_preserves_user_direct_rules_with_inbound_or_source`. |
| **High** | **Locked `guiNDB.db` misreported as "No active routing profile found"** | `_read_active_routing_row()` swallowed `sqlite3.OperationalError` and returned `None`. Reproduced under `BEGIN EXCLUSIVE` (`7.19 s`). | Recorded `self._last_db_error` and returned explicit lock/read error message in `apply_rules()`. Verified by `test_v2rayn_reports_locked_db_honestly`. |
| **Medium** | **`SyncEngine` drift check ignored `domain:` vs `full:`** | `get_all_statuses_and_drift()` compared bare domain strings only (U3). | Compared `(domain, include_subdomains)` sets and included mode-mismatched domains in `missing_domains` in [sync_engine.py](file:///C:/Users/ALL%20DIGITAL/vpn-bypass-manager/src/vpn_bypass_manager/core/sync_engine.py). Verified by `test_sync_engine_detects_include_subdomains_drift`. |

---

## 8. Remaining Unresolved Issues & Recommended Roadmap

1. **[High]** Implement persisted `managed_rule_signatures` (Section 4) to solve **U2** (tagless deleted policies) with safe ambiguity detection and user prompts.
2. **[High]** Surface `registry.external_conflict_warning` in the UI and handle external edits/deletions safely (W2 from prior red-team review).
3. **[Medium]** Inspect `PattN`'s `RoutingItem.FinalOutboundTag` instead of assuming implicit fallthrough to `proxy`.
4. **[Medium]** Guard `dns.servers[0]` precedence if it overlaps `direct-dns-vbm` domains.
5. **[Medium]** Surface explicit warning if `binConfigs/config.json` fails to write *after* `guiNDB.db` already committed (or add automatic rollback inside `apply_rules()`).
6. **[Medium]** Expose `restart_required` truthfully in `ArmanVpnAdapter.get_status()` after offline-fallback writes while Arman VPN is running.
7. **[Medium — Maintainability]** Modularize `v2rayn.py` (1,869 lines) **after** adding signature-based ownership:
   - `v2rayn/discovery.py` (install paths, `.lnk`, process attribution)
   - `v2rayn/sqlite_store.py` (version checks, `RoutingItem`, `ProfileItem`, `SubItem`, locking)
   - `v2rayn/xray_config.py` (rule ordering, outbound resolution, DNS rules, `xray -test`)
   - `v2rayn/ownership.py` (persisted signatures, ambiguity detection, reconciliation)
   - `v2rayn/verifier.py` (5-layer status & honesty model)
8. **[User Action Recommended]** Live `v2rayN/binConfigs/config.json` still contains the duplicated tagless `direct` process rules (`rule[05..06]`) and orphaned BitTorrent rule (`rule[13]`) noted in the prior audit; review or perform a clean manual sync/restart only when ready.

---

## 9. Verdict

**Improved from *Fragile* to *Substantially Trustworthy at the Config/Sync Layer*, with explicit runtime-verification limits.**  
Real `Xray 26.10.31` packet-level routing matches the intended semantics (`10/10 PASS`), and the three newly confirmed silent-drop / data-loss / false-error bugs in `v2rayn.py` (plus `SyncEngine` mode drift) are fixed and regression-tested. Full end-to-end trust at the *runtime ownership* level still requires persisted rule signatures (U2), `PattN` `FinalOutboundTag` awareness, and surfacing external edit conflicts in the UI.
