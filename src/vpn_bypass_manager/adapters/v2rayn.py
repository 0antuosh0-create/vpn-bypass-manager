"""v2rayN adapter managing active RoutingItem in guiNDB.db, binConfigs/config.json, and SystemProxyExceptions."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from vpn_bypass_manager.adapters.base import (
    VpnClientAdapter,
    find_running_pids,
    get_process_start_time,
    is_pid_elevated_or_inaccessible,
)
from vpn_bypass_manager.core.models import (
    ClientRuleEntry,
    ClientStatus,
    ClientSyncResult,
    DomainRule,
    DomainVerifyResult,
    DownloadAppRule,
    ProfileSummary,
    RoutingPolicy,
    SubscriptionGroup,
    VerificationStage,
)
from vpn_bypass_manager.core.registry import atomic_write_json

logger = logging.getLogger("vpn_bypass_manager.adapters.v2rayn")

MANAGED_RULE_ID = "9400000000000000001"
MANAGED_DOWNLOAD_APPS_RULE_ID = "9400000000000000002"
MANAGED_BITTORRENT_RULE_ID = "9400000000000000003"
MANAGED_POLICY_ID_PREFIX = "940000000000001"
MANAGED_POLICY_REMARK_PREFIX = "VPNBypassManager Policy:"
MANAGED_RULE_REMARKS = {
    "SBU Direct Bypass",
    "VPNBypassManager Direct",
    "VPNBypassManager Downloads Direct",
    "VPNBypassManager BitTorrent Direct",
}
MANAGED_DNS_TAG = "direct-dns-vbm"


UNGROUPED_SUB_LABEL = "دستی / بدون اشتراک"
UNNAMED_SUB_LABEL = "اشتراک بدون نام"


def _read_sub_groups_from_conn(conn: sqlite3.Connection, client_id: str) -> list[SubscriptionGroup]:
    """Read strictly non-secret (Id, Remarks, Sort) rows from SubItem, disambiguating duplicate names."""
    try:
        rows = conn.execute(
            "SELECT Id, Remarks, Sort FROM SubItem ORDER BY Sort, Remarks, Id"
        ).fetchall()
    except sqlite3.Error:
        return []

    raw_items: list[tuple[str, str, int]] = []
    name_totals: dict[str, int] = {}
    for sid, rem, sort_val in rows:
        sub_id = str(sid or "").strip()
        if not sub_id:
            continue
        base_name = str(rem or "").strip() or UNNAMED_SUB_LABEL
        try:
            sort_int = int(sort_val) if sort_val is not None else 0
        except (TypeError, ValueError):
            sort_int = 0
        raw_items.append((sub_id, base_name, sort_int))
        name_totals[base_name] = name_totals.get(base_name, 0) + 1

    seen_counts: dict[str, int] = {}
    groups: list[SubscriptionGroup] = []
    for sub_id, base_name, sort_int in raw_items:
        seen_counts[base_name] = seen_counts.get(base_name, 0) + 1
        disp = (
            f"{base_name} ({seen_counts[base_name]})"
            if name_totals.get(base_name, 0) > 1
            else base_name
        )
        groups.append(
            SubscriptionGroup(
                sub_id=sub_id,
                remarks=disp,
                sort=sort_int,
                client_id=client_id,
            )
        )
    return groups


def _policy_rule_id(policy_id: str) -> str:
    return f"{MANAGED_POLICY_ID_PREFIX}{policy_id}"


def _is_managed_policy_rule(rule: dict[str, Any]) -> bool:
    rid = str(rule.get("Id") or "")
    rem = str(rule.get("Remarks") or "")
    return rid.startswith(MANAGED_POLICY_ID_PREFIX) or rem.startswith(MANAGED_POLICY_REMARK_PREFIX)


def _is_domain_claimed_by_policy(domain: str, claimed_domains: set[str]) -> bool:
    if not claimed_domains:
        return False
    low = domain.strip().lower()
    if low in claimed_domains:
        return True
    return any(low.endswith(f".{p}") for p in claimed_domains)


def _parse_lnk_binary(lnk_path: Path) -> Path | None:
    """Fast (~1 ms) pure-Python MS-SHLLINK local target reader with zero subprocess overhead."""
    import struct

    try:
        data = lnk_path.read_bytes()
        if len(data) < 76 or struct.unpack_from("<I", data, 0)[0] != 0x4C:
            return None
        flags = struct.unpack_from("<I", data, 0x14)[0]
        offset = 0x4C
        if flags & 0x01:  # HasLinkTargetIDList
            if offset + 2 > len(data):
                return None
            id_size = struct.unpack_from("<H", data, offset)[0]
            offset += 2 + id_size
        if flags & 0x02:  # HasLinkInfo
            if offset + 28 > len(data):
                return None
            li_size, _li_hdr, li_flags = struct.unpack_from("<III", data, offset)
            if li_flags & 0x01:  # VolumeIDAndLocalBasePath
                lbp_off = struct.unpack_from("<I", data, offset + 16)[0]
                start = offset + lbp_off
                if start < offset + li_size:
                    end = data.find(b"\x00", start, offset + li_size)
                    if end > start:
                        target = data[start:end].decode("mbcs", errors="ignore")
                        p = Path(target)
                        if p.exists():
                            return p.parent
    except OSError:
        return None
    return None


def _resolve_lnk_target(lnk_path: Path) -> Path | None:
    """Resolve a Windows .lnk shortcut via fast binary parser, falling back to safe PowerShell COM."""
    fast = _parse_lnk_binary(lnk_path)
    if fast is not None:
        return fast
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        env = os.environ.copy()
        env["_VBM_LNK_PATH"] = str(lnk_path)
        cmd = (
            "$sh = New-Object -ComObject WScript.Shell; "
            "$s = $sh.CreateShortcut($env:_VBM_LNK_PATH); "
            "Write-Output $s.TargetPath"
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            env=env,
            creationflags=creationflags,
        )
        target = res.stdout.strip()
        if target and Path(target).exists():
            return Path(target).parent
    except Exception:
        pass
    return None


def _discover_v2rayn_dir(
    exe_name: str = "v2rayN.exe",
    lnk_glob: str = "*v2rayN*.lnk",
    folder_glob: str = "v2rayN*",
) -> Path | None:
    """Locate v2rayN (or fork such as PattN) installation folder safely."""
    candidates: list[Path] = []
    home = Path.home()
    stem = Path(exe_name).stem
    for base in [
        home / "Desktop",
        home / "Downloads",
        home / "Documents",
        Path(f"C:/{stem}"),
        Path(f"C:/Program Files/{stem}"),
    ]:
        if not base.exists():
            continue
        if (base / exe_name).exists():
            candidates.append(base)
        for lnk in base.glob(lnk_glob):
            resolved = _resolve_lnk_target(lnk)
            if resolved and (resolved / exe_name).exists():
                candidates.append(resolved)
        try:
            for sub in base.iterdir():
                if sub.is_dir() and (sub / exe_name).exists():
                    candidates.append(sub)
                elif sub.is_dir():
                    for sub2 in sub.glob(folder_glob):
                        if sub2.is_dir() and (sub2 / exe_name).exists():
                            candidates.append(sub2)
        except OSError:
            pass

    for c in candidates:
        if (c / "guiConfigs" / "guiNDB.db").exists():
            return c
    return candidates[0] if candidates else None


def _rule_token(rule: DomainRule) -> str:
    prefix = "domain:" if rule.include_subdomains else "full:"
    return f"{prefix}{rule.domain}"


def _exception_tokens(rule: DomainRule) -> list[str]:
    if rule.include_subdomains:
        return [rule.domain, f"*.{rule.domain}"]
    return [rule.domain]


def _parse_xray_domain(raw: str, managed_domains: set[str]) -> ClientRuleEntry | None:
    text = raw.strip()
    low = text.lower()
    if low.startswith("domain:"):
        dom = text[7:].strip().lower()
        return ClientRuleEntry(dom, True, text, is_managed=(dom in managed_domains))
    if low.startswith("full:"):
        dom = text[5:].strip().lower()
        return ClientRuleEntry(dom, False, text, is_managed=(dom in managed_domains))
    return None


def _process_tokens_for_app(app: DownloadAppRule) -> list[str]:
    """Return Xray process match tokens (bare exe name + forward-slash full path if known)."""
    tokens: list[str] = [app.exe_name]
    if app.custom_path:
        norm_path = app.custom_path.replace("\\", "/")
        if norm_path not in tokens:
            tokens.append(norm_path)
    return tokens


def _extract_exe_from_process_token(token: str) -> str:
    return Path(token.replace("\\", "/")).name.lower()


def _norm_str_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return sorted({str(x).strip().lower() for x in val if str(x).strip()})
    if isinstance(val, str) and val.strip():
        return [val.strip().lower()]
    return []


def _norm_network_str(val: Any) -> str:
    raw = str(val or "").strip().lower()
    if not raw:
        return ""
    return ",".join(sorted({tok.strip() for tok in raw.split(",") if tok.strip()}))


def _tag_matches_outbound(candidate_ot: str, db_tag: str, resolved_ot: str = "") -> bool:
    if not candidate_ot:
        return False
    if candidate_ot == db_tag or (resolved_ot and candidate_ot == resolved_ot):
        return True
    return bool(db_tag and db_tag != "direct" and candidate_ot.endswith(f"-proxy-{db_tag}"))


def _rule_payload_for_sig(rule: dict[str, Any]) -> dict[str, Any]:
    """Normalize ALL routing-relevant Xray/RoutingItem fields (tag/Id/Remarks excluded)."""
    def _get(lower: str, title: str) -> Any:
        return rule.get(lower) if lower in rule else rule.get(title)

    return {
        "domains": _norm_str_list(_get("domain", "Domain")),
        "ip": _norm_str_list(_get("ip", "Ip")),
        "port": str(_get("port", "Port") or "").strip().lower(),
        "network": _norm_network_str(_get("network", "Network")),
        "process": _norm_str_list(_get("process", "Process")),
        "protocol": _norm_str_list(_get("protocol", "Protocol")),
        "inbound_tag": _norm_str_list(_get("inboundTag", "InboundTag")),
        "source": _norm_str_list(_get("source", "Source")),
        "source_port": str(_get("sourcePort", "SourcePort") or "").strip().lower(),
        "user": _norm_str_list(_get("user", "User")),
    }


def _sig_routing_digest(outbound_tag_bin: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"outbound_tag_bin": outbound_tag_bin, **payload},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_rule_signature(
    kind: str,
    source_id: str,
    outbound_tag_db: str,
    outbound_tag_bin: str,
    rule: dict[str, Any],
) -> dict[str, Any]:
    """Build a deterministic, tag-independent signature for persisted rule ownership."""
    payload = _rule_payload_for_sig(rule)
    ot_bin = str(outbound_tag_bin or outbound_tag_db or "").strip()
    ot_db = str(outbound_tag_db or ot_bin or "").strip()
    return {
        "kind": kind,
        "source_id": source_id,
        "outbound_tag_db": ot_db,
        "outbound_tag_bin": ot_bin,
        **payload,
        "sha256": _sig_routing_digest(ot_bin, payload),
    }


def _matches_sig_exact(candidate_rule: dict[str, Any], sig: dict[str, Any]) -> bool:
    cand_ot = str(candidate_rule.get("outboundTag") or candidate_rule.get("OutboundTag") or "").strip()
    if not _tag_matches_outbound(cand_ot, str(sig.get("outbound_tag_db") or ""), str(sig.get("outbound_tag_bin") or "")):
        return False
    cand_payload = _rule_payload_for_sig(candidate_rule)
    sig_payload = {k: sig.get(k, [] if k not in ("port", "network", "source_port") else "") for k in cand_payload}
    # Normalize omitted Xray network vs explicit "tcp,udp" equivalence
    c_net = cand_payload["network"]
    s_net = str(sig_payload.get("network") or "")
    if c_net != s_net:
        if {c_net, s_net} == {"", "tcp,udp"}:
            cand_payload = dict(cand_payload, network="tcp,udp")
            sig_payload = dict(sig_payload, network="tcp,udp")
        else:
            return False
    return cand_payload == sig_payload


def _has_sig_target_overlap(candidate_rule: dict[str, Any], sig: dict[str, Any]) -> bool:
    """True if candidate shares non-empty domains/process/protocol with sig (potential ambiguity)."""
    cand_payload = _rule_payload_for_sig(candidate_rule)
    for key in ("domains", "process", "protocol"):
        s_vals = set(sig.get(key) or [])
        c_vals = set(cand_payload.get(key) or [])
        if s_vals and c_vals and s_vals == c_vals:
            return True
    return False


def classify_tagless_rule(
    rule: dict[str, Any],
    active_sigs: list[dict[str, Any]],
    persisted_sigs: list[dict[str, Any]],
) -> tuple[str, dict[str, Any] | None]:
    """Classify a tagless rule into currently_managed / previously_managed_deleted / ambiguous_conflict / user_created."""
    for sig in active_sigs:
        if _matches_sig_exact(rule, sig):
            return ("currently_managed", sig)
    for sig in persisted_sigs:
        if _matches_sig_exact(rule, sig):
            return ("previously_managed_deleted", sig)
    for sig in persisted_sigs:
        if _has_sig_target_overlap(rule, sig):
            return ("ambiguous_conflict", sig)
    return ("user_created", None)


def _domain_token_overlaps(a: str, b: str) -> bool:
    """True if two Xray domain tokens (domain:/full:/bare) can match the same hostname."""
    def _parse(tok: str) -> tuple[str, str]:
        low = tok.strip().lower()
        if low.startswith("full:"):
            return ("full", low[5:].strip())
        if low.startswith("domain:"):
            return ("domain", low[7:].strip())
        if ":" in low:
            return ("other", low)
        return ("domain", low)

    ka, va = _parse(a)
    kb, vb = _parse(b)
    if ka == "other" or kb == "other" or not va or not vb:
        return a.strip().lower() == b.strip().lower()
    if va == vb:
        return True
    if ka == "domain" and vb.endswith(f".{va}"):
        return True
    if kb == "domain" and va.endswith(f".{vb}"):
        return True
    return False


def _has_other_rule_matchers(rule: dict[str, Any]) -> bool:
    """Return True if a routing rule still matches on fields other than domain."""
    for key in ("ip", "port", "source", "sourcePort", "process", "protocol", "inboundTag", "user"):
        val = rule.get(key)
        if val:
            return True
    return False


class V2RayNAdapter(VpnClientAdapter):
    """Modular adapter for v2rayN (Xray / sing-box GUI) supporting domain, process, and BitTorrent routing."""

    client_id = "v2rayn"
    display_name = "v2rayN"
    exe_name = "v2rayN.exe"
    lnk_glob = "*v2rayN*.lnk"
    folder_glob = "v2rayN*"
    core_exes: tuple[str, ...] = ("xray.exe", "sing-box.exe", "mihomo.exe")
    require_gui_config_for_installed: bool = True
    strict_own_process_only: bool = False
    supports_domain_bypass = True
    supports_process_bypass = True

    def __init__(self, v2rayn_dir: Path | None = None) -> None:
        self._explicit_dir = v2rayn_dir
        self._cached_dir: Path | None = None
        # Tracks {(core_pid, start_time), ...} that were running when we last wrote a real routing diff.
        # Auto-clears the moment the core reloads or restarts (PID or start_time changes).
        self._dirty_core_snapshot: frozenset[tuple[int, int]] | None = None
        self._last_db_error: str = ""
        self._last_generated_signatures: list[dict[str, Any]] = []
        self._ownership_conflicts: list[str] = []
        self._last_dns_warnings: list[str] = []
        # Lightweight (mtime_ns, size)-keyed read caches (auto-invalidate on any DB/WAL/config change)
        self._routing_row_cache: tuple[tuple, tuple[str, str, int, list[dict[str, Any]]] | None] | None = None
        self._gui_cfg_cache: tuple[tuple, dict[str, Any] | None] | None = None
        self._profiles_cache: tuple[tuple, list[ProfileSummary]] | None = None

    def _invalidate_read_caches(self) -> None:
        self._routing_row_cache = None
        self._gui_cfg_cache = None
        self._profiles_cache = None

    @staticmethod
    def _file_stat_key(path: Path | None) -> tuple[str, int, int] | None:
        if path is None:
            return None
        try:
            st = path.stat()
            return (str(path), int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def _db_stat_key(self) -> tuple | None:
        db_key = self._file_stat_key(self.db_path)
        if db_key is None:
            return None
        wal_path = Path(f"{self.db_path}-wal") if self.db_path is not None else None
        wal_key = self._file_stat_key(wal_path)
        return (db_key, wal_key)

    @property
    def base_dir(self) -> Path | None:
        if self._explicit_dir is not None:
            return self._explicit_dir
        # Never permanently cache None or a vanished directory (e.g., remounted drive E:)
        if self._cached_dir is not None and self._cached_dir.exists():
            return self._cached_dir
        self._cached_dir = _discover_v2rayn_dir(
            exe_name=self.exe_name,
            lnk_glob=self.lnk_glob,
            folder_glob=self.folder_glob,
        )
        return self._cached_dir

    @property
    def db_path(self) -> Path | None:
        return (self.base_dir / "guiConfigs" / "guiNDB.db") if self.base_dir else None

    @property
    def gui_config_path(self) -> Path | None:
        return (self.base_dir / "guiConfigs" / "guiNConfig.json") if self.base_dir else None

    @property
    def bin_config_path(self) -> Path | None:
        return (self.base_dir / "binConfigs" / "config.json") if self.base_dir else None

    @property
    def xray_exe_path(self) -> Path | None:
        return (self.base_dir / "bin" / "xray" / "xray.exe") if self.base_dir else None

    def get_backup_targets(self) -> list[tuple[str, Path]]:
        targets: list[tuple[str, Path]] = []
        for p in (self.db_path, self.gui_config_path, self.bin_config_path):
            if p is not None:
                targets.append((self.client_id, p))
        return targets

    def _read_gui_config(self) -> dict[str, Any] | None:
        if not self.gui_config_path:
            self._gui_cfg_cache = None
            return None
        stat_key = self._file_stat_key(self.gui_config_path)
        if stat_key is None:
            self._gui_cfg_cache = None
            return None
        if self._gui_cfg_cache is not None and self._gui_cfg_cache[0] == stat_key:
            return self._gui_cfg_cache[1]
        try:
            with open(self.gui_config_path, "r", encoding="utf-8-sig") as fh:
                data = json.load(fh)
            parsed = data if isinstance(data, dict) else None
            self._gui_cfg_cache = (stat_key, parsed)
            return parsed
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            logger.warning("Failed reading %s guiNConfig.json: %s", self.display_name, exc)
            self._gui_cfg_cache = None
            return None

    def _read_bin_config(self) -> dict[str, Any] | None:
        if not self.bin_config_path or not self.bin_config_path.exists():
            return None
        try:
            with open(self.bin_config_path, "r", encoding="utf-8-sig") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            logger.warning("Failed reading %s binConfigs/config.json: %s", self.display_name, exc)
            return None

    def _read_active_routing_row(self) -> tuple[str, str, int, list[dict[str, Any]]] | None:
        self._last_db_error = ""
        if not self.db_path:
            self._routing_row_cache = None
            return None
        stat_key = self._db_stat_key()
        if stat_key is None:
            self._routing_row_cache = None
            return None
        if self._routing_row_cache is not None and self._routing_row_cache[0] == stat_key:
            return self._routing_row_cache[1]
        conn: sqlite3.Connection | None = None
        try:
            uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=5.0)
            row = conn.execute(
                "SELECT id, remarks, ruleNum, ruleSet FROM RoutingItem WHERE isActive=1 LIMIT 1"
            ).fetchone()
            if not row:
                self._routing_row_cache = (stat_key, None)
                return None
            parsed_rules = json.loads(row[3] or "[]")
            if not isinstance(parsed_rules, list):
                parsed_rules = []
            result = (str(row[0]), str(row[1]), int(row[2] or 0), parsed_rules)
            self._routing_row_cache = (stat_key, result)
            return result
        except (sqlite3.Error, json.JSONDecodeError, ValueError, OSError) as exc:
            self._last_db_error = str(exc)
            logger.warning("Failed reading active RoutingItem from guiNDB.db: %s", exc)
            self._routing_row_cache = None
            return None
        finally:
            if conn is not None:
                conn.close()

    def _read_final_outbound_tag(self, routing_id: str) -> str:
        """Read PattN's RoutingItem.FinalOutboundTag when present (returns '' on stock v2rayN)."""
        if not self.db_path or not self.db_path.exists() or not routing_id:
            return ""
        conn: sqlite3.Connection | None = None
        try:
            uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=2.0)
            cols = {str(r[1]).lower() for r in conn.execute("PRAGMA table_info(RoutingItem)").fetchall()}
            if "finaloutboundtag" not in cols:
                return ""
            row = conn.execute("SELECT FinalOutboundTag FROM RoutingItem WHERE Id=?", (routing_id,)).fetchone()
            return str(row[0] or "").strip() if row else ""
        except (sqlite3.Error, OSError, ValueError):
            return ""
        finally:
            if conn is not None:
                conn.close()

    def _is_running_info(
        self,
        process_snapshot: dict[str, list[int]] | None = None,
    ) -> tuple[bool, bool, bool]:
        """Returns (gui_running, core_running, elevated)."""
        shared_cores = {"xray.exe", "sing-box.exe", "mihomo.exe"}
        names = [self.exe_name, *self.core_exes]
        pids = find_running_pids(names, process_snapshot=process_snapshot)
        gui_pids = pids.get(self.exe_name.lower(), [])
        core_pairs: list[tuple[str, int]] = []
        for cexe in self.core_exes:
            for pid in pids.get(cexe.lower(), []):
                core_pairs.append((cexe.lower(), pid))
        if self.strict_own_process_only:
            if not gui_pids:
                return False, False, False
            from vpn_bypass_manager.adapters.elevation import _get_process_executable_path

            base_prefix = (str(self.base_dir).lower().rstrip("\\") + "\\") if self.base_dir else ""
            if base_prefix and core_pairs:
                own_core_pids: list[int] = []
                for cexe_low, pid in core_pairs:
                    exe_path = _get_process_executable_path(pid).lower()
                    if exe_path:
                        if exe_path.startswith(base_prefix):
                            own_core_pids.append(pid)
                    elif cexe_low not in shared_cores:
                        # Fork-exclusive cores (aether.exe / p-xray-p.exe) with unreadable elevated path
                        own_core_pids.append(pid)
                core_pids = own_core_pids
            else:
                core_pids = [pid for _, pid in core_pairs]
        else:
            core_pids = [pid for _, pid in core_pairs]
        elevated = any(is_pid_elevated_or_inaccessible(pid) for pid in gui_pids)
        return bool(gui_pids), bool(core_pids), elevated

    def read_bypass_programs(self) -> list[str]:
        """Return executable filenames currently routed direct in active RoutingItem."""
        row = self._read_active_routing_row()
        if not row:
            return []
        names: list[str] = []
        for rule in row[3]:
            if rule.get("OutboundTag") != "direct" or not rule.get("Enabled", True):
                continue
            procs = rule.get("Process") or []
            if isinstance(procs, list):
                for tok in procs:
                    exe = _extract_exe_from_process_token(str(tok))
                    if exe and exe not in names:
                        names.append(exe)
        return names

    def has_bittorrent_rule(self) -> bool:
        """Return True if the active RoutingItem contains an enabled direct BitTorrent rule."""
        row = self._read_active_routing_row()
        if not row:
            return False
        for rule in row[3]:
            if rule.get("OutboundTag") != "direct" or not rule.get("Enabled", True):
                continue
            protos = [str(p).lower() for p in (rule.get("Protocol") or [])]
            if "bittorrent" in protos:
                return True
        return False

    def has_managed_bittorrent_rule(self) -> bool:
        """Return True only if VPNBypassManager's own managed BitTorrent rule is present."""
        row = self._read_active_routing_row()
        if not row:
            return False
        for rule in row[3]:
            if (
                rule.get("Id") == MANAGED_BITTORRENT_RULE_ID
                or rule.get("Remarks") == "VPNBypassManager BitTorrent Direct"
            ) and rule.get("OutboundTag") == "direct" and rule.get("Enabled", True):
                return True
        return False

    def list_subscription_groups(self, timeout_s: float = 1.5) -> list[SubscriptionGroup]:
        """Read secret-free SubItem metadata (Id, Remarks, Sort) read-only."""
        if not self.db_path or not self.db_path.exists():
            return []
        conn: sqlite3.Connection | None = None
        try:
            uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=timeout_s)
            return _read_sub_groups_from_conn(conn, self.client_id)
        except (sqlite3.Error, OSError, ValueError) as exc:
            logger.warning("Failed reading SubItem metadata from %s: %s", self.display_name, exc)
            return []
        finally:
            if conn is not None:
                conn.close()

    def list_available_profiles(self, timeout_s: float = 1.5) -> list[ProfileSummary]:
        """Read secret-free ProfileItem + SubItem metadata read-only in a single SQLite pass (stat-cached)."""
        if not self.db_path:
            self._profiles_cache = None
            return []
        stat_key = self._db_stat_key()
        if stat_key is None:
            self._profiles_cache = None
            return []
        if self._profiles_cache is not None and self._profiles_cache[0] == stat_key:
            return list(self._profiles_cache[1])
        conn: sqlite3.Connection | None = None
        try:
            uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=timeout_s)
            groups = _read_sub_groups_from_conn(conn, self.client_id)
            rows = conn.execute(
                "SELECT IndexId, Remarks, ConfigType, Subid FROM ProfileItem"
            ).fetchall()
        except (sqlite3.Error, OSError, ValueError) as exc:
            logger.warning("Failed reading ProfileItem metadata from %s: %s", self.display_name, exc)
            return []
        finally:
            if conn is not None:
                conn.close()

        sub_meta: dict[str, tuple[str, int]] = {
            g.sub_id: (g.remarks, idx) for idx, g in enumerate(groups)
        }
        counts: dict[str, int] = {}
        cleaned_rows: list[tuple[str, str, int, str]] = []
        for idx_id, remarks, cfg_type, sub_id in rows:
            rem = str(remarks or "").strip()
            if not rem:
                continue
            counts[rem] = counts.get(rem, 0) + 1
            cleaned_rows.append((str(idx_id or ""), rem, int(cfg_type or 0), str(sub_id or "").strip()))

        profiles: list[ProfileSummary] = []
        for idx_id, rem, cfg_type, sub_id in cleaned_rows:
            if sub_id and sub_id in sub_meta:
                s_name, s_sort = sub_meta[sub_id]
                eff_sub_id = sub_id
            else:
                # Empty or orphaned Subid (deleted subscription) cleanly groups under ungrouped
                s_name, s_sort = UNGROUPED_SUB_LABEL, 999999
                eff_sub_id = ""
            profiles.append(
                ProfileSummary(
                    index_id=idx_id,
                    remarks=rem,
                    config_type=cfg_type,
                    sub_id=eff_sub_id,
                    client_id=self.client_id,
                    duplicate_count=counts.get(rem, 1),
                    sub_name=s_name,
                    sub_sort=s_sort,
                )
            )
        profiles.sort(key=lambda p: (p.sub_sort, p.sub_name.lower(), p.remarks.lower(), p.index_id))
        self._profiles_cache = (stat_key, profiles)
        return list(profiles)

    def evaluate_policy_status(
        self,
        policy: RoutingPolicy,
        profiles: list[ProfileSummary] | None = None,
    ) -> tuple[str, str]:
        """Validate a RoutingPolicy target against saved profiles.

        Returns (status, detail_fa) where status is 'ok', 'missing', or 'duplicate'.
        """
        remark = policy.outbound_remark.strip()
        if not remark:
            return ("missing", "نام سرور خروجی خالی است.")
        if remark.lower() == "direct":
            return ("ok", "مسیر مستقیم (Direct)")
        profs = self.list_available_profiles() if profiles is None else profiles
        matches = [p for p in profs if p.remarks == remark]
        if not matches:
            return ("missing", f"سرور «{remark}» در {self.display_name} یافت نشد.")
        if len(matches) > 1:
            return (
                "duplicate",
                f"نام «{remark}» در {self.display_name} {len(matches)} بار تکرار شده است.",
            )
        return ("ok", f"متصل به «{remark}»")

    def read_managed_policy_ids(self) -> list[str]:
        """Return managed RoutingPolicy rule IDs present in the active RoutingItem."""
        row = self._read_active_routing_row()
        if not row:
            return []
        ids: list[str] = []
        for rule in row[3]:
            if _is_managed_policy_rule(rule) and rule.get("Enabled", True):
                rid = str(rule.get("Id") or "")
                if rid and rid not in ids:
                    ids.append(rid)
        return ids

    def resolvable_policy_ids(
        self,
        policies: list[RoutingPolicy],
        profiles: list[ProfileSummary] | None = None,
    ) -> list[str]:
        """Return rule IDs of enabled policies that can safely be injected into this client."""
        if not policies:
            return []
        profs = self.list_available_profiles() if profiles is None else profiles
        expected: list[str] = []
        for pol in policies:
            if not pol.enabled or pol.target_client not in ("both", self.client_id):
                continue
            st, _detail = self.evaluate_policy_status(pol, profs)
            if st == "missing":
                continue
            if st == "duplicate" and self.strict_own_process_only:
                continue
            expected.append(_policy_rule_id(pol.id))
        return expected

    def _current_core_snapshot(
        self,
        process_snapshot: dict[str, list[int]] | None = None,
    ) -> frozenset[tuple[int, int]]:
        """Return frozenset of (pid, rounded_start_time) for this install's running core processes."""
        shared_cores = {"xray.exe", "sing-box.exe", "mihomo.exe"}
        pids = find_running_pids(list(self.core_exes), process_snapshot=process_snapshot)
        base_prefix = (str(self.base_dir).lower().rstrip("\\") + "\\") if self.base_dir else ""
        from vpn_bypass_manager.adapters.elevation import _get_process_executable_path

        out: set[tuple[int, int]] = set()
        for cexe in self.core_exes:
            cexe_low = cexe.lower()
            for pid in pids.get(cexe_low, []):
                if base_prefix:
                    exe_path = _get_process_executable_path(pid).lower()
                    if exe_path:
                        if not exe_path.startswith(base_prefix):
                            continue
                    elif self.strict_own_process_only and cexe_low in shared_cores:
                        continue
                st = get_process_start_time(pid)
                out.add((pid, int(st) if st is not None else 0))
        return frozenset(out)

    def _has_stale_policy_in_bin_config(
        self,
        active_row: tuple[str, str, int, list[dict[str, Any]]] | None,
        bin_cfg: dict[str, Any],
        persisted_sigs: list[dict[str, Any]] | None = None,
    ) -> bool:
        """Return True if managed policies in guiNDB.db differ from binConfigs/config.json (incl. tagless deleted copies)."""
        db_policies = (
            [
                r for r in active_row[3]
                if isinstance(r, dict) and _is_managed_policy_rule(r) and r.get("Enabled", True)
            ]
            if active_row
            else []
        )
        routing_obj = bin_cfg.get("routing") if isinstance(bin_cfg.get("routing"), dict) else {}
        bin_rules = [r for r in (routing_obj.get("rules") or []) if isinstance(r, dict)]
        db_pol_ids = {str(p.get("Id") or "") for p in db_policies if p.get("Id")}
        # Flag orphaned managed policy rules still present in binConfigs after disable/delete in guiNDB.db
        for br in bin_rules:
            br_tag = str(br.get("ruleTag") or "")
            if br_tag.startswith(MANAGED_POLICY_ID_PREFIX) and br_tag not in db_pol_ids:
                return True
        # U2: Detect tagless regenerated copies of deleted managed policies using persisted full-field signatures
        if persisted_sigs:
            active_pol_sigs = [
                build_rule_signature(
                    kind="policy_process" if p.get("Process") else "policy_domain",
                    source_id=str(p.get("Id") or ""),
                    outbound_tag_db=str(p.get("OutboundTag") or ""),
                    outbound_tag_bin=str(p.get("OutboundTag") or ""),
                    rule=p,
                )
                for p in db_policies
            ]
            persisted_pol_sigs = [
                s for s in persisted_sigs
                if str(s.get("kind") or "").startswith("policy_")
            ]
            for br in bin_rules:
                if br.get("ruleTag") or br.get("inboundTag"):
                    continue
                cls, _sig = classify_tagless_rule(br, active_pol_sigs, persisted_pol_sigs)
                if cls == "previously_managed_deleted":
                    return True
        if not db_policies:
            return False
        outbounds = {
            str(o.get("tag") or "")
            for o in (bin_cfg.get("outbounds") or [])
            if isinstance(o, dict) and o.get("tag")
        }

        def _tag_matches(bin_ot: str, db_ot: str) -> bool:
            if bin_ot == db_ot:
                return True
            return db_ot != "direct" and bin_ot.endswith(f"-proxy-{db_ot}")

        def _norm_net(val: object) -> tuple[str, ...]:
            raw = str(val or "").strip().lower()
            if not raw:
                return ()
            return tuple(sorted({tok.strip() for tok in raw.split(",") if tok.strip()}))

        for pol in db_policies:
            db_ot = str(pol.get("OutboundTag") or "").strip()
            if not db_ot:
                continue
            # Only flag staleness if the target outbound exists in binConfigs/config.json OR is a direct policy
            # (or if a previously active rule for this outboundTag still exists with different domains/procs)
            pol_id = str(pol.get("Id") or "")
            if db_ot == "direct":
                if "direct" not in outbounds:
                    continue
            else:
                has_outbound = any(_tag_matches(tag, db_ot) for tag in outbounds)
                if not has_outbound:
                    # Outbound isn't generated in config.json yet -> restart genuinely required
                    return True
            db_doms = tuple(sorted(str(d).strip().lower() for d in (pol.get("Domain") or [])))
            db_procs = tuple(sorted(str(p).strip().lower() for p in (pol.get("Process") or [])))
            db_net = _norm_net(pol.get("Network"))
            matched = False
            for br in bin_rules:
                br_ot = str(br.get("outboundTag") or "").strip()
                br_tag = str(br.get("ruleTag") or "")
                if not _tag_matches(br_ot, db_ot):
                    continue
                if pol_id and br_tag and br_tag != pol_id:
                    continue
                br_doms = tuple(sorted(str(d).strip().lower() for d in (br.get("domain") or [])))
                br_procs = tuple(sorted(str(p).strip().lower() for p in (br.get("process") or [])))
                br_net = _norm_net(br.get("network"))
                if db_net and br_net != db_net and not (db_net == ("tcp", "udp") and br_net == ()):
                    continue
                if db_doms and br_doms == db_doms and not br_procs:
                    matched = True
                    break
                if db_procs and br_procs == db_procs and not br_doms:
                    matched = True
                    break
            if not matched:
                return True
        return False

    def _is_core_still_dirty(
        self,
        process_snapshot: dict[str, list[int]] | None = None,
    ) -> bool:
        """True only if a core process active during our last real config write is still running."""
        if not self._dirty_core_snapshot:
            return False
        cur = self._current_core_snapshot(process_snapshot=process_snapshot)
        if not cur or not (cur & self._dirty_core_snapshot):
            # Core exited or restarted/reloaded -> auto-clear stale dirty state
            self._dirty_core_snapshot = None
            return False
        return True

    def _canonical_json(self, obj: Any) -> str:
        return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    def _canonical_bin_semantics(self, cfg: dict[str, Any]) -> str:
        """Compare Xray binConfigs ignoring cosmetic ruleTag differences on managed direct/app/BT rules."""
        clone = json.loads(json.dumps(cfg))
        managed_tags = {
            MANAGED_RULE_ID,
            MANAGED_DOWNLOAD_APPS_RULE_ID,
            MANAGED_BITTORRENT_RULE_ID,
        }
        routing = clone.get("routing")
        if isinstance(routing, dict) and isinstance(routing.get("rules"), list):
            for rule in routing["rules"]:
                if isinstance(rule, dict) and rule.get("ruleTag") in managed_tags:
                    rule.pop("ruleTag", None)
        return self._canonical_json(clone)

    def _config_newer_than_running_core(
        self,
        process_snapshot: dict[str, list[int]] | None = None,
    ) -> bool:
        """Return True if binConfigs/config.json was modified after the running core started."""
        if not self.bin_config_path or not self.bin_config_path.exists():
            return False
        pids = find_running_pids(list(self.core_exes), process_snapshot=process_snapshot)
        core_pids: list[int] = []
        for cexe in self.core_exes:
            core_pids.extend(pids.get(cexe.lower(), []))
        if not core_pids:
            return False
        base_prefix = (str(self.base_dir).lower().rstrip("\\") + "\\") if self.base_dir else ""
        if base_prefix:
            from vpn_bypass_manager.adapters.elevation import _get_process_executable_path

            filtered: list[int] = []
            for pid in core_pids:
                exe_path = _get_process_executable_path(pid).lower()
                if exe_path and not exe_path.startswith(base_prefix):
                    continue
                filtered.append(pid)
            core_pids = filtered
            if not core_pids:
                return False
        try:
            cfg_mtime = self.bin_config_path.stat().st_mtime
        except OSError:
            return False
        start_times = [t for pid in core_pids if (t := get_process_start_time(pid)) is not None]
        if not start_times:
            return False
        # 2-second tolerance accounts for core writing/reading config right at launch
        return cfg_mtime > (max(start_times) + 2.0)

    def get_status(
        self,
        managed_domains: set[str] | None = None,
        process_snapshot: dict[str, list[int]] | None = None,
        persisted_signatures: list[dict[str, Any]] | None = None,
    ) -> ClientStatus:
        managed = managed_domains or set()
        if self.require_gui_config_for_installed:
            installed = bool(self.db_path and self.db_path.exists() and self.gui_config_path and self.gui_config_path.exists())
        else:
            installed = bool(self.db_path and self.db_path.exists())
        v2_running, core_running, elevated = self._is_running_info(process_snapshot=process_snapshot)
        gui_cfg = self._read_gui_config()
        active_row = self._read_active_routing_row()

        active_mode = ""
        connected = False
        profile_name = ""
        warnings: list[str] = []
        notes = ""
        restart_required = False

        if gui_cfg:
            sys_proxy_type = int(gui_cfg.get("SystemProxyItem", {}).get("SysProxyType", 0) or 0)
            tun_on = bool(gui_cfg.get("TunModeItem", {}).get("EnableTun", False))
            if tun_on:
                active_mode = "TUN"
            elif sys_proxy_type == 1:
                active_mode = "System Proxy"
            else:
                active_mode = "SOCKS/Manual"
            connected = core_running and (tun_on or sys_proxy_type == 1)

        entries: list[ClientRuleEntry] = []
        if active_row:
            profile_name = active_row[1]
            has_explicit_catchall = False
            for rule in active_row[3]:
                if str(rule.get("Port") or "") == "0-65535" and str(rule.get("OutboundTag") or "") == "proxy":
                    has_explicit_catchall = True
                if rule.get("OutboundTag") != "direct" or not rule.get("Enabled", True):
                    continue
                for d in rule.get("Domain") or []:
                    parsed = _parse_xray_domain(str(d), managed)
                    if parsed:
                        entries.append(parsed)
            if not has_explicit_catchall:
                final_tag = self._read_final_outbound_tag(active_row[0])
                if final_tag.lower() in ("direct", "block"):
                    warnings.append(
                        f"پروفایل فعال {self.display_name} فاقد قانون catch-all proxy است و "
                        f"FinalOutboundTag روی «{final_tag}» تنظیم شده است؛ ترافیک تطبیق‌نیافته از مسیر {final_tag} عبور می‌کند."
                    )
        elif installed:
            if self._last_db_error:
                warnings.append(f"خواندن guiNDB.db در {self.display_name} ناموفق بود: {self._last_db_error}")
            else:
                warnings.append(f"هیچ پروفایل مسیریابی فعالی (isActive=1) در {self.display_name} انتخاب نشده است.")

        managed_count = sum(1 for e in entries if e.is_managed)

        in_sync = False
        if installed:
            db_domains = {e.domain for e in entries}
            in_sync = managed.issubset(db_domains)
            if v2_running and self.bin_config_path and self.bin_config_path.exists():
                bin_cfg = self._read_bin_config()
                if bin_cfg is None:
                    warnings.append(f"فایل binConfigs/config.json در {self.display_name} قابل خواندن نیست.")
                else:
                    routing_obj = bin_cfg.get("routing") if isinstance(bin_cfg.get("routing"), dict) else {}
                    bin_domains: set[str] = set()
                    bin_domain_modes: dict[str, set[bool]] = {}
                    bin_procs: set[str] = set()
                    for r in routing_obj.get("rules") or []:
                        if not isinstance(r, dict):
                            continue
                        if r.get("outboundTag") == "direct":
                            for d in r.get("domain") or []:
                                parsed = _parse_xray_domain(str(d), managed)
                                if parsed:
                                    bin_domains.add(parsed.domain)
                                    bin_domain_modes.setdefault(parsed.domain, set()).add(parsed.include_subdomains)
                            for p_tok in r.get("process") or []:
                                exe = _extract_exe_from_process_token(str(p_tok))
                                if exe:
                                    bin_procs.add(exe)
                    managed_mode_mismatch = any(
                        e.is_managed and e.include_subdomains not in bin_domain_modes.get(e.domain, set())
                        for e in entries
                    )
                    if not managed.issubset(bin_domains) or managed_mode_mismatch:
                        restart_required = True
                        warnings.append(
                            f"پایگاه داده {self.display_name} به‌روز شده است؛ پس از پایان ویرایش‌ها، برای اعمال زنده راه‌اندازی مجدد کنید."
                        )
                    elif self._is_core_still_dirty(process_snapshot=process_snapshot):
                        restart_required = True
                        warnings.append(
                            f"تغییرات اخیر در فایل‌های {self.display_name} ذخیره شده‌اند؛ پس از پایان ویرایش‌ها، برای اعمال زنده راه‌اندازی مجدد کنید."
                        )
                    else:
                        # Content-based check for process & managed policy rules (ignores mtime & unrelated DB writes)
                        db_procs = {p.lower() for p in self.read_bypass_programs()}
                        if db_procs and not db_procs.issubset(bin_procs):
                            restart_required = True
                            warnings.append(
                                f"قوانین برنامه‌های دانلود در پایگاه داده {self.display_name} با config.json فعلی متفاوت است؛ برای اعمال زنده راه‌اندازی مجدد کنید."
                            )
                        elif self._has_stale_policy_in_bin_config(active_row, bin_cfg, persisted_sigs=persisted_signatures):
                            restart_required = True
                            warnings.append(
                                f"سیاست‌های چندخروجی در پایگاه داده {self.display_name} با config.json فعلی متفاوت است؛ برای اعمال زنده راه‌اندازی مجدد کنید."
                            )
                        if self._ownership_conflicts:
                            warnings.append(self._ownership_conflicts[0])
            elif not v2_running:
                self._dirty_core_snapshot = None

            if v2_running:
                if elevated:
                    notes = f"{self.display_name} با دسترسی Administrator در حال اجراست؛ تغییرات guiNDB.db ذخیره می‌شوند اما برای اعمال نهایی باید {self.display_name} را مجدداً راه‌اندازی کنید."
                else:
                    notes = f"{self.display_name} در حال اجراست؛ برای جلوگیری از بازنویسی تنظیمات در حافظه، استثناهای System Proxy پس از بستن برنامه کامل می‌شوند."
            elif gui_cfg is None and not self.require_gui_config_for_installed:
                notes = f"{self.display_name} نصب شده است؛ فایل guiNConfig.json پس از اولین ذخیره/خروج برنامه ساخته می‌شود."
            else:
                notes = f"{self.display_name} بسته است؛ همه فایل‌های مسیریابی و استثناها به‌صورت امن همگام‌سازی می‌شوند."
        else:
            notes = f"{self.display_name} در مسیر پیش‌فرض یافت نشد."

        return ClientStatus(
            client_id=self.client_id,
            display_name=self.display_name,
            installed=installed,
            running=v2_running if self.strict_own_process_only else (v2_running or core_running),
            connected=connected,
            supports_domain_bypass=True,
            supports_process_bypass=True,
            active_mode=active_mode,
            install_path=str(self.base_dir) if self.base_dir else "",
            config_path=str(self.db_path) if self.db_path else "",
            active_profile_name=profile_name,
            managed_rule_count=managed_count,
            total_direct_rule_count=len(entries),
            in_sync=in_sync,
            restart_required=restart_required,
            elevated=elevated,
            warnings=warnings,
            notes=notes,
        )

    def read_rules(self, managed_domains: set[str] | None = None) -> list[ClientRuleEntry]:
        managed = managed_domains or set()
        row = self._read_active_routing_row()
        if not row:
            return []
        results: list[ClientRuleEntry] = []
        for rule in row[3]:
            if rule.get("OutboundTag") != "direct" or not rule.get("Enabled", True):
                continue
            for d in rule.get("Domain") or []:
                parsed = _parse_xray_domain(str(d), managed)
                if parsed:
                    results.append(parsed)
        return results

    def validate_xray_config(self, config_data: dict[str, Any]) -> tuple[bool, str]:
        """Validate a generated Xray config using xray.exe run -test if available."""
        if not self.xray_exe_path or not self.xray_exe_path.exists() or not self.base_dir:
            return (True, "xray.exe یافت نشد؛ اعتبارسنجی JSON انجام شد.")

        fd, tmp_name = tempfile.mkstemp(suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(config_data, fh, indent=2, ensure_ascii=False)
            env = os.environ.copy()
            env["XRAY_LOCATION_ASSET"] = str(self.base_dir / "bin")
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            res = subprocess.run(
                [str(self.xray_exe_path), "run", "-test", "-c", tmp_name],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                env=env,
                creationflags=creationflags,
            )
            if res.returncode == 0:
                return (True, "Configuration OK")
            return (False, ((res.stdout or "") + "\n" + (res.stderr or "")).strip())
        except Exception as exc:
            return (False, str(exc))
        finally:
            try:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
            except OSError:
                pass

    def _build_updated_bin_config(
        self,
        bin_cfg: dict[str, Any],
        desired_tokens: list[str],
        tokens_to_remove: set[str],
        desired_process_tokens: list[str],
        apps_to_remove: set[str],
        route_bittorrent_direct: bool,
        previously_managed_bittorrent: bool,
        policy_rules: list[dict[str, Any]] | None = None,
        claimed_policy_domains: set[str] | None = None,
        previously_managed_signatures: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Build updated binConfigs/config.json in memory (validating DNS + routing cleanly)."""
        updated = json.loads(json.dumps(bin_cfg))  # deep copy
        claimed = claimed_policy_domains or set()
        effective_dns_tokens = [
            t for t in desired_tokens
            if not (
                (p := _parse_xray_domain(t, set()))
                and _is_domain_claimed_by_policy(p.domain, claimed)
            )
        ]

        if not isinstance(updated.get("dns"), dict):
            updated["dns"] = {}
        dns_obj = updated["dns"]
        if not isinstance(dns_obj.get("servers"), list):
            dns_obj["servers"] = []
        dns_servers = dns_obj["servers"]

        # FIX DNS LEAK: Strip managed/removed/policy-claimed domains from ALL direct-dns-* servers!
        all_strip_domains = tokens_to_remove | claimed
        cleaned_dns_servers: list[Any] = []
        removed_dns_tags: set[str] = set()
        for srv in dns_servers:
            if not isinstance(srv, dict):
                cleaned_dns_servers.append(srv)
                continue
            tag = str(srv.get("tag") or "")
            if tag in (MANAGED_DNS_TAG, "direct-dns-sbu"):
                removed_dns_tags.add(tag)
                continue
            if tag.startswith("direct-dns-") and isinstance(srv.get("domains"), list):
                kept_doms = [
                    d for d in srv["domains"]
                    if not (
                        (p := _parse_xray_domain(str(d), all_strip_domains))
                        and (p.domain in all_strip_domains or _is_domain_claimed_by_policy(p.domain, claimed))
                    )
                ]
                if not kept_doms:
                    removed_dns_tags.add(tag)
                    continue
                srv = dict(srv)
                srv["domains"] = kept_doms
            cleaned_dns_servers.append(srv)

        self._last_dns_warnings = []
        if effective_dns_tokens:
            direct_dns_addr = "119.29.29.29"
            gui_cfg = self._read_gui_config()
            if gui_cfg and isinstance(gui_cfg.get("SimpleDNSItem"), dict):
                direct_dns_addr = gui_cfg["SimpleDNSItem"].get("DirectDNS") or direct_dns_addr
            insert_idx = 1 if cleaned_dns_servers else 0
            # Warn (without reordering user DNS servers) if an earlier entry shadows direct-dns-vbm
            shadowed: list[str] = []
            for earlier in cleaned_dns_servers[:insert_idx]:
                if not isinstance(earlier, dict):
                    continue
                for ed in earlier.get("domains") or []:
                    for dt in effective_dns_tokens:
                        if _domain_token_overlaps(str(ed), dt) and dt not in shadowed:
                            shadowed.append(dt)
            if shadowed:
                self._last_dns_warnings.append(
                    f"اولویت DNS: یک سرور قبلی در dns.servers[0] روی {len(shadowed)} دامنه مستقیم هم‌پوشانی دارد "
                    f"(اولین مورد: {shadowed[0]})؛ ترتیب سرورهای کاربر بدون تغییر حفظ شد."
                )
            cleaned_dns_servers.insert(
                insert_idx,
                {
                    "address": direct_dns_addr,
                    "domains": effective_dns_tokens,
                    "skipFallback": True,
                    "tag": MANAGED_DNS_TAG,
                },
            )
        dns_obj["servers"] = cleaned_dns_servers

        # Determine which outboundTags actually exist in binConfigs/config.json (supporting v2rayN's
        # `<IndexId>-proxy-<Remarks>` tag prefix without guessing across ambiguous duplicates).
        existing_outbound_tags = {
            str(o.get("tag") or "")
            for o in (updated.get("outbounds") or [])
            if isinstance(o, dict) and o.get("tag")
        }

        def _resolve_bin_tag(db_tag: str) -> str:
            if not db_tag:
                return ""
            if db_tag in existing_outbound_tags:
                return db_tag
            if db_tag == "direct":
                return ""
            suffix = f"-proxy-{db_tag}"
            matches = [t for t in existing_outbound_tags if t.endswith(suffix)]
            return matches[0] if len(matches) == 1 else ""

        # Resolve live policy rules up front so tagless copies regenerated by v2rayN (including
        # prefixed-proxy outboundTags) are replaced cleanly instead of duplicated or dropped.
        live_proc_policies: list[tuple[dict[str, Any], str]] = []
        live_dom_policies: list[tuple[dict[str, Any], str]] = []
        for pr in (policy_rules or []):
            resolved_ot = _resolve_bin_tag(str(pr.get("OutboundTag") or ""))
            if not resolved_ot:
                continue
            if pr.get("Process"):
                live_proc_policies.append((pr, resolved_ot))
            elif pr.get("Domain"):
                live_dom_policies.append((pr, resolved_ot))

        def _bin_tag_matches_policy(candidate_ot: str, db_tag: str, resolved_ot: str) -> bool:
            if candidate_ot == resolved_ot or candidate_ot == db_tag:
                return True
            return db_tag != "direct" and candidate_ot.endswith(f"-proxy-{db_tag}")

        live_proc_sigs = [
            (str(pr["OutboundTag"]), resolved_ot, tuple(sorted(str(p).strip().lower() for p in pr["Process"])))
            for pr, resolved_ot in live_proc_policies
        ]
        live_dom_sigs = [
            (str(pr["OutboundTag"]), resolved_ot, tuple(sorted(str(d).strip().lower() for d in pr["Domain"])))
            for pr, resolved_ot in live_dom_policies
        ]

        # U2: Build full-field active signatures + classify tagless rules against persisted signatures.
        # Never delete potentially user-owned or ambiguous rules; preserve and warn explicitly.
        active_pol_sigs = [
            build_rule_signature(
                kind="policy_process",
                source_id=str(pr.get("Id") or ""),
                outbound_tag_db=str(pr.get("OutboundTag") or ""),
                outbound_tag_bin=resolved_ot,
                rule={"outboundTag": resolved_ot, "network": str(pr.get("Network") or "tcp,udp"), "process": list(pr["Process"])},
            )
            for pr, resolved_ot in live_proc_policies
        ] + [
            build_rule_signature(
                kind="policy_domain",
                source_id=str(pr.get("Id") or ""),
                outbound_tag_db=str(pr.get("OutboundTag") or ""),
                outbound_tag_bin=resolved_ot,
                rule={"outboundTag": resolved_ot, "domain": list(pr["Domain"])},
            )
            for pr, resolved_ot in live_dom_policies
        ]
        persisted_pol_sigs = [
            s for s in (previously_managed_signatures or [])
            if str(s.get("kind") or "").startswith("policy_")
        ]
        self._ownership_conflicts = []

        # Update routing rules cleanly without deleting combined ip/port/process rules
        if not isinstance(updated.get("routing"), dict):
            updated["routing"] = {}
        if not isinstance(updated["routing"].get("rules"), list):
            updated["routing"]["rules"] = []
        r_rules = updated["routing"]["rules"]
        new_r_rules: list[dict[str, Any]] = []
        dns_rule_updated = False
        managed_bin_tags = {
            MANAGED_RULE_ID,
            MANAGED_DOWNLOAD_APPS_RULE_ID,
            MANAGED_BITTORRENT_RULE_ID,
        }
        for r in r_rules:
            r_copy = dict(r)
            # Remove previously injected managed policy & managed direct/download/BT rules by ruleTag
            r_tag = str(r_copy.get("ruleTag") or "")
            if r_tag.startswith(MANAGED_POLICY_ID_PREFIX) or r_tag in managed_bin_tags:
                continue
            # U2: Classify tagless rules strictly using full-field signatures
            if not r_tag and not r_copy.get("inboundTag"):
                cls, matched_sig = classify_tagless_rule(r_copy, active_pol_sigs, persisted_pol_sigs)
                if cls in ("currently_managed", "previously_managed_deleted"):
                    continue
                if cls == "ambiguous_conflict" and matched_sig is not None:
                    sample_target = (
                        (matched_sig.get("domains") or matched_sig.get("process") or matched_sig.get("protocol") or ["?"])[0]
                    )
                    self._ownership_conflicts.append(
                        f"مالکیت مبهم قانون بدون برچسب برای «{sample_target}» در config.json "
                        f"(با امضای قبلی متفاوت است)؛ قانون حفظ شد و نیاز به بررسی دستی دارد."
                    )
                    new_r_rules.append(r_copy)
                    continue
            if r_copy.get("outboundTag") == "direct" and not r_copy.get("inboundTag"):
                # Clean managed domains
                if isinstance(r_copy.get("domain"), list):
                    kept = [
                        d for d in r_copy["domain"]
                        if not (
                            (p := _parse_xray_domain(str(d), tokens_to_remove))
                            and p.domain in tokens_to_remove
                        )
                    ]
                    if kept:
                        r_copy["domain"] = kept
                    else:
                        r_copy.pop("domain", None)
                # Clean managed process tokens
                if isinstance(r_copy.get("process"), list) and apps_to_remove:
                    kept_p = [
                        p for p in r_copy["process"]
                        if _extract_exe_from_process_token(str(p)) not in apps_to_remove
                    ]
                    if kept_p:
                        r_copy["process"] = kept_p
                    else:
                        r_copy.pop("process", None)
                # Clean previously managed standalone bittorrent direct rule
                if (
                    previously_managed_bittorrent
                    and r_copy.get("protocol") == ["bittorrent"]
                    and not r_copy.get("domain")
                    and not r_copy.get("ip")
                    and not r_copy.get("port")
                    and not r_copy.get("process")
                ):
                    continue
                if not r_copy.get("domain") and not _has_other_rule_matchers(r_copy):
                    continue

            if r_copy.get("outboundTag") == "direct" and isinstance(r_copy.get("inboundTag"), list):
                new_tags = [
                    t for t in r_copy["inboundTag"]
                    if t not in removed_dns_tags and t not in (MANAGED_DNS_TAG, "direct-dns-sbu")
                ]
                if effective_dns_tokens and MANAGED_DNS_TAG not in new_tags:
                    new_tags.append(MANAGED_DNS_TAG)
                    dns_rule_updated = True
                if not new_tags:
                    continue
                r_copy["inboundTag"] = new_tags
            new_r_rules.append(r_copy)

        # Find insertion anchor: before catch-all 0-65535 proxy rule
        def _proxy_idx(rules: list[dict[str, Any]]) -> int:
            for idx, r in enumerate(rules):
                if r.get("port") == "0-65535" and r.get("outboundTag") == "proxy":
                    return idx
            return len(rules)

        def _udp443_block_idx(rules: list[dict[str, Any]]) -> int:
            for idx, r in enumerate(rules):
                if (
                    r.get("outboundTag") == "block"
                    and str(r.get("port")) == "443"
                    and str(r.get("network")).lower() == "udp"
                ):
                    return idx
            return _proxy_idx(rules)

        # Ensure Xray routes our direct-dns-vbm queries directly even if template lacked an inboundTag rule
        if effective_dns_tokens and not dns_rule_updated:
            new_r_rules.insert(
                0,
                {
                    "type": "field",
                    "inboundTag": [MANAGED_DNS_TAG],
                    "outboundTag": "direct",
                },
            )

        # Insert Multi-Outbound Policy process rules BEFORE udp:443 block and BEFORE direct download apps
        if live_proc_policies:
            proc_pol_ins = _udp443_block_idx(new_r_rules)
            for pr, resolved_ot in reversed(live_proc_policies):
                new_r_rules.insert(
                    proc_pol_ins,
                    {
                        "type": "field",
                        "ruleTag": str(pr.get("Id") or ""),
                        "outboundTag": resolved_ot,
                        "network": str(pr.get("Network") or "tcp,udp"),
                        "process": list(pr["Process"]),
                    },
                )

        # Insert download-manager process rule (TCP + UDP) BEFORE port 443 UDP block so direct QUIC also works
        if desired_process_tokens:
            proc_ins = _udp443_block_idx(new_r_rules)
            new_r_rules.insert(
                proc_ins,
                {
                    "type": "field",
                    "ruleTag": MANAGED_DOWNLOAD_APPS_RULE_ID,
                    "outboundTag": "direct",
                    "network": "tcp,udp",
                    "process": desired_process_tokens,
                },
            )

        if route_bittorrent_direct:
            new_r_rules.insert(
                _proxy_idx(new_r_rules),
                {
                    "type": "field",
                    "ruleTag": MANAGED_BITTORRENT_RULE_ID,
                    "outboundTag": "direct",
                    "protocol": ["bittorrent"],
                },
            )

        # Insert Multi-Outbound Policy domain rules BEFORE direct bypass rules (deterministic precedence)
        if live_dom_policies:
            dom_pol_ins = _proxy_idx(new_r_rules)
            for pr, resolved_ot in reversed(live_dom_policies):
                new_r_rules.insert(
                    dom_pol_ins,
                    {
                        "type": "field",
                        "ruleTag": str(pr.get("Id") or ""),
                        "outboundTag": resolved_ot,
                        "domain": list(pr["Domain"]),
                    },
                )

        if effective_dns_tokens:
            new_r_rules.insert(
                _proxy_idx(new_r_rules),
                {
                    "type": "field",
                    "ruleTag": MANAGED_RULE_ID,
                    "outboundTag": "direct",
                    "domain": effective_dns_tokens,
                },
            )

        updated["routing"]["rules"] = new_r_rules
        return updated

    def apply_rules(
        self,
        enabled_rules: list[DomainRule],
        previously_managed: set[str],
        download_apps: list[DownloadAppRule] | None = None,
        previously_managed_apps: set[str] | None = None,
        route_bittorrent_direct: bool = False,
        previously_managed_bittorrent: bool = False,
        routing_policies: list[RoutingPolicy] | None = None,
        previously_managed_signatures: list[dict[str, Any]] | None = None,
    ) -> ClientSyncResult:
        if not self.db_path or not self.db_path.exists():
            return ClientSyncResult(
                client_id=self.client_id,
                display_name=self.display_name,
                success=False,
                skipped=True,
                message=f"پایگاه داده {self.display_name} یافت نشد.",
            )

        active_row = self._read_active_routing_row()
        if not active_row:
            if self._last_db_error:
                return ClientSyncResult(
                    client_id=self.client_id,
                    display_name=self.display_name,
                    success=False,
                    message=f"خواندن پایگاه داده guiNDB.db در {self.display_name} ناموفق بود (ممکن است قفل باشد): {self._last_db_error}",
                )
            return ClientSyncResult(
                client_id=self.client_id,
                display_name=self.display_name,
                success=False,
                message=f"پروفایل مسیریابی فعال در {self.display_name} یافت نشد؛ به پروفایل‌های غیرفعال دست زده نشد.",
            )

        row_id, row_remarks, _, rules_list = active_row
        desired_tokens = [_rule_token(r) for r in enabled_rules]
        desired_domains = {r.domain for r in enabled_rules}
        tokens_to_remove = previously_managed | desired_domains

        desired_apps = download_apps or []
        desired_process_tokens: list[str] = []
        for app in desired_apps:
            for tok in _process_tokens_for_app(app):
                if tok not in desired_process_tokens:
                    desired_process_tokens.append(tok)
        apps_to_remove = {x.lower() for x in (previously_managed_apps or set())} | {
            a.exe_name.lower() for a in desired_apps
        }

        # Step 0: Resolve Multi-Outbound RoutingPolicies safely (no secrets, no dangling refs)
        warnings: list[str] = []
        policy_rules_for_db: list[dict[str, Any]] = []
        claimed_policy_domains: set[str] = set()
        if routing_policies:
            profiles = self.list_available_profiles()
            for pol in routing_policies:
                if not pol.enabled or pol.target_client not in ("both", self.client_id):
                    continue
                st, detail = self.evaluate_policy_status(pol, profiles)
                if st == "missing":
                    warnings.append(f"سیاست «{pol.name}» رد شد: {detail}")
                    continue
                if st == "duplicate":
                    if self.strict_own_process_only:
                        warnings.append(
                            f"سیاست «{pol.name}» در {self.display_name} رد شد: {detail} "
                            f"({self.display_name} نام تکراری Remarks را قبول نمی‌کند)."
                        )
                        continue
                    warnings.append(
                        f"هشدار سیاست «{pol.name}»: {detail} "
                        f"({self.display_name} ممکن است اولین سرور هم‌نام را انتخاب کند)."
                    )
                out_tag = "direct" if pol.outbound_remark.strip().lower() == "direct" else pol.outbound_remark
                if pol.match_type == "domain":
                    pol_dom_tokens = [f"domain:{t}" for t in pol.targets]
                    claimed_policy_domains.update(t.strip().lower() for t in pol.targets)
                    policy_rules_for_db.append(
                        {
                            "Id": _policy_rule_id(pol.id),
                            "OutboundTag": out_tag,
                            "Domain": pol_dom_tokens,
                            "Enabled": True,
                            "Remarks": f"{MANAGED_POLICY_REMARK_PREFIX} {pol.name}",
                        }
                    )
                else:
                    policy_rules_for_db.append(
                        {
                            "Id": _policy_rule_id(pol.id),
                            "OutboundTag": out_tag,
                            "Network": pol.network or "tcp,udp",
                            "Process": list(pol.targets),
                            "Enabled": True,
                            "Remarks": f"{MANAGED_POLICY_REMARK_PREFIX} {pol.name}",
                        }
                    )

        effective_direct_rules = [
            r for r in enabled_rules
            if not _is_domain_claimed_by_policy(r.domain, claimed_policy_domains)
        ]
        effective_direct_tokens = [_rule_token(r) for r in effective_direct_rules]

        # Step 1: Build & validate binConfigs/config.json FIRST before committing guiNDB.db!
        orig_bin_cfg: dict[str, Any] | None = None
        validated_bin_cfg: dict[str, Any] | None = None
        if self.bin_config_path and self.bin_config_path.exists():
            orig_bin_cfg = self._read_bin_config()
            if orig_bin_cfg is None:
                return ClientSyncResult(
                    client_id=self.client_id,
                    display_name=self.display_name,
                    success=False,
                    message="خواندن فایل binConfigs/config.json ناموفق بود؛ تغییری در پایگاه داده اعمال نشد.",
                )
            validated_bin_cfg = self._build_updated_bin_config(
                bin_cfg=orig_bin_cfg,
                desired_tokens=desired_tokens,
                tokens_to_remove=tokens_to_remove,
                desired_process_tokens=desired_process_tokens,
                apps_to_remove=apps_to_remove,
                route_bittorrent_direct=route_bittorrent_direct,
                previously_managed_bittorrent=previously_managed_bittorrent,
                policy_rules=policy_rules_for_db,
                claimed_policy_domains=claimed_policy_domains,
                previously_managed_signatures=previously_managed_signatures,
            )
            warnings.extend(self._last_dns_warnings)
            warnings.extend(self._ownership_conflicts)
            if self._canonical_json(validated_bin_cfg) != self._canonical_json(orig_bin_cfg):
                ok_test, err_test = self.validate_xray_config(validated_bin_cfg)
                if not ok_test:
                    return ClientSyncResult(
                        client_id=self.client_id,
                        display_name=self.display_name,
                        success=False,
                        message=f"اعتبارسنجی پیکربندی Xray ناموفق بود: {err_test}",
                    )

        # Step 2: Build cleaned active RoutingItem rules
        cleaned_rules: list[dict[str, Any]] = []
        for rule in rules_list:
            if (
                rule.get("Id") in (MANAGED_RULE_ID, MANAGED_DOWNLOAD_APPS_RULE_ID, MANAGED_BITTORRENT_RULE_ID)
                or rule.get("Remarks") in MANAGED_RULE_REMARKS
                or _is_managed_policy_rule(rule)
            ):
                continue
            r_copy = dict(rule)
            if r_copy.get("OutboundTag") == "direct":
                if isinstance(r_copy.get("Domain"), list):
                    kept = [
                        d for d in r_copy["Domain"]
                        if not (
                            (p := _parse_xray_domain(str(d), tokens_to_remove))
                            and p.domain in tokens_to_remove
                        )
                    ]
                    if kept:
                        r_copy["Domain"] = kept
                    else:
                        r_copy.pop("Domain", None)
                if isinstance(r_copy.get("Process"), list) and apps_to_remove:
                    kept_p = [
                        p for p in r_copy["Process"]
                        if _extract_exe_from_process_token(str(p)) not in apps_to_remove
                    ]
                    if kept_p:
                        r_copy["Process"] = kept_p
                    else:
                        r_copy.pop("Process", None)
                if (
                    not r_copy.get("Domain")
                    and not r_copy.get("Ip")
                    and not r_copy.get("Port")
                    and not r_copy.get("Process")
                    and not r_copy.get("Protocol")
                    and not r_copy.get("InboundTag")
                    and not r_copy.get("Source")
                    and not r_copy.get("SourcePort")
                    and not r_copy.get("Network")
                    and not r_copy.get("User")
                ):
                    continue
            cleaned_rules.append(r_copy)

        def _catchall_idx(items: list[dict[str, Any]]) -> int:
            for idx, r in enumerate(items):
                if r.get("Port") == "0-65535" and r.get("OutboundTag") == "proxy":
                    return idx
            return len(items)

        def _udp_block_idx(items: list[dict[str, Any]]) -> int:
            for idx, r in enumerate(items):
                if (
                    r.get("OutboundTag") == "block"
                    and str(r.get("Port")) == "443"
                    and str(r.get("Network")).lower() == "udp"
                ):
                    return idx
            return _catchall_idx(items)

        proc_policies_db = [pr for pr in policy_rules_for_db if pr.get("Process")]
        dom_policies_db = [pr for pr in policy_rules_for_db if pr.get("Domain")]

        if proc_policies_db:
            pol_proc_idx = _udp_block_idx(cleaned_rules)
            for pr in reversed(proc_policies_db):
                cleaned_rules.insert(pol_proc_idx, pr)

        if desired_process_tokens:
            proc_idx = _udp_block_idx(cleaned_rules)
            cleaned_rules.insert(
                proc_idx,
                {
                    "Id": MANAGED_DOWNLOAD_APPS_RULE_ID,
                    "OutboundTag": "direct",
                    "Network": "tcp,udp",
                    "Process": desired_process_tokens,
                    "Enabled": True,
                    "Remarks": "VPNBypassManager Downloads Direct",
                },
            )

        if route_bittorrent_direct:
            cleaned_rules.insert(
                _catchall_idx(cleaned_rules),
                {
                    "Id": MANAGED_BITTORRENT_RULE_ID,
                    "OutboundTag": "direct",
                    "Protocol": ["bittorrent"],
                    "Enabled": True,
                    "Remarks": "VPNBypassManager BitTorrent Direct",
                },
            )

        if dom_policies_db:
            pol_dom_idx = _catchall_idx(cleaned_rules)
            for pr in reversed(dom_policies_db):
                cleaned_rules.insert(pol_dom_idx, pr)

        if effective_direct_tokens:
            cleaned_rules.insert(
                _catchall_idx(cleaned_rules),
                {
                    "Id": MANAGED_RULE_ID,
                    "OutboundTag": "direct",
                    "Domain": effective_direct_tokens,
                    "Enabled": True,
                    "Remarks": "VPNBypassManager Direct",
                },
            )

        # Record canonical full-field signatures for U2 ownership tracking across v2rayN regenerations
        gen_sigs: list[dict[str, Any]] = []
        existing_bin_tags = {
            str(o.get("tag") or "")
            for o in ((validated_bin_cfg or orig_bin_cfg or {}).get("outbounds") or [])
            if isinstance(o, dict) and o.get("tag")
        }
        for pr in policy_rules_for_db:
            db_ot = str(pr.get("OutboundTag") or "")
            bin_ot = db_ot
            if db_ot and db_ot != "direct" and db_ot not in existing_bin_tags:
                matches = [t for t in existing_bin_tags if t.endswith(f"-proxy-{db_ot}")]
                if len(matches) == 1:
                    bin_ot = matches[0]
            gen_sigs.append(
                build_rule_signature(
                    kind="policy_process" if pr.get("Process") else "policy_domain",
                    source_id=str(pr.get("Id") or ""),
                    outbound_tag_db=db_ot,
                    outbound_tag_bin=bin_ot,
                    rule=pr,
                )
            )
        if effective_direct_tokens:
            gen_sigs.append(
                build_rule_signature(
                    kind="direct_domain",
                    source_id=MANAGED_RULE_ID,
                    outbound_tag_db="direct",
                    outbound_tag_bin="direct",
                    rule={"outboundTag": "direct", "domain": effective_direct_tokens},
                )
            )
        if desired_process_tokens:
            gen_sigs.append(
                build_rule_signature(
                    kind="direct_apps",
                    source_id=MANAGED_DOWNLOAD_APPS_RULE_ID,
                    outbound_tag_db="direct",
                    outbound_tag_bin="direct",
                    rule={"outboundTag": "direct", "network": "tcp,udp", "process": desired_process_tokens},
                )
            )
        if route_bittorrent_direct:
            gen_sigs.append(
                build_rule_signature(
                    kind="bittorrent",
                    source_id=MANAGED_BITTORRENT_RULE_ID,
                    outbound_tag_db="direct",
                    outbound_tag_bin="direct",
                    rule={"outboundTag": "direct", "protocol": ["bittorrent"]},
                )
            )
        self._last_generated_signatures = gen_sigs

        # Step 3: Compare real content diffs so no-op syncs never write files or nag for restarts!
        db_changed = self._canonical_json(cleaned_rules) != self._canonical_json(rules_list)
        bin_changed = (
            validated_bin_cfg is not None
            and orig_bin_cfg is not None
            and self._canonical_bin_semantics(validated_bin_cfg) != self._canonical_bin_semantics(orig_bin_cfg)
        )
        modified_files: list[str] = []

        if db_changed:
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(str(self.db_path), timeout=5.0)
                with conn:
                    conn.execute(
                        "UPDATE RoutingItem SET ruleSet=?, ruleNum=? WHERE id=?",
                        (json.dumps(cleaned_rules, ensure_ascii=False), len(cleaned_rules), row_id),
                    )
            except sqlite3.Error as exc:
                return ClientSyncResult(
                    client_id=self.client_id,
                    display_name=self.display_name,
                    success=False,
                    message=f"خطا در نوشتن پایگاه داده guiNDB.db (ممکن است قفل باشد): {exc}",
                )
            finally:
                if conn is not None:
                    conn.close()
            self._invalidate_read_caches()
            modified_files.append(str(self.db_path))

        if bin_changed and validated_bin_cfg is not None and self.bin_config_path is not None:
            try:
                atomic_write_json(self.bin_config_path, validated_bin_cfg)
            except OSError as exc:
                return ClientSyncResult(
                    client_id=self.client_id,
                    display_name=self.display_name,
                    success=False,
                    message=f"نوشتن فایل binConfigs/config.json ناموفق بود: {exc}",
                )
            modified_files.append(str(self.bin_config_path))

        # Warn honestly if TUN mode is off while process rules are active
        gui_cfg = self._read_gui_config()
        tun_on = bool(gui_cfg.get("TunModeItem", {}).get("EnableTun", False)) if gui_cfg else False
        if (desired_apps or proc_policies_db) and not tun_on:
            warnings.append(
                f"حالت TUN در {self.display_name} غیرفعال است؛ قوانین فرآیندی (TCP/UDP) فقط در حالت TUN عمل می‌کنند."
            )

        # Protect in-memory guiNConfig.json when client is actively running!
        v2_running, core_running, elevated = self._is_running_info()
        restart_required = False
        proxy_clean_domains = tokens_to_remove | claimed_policy_domains
        if not db_changed and not bin_changed:
            if v2_running:
                restart_required = self._is_core_still_dirty()
                msg = (
                    f"تنظیمات {self.display_name} از قبل در فایل‌ها ذخیره است؛ پس از پایان ویرایش‌ها، برای اعمال زنده راه‌اندازی مجدد کنید."
                    if restart_required
                    else f"تنظیمات {self.display_name} از قبل همگام بود؛ نیازی به تغییر یا راه‌اندازی مجدد نیست."
                )
            else:
                self._dirty_core_snapshot = None
                gui_changed = self._update_system_proxy_exceptions(effective_direct_rules, proxy_clean_domains)
                if gui_changed and self.gui_config_path and self.gui_config_path.exists():
                    modified_files.append(str(self.gui_config_path))
                msg = f"تنظیمات {self.display_name} از قبل همگام بود؛ نیازی به تغییر نیست."
        elif v2_running:
            core_snap = self._current_core_snapshot()
            if core_snap:
                self._dirty_core_snapshot = core_snap
                restart_required = True
            elif core_running:
                restart_required = True
            else:
                # GUI is open without a running core: next connect will read fresh rules automatically
                self._dirty_core_snapshot = None
                restart_required = False
            if restart_required:
                msg = f"تغییرات در فایل‌های {self.display_name} ذخیره شدند؛ پس از پایان ویرایش‌ها، برای اعمال زنده راه‌اندازی مجدد کنید."
            else:
                msg = f"تغییرات در پروفایل فعال ({row_remarks}) ذخیره شدند؛ در اتصال بعدی هسته اعمال می‌شوند."
        else:
            self._dirty_core_snapshot = None
            gui_changed = self._update_system_proxy_exceptions(effective_direct_rules, proxy_clean_domains)
            if gui_changed and self.gui_config_path and self.gui_config_path.exists():
                modified_files.append(str(self.gui_config_path))
            msg = f"قوانین در پروفایل فعال ({row_remarks}) و SystemProxyExceptions ذخیره شدند."

        logger.info(
            "%s synced %d domain rules, %d download apps, %d policies, bt_direct=%s (db_changed=%s, bin_changed=%s, running=%s, restart_required=%s)",
            self.display_name,
            len(effective_direct_rules),
            len(desired_apps),
            len(policy_rules_for_db),
            route_bittorrent_direct,
            db_changed,
            bin_changed,
            v2_running,
            restart_required,
        )
        return ClientSyncResult(
            client_id=self.client_id,
            display_name=self.display_name,
            success=True,
            restart_required=restart_required,
            message=msg,
            warnings=warnings,
            modified_files=modified_files,
        )

    def _update_system_proxy_exceptions(
        self,
        enabled_rules: list[DomainRule],
        domains_to_clean: set[str],
    ) -> bool:
        if not self.gui_config_path or not self.gui_config_path.exists():
            return False
        gui_cfg = self._read_gui_config()
        if not gui_cfg:
            return False

        # Never mutate the stat-cached dict in place (protects cache on no-op returns or write errors)
        sys_item = (
            dict(gui_cfg["SystemProxyItem"])
            if isinstance(gui_cfg.get("SystemProxyItem"), dict)
            else {}
        )
        raw_exc = str(sys_item.get("SystemProxyExceptions") or "")
        items = [x.strip() for x in raw_exc.split(";") if x.strip()]

        cleaned: list[str] = []
        for entry in items:
            bare = entry[2:] if entry.startswith("*.") else entry
            if bare.lower() in domains_to_clean:
                continue
            if entry not in cleaned:
                cleaned.append(entry)

        for rule in enabled_rules:
            for tok in _exception_tokens(rule):
                if tok not in cleaned:
                    cleaned.append(tok)

        new_val = ";".join(cleaned)
        if new_val == raw_exc:
            return False
        sys_item["SystemProxyExceptions"] = new_val
        updated_cfg = dict(gui_cfg)
        updated_cfg["SystemProxyItem"] = sys_item
        atomic_write_json(self.gui_config_path, updated_cfg)
        self._invalidate_read_caches()
        return True

    def verify_domain(
        self,
        rule: DomainRule,
        check_live_route: bool = False,
    ) -> DomainVerifyResult:
        row = self._read_active_routing_row()
        if not row:
            return DomainVerifyResult(
                domain=rule.domain,
                client_id=self.client_id,
                stage=VerificationStage.FAILED,
                summary="پروفایل فعال در guiNDB.db یافت نشد.",
            )

        expected = _rule_token(rule)
        expected_lower = expected.lower()
        db_has_rule = False
        for r in row[3]:
            if r.get("OutboundTag") == "direct" and r.get("Enabled", True):
                for tok in r.get("Domain") or []:
                    if str(tok).strip().lower() == expected_lower:
                        db_has_rule = True
                        break
            if db_has_rule:
                break

        if not db_has_rule:
            return DomainVerifyResult(
                domain=rule.domain,
                client_id=self.client_id,
                stage=VerificationStage.FAILED if rule.enabled else VerificationStage.NOT_CHECKED,
                saved_in_config=False,
                summary=f"قانون در پروفایل فعال {self.display_name} ثبت نشده است.",
            )

        expected_tok = _rule_token(rule)
        expected_tok_low = expected_tok.lower()
        v2_running, core_running, _ = self._is_running_info()
        bin_has_rule = False
        bin_cfg = self._read_bin_config()
        if bin_cfg is not None:
            routing_obj = bin_cfg.get("routing") if isinstance(bin_cfg.get("routing"), dict) else {}
            for r in routing_obj.get("rules") or []:
                if not isinstance(r, dict):
                    continue
                if r.get("outboundTag") == "direct":
                    if any(str(tok).strip().lower() == expected_tok_low for tok in (r.get("domain") or [])):
                        bin_has_rule = True
                        break

        if not bin_has_rule:
            return DomainVerifyResult(
                domain=rule.domain,
                client_id=self.client_id,
                stage=VerificationStage.SAVED_ONLY,
                saved_in_config=True,
                loaded_by_client=False,
                summary="در guiNDB.db ذخیره شده، اما در binConfigs/config.json اعمال نشده است.",
            )

        if v2_running and not core_running:
            return DomainVerifyResult(
                domain=rule.domain,
                client_id=self.client_id,
                stage=VerificationStage.SAVED_ONLY,
                saved_in_config=True,
                loaded_by_client=False,
                summary="در پیکربندی ذخیره شده است؛ هسته Xray در حال اجرا نیست.",
            )

        if v2_running:
            return DomainVerifyResult(
                domain=rule.domain,
                client_id=self.client_id,
                stage=VerificationStage.SAVED_ONLY,
                saved_in_config=True,
                loaded_by_client=None,
                summary=f"در guiNDB.db و binConfigs ذخیره شده؛ برای بارگذاری در نسخه در حال اجرای {self.display_name} نیاز به راه‌اندازی مجدد است.",
            )

        return DomainVerifyResult(
            domain=rule.domain,
            client_id=self.client_id,
            stage=VerificationStage.LOADED_BY_CLIENT,
            saved_in_config=True,
            loaded_by_client=True,
            summary="قانون در v2rayN ذخیره و پیکربندی Xray معتبر است.",
        )

    def can_restart_safely(self) -> tuple[bool, str]:
        from vpn_bypass_manager.adapters.elevation import is_current_process_admin

        v2_running, _, elevated = self._is_running_info()
        if not v2_running:
            if self.base_dir and (self.base_dir / self.exe_name).exists():
                return (True, f"{self.display_name} آماده اجراست.")
            return (False, f"فایل اجرایی {self.exe_name} یافت نشد.")
        if elevated and not is_current_process_admin():
            return (
                True,
                f"{self.display_name} با دسترسی Administrator در حال اجراست. با تأیید شما، پنجره رسمی UAC ویندوز برای راه‌اندازی مجدد امن باز می‌شود.",
            )
        return (True, f"{self.display_name} را می‌توان با تأیید شما بست و دوباره اجرا کرد.")

    def restart_client(self, pending_exceptions: dict | None = None) -> tuple[bool, str]:
        from vpn_bypass_manager.adapters.elevation import (
            is_current_process_admin,
            launch_elevated_v2rayn_restart,
            restart_v2rayn_elevated_worker,
        )
        from vpn_bypass_manager.core.registry import atomic_write_json

        if not self.base_dir or not (self.base_dir / self.exe_name).exists():
            return (False, f"فایل اجرایی {self.exe_name} یافت نشد.")
        extra_cores = tuple(c for c in self.core_exes if c not in ("xray.exe", "sing-box.exe", "mihomo.exe"))
        v2_running, _, elevated = self._is_running_info()
        if v2_running and elevated and not is_current_process_admin():
            return launch_elevated_v2rayn_restart(
                self.base_dir,
                pending_exceptions=pending_exceptions,
                exe_name=self.exe_name,
                display_name=self.display_name,
            )
        if pending_exceptions is not None:
            fd, tmp_exc = tempfile.mkstemp(prefix="vbm_exc_", suffix=".json")
            os.close(fd)
            exc_path = Path(tmp_exc)
            try:
                atomic_write_json(exc_path, pending_exceptions)
                return restart_v2rayn_elevated_worker(
                    self.base_dir,
                    exceptions_file=exc_path,
                    exe_name=self.exe_name,
                    display_name=self.display_name,
                    extra_core_imgs=extra_cores,
                )
            finally:
                try:
                    exc_path.unlink(missing_ok=True)
                except OSError:
                    pass
        return restart_v2rayn_elevated_worker(
            self.base_dir,
            exe_name=self.exe_name,
            display_name=self.display_name,
            extra_core_imgs=extra_cores,
        )
