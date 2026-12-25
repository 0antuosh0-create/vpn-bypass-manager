"""Data models for rules, download routing, VPN clients, sync, verification, and backups."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
import uuid


def utc_now_iso() -> str:
    """Return current local-offset timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class VerificationStage(str, Enum):
    """Distinct states of rule verification."""

    NOT_CHECKED = "not_checked"
    SAVED_ONLY = "saved_only"
    LOADED_BY_CLIENT = "loaded_by_client"
    DIRECT_VERIFIED = "direct_verified"
    INCONCLUSIVE = "inconclusive"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"


@dataclass
class DomainRule:
    """A single domain bypass rule owned by the application."""

    domain: str
    include_subdomains: bool = True
    enabled: bool = True
    label: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DomainRule":
        return cls(
            id=str(data.get("id") or uuid.uuid4().hex[:12]),
            domain=str(data["domain"]),
            include_subdomains=bool(data.get("include_subdomains", True)),
            enabled=bool(data.get("enabled", True)),
            label=str(data.get("label", "")),
            created_at=str(data.get("created_at") or utc_now_iso()),
            updated_at=str(data.get("updated_at") or utc_now_iso()),
        )


@dataclass
class DownloadAppRule:
    """A download manager or CLI downloader executable tracked for download routing."""

    exe_name: str
    display_name: str = ""
    enabled: bool = True
    custom_path: str = ""
    is_builtin: bool = False
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DownloadAppRule":
        exe = str(data["exe_name"]).strip()
        return cls(
            id=str(data.get("id") or uuid.uuid4().hex[:12]),
            exe_name=exe,
            display_name=str(data.get("display_name") or exe),
            enabled=bool(data.get("enabled", True)),
            custom_path=str(data.get("custom_path", "")),
            is_builtin=bool(data.get("is_builtin", False)),
        )


@dataclass
class DownloadRoutingConfig:
    """Policy controlling whether download traffic uses VPN or bypasses it."""

    # "vpn" = VPN ON for Downloads (route through VPN)
    # "direct" = VPN OFF for Downloads (bypass VPN, use direct connection)
    mode: str = "vpn"
    route_bittorrent_direct: bool = True
    apps: list[DownloadAppRule] = field(default_factory=list)
    download_domains: list[DomainRule] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode if self.mode in ("vpn", "direct") else "vpn",
            "route_bittorrent_direct": bool(self.route_bittorrent_direct),
            "apps": [a.to_dict() for a in self.apps],
            "download_domains": [d.to_dict() for d in self.download_domains],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "DownloadRoutingConfig":
        if not isinstance(data, dict):
            return cls()
        mode = str(data.get("mode", "vpn"))
        if mode not in ("vpn", "direct"):
            mode = "vpn"
        return cls(
            mode=mode,
            route_bittorrent_direct=bool(data.get("route_bittorrent_direct", True)),
            apps=[
                DownloadAppRule.from_dict(a)
                for a in data.get("apps", [])
                if isinstance(a, dict) and a.get("exe_name")
            ],
            download_domains=[
                DomainRule.from_dict(d)
                for d in data.get("download_domains", [])
                if isinstance(d, dict) and d.get("domain")
            ],
        )


@dataclass
class ClientRuleEntry:
    """Domain rule parsed from a VPN client's own config."""

    domain: str
    include_subdomains: bool
    raw_rule: str
    is_managed: bool = False


@dataclass
class ClientStatus:
    """Live detection and synchronization status for a VPN client."""

    client_id: str
    display_name: str
    installed: bool
    running: bool
    connected: bool
    supports_domain_bypass: bool
    active_mode: str = ""
    install_path: str = ""
    config_path: str = ""
    active_profile_name: str = ""
    managed_rule_count: int = 0
    total_direct_rule_count: int = 0
    in_sync: bool = False
    restart_required: bool = False
    elevated: bool = False
    supports_process_bypass: bool = False
    managed_download_app_count: int = 0
    download_in_sync: bool = True
    warnings: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class ClientDriftInfo:
    """Detected synchronization drift between registry.json and a VPN client."""

    client_id: str
    display_name: str
    missing_domains: list[str] = field(default_factory=list)
    stale_managed_domains: list[str] = field(default_factory=list)
    missing_apps: list[str] = field(default_factory=list)
    stale_managed_apps: list[str] = field(default_factory=list)
    bittorrent_drift: bool = False
    policy_drift: bool = False
    needs_restart: bool = False
    elevated: bool = False

    @property
    def has_config_drift(self) -> bool:
        return bool(
            self.missing_domains
            or self.stale_managed_domains
            or self.missing_apps
            or self.stale_managed_apps
            or self.bittorrent_drift
            or self.policy_drift
        )

    @property
    def has_any_issue(self) -> bool:
        return self.has_config_drift or self.needs_restart


@dataclass
class ClientSyncResult:
    """Result of synchronizing rules to a single VPN client."""

    client_id: str
    display_name: str
    success: bool
    skipped: bool = False
    restart_required: bool = False
    verified: bool | None = None
    verification_summary: str = ""
    message: str = ""
    warnings: list[str] = field(default_factory=list)
    modified_files: list[str] = field(default_factory=list)


@dataclass
class DomainVerifyResult:
    """3-stage verification result for a domain across a client or live route."""

    domain: str
    client_id: str
    stage: VerificationStage
    saved_in_config: bool = False
    loaded_by_client: bool | None = None
    subdomain_matched: bool | None = None
    dns_resolved_ips: list[str] = field(default_factory=list)
    dns_resolved_ipv6: list[str] = field(default_factory=list)
    direct_route_verified: bool | None = None
    local_interface_ip: str = ""
    remote_ip: str = ""
    unrelated_via_vpn: bool | None = None
    summary: str = ""
    details: str = ""


@dataclass
class BackupFileEntry:
    """Metadata for a single backed-up file."""

    client_id: str
    original_path: str
    backup_filename: str
    sha256: str
    created_sha256: str = ""
    existed: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BackupFileEntry":
        return cls(
            client_id=str(data["client_id"]),
            original_path=str(data["original_path"]),
            backup_filename=str(data["backup_filename"]),
            sha256=str(data["sha256"]),
            created_sha256=str(data.get("created_sha256", "")),
            existed=bool(data.get("existed", True)),
        )


@dataclass
class BackupRecord:
    """A timestamped backup snapshot taken before configuration changes."""

    backup_id: str
    created_at: str
    operation: str
    clients: list[str]
    files: list[BackupFileEntry]
    registry_snapshot_file: str = "registry_snapshot.json"
    is_baseline: bool = False
    undoable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "backup_id": self.backup_id,
            "created_at": self.created_at,
            "operation": self.operation,
            "clients": self.clients,
            "files": [f.to_dict() for f in self.files],
            "registry_snapshot_file": self.registry_snapshot_file,
            "is_baseline": self.is_baseline,
            "undoable": self.undoable,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BackupRecord":
        return cls(
            backup_id=str(data["backup_id"]),
            created_at=str(data["created_at"]),
            operation=str(data.get("operation", "")),
            clients=list(data.get("clients", [])),
            files=[BackupFileEntry.from_dict(f) for f in data.get("files", [])],
            registry_snapshot_file=str(data.get("registry_snapshot_file", "registry_snapshot.json")),
            undoable=bool(data.get("undoable", not str(data.get("operation", "")).startswith("پیش از بازیابی از "))),
            is_baseline=bool(data.get("is_baseline", False)),
        )


@dataclass
class OperationLogEntry:
    """Audit record of a change or verification operation."""

    timestamp: str
    action: str
    status: str  # "success" | "partial" | "failed"
    summary: str
    backup_id: str = ""
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OperationLogEntry":
        return cls(
            timestamp=str(data["timestamp"]),
            action=str(data["action"]),
            status=str(data["status"]),
            summary=str(data["summary"]),
            backup_id=str(data.get("backup_id", "")),
            details=str(data.get("details", "")),
        )


_CONFIG_TYPE_LABELS: dict[int, str] = {
    1: "VMess",
    2: "Custom",
    3: "Shadowsocks",
    4: "SOCKS",
    5: "VLESS",
    6: "Trojan",
    7: "Hysteria2",
    8: "TUIC",
    9: "WireGuard",
    10: "HTTP",
    11: "AnyTLS",
    12: "Naive",
    13: "Outbound",
    14: "MASQUE",
    101: "PolicyGroup",
    102: "ProxyChain",
}


@dataclass
class SubscriptionGroup:
    """Secret-free metadata for a subscription group (SubItem) inside v2rayN / PattN guiNDB.db.

    Strictly omits Url, MoreUrl, RequestHeaders, UserAgent, and any credential fields.
    """

    sub_id: str
    remarks: str
    sort: int = 0
    client_id: str = ""


@dataclass
class ProfileSummary:
    """Secret-free metadata for a saved profile inside v2rayN / PattN guiNDB.db."""

    index_id: str
    remarks: str
    config_type: int = 0
    sub_id: str = ""
    client_id: str = ""
    duplicate_count: int = 1
    sub_name: str = ""
    sub_sort: int = 999999

    @property
    def is_duplicate(self) -> bool:
        return self.duplicate_count > 1

    @property
    def protocol_label(self) -> str:
        return _CONFIG_TYPE_LABELS.get(self.config_type, f"Type {self.config_type}" if self.config_type else "—")


@dataclass
class RoutingPolicy:
    """Multi-outbound routing rule directing domains or processes to a secondary VPN profile by Remarks.

    Explicit precedence: an enabled RoutingPolicy takes priority over Direct bypass rules
    (both domain bypasses and download-manager direct rules) so traffic intentionally pinned
    to a secondary server never silently leaks Direct.
    Never stores server addresses, UUIDs, passwords, keys, or subscription URLs.
    """

    name: str
    match_type: str  # "domain" | "process"
    targets: list[str]
    outbound_remark: str
    target_client: str = "both"  # "both" | "v2rayn" | "pattn"
    enabled: bool = True
    network: str = "tcp,udp"
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RoutingPolicy":
        mtype = str(data.get("match_type", "domain")).lower()
        if mtype not in ("domain", "process"):
            mtype = "domain"
        tclient = str(data.get("target_client", "both")).lower()
        if tclient not in ("both", "v2rayn", "pattn"):
            tclient = "both"
        raw_targets = data.get("targets") or []
        targets = [str(x).strip() for x in raw_targets if str(x).strip()] if isinstance(raw_targets, list) else []
        now = utc_now_iso()
        return cls(
            id=str(data.get("id") or uuid.uuid4().hex[:10]),
            name=str(data.get("name") or data.get("outbound_remark") or "سیاست بدون نام").strip(),
            match_type=mtype,
            targets=targets,
            outbound_remark=str(data.get("outbound_remark") or "").strip(),
            target_client=tclient,
            enabled=bool(data.get("enabled", True)),
            network=str(data.get("network") or "tcp,udp").strip() or "tcp,udp",
            created_at=str(data.get("created_at") or now),
            updated_at=str(data.get("updated_at") or now),
        )


@dataclass
class AppSettings:
    """Application preferences stored locally."""

    theme: str = "dark"  # "dark" | "light"
    auto_sync: bool = True
    auto_sync_on_startup: bool = True
    auto_restart_v2rayn_uac: bool = False
    verify_live_socket: bool = True
    arman_user_data_dir: str = ""
    v2rayn_dir: str = ""
    pattn_dir: str = ""
    setup_completed: bool = False
    disabled_clients: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AppSettings":
        return cls(
            theme=str(data.get("theme", "dark")) if data.get("theme") in ("dark", "light") else "dark",
            auto_sync=bool(data.get("auto_sync", True)),
            auto_sync_on_startup=bool(data.get("auto_sync_on_startup", True)),
            auto_restart_v2rayn_uac=bool(data.get("auto_restart_v2rayn_uac", False)),
            verify_live_socket=bool(data.get("verify_live_socket", True)),
            arman_user_data_dir=str(data.get("arman_user_data_dir", "")),
            v2rayn_dir=str(data.get("v2rayn_dir", "")),
            pattn_dir=str(data.get("pattn_dir", "")),
            setup_completed=bool(data.get("setup_completed", False)),
            disabled_clients=list(data.get("disabled_clients", [])),
        )
