"""Honest, double-count-free Windows network traffic monitor backed by psutil & NetAdapter metadata."""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field

import psutil

_VPN_KEYWORDS = (
    "wintun",
    "wireguard",
    "wiresock",
    "xray",
    "sing-box",
    "singbox",
    "arman",
    "openvpn",
    "tap-windows",
    "proton",
    "cloudflare",
    "v2ray",
    "nekobox",
    "clash",
    "tailscale",
    "zerotier",
    "anyconnect",
    "fortinet",
)
# Short/ambiguous tokens matched on non-alphanumeric boundaries so real hardware NICs
# like "Realtek Fortune Wireless", "Neptune USB Gigabit", "iTunes", or "DataPilot"
# are never misclassified as VPN/TUN adapters (while still matching tun0, xray_tun, tap-win).
_VPN_TOKEN_RE = re.compile(r"(?<![a-z0-9])(?:tun\d*|tap|vpn|warp|nord)(?![a-z0-9])", re.IGNORECASE)

_IGNORE_KEYWORDS = (
    "loopback",
    "pseudo-interface",
    "wan miniport",
    "teredo",
    "isatap",
    "6to4",
    "ip-https",
    "kernel debug",
    "bluetooth",
    "local area connection*",
    "vmware",
    "virtualbox",
    "vethernet",
    "npcap",
    "hyper-v",
    "microsoft wi-fi direct",
)


@dataclass(frozen=True)
class AdapterInfo:
    """Cached OS metadata for a Windows network adapter."""

    name: str
    description: str = ""
    is_virtual: bool = False
    is_hardware: bool = True


def _query_adapter_metadata_winreg() -> dict[str, AdapterInfo]:
    """
    Fast (<2 ms), zero-subprocess Windows Registry reader for real adapter descriptions
    and Virtual/Hardware flags (never hangs QThread shutdown like PowerShell CIM/WMI).
    """
    import winreg

    _NET_CLASS_KEY = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
    _CONN_BASE_KEY = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
    _NCF_VIRTUAL = 0x0001
    _NCF_PHYSICAL = 0x0004

    # Map NetCfgInstanceId GUID -> friendly adapter alias (e.g. 'Wi-Fi', 'xray_tun', 'Local Area Connection')
    guid_to_name: dict[str, str] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _CONN_BASE_KEY) as conn_root:
            sub_count = winreg.QueryInfoKey(conn_root)[0]
            for i in range(sub_count):
                try:
                    guid = winreg.EnumKey(conn_root, i)
                    with winreg.OpenKey(conn_root, f"{guid}\\Connection") as ck:
                        name = str(winreg.QueryValueEx(ck, "Name")[0]).strip()
                        if name:
                            guid_to_name[guid.lower()] = name
                except OSError:
                    continue
    except OSError:
        return {}

    out: dict[str, AdapterInfo] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _NET_CLASS_KEY) as cls_root:
            sub_count = winreg.QueryInfoKey(cls_root)[0]
            for i in range(sub_count):
                try:
                    sub = winreg.EnumKey(cls_root, i)
                    if not sub.isdigit():
                        continue
                    with winreg.OpenKey(cls_root, sub) as ak:
                        try:
                            guid = str(winreg.QueryValueEx(ak, "NetCfgInstanceId")[0]).strip().lower()
                        except OSError:
                            continue
                        alias = guid_to_name.get(guid)
                        if not alias:
                            continue
                        try:
                            desc = str(winreg.QueryValueEx(ak, "DriverDesc")[0]).strip()
                        except OSError:
                            desc = ""
                        try:
                            chars = int(winreg.QueryValueEx(ak, "Characteristics")[0])
                        except (OSError, ValueError):
                            chars = 0
                        is_hw = bool(chars & _NCF_PHYSICAL)
                        is_virt = bool(chars & _NCF_VIRTUAL) or not is_hw
                        out[alias] = AdapterInfo(
                            name=alias,
                            description=desc,
                            is_virtual=is_virt,
                            is_hardware=is_hw,
                        )
                except OSError:
                    continue
    except OSError:
        return {}
    return out


def query_windows_adapter_metadata(timeout_s: float = 4.0) -> dict[str, AdapterInfo]:
    """Return real Windows adapter metadata via instant winreg (zero subprocess, <2 ms)."""
    try:
        meta = _query_adapter_metadata_winreg()
        if meta:
            return meta
    except Exception:
        pass
    return {}


def classify_interface(
    name: str,
    meta: AdapterInfo | None = None,
) -> str:
    """
    Classify a Windows network adapter as 'vpn', 'physical', 'virtual_other', or 'ignore'.
    Inspects InterfaceDescription + Virtual/HardwareInterface when metadata is available,
    so generic aliases like WireSock's 'Local Area Connection' are never misclassified as direct.
    """
    low_name = (name or "").strip().lower()
    low_desc = (meta.description if meta else "").strip().lower()
    combined = f"{low_name} {low_desc}".strip()

    if not low_name:
        return "ignore"
    if any(k in combined for k in _IGNORE_KEYWORDS):
        return "ignore"
    if any(k in combined for k in _VPN_KEYWORDS) or _VPN_TOKEN_RE.search(combined):
        return "vpn"
    if meta is not None:
        if meta.is_hardware and not meta.is_virtual:
            return "physical"
        if meta.is_virtual and not meta.is_hardware:
            # Unknown virtual adapter (not recognized VPN/TUN and not ignored): do NOT treat as physical uplink
            return "virtual_other"
    return "physical"


def format_rate(bytes_per_sec: float) -> str:
    """Format byte/s rate cleanly in compact ASCII units for aligned technical tables/charts."""
    bps = max(0.0, float(bytes_per_sec))
    if bps < 1024.0:
        return f"{int(round(bps))} B/s"
    kbps = bps / 1024.0
    if kbps < 1024.0:
        return f"{kbps:.1f} KB/s"
    mbps = kbps / 1024.0
    return f"{mbps:.2f} MB/s"


def format_bytes(total_bytes: int) -> str:
    val = max(0, int(total_bytes))
    if val < 1024:
        return f"{val} B"
    kb = val / 1024.0
    if kb < 1024:
        return f"{kb:.1f} KB"
    mb = kb / 1024.0
    if mb < 1024:
        return f"{mb:.1f} MB"
    gb = mb / 1024.0
    return f"{gb:.2f} GB"


# Keep compatibility aliases used by older imports
format_rate_fa = format_rate
format_bytes_fa = format_bytes


@dataclass
class TrafficSample:
    """
    One non-double-counted throughput snapshot from Windows kernel adapter counters.

    classification_mode:
      - "single_tun": 1 active VPN/TUN adapter + >=1 active physical uplink.
        estimated_direct_* = max(0, physical_* - vpn_*) accounts for tunnel carrier overlap.
      - "multi_vpn_ambiguous": >1 active VPN/TUN adapters up simultaneously; subtraction is unreliable.
      - "virtual_ambiguous": unknown active virtual adapter present; cannot isolate physical carrier safely.
      - "no_tun": 0 active VPN/TUN adapters up (VPN disconnected OR System Proxy mode).
    """

    timestamp: float
    physical_rx_bps: float = 0.0
    physical_tx_bps: float = 0.0
    vpn_rx_bps: float = 0.0
    vpn_tx_bps: float = 0.0
    estimated_direct_rx_bps: float | None = None
    estimated_direct_tx_bps: float | None = None
    overhead_only_rx: bool = False
    overhead_only_tx: bool = False
    classification_mode: str = "no_tun"
    uncertainty_reason: str = ""
    physical_total_rx: int = 0
    physical_total_tx: int = 0
    vpn_total_rx: int = 0
    vpn_total_tx: int = 0
    vpn_ifaces: list[str] = field(default_factory=list)
    direct_ifaces: list[str] = field(default_factory=list)
    unknown_virtual_ifaces: list[str] = field(default_factory=list)

    # Compatibility properties (for tests/callers inspecting direct_rx_bps)
    @property
    def direct_rx_bps(self) -> float:
        return self.estimated_direct_rx_bps or 0.0

    @property
    def direct_tx_bps(self) -> float:
        return self.estimated_direct_tx_bps or 0.0

    @property
    def direct_total_rx(self) -> int:
        return max(0, self.physical_total_rx - self.vpn_total_rx) if self.vpn_total_rx > 0 else self.physical_total_rx

    @property
    def direct_total_tx(self) -> int:
        return max(0, self.physical_total_tx - self.vpn_total_tx) if self.vpn_total_tx > 0 else self.physical_total_tx


class TrafficMonitor:
    """
    Thread-safe, non-double-counting OS adapter throughput monitor.

    Explicitly separates:
      - Physical uplink (total bytes on Wi-Fi / Ethernet, INCLUDING encrypted VPN carrier)
      - VPN tunnel (bytes inside active TUN/WireGuard/Wintun adapter)
      - Estimated direct residual = max(0, physical - tunnel) ONLY when classification is unambiguous.
    """

    def __init__(self, history_size: int = 60, stats_cache_ttl_s: float = 10.0) -> None:
        self._lock = threading.Lock()
        self._history: deque[TrafficSample] = deque(maxlen=max(10, history_size))
        self._prev_time: float | None = None
        self._prev_counters: dict[str, tuple[int, int]] = {}
        self._adapter_meta: dict[str, AdapterInfo] = {}
        self._if_stats_cache: dict[str, bool] = {}
        self._if_stats_time: float = 0.0
        self._stats_cache_ttl_s = max(1.0, float(stats_cache_ttl_s))
        self._session_phys_rx = 0
        self._session_phys_tx = 0
        self._session_vpn_rx = 0
        self._session_vpn_tx = 0

    def set_adapter_metadata(self, metadata: dict[str, AdapterInfo]) -> None:
        """Update cached Windows Get-NetAdapter metadata (thread-safe, called from background worker)."""
        with self._lock:
            self._adapter_meta = dict(metadata)

    def invalidate_stats_cache(self) -> None:
        """Force immediate refresh of psutil.net_if_stats() on the next sample (e.g. VPN reconnect)."""
        with self._lock:
            self._if_stats_time = 0.0
            self._if_stats_cache.clear()

    def _get_if_up_map(self, now: float, snap_keys: set[str]) -> dict[str, bool]:
        if (
            self._if_stats_cache
            and (now - self._if_stats_time) < self._stats_cache_ttl_s
            and snap_keys.issubset(self._if_stats_cache.keys())
        ):
            return self._if_stats_cache
        raw_stats = psutil.net_if_stats() or {}
        up_map = {name: bool(st.isup) for name, st in raw_stats.items()}
        self._if_stats_cache = up_map
        self._if_stats_time = now
        return up_map

    def sample(
        self,
        counters: dict[str, tuple[int, int]] | None = None,
        now: float | None = None,
        if_up_map: dict[str, bool] | None = None,
    ) -> TrafficSample:
        """Take one accurate, non-double-counted sample (supports deterministic injection in tests)."""
        ts = time.monotonic() if now is None else float(now)
        if counters is None:
            raw = psutil.net_io_counters(pernic=True) or {}
            snap = {name: (int(st.bytes_recv), int(st.bytes_sent)) for name, st in raw.items()}
        else:
            snap = {str(k): (int(v[0]), int(v[1])) for k, v in counters.items()}

        vpn_ifaces: list[str] = []
        phys_ifaces: list[str] = []
        unknown_virt: list[str] = []
        phys_drx = phys_dtx = vpn_drx = vpn_dtx = 0

        with self._lock:
            up_map = if_up_map if if_up_map is not None else (
                {k: True for k in snap} if counters is not None else self._get_if_up_map(ts, set(snap.keys()))
            )
            dt = (ts - self._prev_time) if self._prev_time is not None else 0.0
            # Reset baseline after long pause / Windows sleep-resume so stale deltas never skew rates
            valid_dt = 0.05 < dt <= 30.0

            for name, (rx, tx) in snap.items():
                # Skip disconnected / down adapters so idle NICs never pollute classification
                if not up_map.get(name, False):
                    continue
                kind = classify_interface(name, self._adapter_meta.get(name))
                if kind == "ignore":
                    continue
                if kind == "vpn":
                    vpn_ifaces.append(name)
                elif kind == "physical":
                    phys_ifaces.append(name)
                else:
                    unknown_virt.append(name)

                if valid_dt and name in self._prev_counters:
                    prx, ptx = self._prev_counters[name]
                    drx = (rx - prx) if rx >= prx else 0
                    dtx = (tx - ptx) if tx >= ptx else 0
                    if kind == "vpn":
                        vpn_drx += drx
                        vpn_dtx += dtx
                    elif kind == "physical":
                        phys_drx += drx
                        phys_dtx += dtx

            if valid_dt:
                self._session_phys_rx += phys_drx
                self._session_phys_tx += phys_dtx
                self._session_vpn_rx += vpn_drx
                self._session_vpn_tx += vpn_dtx

            inv_dt = (1.0 / dt) if valid_dt else 0.0
            phys_rx_bps = phys_drx * inv_dt
            phys_tx_bps = phys_dtx * inv_dt
            vpn_rx_bps = vpn_drx * inv_dt
            vpn_tx_bps = vpn_dtx * inv_dt

            est_dir_rx: float | None = None
            est_dir_tx: float | None = None
            overhead_rx = False
            overhead_tx = False
            mode = "no_tun"
            reason = ""

            if len(vpn_ifaces) > 1:
                mode = "multi_vpn_ambiguous"
                reason = "چند آداپتور VPN همزمان فعال است؛ تفکیک ترافیک مستقیم قابل اتکا نیست."
            elif len(vpn_ifaces) == 1 and unknown_virt:
                mode = "virtual_ambiguous"
                reason = "آداپتور مجازی ناشناخته فعال است؛ تفکیک دقیق ترافیک ممکن نیست."
            elif len(vpn_ifaces) == 1 and phys_ifaces:
                mode = "single_tun"
                res_rx = max(0.0, phys_rx_bps - vpn_rx_bps)
                res_tx = max(0.0, phys_tx_bps - vpn_tx_bps)
                # TLS/VLESS/WireGuard encapsulation typically adds 2%–8% header overhead over TUN payload
                rx_tol = max(4096.0, vpn_rx_bps * 0.08)
                tx_tol = max(4096.0, vpn_tx_bps * 0.08)
                overhead_rx = vpn_rx_bps > 1024.0 and res_rx <= rx_tol
                overhead_tx = vpn_tx_bps > 1024.0 and res_tx <= tx_tol
                est_dir_rx = 0.0 if overhead_rx else res_rx
                est_dir_tx = 0.0 if overhead_tx else res_tx
            elif len(vpn_ifaces) == 1 and not phys_ifaces:
                mode = "virtual_ambiguous"
                reason = "رابط فیزیکی فعال شناسایی نشد؛ تنها شمارنده تونل در دسترس است."
            else:
                mode = "no_tun"
                reason = "تونل VPN فعال نیست؛ شمارنده فقط کل ترافیک کارت شبکه فیزیکی را نشان می‌دهد."

            sample = TrafficSample(
                timestamp=ts,
                physical_rx_bps=phys_rx_bps,
                physical_tx_bps=phys_tx_bps,
                vpn_rx_bps=vpn_rx_bps,
                vpn_tx_bps=vpn_tx_bps,
                estimated_direct_rx_bps=est_dir_rx,
                estimated_direct_tx_bps=est_dir_tx,
                overhead_only_rx=overhead_rx,
                overhead_only_tx=overhead_tx,
                classification_mode=mode,
                uncertainty_reason=reason,
                physical_total_rx=self._session_phys_rx,
                physical_total_tx=self._session_phys_tx,
                vpn_total_rx=self._session_vpn_rx,
                vpn_total_tx=self._session_vpn_tx,
                vpn_ifaces=sorted(vpn_ifaces),
                direct_ifaces=sorted(phys_ifaces),
                unknown_virtual_ifaces=sorted(unknown_virt),
            )
            self._prev_time = ts
            self._prev_counters = snap
            if valid_dt:
                self._history.append(sample)
            return sample

    def get_history(self) -> list[TrafficSample]:
        with self._lock:
            return list(self._history)
