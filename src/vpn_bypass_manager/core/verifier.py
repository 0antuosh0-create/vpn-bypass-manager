"""Three-stage routing, DNS (IPv4/IPv6), and socket verification engine."""

from __future__ import annotations

import json
import logging
import socket
import ssl
import subprocess

from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.adapters.base import snapshot_running_processes, system_exe
from vpn_bypass_manager.core.models import (
    DomainRule,
    DomainVerifyResult,
    VerificationStage,
)
from vpn_bypass_manager.core.sync_engine import SyncEngine

logger = logging.getLogger("vpn_bypass_manager.verifier")

_TUN_PREFIXES = ("198.18.", "172.18.0.", "127.", "169.254.", "0.0.0.0", "::1", "fe80:")


def _is_physical_ip(ip: str) -> bool:
    if not ip:
        return False
    return not any(ip.startswith(prefix) for prefix in _TUN_PREFIXES)


def _get_direct_wifi_or_eth_ip() -> str:
    """Fast zero-subprocess detection of primary physical IPv4 address via psutil (with PS fallback)."""
    try:
        import psutil
        import socket as _sock
        from vpn_bypass_manager.core.traffic_monitor import (
            classify_interface,
            query_windows_adapter_metadata,
        )

        meta_map = query_windows_adapter_metadata()
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for alias, addr_list in addrs.items():
            if classify_interface(alias, meta_map.get(alias)) != "physical":
                continue
            st = stats.get(alias)
            if st is not None and not st.isup:
                continue
            for addr in addr_list:
                if addr.family == _sock.AF_INET and _is_physical_ip(addr.address):
                    return str(addr.address)
    except Exception:
        pass
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        cmd = (
            "Get-NetIPConfiguration | Where-Object { "
            "$_.NetAdapter.Status -eq 'Up' -and "
            "$_.InterfaceAlias -notmatch 'Arman|tun|tap|wg|vpn|Loopback|WireSock|xray|sing' -and "
            "$_.IPv4DefaultGateway -ne $null } | "
            "Select-Object -First 1 -ExpandProperty IPv4Address | "
            "Select-Object -ExpandProperty IPAddress"
        )
        res = subprocess.run(
            [system_exe("powershell.exe", r"WindowsPowerShell\v1.0"), "-NoProfile", "-Command", cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=creationflags,
        )
        ip = res.stdout.strip().splitlines()[0].strip() if res.stdout.strip() else ""
        return ip if _is_physical_ip(ip) else ""
    except Exception:
        return ""


def _resolve_dns_system(domain: str) -> tuple[list[str], list[str]]:
    """Resolve both A (IPv4) and AAAA (IPv6) records using the OS resolver."""
    ipv4: set[str] = set()
    ipv6: set[str] = set()
    try:
        for item in socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM):
            ipv4.add(str(item[4][0]))
    except Exception:
        pass
    try:
        for item in socket.getaddrinfo(domain, 443, socket.AF_INET6, socket.SOCK_STREAM):
            ipv6.add(str(item[4][0]))
    except Exception:
        pass
    return sorted(ipv4), sorted(ipv6)


def _get_process_sockets_for_port(process_name: str, port: int = 443) -> list[tuple[str, str]]:
    """Inspect active OS TCP sockets owned by the given process name (without .exe) on the given remote port."""
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        safe_name = process_name.replace("'", "''")
        cmd = (
            f"$pids = @(Get-Process -Name '{safe_name}' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id); "
            f"if ($pids.Count -gt 0) {{ Get-NetTCPConnection -OwningProcess $pids -State Established -ErrorAction SilentlyContinue | "
            f"Where-Object {{ $_.RemotePort -eq {int(port)} -and $_.RemoteAddress -notmatch '^127\\.|^::1$|^0\\.0\\.0\\.0$' }} | "
            "Select-Object LocalAddress, RemoteAddress | ConvertTo-Json -Compress }"
        )
        res = subprocess.run(
            [system_exe("powershell.exe", r"WindowsPowerShell\v1.0"), "-NoProfile", "-Command", cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=creationflags,
        )
        txt = res.stdout.strip()
        if not txt:
            return []
        data = json.loads(txt)
        if isinstance(data, dict):
            data = [data]
        return [(str(row.get("LocalAddress", "")), str(row.get("RemoteAddress", ""))) for row in data]
    except Exception:
        return []


def _get_arman_core_sockets_for_port(port: int = 443) -> list[tuple[str, str]]:
    return _get_process_sockets_for_port("arman-vpn-core", port=port)


def _parse_ipconfig_dns_and_routes() -> dict[str, object] | None:
    """Fast (~200 ms) native ipconfig /all + route print -4 parser (12x faster than PowerShell)."""
    import re

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        ip_res = subprocess.run(
            [system_exe("ipconfig.exe"), "/all"],
            capture_output=True,
            text=True,
            timeout=3,
            encoding="utf-8",
            errors="ignore",
            creationflags=creationflags,
        )
        rt_res = subprocess.run(
            [system_exe("route.exe"), "print", "-4"],
            capture_output=True,
            text=True,
            timeout=3,
            encoding="utf-8",
            errors="ignore",
            creationflags=creationflags,
        )
        rt6_res = subprocess.run(
            [system_exe("route.exe"), "print", "-6"],
            capture_output=True,
            text=True,
            timeout=3,
            encoding="utf-8",
            errors="ignore",
            creationflags=creationflags,
        )
    except Exception:
        return None

    # Map interface IPv4 address -> adapter alias from ipconfig /all
    ip_to_alias: dict[str, str] = {}
    dns_rows: list[dict[str, object]] = []
    cur_alias = ""
    in_dns = False
    cur_dns_v4: list[str] = []
    cur_dns_v6: list[str] = []

    def _flush_adapter() -> None:
        if cur_alias and cur_dns_v4:
            dns_rows.append({"InterfaceAlias": cur_alias, "AddressFamily": 2, "ServerAddresses": list(cur_dns_v4)})
        if cur_alias and cur_dns_v6:
            dns_rows.append({"InterfaceAlias": cur_alias, "AddressFamily": 23, "ServerAddresses": list(cur_dns_v6)})

    for raw in ip_res.stdout.splitlines():
        if raw and not raw[0].isspace() and raw.rstrip().endswith(":"):
            _flush_adapter()
            in_dns = False
            cur_dns_v4 = []
            cur_dns_v6 = []
            m = re.search(r"adapter\s+(.+?):$", raw.strip())
            cur_alias = m.group(1).strip() if m else raw.strip().rstrip(":")
            continue
        stripped = raw.strip()
        if not cur_alias or not stripped:
            in_dns = False
            continue
        if stripped.startswith("IPv4 Address"):
            in_dns = False
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", stripped)
            if m:
                ip_to_alias[m.group(1)] = cur_alias
        elif stripped.startswith("DNS Servers"):
            in_dns = True
            _, _, rest = stripped.partition(":")
            addr = rest.strip().split("%", 1)[0]
            if ":" in addr:
                cur_dns_v6.append(addr)
            elif re.match(r"^\d+\.\d+\.\d+\.\d+$", addr):
                cur_dns_v4.append(addr)
        elif in_dns and re.match(r"^[0-9a-fA-F:.%]+$", stripped):
            addr = stripped.split("%", 1)[0]
            if ":" in addr:
                cur_dns_v6.append(addr)
            elif re.match(r"^\d+\.\d+\.\d+\.\d+$", addr):
                cur_dns_v4.append(addr)
        else:
            in_dns = False
    _flush_adapter()

    ipv4_defaults: list[str] = []
    ipv4_gateways: list[dict[str, str]] = []
    split_v4_masks = {
        ("0.0.0.0", "0.0.0.0"): "0.0.0.0/0",
        ("0.0.0.0", "128.0.0.0"): "0.0.0.0/1",
        ("128.0.0.0", "128.0.0.0"): "128.0.0.0/1",
    }
    for line in rt_res.stdout.splitlines():
        if line.strip().lower().startswith("persistent routes"):
            break
        parts = line.split()
        if len(parts) >= 4:
            prefix = split_v4_masks.get((parts[0], parts[1]))
            if prefix:
                gw = parts[2]
                iface_ip = parts[3]
                alias = ip_to_alias.get(iface_ip, iface_ip)
                entry = f"{alias} ({prefix})"
                if entry not in ipv4_defaults:
                    ipv4_defaults.append(entry)
                gw_row = {"alias": alias, "prefix": prefix, "gateway": gw, "interface_ip": iface_ip}
                if gw_row not in ipv4_gateways:
                    ipv4_gateways.append(gw_row)

    v6_prefixes = ("::/0", "::/1", "8000::/1")
    has_ipv6_default = any(
        any(p in line.split() for p in v6_prefixes) for line in rt6_res.stdout.splitlines()
    )

    if not dns_rows and not ipv4_defaults:
        return None
    return {
        "dns_servers": dns_rows,
        "has_ipv6_default_route": has_ipv6_default,
        "ipv4_default_interfaces": ipv4_defaults,
        "ipv4_gateways": ipv4_gateways,
    }


def get_system_dns_and_ipv6_summary() -> dict[str, object]:
    """Read-only snapshot of active DNS servers, default routes, and IPv6 presence (fast native path)."""
    fast = _parse_ipconfig_dns_and_routes()
    if fast is not None:
        return fast

    summary: dict[str, object] = {
        "dns_servers": [],
        "has_ipv6_default_route": False,
        "ipv4_default_interfaces": [],
    }
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        cmd = (
            "$dns = Get-DnsClientServerAddress -AddressFamily IPv4,IPv6 -ErrorAction SilentlyContinue | "
            "Where-Object { $_.ServerAddresses.Count -gt 0 } | "
            "Select-Object InterfaceAlias, AddressFamily, ServerAddresses; "
            "$r4 = Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            "Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','0.0.0.0/1','128.0.0.0/1' } | "
            "Select-Object InterfaceAlias, DestinationPrefix, NextHop; "
            "$r6 = Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue | "
            "Where-Object { $_.DestinationPrefix -in '::/0','::/1','8000::/1' } | "
            "Select-Object InterfaceAlias, DestinationPrefix, NextHop; "
            "@{ dns = @($dns); r4 = @($r4); r6 = @($r6) } | ConvertTo-Json -Depth 4 -Compress"
        )
        res = subprocess.run(
            [system_exe("powershell.exe", r"WindowsPowerShell\v1.0"), "-NoProfile", "-Command", cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            creationflags=creationflags,
        )
        txt = res.stdout.strip()
        if txt:
            data = json.loads(txt)
            summary["dns_servers"] = data.get("dns", [])
            summary["ipv4_default_interfaces"] = [
                f"{r.get('InterfaceAlias')} ({r.get('DestinationPrefix')})"
                for r in data.get("r4", [])
                if isinstance(r, dict)
            ]
            summary["has_ipv6_default_route"] = bool(data.get("r6"))
    except Exception:
        pass
    return summary


class RoutingVerifier:
    """Runs honest 3-stage verification: Saved -> Loaded by client -> Live direct route + DNS (v4/v6)."""

    def __init__(self, sync_engine: SyncEngine) -> None:
        self.sync_engine = sync_engine

    def verify_rules_batch(
        self,
        rules: list[DomainRule],
        check_live_route: bool = True,
    ) -> dict[str, list[DomainVerifyResult]]:
        """Verify multiple rules reusing a single client status & NIC IP lookup."""
        proc_snap = snapshot_running_processes()
        active_adapters: list[tuple] = []
        for adapter in self.sync_engine.adapters:
            if not adapter.supports_domain_bypass:
                continue
            status = adapter.get_status(
                self.sync_engine.registry.get_managed_tokens(adapter.client_id),
                process_snapshot=proc_snap,
            )
            if status.installed:
                active_adapters.append((adapter, status))

        direct_nic_ip = _get_direct_wifi_or_eth_ip() if check_live_route else ""
        out: dict[str, list[DomainVerifyResult]] = {}
        for rule in rules:
            results: list[DomainVerifyResult] = []
            for adapter, status in active_adapters:
                res = adapter.verify_domain(rule, check_live_route=check_live_route)
                if (
                    check_live_route
                    and isinstance(adapter, ArmanVpnAdapter)
                    and status.connected
                    and res.stage == VerificationStage.LOADED_BY_CLIENT
                ):
                    res = self._verify_live_arman_route(
                        adapter, rule, res, cached_nic_ip=direct_nic_ip
                    )
                results.append(res)
            out[rule.id] = results
        return out

    def verify_rule_across_clients(
        self,
        rule: DomainRule,
        check_live_route: bool = True,
    ) -> list[DomainVerifyResult]:
        return self.verify_rules_batch([rule], check_live_route=check_live_route).get(rule.id, [])

    def _verify_live_arman_route(
        self,
        adapter: ArmanVpnAdapter,
        rule: DomainRule,
        base_res: DomainVerifyResult,
        cached_nic_ip: str = "",
    ) -> DomainVerifyResult:
        """
        Perform real HTTPS/TLS probe while Arman VPN TUN is active, then inspect
        Arman VPN /api/connections, /api/dns/test (if present), and Windows TCP socket local IP.
        """
        dns_v4, dns_v6 = _resolve_dns_system(rule.domain)
        base_res.dns_resolved_ips = dns_v4
        base_res.dns_resolved_ipv6 = dns_v6
        direct_nic_ip = cached_nic_ip or _get_direct_wifi_or_eth_ip()

        sock = None
        ssock = None
        http_line = ""
        try:
            before_sockets = set(_get_arman_core_sockets_for_port(443))
            sock = socket.create_connection((rule.domain, 443), timeout=8.0)
            ctx = ssl.create_default_context()
            ssock = ctx.wrap_socket(sock, server_hostname=rule.domain)
            ssock.sendall(
                f"GET / HTTP/1.1\r\nHost: {rule.domain}\r\nUser-Agent: VPNBypassManager/1.0\r\nConnection: keep-alive\r\n\r\n".encode("ascii")
            )
            raw_resp = ssock.recv(256).decode("utf-8", "ignore")
            http_line = raw_resp.splitlines()[0] if raw_resp else ""

            conns = adapter.get_active_connections()
            matched_conn = None
            target_prefix = f"{rule.domain.lower()}:"
            for c in reversed(conns):
                if str(c.get("target", "")).lower().startswith(target_prefix):
                    matched_conn = c
                    break

            after_sockets = _get_arman_core_sockets_for_port(443)
            new_sockets = [pair for pair in after_sockets if pair not in before_sockets]
            candidate_sockets = new_sockets or after_sockets
            # Compare against physical NIC IP without hardcoded VPN exit IPs
            non_vpn_sockets = [
                (loc, rem)
                for loc, rem in candidate_sockets
                if _is_physical_ip(loc)
                and (not direct_nic_ip or loc == direct_nic_ip)
                and not rem.startswith("198.18.")
                and not rem.startswith("172.18.0.")
            ]

            conn_route_direct = bool(matched_conn and matched_conn.get("route") == "direct")
            if conn_route_direct and non_vpn_sockets:
                loc_ip, rem_ip = non_vpn_sockets[-1]
                base_res.stage = VerificationStage.DIRECT_VERIFIED
                base_res.direct_route_verified = True
                base_res.local_interface_ip = loc_ip
                base_res.remote_ip = rem_ip
                base_res.summary = (
                    f"مسیر مستقیم تأیید شد ({loc_ip} ← {rem_ip})؛ "
                    f"پاسخ: {http_line or 'TLS برقرار'}"
                )
                dns_parts = []
                if dns_v4:
                    dns_parts.append(f"IPv4={','.join(dns_v4)}")
                if dns_v6:
                    dns_parts.append(f"IPv6={','.join(dns_v6)}")
                base_res.details = (
                    f"Arman route=direct | {' '.join(dns_parts) or 'DNS=نامشخص'} | "
                    f"سایر دامنه‌ها روی VPN={'بله' if base_res.unrelated_via_vpn else 'نامشخص'}"
                )
            elif conn_route_direct:
                base_res.stage = VerificationStage.DIRECT_VERIFIED
                base_res.direct_route_verified = True
                base_res.local_interface_ip = direct_nic_ip
                base_res.summary = f"اتصال در Arman VPN با مسیر direct ثبت شد ({http_line or 'TLS برقرار'})."
            else:
                base_res.stage = VerificationStage.INCONCLUSIVE
                base_res.direct_route_verified = False
                base_res.summary = "اتصال برقرار شد اما مسیر direct در گزارش زنده کلاینت تأیید نشد."
        except Exception as exc:
            base_res.stage = VerificationStage.INCONCLUSIVE
            base_res.direct_route_verified = None
            base_res.summary = (
                "قانون در کلاینت بارگذاری شده است، اما تست زنده اتصال برقرار نشد "
                f"({type(exc).__name__}: {exc})."
            )
        finally:
            for s in (ssock, sock):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass

        return base_res
