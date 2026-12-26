"""Honest, backend-driven Network Topology graph model separating discovery data from UI rendering."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vpn_bypass_manager.core.models import ClientStatus
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.traffic_monitor import (
    AdapterInfo,
    TrafficSample,
    classify_interface,
    format_rate,
)
from vpn_bypass_manager.ui import fa_num


@dataclass
class TopologyNode:
    """One real component in the Windows split-tunnel network graph."""

    id: str
    kind: str  # host | policy | download_apps | client | tun | physical | gateway | dns | path_vpn | path_direct
    column: int  # 0=egress/services (left), 1=adapters (mid-left), 2=clients (mid-right), 3=host/policy (right)
    title: str
    subtitle: str
    metric: str = ""
    status: str = "unknown"  # connected | active | disconnected | warning | unknown
    confidence: str = "confirmed"  # confirmed | inferred | unknown
    icon: str = "overview"
    parent_id: str = ""
    expandable: bool = False
    details: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class TopologyEdge:
    """A directed relationship between two topology nodes with explicit confidence."""

    source_id: str
    target_id: str
    label: str = ""
    role: str = "control"  # vpn | direct | physical | dns | gateway | control
    confidence: str = "confirmed"  # confirmed | inferred | unknown
    active: bool = True


@dataclass
class TopologySnapshot:
    """Complete immutable snapshot produced by the backend topology builder."""

    nodes: list[TopologyNode] = field(default_factory=list)
    edges: list[TopologyEdge] = field(default_factory=list)
    structural_key: tuple[Any, ...] = ()
    summary_text: str = ""

    def node_map(self) -> dict[str, TopologyNode]:
        return {n.id: n for n in self.nodes}


def _match_client_to_tun(
    client: ClientStatus,
    tun_name: str,
    desc: str,
    ambiguous_xray: bool = False,
) -> tuple[bool, str]:
    """Return (matched, confidence) linking a running VPN client to a TUN interface honestly."""
    low_c = client.client_id.lower()
    low_t = f"{tun_name} {desc}".lower()
    if low_c == "pattn" and any(k in low_t for k in ("pattn", "aether")):
        return True, "confirmed"
    if low_c == "v2rayn" and any(k in low_t for k in ("xray", "sing", "v2ray")):
        return True, ("inferred" if ambiguous_xray else "confirmed")
    if low_c == "pattn" and any(k in low_t for k in ("xray", "sing")):
        return True, ("inferred" if ambiguous_xray else "confirmed")
    if low_c == "arman_vpn" and "arman" in low_t:
        return True, "confirmed"
    if low_c == "residential_vpn" and any(k in low_t for k in ("residential", "rvpn", "zeus")):
        return True, "confirmed"
    if client.connected and (client.active_mode or "").upper() == "TUN":
        return True, "inferred"
    return False, "unknown"


def build_topology_snapshot(
    statuses: list[ClientStatus],
    net_summary: dict[str, Any] | None,
    traffic_sample: TrafficSample | None,
    registry: DomainRegistry,
    adapter_meta: dict[str, AdapterInfo] | None = None,
) -> TopologySnapshot:
    """
    Construct an honest, evidence-backed split-tunnel topology graph.
    Never fabricates edges, gateway IPs, DNS bindings, or per-process byte counters.
    """
    net = net_summary or {}
    meta = adapter_meta or {}
    nodes: list[TopologyNode] = []
    edges: list[TopologyEdge] = []

    enabled_rules = registry.enabled_rules()
    dl_mode = registry.download_routing.mode
    enabled_apps = [a for a in registry.download_routing.apps if a.enabled]
    active_dl_apps = enabled_apps if dl_mode == "direct" else []

    # ── Column 3 (Right): Host & Split-Tunnel Policy ────────────────────────
    host_details: list[tuple[str, str]] = [
        ("قوانین دامنه فعال", fa_num(len(enabled_rules))),
        ("حالت ترافیک دانلود", "مستقیم (بدون VPN)" if dl_mode == "direct" else "از طریق VPN"),
        ("برنامه‌های دانلود فعال", fa_num(len(active_dl_apps))),
        (
            "مسیریابی BitTorrent",
            "مستقیم (v2rayN/PattN)" if (dl_mode == "direct" and registry.download_routing.route_bittorrent_direct) else "پیش‌فرض",
        ),
    ]
    nodes.append(
        TopologyNode(
            id="host",
            kind="host",
            column=3,
            title="سیستم محلی",
            subtitle="Windows Host",
            metric=f"{fa_num(len(enabled_rules))} دامنه فعال",
            status="active",
            confidence="confirmed",
            icon="overview",
            expandable=True,
            details=host_details,
        )
    )

    policy_details: list[tuple[str, str]] = [
        ("قوانین استثنای دامنه", fa_num(len(enabled_rules))),
        ("نمونه دامنه‌ها", "، ".join(r.domain for r in enabled_rules[:4]) or "—"),
        ("برنامه‌های دانلود", "، ".join(a.exe_name for a in active_dl_apps[:4]) or "—"),
        ("اندازه‌گیری سرعت", "فقط در سطح آداپتور (شمارش پروسه‌ای وجود ندارد)"),
    ]
    nodes.append(
        TopologyNode(
            id="policy",
            kind="policy",
            column=3,
            title="موتور Split-Tunnel",
            subtitle="دانلود: مستقیم" if dl_mode == "direct" else "دانلود: VPN",
            metric=f"{fa_num(len(active_dl_apps))} برنامه" if active_dl_apps else f"{fa_num(len(enabled_rules))} قانون",
            status="active" if (enabled_rules or active_dl_apps) else "disconnected",
            confidence="confirmed",
            icon="domains",
            parent_id="host",
            details=policy_details,
        )
    )
    edges.append(TopologyEdge("host", "policy", "سیاست", "control", "confirmed", True))

    if active_dl_apps:
        dl_node_details = [
            ("حالت فعلی", "مستقیم (بدون VPN)"),
            ("برنامه‌های فعال", "، ".join(a.exe_name for a in active_dl_apps)),
            ("ترافیک پروسه‌ای", "در ویندوز بدون درایور ETW/WFP اندازه‌گیری نمی‌شود"),
        ]
        nodes.append(
            TopologyNode(
                id="download_apps",
                kind="download_apps",
                column=3,
                title="دانلود منیجرها",
                subtitle=", ".join(a.exe_name for a in active_dl_apps[:2]) + (" …" if len(active_dl_apps) > 2 else ""),
                metric=f"{fa_num(len(active_dl_apps))} برنامه",
                status="active",
                confidence="confirmed",
                icon="downloads",
                parent_id="policy",
                details=dl_node_details,
            )
        )
        edges.append(TopologyEdge("policy", "download_apps", "فرآیند", "direct", "confirmed", True))

    # ── Column 2 (Mid-Right): Installed Supported VPN Clients (+ active read-only TUN clients) ──
    supported_clients = [
        s for s in statuses
        if s.installed and (
            s.supports_domain_bypass
            or (s.connected and (s.active_mode or "").upper() == "TUN")
        )
    ]
    connected_clients = [s for s in supported_clients if s.connected]
    for s in supported_clients:
        nid = f"client:{s.client_id}"
        c_status = "connected" if s.connected else ("warning" if s.restart_required else ("active" if s.running else "disconnected"))
        mode_str = s.active_mode or "—"
        sub = f"{mode_str} • {'متصل' if s.connected else ('در حال اجرا' if s.running else 'متوقف')}"
        if not s.supports_domain_bypass:
            metric = "فقط‌خواندنی"
        elif s.restart_required:
            metric = "نیاز به ری‌استارت"
        else:
            metric = "همگام" if (s.in_sync and s.download_in_sync) else "ناهمگام"
        details = [
            ("وضعیت اتصال", "متصل" if s.connected else ("در حال اجرا" if s.running else "متوقف")),
            ("حالت مسیریابی", mode_str),
            ("پروفایل فعال", s.active_profile_name or "—"),
            ("دامنه‌های تحت مدیریت", fa_num(s.managed_rule_count)),
            ("برنامه‌های دانلود مستقیم", fa_num(s.managed_download_app_count)),
            (
                "وضعیت همگام‌سازی",
                "فقط‌خواندنی" if not s.supports_domain_bypass else ("همگام" if (s.in_sync and s.download_in_sync) else "ناهمگام"),
            ),
            ("دسترسی Administrator", "بله (نیازمند UAC برای ری‌استارت)" if s.elevated else "خیر"),
            ("مسیر پیکربندی", s.config_path or "—"),
        ]
        nodes.append(
            TopologyNode(
                id=nid,
                kind="client",
                column=2,
                title=s.display_name,
                subtitle=sub,
                metric=metric,
                status=c_status,
                confidence="confirmed",
                icon="clients",
                details=details,
            )
        )
        edges.append(
            TopologyEdge(
                "host",
                nid,
                "کنترل" if s.connected else "",
                "vpn" if s.connected else "control",
                "confirmed",
                bool(s.running or s.connected),
            )
        )

    if not supported_clients:
        nodes.append(
            TopologyNode(
                id="client:none",
                kind="client",
                column=2,
                title="کلاینت VPN",
                subtitle="کلاینت سازگاری شناسایی نشد",
                status="unknown",
                confidence="unknown",
                icon="clients",
                details=[("وضعیت", "Arman VPN، v2rayN یا PattN در سیستم شناسایی نشد.")],
            )
        )
        edges.append(TopologyEdge("host", "client:none", "", "control", "unknown", False))

    # ── Column 1 (Mid-Left): Real OS Adapters (VPN TUN + Physical Uplinks) ──
    vpn_ifaces = list(traffic_sample.vpn_ifaces) if traffic_sample else []
    phys_ifaces = list(traffic_sample.direct_ifaces) if traffic_sample else []
    unknown_virts = list(traffic_sample.unknown_virtual_ifaces) if traffic_sample else []

    # Supplement from net_summary default routes if traffic_sample hasn't reported adapters yet
    if not vpn_ifaces and not phys_ifaces:
        for entry in net.get("ipv4_default_interfaces") or []:
            alias = str(entry).split(" (", 1)[0].strip()
            if not alias:
                continue
            cat = classify_interface(alias, meta.get(alias))
            if cat == "vpn" and alias not in vpn_ifaces:
                vpn_ifaces.append(alias)
            elif cat == "physical" and alias not in phys_ifaces:
                phys_ifaces.append(alias)

    vpn_rate_txt = (
        f"↓ {format_rate(traffic_sample.vpn_rx_bps)}  ↑ {format_rate(traffic_sample.vpn_tx_bps)}"
        if (traffic_sample and len(vpn_ifaces) == 1)
        else ""
    )
    phys_rate_txt = (
        f"↓ {format_rate(traffic_sample.physical_rx_bps)}  ↑ {format_rate(traffic_sample.physical_tx_bps)}"
        if (traffic_sample and len(phys_ifaces) == 1)
        else ""
    )

    tun_node_ids: list[str] = []
    for name in vpn_ifaces[:3]:
        tid = f"tun:{name}"
        tun_node_ids.append(tid)
        info = meta.get(name)
        desc = info.description if info else ""
        nodes.append(
            TopologyNode(
                id=tid,
                kind="tun",
                column=1,
                title=name,
                subtitle=desc or "تونل VPN / Wintun",
                metric=vpn_rate_txt or "فعال",
                status="connected",
                confidence="confirmed",
                icon="shield",
                details=[
                    ("نام رابط", name),
                    ("نوع", "تونل مجازی VPN"),
                    ("درایور", desc or "نامشخص"),
                    ("سرعت فعلی آداپتور", vpn_rate_txt or "در حال اندازه‌گیری"),
                    ("منبع داده", "شمارنده کرنل ویندوز (psutil) و رجیستری"),
                ],
            )
        )
        active_clients = [c for c in supported_clients if c.running or c.connected]
        active_fork_tun_ids = {
            c.client_id.lower()
            for c in active_clients
            if c.client_id.lower() in ("v2rayn", "pattn") and c.connected
        }
        ambiguous_xray = len(active_fork_tun_ids) > 1
        matched_any = False
        for c in active_clients:
            ok, conf = _match_client_to_tun(c, name, desc, ambiguous_xray=ambiguous_xray)
            if ok:
                matched_any = True
                edges.append(
                    TopologyEdge(
                        f"client:{c.client_id}",
                        tid,
                        "تونل",
                        "vpn",
                        conf,
                        bool(c.connected),
                    )
                )
        if not matched_any and not active_clients and not supported_clients:
            edges.append(TopologyEdge("client:none", tid, "نامشخص", "vpn", "unknown", True))

    phys_node_ids: list[str] = []
    for name in phys_ifaces[:3]:
        pid = f"phys:{name}"
        phys_node_ids.append(pid)
        info = meta.get(name)
        desc = info.description if info else ""
        nodes.append(
            TopologyNode(
                id=pid,
                kind="physical",
                column=1,
                title=name,
                subtitle=desc or "کارت شبکه فیزیکی",
                metric=phys_rate_txt or "متصل",
                status="active",
                confidence="confirmed",
                icon="sync",
                details=[
                    ("نام رابط", name),
                    ("نوع", "رابط فیزیکی (حامل کل VPN + مستقیم)"),
                    ("درایور", desc or "نامشخص"),
                    ("سرعت کل حامل", phys_rate_txt or "در حال اندازه‌گیری"),
                    ("توجه", "ترافیک VPN رمزگذاری‌شده نیز از این کارت عبور می‌کند."),
                ],
            )
        )
        edges.append(
            TopologyEdge(
                "policy",
                pid,
                "مستقیم" if (enabled_rules or active_dl_apps) else "پیش‌فرض",
                "direct" if (enabled_rules or active_dl_apps) else "physical",
                "confirmed",
                True,
            )
        )
        for tid in tun_node_ids:
            edges.append(TopologyEdge(tid, pid, "حامل رمزنگاری", "physical", "inferred", True))

    if unknown_virts:
        vid = "tun:unknown_virtual"
        nodes.append(
            TopologyNode(
                id=vid,
                kind="tun",
                column=1,
                title="آداپتور مجازی ناشناخته",
                subtitle=", ".join(unknown_virts[:2]),
                metric="نامشخص",
                status="warning",
                confidence="unknown",
                icon="alert",
                details=[
                    ("رابط‌ها", "، ".join(unknown_virts)),
                    ("تأثیر", "به‌دلیل ناشناخته بودن نقش این رابط، تخمین تفکیک مستقیم غیرقطعی است."),
                ],
            )
        )

    # ── Column 0 (Left): Egress Paths, Default Gateway & DNS ────────────────
    vpn_active = bool(connected_clients or tun_node_ids)
    vpn_path_metric = (
        f"↓ {format_rate(traffic_sample.vpn_rx_bps)}"
        if (traffic_sample and len(vpn_ifaces) == 1)
        else ("متصل" if vpn_active else "غیرفعال")
    )
    nodes.append(
        TopologyNode(
            id="path:vpn",
            kind="path_vpn",
            column=0,
            title="مسیر VPN",
            subtitle="ترافیک رمزگذاری‌شده",
            metric=vpn_path_metric,
            status="connected" if vpn_active else "disconnected",
            confidence="confirmed" if (connected_clients and tun_node_ids) else ("inferred" if vpn_active else "unknown"),
            icon="shield",
            details=[
                ("وضعیت", "فعال" if vpn_active else "غیرفعال"),
                ("تعداد تونل فعال", fa_num(len(vpn_ifaces))),
                (
                    "اطمینان مسیر",
                    "تأییدشده (کلاینت و TUN فعال)" if (connected_clients and tun_node_ids) else "استنباط‌شده / غیرفعال",
                ),
            ],
        )
    )
    for tid in tun_node_ids:
        edges.append(TopologyEdge(tid, "path:vpn", "تونل", "vpn", "confirmed" if connected_clients else "inferred", True))

    # Direct path node — honest residual estimate
    cls_mode = traffic_sample.classification_mode if traffic_sample else "no_tun"
    if cls_mode == "single_tun":
        dir_metric = (
            "≈ 0 B/s (سربار)"
            if traffic_sample and traffic_sample.overhead_only_rx
            else f"~↓ {format_rate(traffic_sample.estimated_direct_rx_bps or 0.0) if traffic_sample else '0 B/s'}"
        )
        dir_conf = "inferred"
        dir_status = "active"
        dir_sub = "تخمین (فیزیکی − تونل)"
    elif cls_mode in ("multi_vpn_ambiguous", "virtual_ambiguous"):
        dir_metric = "نامشخص"
        dir_conf = "unknown"
        dir_status = "warning"
        dir_sub = "تفکیک نامشخص"
    else:
        dir_metric = f"↓ {format_rate(traffic_sample.physical_rx_bps)}" if traffic_sample else "فیزیکی"
        dir_conf = "confirmed"
        dir_status = "active" if phys_node_ids else "unknown"
        dir_sub = "بدون تونل فعال"

    nodes.append(
        TopologyNode(
            id="path:direct",
            kind="path_direct",
            column=0,
            title="مسیر مستقیم",
            subtitle=dir_sub,
            metric=dir_metric,
            status=dir_status,
            confidence=dir_conf,
            icon="downloads" if dl_mode == "direct" else "domains",
            details=[
                ("نوع محاسبه", dir_sub),
                ("دامنه‌های استثنا", fa_num(len(enabled_rules))),
                ("برنامه‌های دانلود مستقیم", fa_num(len(active_dl_apps))),
                (
                    "یادداشت دقت",
                    traffic_sample.uncertainty_reason
                    if (traffic_sample and traffic_sample.uncertainty_reason)
                    else "تخمین مستقیم ممکن است ۲ تا ۸٪ خطای سربار TLS/VLESS/WireGuard داشته باشد.",
                ),
            ],
        )
    )
    for pid in phys_node_ids:
        edges.append(TopologyEdge(pid, "path:direct", "مستقیم", "direct", dir_conf, True))

    # Optional secondary outbound node (only rendered when >=1 enabled RoutingPolicy targets an installed fork)
    fork_clients = [c for c in supported_clients if c.client_id in ("v2rayn", "pattn")]
    active_policies = [
        pol for pol in registry.enabled_policies()
        if any(pol.target_client in ("both", fc.client_id) for fc in fork_clients)
    ]
    if active_policies and fork_clients:
        unique_remarks = sorted({pol.outbound_remark for pol in active_policies if pol.outbound_remark})
        dom_cnt = sum(1 for pol in active_policies if pol.match_type == "domain")
        proc_cnt = sum(1 for pol in active_policies if pol.match_type == "process")
        pol_sub = unique_remarks[0] if len(unique_remarks) == 1 else f"{fa_num(len(unique_remarks))} سرور مجزا"
        pol_details: list[tuple[str, str]] = [
            ("سیاست‌های فعال", fa_num(len(active_policies))),
            ("سیاست دامنه / برنامه", f"{fa_num(dom_cnt)} دامنه  •  {fa_num(proc_cnt)} برنامه"),
            ("سرورهای خروجی", "، ".join(unique_remarks[:4]) or "—"),
            ("اولویت", "مقدم بر استثنای مستقیم"),
            ("اطمینان مسیر", "استنباط‌شده (تا زمان بارگذاری در هسته)"),
        ]
        nodes.append(
            TopologyNode(
                id="path:policy",
                kind="path_policy",
                column=0,
                title="خروجی دوم",
                subtitle=pol_sub,
                metric=f"{fa_num(len(active_policies))} سیاست",
                status="active",
                confidence="inferred",
                icon="clients",
                details=pol_details,
            )
        )
        for fc in fork_clients:
            if any(pol.target_client in ("both", fc.client_id) for pol in active_policies):
                edges.append(
                    TopologyEdge(
                        f"client:{fc.client_id}",
                        "path:policy",
                        "خروجی دوم",
                        "vpn",
                        "inferred",
                        bool(fc.running or fc.connected),
                    )
                )

    # Gateway node (real IPv4 gateway from route print -4)
    gws = net.get("ipv4_gateways") or []
    gw_ips: list[str] = []
    gw_details: list[tuple[str, str]] = []
    if isinstance(gws, list):
        for g in gws:
            if isinstance(g, dict):
                gw_ip = str(g.get("gateway") or "").strip()
                alias = str(g.get("alias") or "").strip()
                prefix = str(g.get("prefix") or "").strip()
                if gw_ip and gw_ip not in gw_ips:
                    gw_ips.append(gw_ip)
                gw_details.append((f"{alias} ({prefix})", gw_ip or "نامشخص"))
    nodes.append(
        TopologyNode(
            id="gateway",
            kind="gateway",
            column=0,
            title="دروازه پیش‌فرض",
            subtitle=gw_ips[0] if gw_ips else "در دسترس نیست",
            metric=f"{fa_num(len(gw_ips))} مسیر" if gw_ips else "نامشخص",
            status="active" if gw_ips else "unknown",
            confidence="confirmed" if gw_ips else "unknown",
            icon="restart",
            parent_id="host",
            details=gw_details or [("وضعیت", "هنوز از route print -4 خوانده نشده است.")],
        )
    )
    for pid in phys_node_ids:
        if any(str(g.get("alias", "")).lower() == pid[5:].lower() for g in (gws if isinstance(gws, list) else []) if isinstance(g, dict)):
            edges.append(TopologyEdge(pid, "gateway", "GW", "gateway", "confirmed", True))

    # DNS node (real IPv4/IPv6 servers from ipconfig /all)
    dns_rows = net.get("dns_servers") or []
    dns_ips: list[str] = []
    dns_details: list[tuple[str, str]] = []
    dns_aliases: set[str] = set()
    if isinstance(dns_rows, list):
        for row in dns_rows:
            if not isinstance(row, dict):
                continue
            alias = str(row.get("InterfaceAlias") or "").strip()
            fam = "IPv6" if row.get("AddressFamily") == 23 else "IPv4"
            servers = [str(x) for x in (row.get("ServerAddresses") or [])]
            if servers:
                if alias:
                    dns_aliases.add(alias.lower())
                dns_details.append((f"{alias} ({fam})", ", ".join(servers[:3])))
                for s_ip in servers:
                    if s_ip not in dns_ips:
                        dns_ips.append(s_ip)
    dns_details.append(("مسیر پیش‌فرض IPv6", "فعال" if net.get("has_ipv6_default_route") else "شناسایی نشد"))
    nodes.append(
        TopologyNode(
            id="dns",
            kind="dns",
            column=0,
            title="سرورهای DNS",
            subtitle=dns_ips[0] if dns_ips else "نامشخص",
            metric=f"{fa_num(len(dns_ips))} سرور" if dns_ips else "نامشخص",
            status="active" if dns_ips else "unknown",
            confidence="confirmed" if dns_ips else "unknown",
            icon="search",
            parent_id="host",
            details=dns_details,
        )
    )
    for aid in tun_node_ids + phys_node_ids:
        raw_alias = aid.split(":", 1)[1].lower()
        if raw_alias in dns_aliases:
            edges.append(TopologyEdge(aid, "dns", "DNS", "dns", "confirmed", True))

    # Structural key excludes volatile bps metrics so layout/animation stays calm on live ticks
    structural_key = (
        tuple(n.id for n in nodes),
        tuple((e.source_id, e.target_id, e.confidence, e.active) for e in edges),
        tuple((n.id, n.status) for n in nodes),
    )

    confirmed_cnt = sum(1 for e in edges if e.confidence == "confirmed")
    inferred_cnt = sum(1 for e in edges if e.confidence == "inferred")
    summary_text = (
        f"{fa_num(len(nodes))} گره  •  {fa_num(confirmed_cnt)} تأییدشده  •  {fa_num(inferred_cnt)} استنباط‌شده"
    )
    return TopologySnapshot(
        nodes=nodes,
        edges=edges,
        structural_key=structural_key,
        summary_text=summary_text,
    )
