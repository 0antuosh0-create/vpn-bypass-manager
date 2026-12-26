"""Pure offline route tester and curated quick presets matching sync_engine/v2rayN precedence."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vpn_bypass_manager.core.models import ProfileSummary
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.validator import normalize_and_validate_domain


# Curated, practical quick presets (smartly deduplicated before adding)
QUICK_PRESETS: dict[str, tuple[str, list[tuple[str, str]]]] = {
    "ai": (
        "هوش مصنوعی (AI)",
        [
            ("openai.com", "هوش مصنوعی"),
            ("chatgpt.com", "هوش مصنوعی"),
            ("claude.ai", "هوش مصنوعی"),
            ("gemini.google.com", "هوش مصنوعی"),
            ("perplexity.ai", "هوش مصنوعی"),
        ],
    ),
    "meta_muse": (
        "Meta / Muse AI",
        [
            ("muse.ai", "Meta / Muse"),
            ("meta.ai", "Meta / Muse"),
            ("meta.com", "Meta / Muse"),
            ("auth.meta.com", "Meta / Muse"),
            ("accountscenter.meta.com", "Meta / Muse"),
            ("facebook.com", "Meta / Muse"),
            ("fbcdn.net", "Meta / Muse"),
            ("metaaiusercontent.com", "Meta / Muse"),
            ("ecto1usercontent.com", "Meta / Muse"),
            ("cdninstagram.com", "Meta / Muse"),
            ("fbsbx.com", "Meta / Muse"),
            ("facebook.net", "Meta / Muse"),
            ("instagram.com", "Meta / Muse"),
            ("fbthirdpartypixel.com", "Meta / Muse"),
            ("whatsapp.net", "Meta / Muse"),
            ("oculuscdn.com", "Meta / Muse"),
            ("meta-agents-apps.workers.dev", "Meta / Muse"),
            ("museai.com", "Meta / Muse"),
            ("fburl.com", "Meta / Muse"),
        ],
    ),
    "iran": (
        "بانکی و ایرانی",
        [
            ("shaparak.ir", "بانکی"),
            ("bmi.ir", "بانکی"),
            ("mellatbank.ir", "بانکی"),
            ("aparat.com", "ایرانی"),
            ("digikala.com", "ایرانی"),
        ],
    ),
    "gaming": (
        "گیمینگ و لانچرها",
        [
            ("store.steampowered.com", "گیمینگ"),
            ("steamcommunity.com", "گیمینگ"),
            ("epicgames.com", "گیمینگ"),
            ("ea.com", "گیمینگ"),
        ],
    ),
}


@dataclass
class RouteDecision:
    """Deterministic explanation of where a domain or process is routed."""

    query: str
    normalized: str
    kind: str  # "domain" | "process" | "invalid"
    route: str  # "policy" | "direct" | "proxy" | "unknown"
    route_label_fa: str
    matched_rule: str = ""
    client_note: str = ""
    overlap_note: str = ""
    warnings: list[str] = field(default_factory=list)


def _is_process_query(raw: str, registry: DomainRegistry) -> bool:
    low = raw.strip().lower()
    if low.startswith(("http://", "https://")):
        return False
    if low.endswith(".exe") or "\\" in low or "/" in low:
        return True
    for pol in registry.routing_policies:
        if pol.match_type == "process":
            for t in pol.targets:
                exe = Path(t.replace("\\", "/")).name.lower()
                if low == exe or f"{low}.exe" == exe:
                    return True
    for app in registry.download_routing.apps:
        exe = app.exe_name.lower()
        if low == exe or f"{low}.exe" == exe:
            return True
    return False


def _domain_matches(query_dom: str, rule_dom: str, include_subdomains: bool) -> bool:
    q = query_dom.strip().lower()
    r = rule_dom.strip().lower()
    if q == r:
        return True
    return bool(include_subdomains and q.endswith(f".{r}"))


def _process_matches(query_norm: str, target_norm: str) -> bool:
    q = query_norm.replace("\\", "/").lower()
    t = target_norm.replace("\\", "/").lower()
    q_base = Path(q).name.lower()
    t_base = Path(t).name.lower()
    if q == t or q_base == t_base:
        return True
    if not q_base.endswith(".exe") and f"{q_base}.exe" == t_base:
        return True
    return False


def _direct_domain_match(dom: str, registry: DomainRegistry) -> str:
    for r in registry.rules:
        if r.enabled and _domain_matches(dom, r.domain, r.include_subdomains):
            return f"استثنای مستقیم ({r.domain})"
    if registry.download_routing.mode == "direct":
        for d in registry.download_routing.download_domains:
            if d.enabled and _domain_matches(dom, d.domain, d.include_subdomains):
                return f"دامنه دانلود مستقیم ({d.domain})"
    return ""


def _direct_app_match(proc_norm: str, registry: DomainRegistry) -> str:
    if registry.download_routing.mode != "direct":
        return ""
    for a in registry.download_routing.apps:
        if a.enabled and _process_matches(proc_norm, a.exe_name):
            return f"برنامه دانلود مستقیم ({a.exe_name})"
    return ""


def explain_route(
    raw_query: str,
    registry: DomainRegistry,
    profiles_by_client: dict[str, list[ProfileSummary]] | None = None,
) -> RouteDecision:
    """Predict the exact routing path using the same precedence as v2rayN/PattN sync."""
    raw = (raw_query or "").strip()
    if not raw:
        return RouteDecision(
            query="",
            normalized="",
            kind="invalid",
            route="unknown",
            route_label_fa="یک دامنه یا نام برنامه وارد کنید",
        )

    profs_map: dict[str, list[ProfileSummary]] = profiles_by_client or {}
    is_proc = _is_process_query(raw, registry)
    client_labels = {"both": "v2rayN و PattN", "v2rayn": "v2rayN", "pattn": "PattN"}

    if is_proc:
        norm = raw.replace("\\", "/")
        if not norm.lower().endswith(".exe") and "/" not in norm:
            norm = f"{norm}.exe"
        # 1. Enabled process RoutingPolicy (wins over Direct download apps and udp:443 block)
        for pol in registry.routing_policies:
            if pol.match_type != "process":
                continue
            if any(_process_matches(norm, t) for t in pol.targets):
                if not pol.enabled:
                    continue
                is_direct_pol = pol.outbound_remark.strip().lower() == "direct"
                direct_hit = "" if is_direct_pol else _direct_app_match(norm, registry)
                warnings = [] if is_direct_pol else _policy_warnings(pol, profs_map)
                overlap_note = (
                    f"با «{direct_hit}» هم‌پوشانی دارد؛ اولویت با سیاست چندخروجی است."
                    if direct_hit
                    else ""
                )
                return RouteDecision(
                    query=raw,
                    normalized=norm,
                    kind="process",
                    route="direct" if is_direct_pol else "policy",
                    route_label_fa="مستقیم (Direct)" if is_direct_pol else f"خروجی دوم ({pol.outbound_remark})",
                    matched_rule=f"سیاست «{pol.name}»",
                    client_note="در حالت TUN (TCP و UDP)" if is_direct_pol else client_labels.get(pol.target_client, pol.target_client),
                    overlap_note=overlap_note,
                    warnings=warnings,
                )

        # 2. Enabled Direct download-app rule
        direct_hit = _direct_app_match(norm, registry)
        if direct_hit:
            return RouteDecision(
                query=raw,
                normalized=norm,
                kind="process",
                route="direct",
                route_label_fa="مستقیم (Direct)",
                matched_rule=direct_hit,
                client_note="در حالت TUN (TCP و UDP)",
            )

        # 3. Default VPN proxy (+ hint if a disabled process policy matches)
        warnings: list[str] = []
        for pol in registry.routing_policies:
            if not pol.enabled and pol.match_type == "process" and any(_process_matches(norm, t) for t in pol.targets):
                warnings.append(f"سیاست غیرفعال «{pol.name}» روی این برنامه تعریف شده است.")
                break
        return RouteDecision(
            query=raw,
            normalized=norm,
            kind="process",
            route="proxy",
            route_label_fa="VPN اصلی (Proxy)",
            matched_rule="قانون پیش‌فرض (catch-all)",
            warnings=warnings,
        )

    # Domain query
    val = normalize_and_validate_domain(raw)
    if not val.valid:
        return RouteDecision(
            query=raw,
            normalized=raw,
            kind="invalid",
            route="unknown",
            route_label_fa="دامنه یا نام برنامه معتبر نیست",
            matched_rule=val.error,
        )
    dom = val.normalized

    # 1. Enabled domain RoutingPolicy (always wins over Direct bypass rules)
    for pol in registry.routing_policies:
        if pol.match_type != "domain":
            continue
        if any(_domain_matches(dom, t, True) for t in pol.targets):
            if not pol.enabled:
                continue
            is_direct_pol = pol.outbound_remark.strip().lower() == "direct"
            direct_hit = "" if is_direct_pol else _direct_domain_match(dom, registry)
            warnings = [] if is_direct_pol else _policy_warnings(pol, profs_map)
            overlap_note = (
                f"با «{direct_hit}» هم‌پوشانی دارد؛ اولویت با سیاست چندخروجی است."
                if direct_hit
                else ""
            )
            return RouteDecision(
                query=raw,
                normalized=dom,
                kind="domain",
                route="direct" if is_direct_pol else "policy",
                route_label_fa="مستقیم (Direct)" if is_direct_pol else f"خروجی دوم ({pol.outbound_remark})",
                matched_rule=f"سیاست «{pol.name}»",
                client_note="بدون عبور از VPN" if is_direct_pol else client_labels.get(pol.target_client, pol.target_client),
                overlap_note=overlap_note,
                warnings=warnings,
            )

    # 2. Enabled Direct domain bypass rule
    direct_hit = _direct_domain_match(dom, registry)
    if direct_hit:
        return RouteDecision(
            query=raw,
            normalized=dom,
            kind="domain",
            route="direct",
            route_label_fa="مستقیم (Direct)",
            matched_rule=direct_hit,
            client_note="بدون عبور از VPN",
        )

    # 3. Default VPN proxy (+ hint if a disabled policy/rule matches)
    warnings = []
    for pol in registry.routing_policies:
        if not pol.enabled and pol.match_type == "domain" and any(_domain_matches(dom, t, True) for t in pol.targets):
            warnings.append(f"سیاست غیرفعال «{pol.name}» روی این دامنه تعریف شده است.")
            break
    if not warnings:
        for r in registry.rules:
            if not r.enabled and _domain_matches(dom, r.domain, r.include_subdomains):
                warnings.append(f"قانون مستقیم غیرفعال ({r.domain}) وجود دارد.")
                break
    return RouteDecision(
        query=raw,
        normalized=dom,
        kind="domain",
        route="proxy",
        route_label_fa="VPN اصلی (Proxy)",
        matched_rule="قانون پیش‌فرض (catch-all)",
        warnings=warnings,
    )


def _policy_warnings(pol: Any, profs_map: dict[str, list[ProfileSummary]]) -> list[str]:
    if str(getattr(pol, "outbound_remark", "") or "").strip().lower() == "direct":
        return []
    if not profs_map or not any(profs_map.values()):
        return []
    clients = ("v2rayn", "pattn") if pol.target_client == "both" else (pol.target_client,)
    warnings: list[str] = []
    for cid in clients:
        profs = profs_map.get(cid, [])
        if not profs:
            continue
        cname = "v2rayN" if cid == "v2rayn" else "PattN"
        matches = [p for p in profs if p.remarks == pol.outbound_remark]
        dup_cnt = max(len(matches), max((m.duplicate_count for m in matches), default=1))
        if not matches:
            warnings.append(f"سرور «{pol.outbound_remark}» در {cname} یافت نشد (ممکن است رد شود).")
        elif dup_cnt > 1 and cid == "pattn":
            warnings.append(f"نام «{pol.outbound_remark}» در PattN تکراری است و رد می‌شود.")
        elif dup_cnt > 1:
            warnings.append(f"نام «{pol.outbound_remark}» در v2rayN {dup_cnt} بار تکراری است.")
    return warnings
