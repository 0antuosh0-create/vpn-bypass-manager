"""Unit tests for ResidentialVpnAdapter, Dual-TUN conflict detection, and Meta / Muse AI preset."""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from vpn_bypass_manager.adapters.residential_vpn import ResidentialVpnAdapter
from vpn_bypass_manager.core.models import ClientStatus, DomainRule
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.route_tester import QUICK_PRESETS, explain_route
from vpn_bypass_manager.core.sync_engine import detect_dual_tun_conflicts
from vpn_bypass_manager.core.topology import build_topology_snapshot
from vpn_bypass_manager.core.validator import normalize_and_validate_domain


def _make_fake_rvpn(tmp_path: Path, last_country: str = "us") -> tuple[Path, Path]:
    exe = tmp_path / "ResidentialVpn" / "current" / "residential_vpn.exe"
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_bytes(b"MZ")
    sp = tmp_path / "roaming" / "Residential VPN" / "Residential VPN" / "settings.json"
    sp.parent.mkdir(parents=True, exist_ok=True)
    sp.write_text(
        json.dumps(
            {
                "version": 1,
                "consentVersion": "test",
                "connectOnLaunch": False,
                "bypassHosts": [],
                "lastCountry": last_country,
                "language": None,
            }
        ),
        encoding="utf-8",
    )
    # Create sentinel sdk.db to confirm adapter never reads or alters it
    sdk_dir = tmp_path / "roaming" / "residential_vpn" / "sdk"
    sdk_dir.mkdir(parents=True, exist_ok=True)
    (sdk_dir / "sdk.db").write_bytes(b"OPAQUE_SDK_DB_SENTINEL")
    return exe, sp


def test_residential_vpn_not_installed(tmp_path: Path) -> None:
    ad = ResidentialVpnAdapter(
        install_exe=tmp_path / "missing" / "residential_vpn.exe",
        settings_path=tmp_path / "missing" / "settings.json",
    )
    st = ad.get_status(process_snapshot={}, active_ifaces=[])
    assert st.installed is False
    assert st.running is False
    assert st.connected is False
    assert st.supports_domain_bypass is False


def test_residential_vpn_idle_agent_does_not_claim_xray_tun(tmp_path: Path) -> None:
    exe, sp = _make_fake_rvpn(tmp_path, last_country="us")
    orig_settings = sp.read_text(encoding="utf-8")
    ad = ResidentialVpnAdapter(install_exe=exe, settings_path=sp)

    # sdk-agent.exe running idle while v2rayN's xray_tun is UP -> must NOT report connected!
    st = ad.get_status(
        process_snapshot={"sdk-agent.exe": [1234]},
        active_ifaces=[("xray_tun", "Wintun Tunnel"), ("Wi-Fi", "Realtek WiFi 6")],
    )
    assert st.installed is True
    assert st.running is True
    assert st.connected is False
    assert st.active_mode == "فقط‌خواندنی"
    assert st.active_profile_name == "US"
    assert st.in_sync is True

    # Read-only guarantee: apply_rules skips and settings.json / backups stay untouched
    res = ad.apply_rules([DomainRule(domain="sbu.ac.ir")], set())
    assert res.success is True
    assert res.skipped is True
    assert ad.get_backup_targets() == []
    assert sp.read_text(encoding="utf-8") == orig_settings


def test_residential_vpn_connected_triggers_dual_tun_conflict_and_topology(tmp_path: Path) -> None:
    exe, sp = _make_fake_rvpn(tmp_path, last_country="us")
    ad = ResidentialVpnAdapter(install_exe=exe, settings_path=sp)

    # Dedicated Residential VPN adapter OR generic unowned Wintun adapter -> connected=True
    st_rvpn = ad.get_status(
        process_snapshot={"residential_vpn.exe": [555], "sdk-agent.exe": [556]},
        active_ifaces=[("xray_tun", "Wintun Tunnel"), ("wintun0", "Wintun Userspace Tunnel")],
    )
    assert st_rvpn.connected is True
    assert st_rvpn.active_mode == "TUN"

    st_v2 = ClientStatus(
        client_id="v2rayn",
        display_name="v2rayN",
        installed=True,
        running=True,
        connected=True,
        supports_domain_bypass=True,
        supports_process_bypass=True,
        active_mode="TUN",
        in_sync=True,
    )
    conflicts = detect_dual_tun_conflicts([st_v2, st_rvpn])
    assert conflicts == ["v2rayN", "Residential VPN"]

    # Idle Residential VPN must NOT trigger conflict or clutter Topology
    st_idle = ad.get_status(
        process_snapshot={"sdk-agent.exe": [556]},
        active_ifaces=[("xray_tun", "Wintun Tunnel")],
    )
    assert detect_dual_tun_conflicts([st_v2, st_idle]) == []

    reg = DomainRegistry(tmp_path / "data")
    snap_idle = build_topology_snapshot([st_v2, st_idle], {}, None, reg)
    assert "client:residential_vpn" not in snap_idle.node_map()

    snap_active = build_topology_snapshot([st_v2, st_rvpn], {}, None, reg)
    assert "client:residential_vpn" in snap_active.node_map()
    assert snap_active.node_map()["client:residential_vpn"].metric == "فقط‌خواندنی"


def test_meta_muse_preset_valid_and_routes_companions_consistently(tmp_path: Path) -> None:
    assert "meta_muse" in QUICK_PRESETS
    label, entries = QUICK_PRESETS["meta_muse"]
    assert "Muse" in label
    expected_domains = {
        "muse.ai",
        "meta.ai",
        "meta.com",
        "auth.meta.com",
        "accountscenter.meta.com",
        "facebook.com",
        "fbcdn.net",
        "metaaiusercontent.com",
        "ecto1usercontent.com",
        "cdninstagram.com",
        "fbsbx.com",
    }
    preset_domains = [d for d, _lbl in entries]
    assert set(preset_domains) == expected_domains
    for d in preset_domains:
        assert normalize_and_validate_domain(d).valid, f"Invalid preset domain: {d}"

    reg = DomainRegistry(tmp_path / "data")
    reg.add_policy("muse.ai", "domain", preset_domains, "US-Res", target_client="v2rayn")
    for probe in ("muse.ai", "api.muse.ai", "auth.meta.com", "gateway.meta.ai", "scontent.fbcdn.net", "www.facebook.com"):
        dec = explain_route(probe, reg)
        assert dec.route == "policy", f"{probe} routed to {dec.route} instead of policy"
        assert "US-Res" in dec.route_label_fa
