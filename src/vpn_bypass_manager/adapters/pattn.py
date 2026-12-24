"""PattN adapter (v2rayN fork with aether-core, p-xray-p, and IR routing profiles)."""

from __future__ import annotations

from pathlib import Path

from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter, _discover_v2rayn_dir


def _discover_pattn_dir() -> Path | None:
    """Locate PattN installation folder cleanly without colliding with v2rayN."""
    return _discover_v2rayn_dir(
        exe_name="PattN.exe",
        lnk_glob="*PattN*.lnk",
        folder_glob="PattN*",
    )


class PattNAdapter(V2RayNAdapter):
    """Dedicated adapter for PattN (v8.0.6-P51+ fork of v2rayN).

    PattN shares the ``guiConfigs/guiNDB.db`` SQLite layout and ``binConfigs/config.json``
    structure with v2rayN, while replacing ``Locked`` with ``RuleVersion`` / ``FinalOutboundTag``
    in ``RoutingItem`` and bundling ``aether.exe`` + ``p-xray-p.exe``.
    """

    client_id = "pattn"
    display_name = "PattN"
    exe_name = "PattN.exe"
    lnk_glob = "*PattN*.lnk"
    folder_glob = "PattN*"
    core_exes: tuple[str, ...] = (
        "xray.exe",
        "p-xray-p.exe",
        "aether.exe",
        "sing-box.exe",
        "mihomo.exe",
    )
    require_gui_config_for_installed = False
    strict_own_process_only = True

    def __init__(self, pattn_dir: Path | None = None) -> None:
        super().__init__(v2rayn_dir=pattn_dir)
