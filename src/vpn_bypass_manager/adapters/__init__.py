"""VPN client adapters package."""

from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.adapters.base import VpnClientAdapter
from vpn_bypass_manager.adapters.catalog import get_readonly_adapters
from vpn_bypass_manager.adapters.pattn import PattNAdapter
from vpn_bypass_manager.adapters.residential_vpn import ResidentialVpnAdapter
from vpn_bypass_manager.adapters.v2rayn import V2RayNAdapter

__all__ = [
    "VpnClientAdapter",
    "ArmanVpnAdapter",
    "V2RayNAdapter",
    "PattNAdapter",
    "ResidentialVpnAdapter",
    "get_readonly_adapters",
]
