"""Which addresses belong to a cluster's pod and Service ranges."""
from __future__ import annotations

import ipaddress

CLUSTER_RANGES = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                         "100.64.0.0/10", "fd00::/8"))


def in_cluster_range(ip: str) -> bool:
    """An address from the ranges clusters use for pods and Services (RFC 1918, CGNAT, IPv6 ULA). Any other address
    is outside the cluster. (`ipaddress.is_private` is not used: it also counts documentation and other reserved
    ranges, such as 203.0.113.0/24.)"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in CLUSTER_RANGES)
