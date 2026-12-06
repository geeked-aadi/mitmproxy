"""Defense-in-depth LAN source IP allowlist check."""

from __future__ import annotations

import ipaddress


def is_lan_source_ip(
    source_ip: str,
    allowed_cidrs: tuple[str, ...] | list[str] = ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "127.0.0.0/8"),
) -> bool:
    """Return True if source_ip belongs to one of the configured LAN CIDRs."""
    clean = (source_ip or "").split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    for cidr in allowed_cidrs:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            continue
        if addr in net:
            return True
    return False
