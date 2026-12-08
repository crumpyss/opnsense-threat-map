"""IP/CIDR filtering to hide internal, VPN, and owner-specified traffic."""

from __future__ import annotations

import ipaddress
from typing import Iterable

IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Built-in internal/non-routable ranges (kept explicit so RFC 5737 TEST-NET ranges
# remain usable for unit tests and synthetic demo mode).
BUILTIN_IGNORE_CIDRS: tuple[str, ...] = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",  # CGNAT / Tailscale
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",  # Multicast
    "240.0.0.0/4",  # Reserved
    "::1/128",
    "::/128",
    "fc00::/7",  # Unique local IPv6
    "fe80::/10",  # Link-local IPv6
    "ff00::/8",  # Multicast IPv6
)


def parse_cidr(value: str) -> IpNetwork:
    """Normalize an IP or CIDR string into an ipaddress network."""
    text = (value or "").strip()
    if not text:
        raise ValueError("Empty IP or CIDR")
    return ipaddress.ip_network(text, strict=False)


class IgnoreFilter:
    """Checks whether a source IP belongs to internal or hidden peer ranges."""

    def __init__(self, extra_cidrs: Iterable[str] = ()) -> None:
        self._builtin_nets: list[IpNetwork] = [parse_cidr(c) for c in BUILTIN_IGNORE_CIDRS]
        self._custom_nets: list[tuple[str, IpNetwork]] = []
        self.set_custom_cidrs(extra_cidrs)

    def set_custom_cidrs(self, cidrs: Iterable[str]) -> None:
        """Replace the custom ignore CIDR list (ignoring invalid entries safely)."""
        parsed: list[tuple[str, IpNetwork]] = []
        seen: set[str] = set()
        for raw in cidrs:
            text = (raw or "").strip()
            if not text:
                continue
            try:
                net = parse_cidr(text)
            except ValueError:
                continue
            canonical = str(net)
            if canonical not in seen:
                seen.add(canonical)
                parsed.append((canonical, net))
        self._custom_nets = parsed

    def custom_cidrs(self) -> list[str]:
        """Return canonical string list of custom ignored CIDRs."""
        return [canonical for canonical, _ in self._custom_nets]

    def match_reason(self, ip_str: str) -> str | None:
        """Return the matching CIDR if the IP should be hidden, else None."""
        try:
            addr = ipaddress.ip_address((ip_str or "").strip())
        except ValueError:
            return "invalid-ip"

        for net in self._builtin_nets:
            if addr.version == net.version and addr in net:
                return f"internal:{net}"
        for canonical, net in self._custom_nets:
            if addr.version == net.version and addr in net:
                return f"hidden:{canonical}"
        return None

    def is_ignored(self, ip_str: str) -> bool:
        """Return True if the IP should be hidden from the threat map."""
        return self.match_reason(ip_str) is not None
