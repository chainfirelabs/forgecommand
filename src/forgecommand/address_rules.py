"""The one rule for addresses the controller never contacts (FC-26 D-074, FC-20.5b D-057, FC-27.1 D-076).  Pure: no lookup, no file, no network.

Link-local (169.254.0.0/16 and fe80::/10, where cloud metadata services live), unspecified, "this network", multicast, broadcast and reserved addresses are refused.  An IPv6 address that carries
or translates to an IPv4 address (a translator would deliver the connection there) is judged as that IPv4 address: IPv4-mapped and SIIT ``::ffff:0:0/96``, NAT64 ``64:ff9b::/96`` and local-use
``64:ff9b:1::/48``, IPv4-compatible ``::/96`` (not ``::`` or ``::1``), 6to4 ``2002::/16`` and Teredo ``2001::/32`` (its server and its client).  Each caller keeps its own allowed classes
(loopback and private ranges stay allowed); this module only says which addresses are never contacted.
"""
from __future__ import annotations

import ipaddress
from typing import Any

LINK_LOCAL = "link_local"
UNUSABLE = "unusable"        # unspecified, this network, multicast, broadcast or reserved
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_BROADCAST = ipaddress.ip_address("255.255.255.255")
_SIIT = ipaddress.ip_network("::ffff:0:0:0/96")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


def embedded_ipv4(address: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """The IPv4 addresses an IPv6 address carries or translates to."""
    value = int(address)
    if address.ipv4_mapped is not None:
        return [address.ipv4_mapped]
    if address in _SIIT or address in _NAT64 or address in _NAT64_LOCAL or (value >> 32 == 0 and value > 1):
        return [ipaddress.IPv4Address(value & 0xFFFFFFFF)]
    if address.sixtofour is not None:
        return [address.sixtofour]
    if address.teredo is not None:
        return list(address.teredo)
    return []


def refusal_kind(address: Any) -> str | None:
    """``LINK_LOCAL``, ``UNUSABLE`` or ``None`` for an address object (an embedded IPv4 address is judged first, so a translated form is refused as the address it leads to)."""
    if isinstance(address, ipaddress.IPv6Address):
        for inner in embedded_ipv4(address):
            kind = refusal_kind(inner)
            if kind is not None:
                return kind
    if address.is_link_local:
        return LINK_LOCAL
    if address.is_unspecified or address.is_multicast or (address.version == 4 and (address in _THIS_NETWORK or address == _BROADCAST or address.is_reserved)):
        return UNUSABLE
    return None
