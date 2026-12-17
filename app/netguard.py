"""
Restrict panel access by network.

The public status page is available from anywhere; the administrative panel
can be limited to trusted networks. Otherwise, publishing a port for a
contractor's status link would also expose the fleet-management sign-in page.

Configure `ADMIN_NETWORKS` in `.env`:

    ADMIN_NETWORKS=10.0.0.0/8,192.168.0.0/16

An empty value means no restriction, which is the default and preserves
existing access when upgrading.

Forwarded client addresses are trusted only when the request comes from a
proxy listed in `TRUSTED_PROXIES`. Otherwise, a caller could spoof
`X-Forwarded-For: 10.0.0.1` and bypass the network restriction.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Iterable

log = logging.getLogger("tikpilot.access")

#: Paths open to everyone regardless of the network setting: the public status
#: page and its assets, without which the page would appear broken.
#:
#: `/healthz` is used by installers, systemd, container monitors, and external
#: checks. They may not come from a trusted network, so the response is kept
#: minimal: just `ok`, with no details about the panel.
PUBLIC_PREFIXES = ("/status/", "/static/", "/favicon.ico", "/healthz")


def parse_networks(raw: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse CIDR networks or individual IPs from the setting."""
    networks = []
    for item in str(raw or "").replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            log.error("Invalid entry in network list: %r", item)
    return networks


def is_public_path(path: str) -> bool:
    """Return whether a path is public without network restrictions."""
    return path.startswith(PUBLIC_PREFIXES)


def _canonical_ip(value: str) -> str:
    """Normalize literal IP addresses, including IPv4-mapped IPv6."""
    if "%" in value:
        return ""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return ""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def real_client_ip(peer: str, forwarded: str | list[str], trusted_proxies: Iterable) -> str:
    """Resolve the first untrusted hop; an invalid forwarded chain has no identity."""
    trusted_proxies = tuple(trusted_proxies)
    peer = _canonical_ip(peer) or peer
    if not _in_networks(peer, trusted_proxies):
        return peer
    # A missing header also permits direct local access. A trusted proxy must
    # always supply it; the application cannot distinguish the two cases.
    if forwarded == "" or forwarded == []:
        return peer
    headers = [forwarded] if isinstance(forwarded, str) else forwarded
    chain = [_canonical_ip(part.strip()) for header in headers for part in header.split(",")]
    if not chain or any(not address for address in chain):
        return ""
    for address in reversed(chain):
        if not _in_networks(address, trusted_proxies):
            return address
    return ""


def request_client_ip(request, trusted_proxies: Iterable) -> str:
    """Use the transport peer and all X-Forwarded-For header fields."""
    peer = request.client.host if request.client else ""
    return real_client_ip(peer, request.headers.getlist("x-forwarded-for"), trusted_proxies)


def allowed(peer: str, forwarded: str | list[str], networks: Iterable, trusted_proxies: Iterable) -> bool:
    """Return whether the request's actual client address is allowed."""
    if not networks:
        return True
    return _in_networks(real_client_ip(peer, forwarded, trusted_proxies), networks)


class TrustedProxyScheme:
    """Apply only a trusted proxy's protocol, without changing the ASGI peer."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            from starlette.requests import HTTPConnection
            from .config import settings

            connection = HTTPConnection(scope)
            peer = connection.client.host if connection.client else ""
            forwarded = connection.headers.getlist("x-forwarded-for")
            proto = connection.headers.getlist("x-forwarded-proto")
            if (_in_networks(peer, settings.trusted_proxies) and forwarded
                    and real_client_ip(peer, forwarded, settings.trusted_proxies)
                    and len(proto) == 1 and proto[0].strip().lower() in ("http", "https")):
                scheme = proto[0].strip().lower()
                scope = dict(scope)
                scope["scheme"] = ({"http": "ws", "https": "wss"}[scheme]
                                   if scope["type"] == "websocket" else scheme)
        await self.app(scope, receive, send)


def _in_networks(address: str, networks: Iterable) -> bool:
    """Return whether an IP address belongs to any configured network."""
    if not address:
        return False
    try:
        ip = ipaddress.ip_address(_canonical_ip(address))
    except ValueError:
        # Fail closed when the request peer is not a valid IP address.
        return False
    return any(ip in network for network in networks)
