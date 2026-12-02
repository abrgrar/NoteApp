"""Resolve login rate-limit addresses for direct requests or the Nginx proxy."""

from ipaddress import IPv6Address, ip_address

from flask import current_app, request


def _canonical_ip(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        address = ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def login_client_ip():
    """Trust one overwritten forwarded address only in the private proxy setup."""
    peer = _canonical_ip(request.remote_addr) or "unknown"
    if current_app.config.get("TRUST_LOGIN_PROXY") is True:
        forwarded = _canonical_ip(request.headers.get("X-Forwarded-For"))
        if forwarded is not None:
            return forwarded
    return peer
