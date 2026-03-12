"""Shared URL validation to prevent SSRF attacks."""

import ipaddress
import socket
from urllib.parse import urlparse


# Blocked hostnames that resolve to internal/cloud metadata services
_BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
}

# Only allow these schemes
_ALLOWED_SCHEMES = {"http", "https"}

# Private/internal IP networks
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def validate_url(url: str) -> str:
    """Validate a URL to prevent SSRF attacks.

    Checks:
    1. Only http:// and https:// schemes allowed
    2. Hostname must not be a blocked name (localhost, metadata, etc.)
    3. Resolved IP must not be in private/internal ranges

    Args:
        url: The URL to validate.

    Returns:
        The validated URL (unchanged) if it passes all checks.

    Raises:
        ValueError: If the URL fails any validation check.
    """
    parsed = urlparse(url)

    # 1. Scheme check
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise ValueError(
            f"URL scheme '{parsed.scheme}' is not allowed. "
            f"Only {_ALLOWED_SCHEMES} are permitted."
        )

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL has no hostname.")

    # 2. Blocked hostname check
    hostname_lower = hostname.lower()
    if hostname_lower in _BLOCKED_HOSTNAMES:
        raise ValueError(
            f"Hostname '{hostname}' is blocked (internal/metadata service)."
        )

    # 3. Resolve and check for private IPs
    try:
        addr_infos = socket.getaddrinfo(hostname, None)
        for family, _type, _proto, _canonname, sockaddr in addr_infos:
            ip_str = sockaddr[0]
            try:
                addr = ipaddress.ip_address(ip_str)
                for network in _PRIVATE_NETWORKS:
                    if addr in network:
                        raise ValueError(
                            f"URL resolves to private/internal IP {ip_str} "
                            f"(network {network}). Request blocked."
                        )
            except ValueError as ve:
                if "private/internal" in str(ve) or "blocked" in str(ve):
                    raise
                # ip_address parsing failed — skip this entry
                continue
    except socket.gaierror:
        # DNS resolution failed — let the actual HTTP client handle the error
        pass

    return url
