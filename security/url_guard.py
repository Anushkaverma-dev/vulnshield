import ipaddress
import os
import socket
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}
BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
}

# Exact host:port entries allowed for the local lab only, e.g. 127.0.0.1:5001.
# Empty unless SCANNER_LAB_TARGETS is set in the environment.
LAB_TARGETS = {
    t.strip().lower()
    for t in os.environ.get("SCANNER_LAB_TARGETS", "").split(",")
    if t.strip()
}


class UnsafeTargetError(ValueError):
    """Raised when a URL points at a disallowed or internal destination."""


def _check_ip(ip_str):
    ip = ipaddress.ip_address(ip_str)
    # IPv4-mapped IPv6 (e.g. ::ffff:10.0.0.1) must be checked as IPv4
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local      # includes 169.254.169.254 cloud metadata
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise UnsafeTargetError(f"Resolved address {ip} is not a public address")


def validate_url(url):
    """
    Validate a URL before any request is sent to it.
    Checks scheme, hostname, and that every resolved IP is public,
    except for exact lab targets listed in SCANNER_LAB_TARGETS.
    Returns the URL unchanged if it is safe.
    """
    if not isinstance(url, str) or len(url) > 2048:
        raise UnsafeTargetError("URL is missing or too long")

    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise UnsafeTargetError("Only http and https URLs are allowed")
    if not parsed.hostname:
        raise UnsafeTargetError("URL has no hostname")
    if parsed.username or parsed.password:
        raise UnsafeTargetError("URLs with embedded credentials are not allowed")

    host = parsed.hostname.lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    # Lab exception: exact host:port match only
    if f"{host}:{port}" in LAB_TARGETS:
        return url

    if host in BLOCKED_HOSTNAMES or host.endswith(".localhost"):
        raise UnsafeTargetError(f"Hostname '{host}' is blocked")

    # If the host is a literal IP, check it directly
    try:
        _check_ip(host)
        literal_ip = True
    except ValueError:
        literal_ip = False
    if literal_ip:
        return url

    # Otherwise resolve DNS and check every address it returns
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise UnsafeTargetError(f"Could not resolve hostname '{host}'")

    if not infos:
        raise UnsafeTargetError(f"Could not resolve hostname '{host}'")
    for info in infos:
        _check_ip(info[4][0])

    return url
