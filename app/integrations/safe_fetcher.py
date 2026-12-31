"""SSRF-safe HTTP client wrapper enforcing DNS/IP checks on every redirect hop."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpx

BLOCKED_SUFFIXES = (".internal", ".local", ".localhost", ".arpa")
BLOCKED_HOSTS = frozenset({"localhost", "metadata.google.internal", "169.254.169.254"})


class UnsafeTargetError(ValueError):
    """Raised when a URL resolves to a blocked, private, or metadata address."""


@dataclass(frozen=True)
class RedirectHopResult:
    step: int
    url: str
    status_code: int


@dataclass(frozen=True)
class SafeFetchResult:
    final_url: str
    status_code: int
    hops: list[RedirectHopResult]
    body_preview: bytes


def is_ip_blocked(addr: str) -> bool:
    """Return True if an IP address belongs to a non-public or metadata range."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return True

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_url(raw_url: str) -> str:
    """Validate scheme and ensure resolved host IPs are strictly public."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise UnsafeTargetError("Only http and https URLs are permitted.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise UnsafeTargetError("URL is missing a hostname.")

    if hostname in BLOCKED_HOSTS or hostname.endswith(BLOCKED_SUFFIXES):
        raise UnsafeTargetError(f"Blocked internal or metadata host: {hostname}")

    # Direct IP literal check before DNS resolution
    is_ip_literal = False
    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        pass

    if is_ip_literal:
        if is_ip_blocked(hostname):
            raise UnsafeTargetError(f"Blocked non-public IP literal: {hostname}")
        return parsed.geturl()

    try:
        records = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTargetError(f"Could not resolve hostname: {hostname}") from exc

    for record in records:
        sockaddr = record[4]
        if sockaddr and is_ip_blocked(str(sockaddr[0])):
            raise UnsafeTargetError(f"Hostname resolved to blocked IP: {sockaddr[0]}")

    return parsed.geturl()


async def safe_fetch_url(
    raw_url: str,
    *,
    max_redirects: int = 5,
    timeout_seconds: float = 6.0,
    max_bytes: int = 65_536,
) -> SafeFetchResult:
    """Fetch a URL safely with per-hop SSRF validation and capped redirects."""
    current_url = validate_public_url(raw_url)
    hops: list[RedirectHopResult] = []

    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=httpx.Timeout(timeout_seconds),
        headers={"User-Agent": "CyberGuardAI-SafeFetcher/0.1"},
    ) as client:
        for step in range(1, max_redirects + 2):
            response = await client.get(current_url)
            hops.append(
                RedirectHopResult(
                    step=step,
                    url=current_url,
                    status_code=response.status_code,
                )
            )

            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if not location:
                    break
                if step > max_redirects:
                    raise UnsafeTargetError(f"Redirect chain exceeded limit ({max_redirects}).")
                next_url = urljoin(current_url, location)
                current_url = validate_public_url(next_url)
                continue

            return SafeFetchResult(
                final_url=current_url,
                status_code=response.status_code,
                hops=hops,
                body_preview=response.content[:max_bytes],
            )

    raise UnsafeTargetError(f"Redirect chain exceeded limit ({max_redirects}).")
