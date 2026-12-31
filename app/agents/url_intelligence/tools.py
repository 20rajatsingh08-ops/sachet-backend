"""SSRF-isolated URL normalization, DNS, RDAP, redirect tracing, and behavior tools."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from app.agents.url_intelligence.schemas import (
    HTTPS_SAFETY_NOTE,
    DnsRecordSummary,
    RdapSummary,
    RedirectHop,
    UrlBehaviorIndicators,
)
from app.core.logging import get_logger, scrub_text
from app.integrations.safe_fetcher import (
    BLOCKED_HOSTS,
    BLOCKED_SUFFIXES,
    UnsafeTargetError,
    is_ip_blocked,
    validate_public_url,
)

logger = get_logger("cyberguard.url_intelligence.tools")

_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "password",
        "passwd",
        "auth",
        "session",
        "sessionid",
        "code",
        "sig",
        "signature",
    }
)

_SUSPICIOUS_TLDS = frozenset(
    {"zip", "mov", "xyz", "top", "gq", "tk", "ml", "cf", "ga", "click", "support", "rest"}
)

_FORM_ACTION_RE = re.compile(r"<form\b[^>]*\baction\s*=\s*['\"]?([^'\"\s>]+)", re.IGNORECASE)
_SCRIPT_SRC_RE = re.compile(r"<script\b[^>]*\bsrc\s*=\s*['\"]?([^'\"\s>]+)", re.IGNORECASE)
_PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*\btype\s*=\s*['\"]?password['\"]?", re.IGNORECASE)
_CYRILLIC_GREEK_RE = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")
_LATIN_RE = re.compile(r"[a-zA-Z]")


@dataclass(frozen=True)
class NormalizedUrlInfo:
    normalized_url: str
    ascii_hostname: str
    unicode_hostname: str
    registered_domain: str
    tld: str
    subdomain_depth: int
    uses_https: bool
    has_punycode: bool
    has_mixed_script: bool
    has_ip_literal: bool
    has_at_symbol: bool
    has_suspicious_tld: bool
    query_secrets_redacted: int


def is_blocked_ip_strict(addr: str) -> bool:
    """Explicitly block loopback, RFC1918, IPv6 ULA/link-local, multicast, reserved, and metadata."""
    try:
        ip = ipaddress.ip_address(addr.strip())
    except ValueError:
        return True

    if is_ip_blocked(str(ip)):
        return True

    if isinstance(ip, ipaddress.IPv6Address):
        # Explicitly cover ULA (fc00::/7), link-local (fe80::/10), and IPv4-mapped private IPs.
        if ip.is_site_local or ip in ipaddress.ip_network("fc00::/7") or ip in ipaddress.ip_network("fe80::/10"):
            return True
        if ip.ipv4_mapped is not None and is_blocked_ip_strict(str(ip.ipv4_mapped)):
            return True

    if str(ip) == "169.254.169.254":
        return True

    return False


def _extract_domain_parts(ascii_host: str) -> tuple[str, str, int]:
    """Use tldextract when installed, falling back cleanly to label heuristics."""
    if not ascii_host:
        return "", "", 0
    try:
        ipaddress.ip_address(ascii_host)
        return ascii_host, "", 0
    except ValueError:
        pass

    try:
        import tldextract  # type: ignore[import-untyped]

        ext = tldextract.extract(ascii_host)
        registered = ext.top_domain_under_public_suffix or ascii_host
        tld = (ext.suffix or "").split(".")[-1].lower()
        sub_depth = len([p for p in (ext.subdomain or "").split(".") if p])
        return registered.lower(), tld, sub_depth
    except ImportError:
        parts = [p for p in ascii_host.split(".") if p]
        if len(parts) >= 2:
            return ".".join(parts[-2:]).lower(), parts[-1].lower(), max(0, len(parts) - 2)
        return ascii_host.lower(), "", 0


def normalize_url_safe(raw_url: str) -> NormalizedUrlInfo:
    """RFC/IDNA-safe URL normalization with punycode, homograph, and secret-query scrubbing."""
    candidate = raw_url.strip()
    if not candidate:
        raise UnsafeTargetError("URL must not be empty.")

    if "://" not in candidate:
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", candidate) and not re.match(
            r"^[a-zA-Z0-9.-]+:\d+(?:/|$)", candidate
        ):
            raise UnsafeTargetError("Unsupported non-HTTP URL scheme.")
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise UnsafeTargetError(f"Unsupported URL scheme: {scheme}")

    has_at = "@" in parsed.netloc
    raw_host = (parsed.hostname or "").rstrip(".")
    if not raw_host:
        raise UnsafeTargetError("URL is missing a hostname.")

    # Convert Unicode host to ASCII punycode and back for homograph detection.
    try:
        ascii_host = raw_host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise UnsafeTargetError(f"Invalid IDNA hostname: {raw_host}") from exc

    try:
        unicode_host = ascii_host.encode("ascii").decode("idna")
    except UnicodeError:
        unicode_host = ascii_host

    has_punycode = "xn--" in ascii_host
    has_mixed_script = bool(_CYRILLIC_GREEK_RE.search(unicode_host) and _LATIN_RE.search(unicode_host))

    has_ip = False
    try:
        ipaddress.ip_address(ascii_host)
        has_ip = True
    except ValueError:
        pass

    # Strip userinfo (user:pass@host) completely before reconstructing normalized URL.
    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeTargetError(f"Invalid URL port in: {parsed.netloc}") from exc
    default_port = 443 if scheme == "https" else 80
    host_for_netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    netloc = (
        host_for_netloc
        if port is None or port == default_port
        else f"{host_for_netloc}:{port}"
    )

    # Scrub sensitive query parameters.
    redacted_count = 0
    if parsed.query:
        sanitized_pairs: list[tuple[str, str]] = []
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            if k.lower() in _SENSITIVE_QUERY_KEYS and v:
                sanitized_pairs.append((k, "[REDACTED]"))
                redacted_count += 1
            else:
                sanitized_pairs.append((k, scrub_text(v)))
        safe_query = urlencode(sanitized_pairs, safe="[]")
    else:
        safe_query = ""

    safe_path = parsed.path or "/"
    normalized = urlunparse((scheme, netloc, safe_path, "", safe_query, ""))
    registered, tld, sub_depth = _extract_domain_parts(ascii_host)

    return NormalizedUrlInfo(
        normalized_url=normalized,
        ascii_hostname=ascii_host,
        unicode_hostname=unicode_host,
        registered_domain=registered,
        tld=tld,
        subdomain_depth=sub_depth,
        uses_https=(scheme == "https"),
        has_punycode=has_punycode,
        has_mixed_script=has_mixed_script,
        has_ip_literal=has_ip,
        has_at_symbol=has_at,
        has_suspicious_tld=(tld in _SUSPICIOUS_TLDS),
        query_secrets_redacted=redacted_count,
    )


def validate_target_ssrf_safe(raw_url: str, *, resolve_dns: bool = True) -> str:
    """Block loopback, RFC1918, IPv6 ULA/link-local, metadata, and internal hosts."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        raise UnsafeTargetError("Only http and https URLs are permitted.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise UnsafeTargetError("URL is missing a hostname.")
    if hostname in BLOCKED_HOSTS or hostname.endswith(BLOCKED_SUFFIXES):
        raise UnsafeTargetError(f"Blocked internal or metadata host: {hostname}")

    # Direct IP literal check (handles IPv4, IPv6, IPv4-mapped IPv6).
    is_ip_literal = False
    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        pass

    if is_ip_literal:
        if is_blocked_ip_strict(hostname):
            raise UnsafeTargetError(f"Blocked non-public IP literal: {hostname}")
        return parsed.geturl()

    if not resolve_dns:
        return parsed.geturl()

    # Reuse core safe_fetcher validation for DNS resolution + strict IPv6 checks.
    validated = validate_public_url(raw_url)
    try:
        records = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTargetError(f"Could not resolve hostname: {hostname}") from exc
    for rec in records:
        sockaddr = rec[4]
        if sockaddr and is_blocked_ip_strict(str(sockaddr[0])):
            raise UnsafeTargetError(f"Hostname resolved to blocked IP: {sockaddr[0]}")
    return validated


@dataclass(frozen=True)
class RedirectTraceResult:
    hops: list[RedirectHop]
    final_url: str
    status_code: int | None
    body_preview: bytes
    blocked_reason: str | None = None


async def trace_redirects_safe(
    raw_url: str,
    *,
    max_redirects: int = 5,
    timeout_seconds: float = 5.0,
    max_bytes: int = 65_536,
    http_client_factory=None,  # type: ignore[no-untyped-def]
) -> RedirectTraceResult:
    """Follow HTTP redirects one hop at a time with SSRF, loop, and hop-cap enforcement."""
    import httpx

    try:
        current_url = validate_target_ssrf_safe(raw_url)
    except UnsafeTargetError as exc:
        return RedirectTraceResult(
            hops=[],
            final_url=scrub_text(raw_url),
            status_code=None,
            body_preview=b"",
            blocked_reason=str(exc),
        )

    hops: list[RedirectHop] = []
    seen_urls: set[str] = {current_url}
    start_host = (urlparse(current_url).hostname or "").lower()

    client_ctx = (
        http_client_factory()
        if http_client_factory is not None
        else httpx.AsyncClient(
            follow_redirects=False,
            timeout=httpx.Timeout(timeout_seconds),
            headers={"User-Agent": "CyberGuardAI-URLIntel/0.1"},
        )
    )

    async with client_ctx as client:
        for step in range(1, max_redirects + 2):
            try:
                response = await client.get(current_url)
            except Exception as exc:  # noqa: BLE001
                return RedirectTraceResult(
                    hops=hops,
                    final_url=current_url,
                    status_code=None,
                    body_preview=b"",
                    blocked_reason=f"Fetch error: {type(exc).__name__}",
                )

            hop_host = (urlparse(current_url).hostname or "").lower()
            hops.append(
                RedirectHop(
                    step=step,
                    url=scrub_text(current_url),
                    status_code=int(response.status_code),
                    location_host=hop_host,
                    is_cross_domain=(hop_host != start_host),
                )
            )

            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if not location:
                    return RedirectTraceResult(
                        hops=hops,
                        final_url=current_url,
                        status_code=int(response.status_code),
                        body_preview=b"",
                    )
                if step > max_redirects:
                    return RedirectTraceResult(
                        hops=hops,
                        final_url=current_url,
                        status_code=int(response.status_code),
                        body_preview=b"",
                        blocked_reason=f"Redirect cap exceeded ({max_redirects}).",
                    )

                next_url = urljoin(current_url, location)
                if next_url in seen_urls:
                    return RedirectTraceResult(
                        hops=hops,
                        final_url=next_url,
                        status_code=int(response.status_code),
                        body_preview=b"",
                        blocked_reason="Redirect loop detected.",
                    )

                try:
                    current_url = validate_target_ssrf_safe(next_url)
                except UnsafeTargetError as exc:
                    return RedirectTraceResult(
                        hops=hops,
                        final_url=scrub_text(next_url),
                        status_code=int(response.status_code),
                        body_preview=b"",
                        blocked_reason=f"Redirect blocked by SSRF guard: {exc}",
                    )

                seen_urls.add(current_url)
                continue

            return RedirectTraceResult(
                hops=hops,
                final_url=current_url,
                status_code=int(response.status_code),
                body_preview=bytes(response.content[:max_bytes]),
            )

    return RedirectTraceResult(
        hops=hops,
        final_url=current_url,
        status_code=None,
        body_preview=b"",
        blocked_reason=f"Redirect cap exceeded ({max_redirects}).",
    )


def lookup_dns_summary(hostname: str, *, timeout_seconds: float = 3.0) -> DnsRecordSummary:
    """Query A, AAAA, NS, MX, TXT with timeout and graceful unknown fallback."""
    a_recs: list[str] = []
    aaaa_recs: list[str] = []
    ns_recs: list[str] = []
    mx_recs: list[str] = []
    txt_recs: list[str] = []
    notes: list[str] = []

    try:
        import dns.resolver  # type: ignore[import-untyped]

        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout_seconds
        resolver.timeout = timeout_seconds
        for rtype, target in (
            ("A", a_recs),
            ("AAAA", aaaa_recs),
            ("NS", ns_recs),
            ("MX", mx_recs),
            ("TXT", txt_recs),
        ):
            try:
                answers = resolver.resolve(hostname, rtype)
                target.extend(str(r).strip() for r in answers)
            except Exception as exc:  # noqa: BLE001
                notes.append(f"{rtype}:{type(exc).__name__}")
        status = "ok" if (a_recs or aaaa_recs or ns_recs or mx_recs) else "unknown"
        return DnsRecordSummary(
            status=status,
            a_records=a_recs,
            aaaa_records=aaaa_recs,
            ns_records=ns_recs,
            mx_records=mx_recs,
            txt_records=txt_recs,
            note="; ".join(notes),
        )
    except ImportError:
        pass

    # Stdlib fallback for A/AAAA when dnspython is not installed.
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        for info in infos:
            addr = str(info[4][0])
            if ":" in addr and addr not in aaaa_recs:
                aaaa_recs.append(addr)
            elif ":" not in addr and addr not in a_recs:
                a_recs.append(addr)
        if a_recs or aaaa_recs:
            return DnsRecordSummary(
                status="partial",
                a_records=a_recs,
                aaaa_records=aaaa_recs,
                note="dnspython not installed; NS/MX/TXT records unavailable.",
            )
        return DnsRecordSummary(status="unknown", note="No A/AAAA records returned.")
    except Exception as exc:  # noqa: BLE001
        return DnsRecordSummary(status="unknown", note=f"DNS lookup failed: {type(exc).__name__}")


def lookup_rdap_summary(domain: str, *, timeout_seconds: float = 4.0) -> RdapSummary:
    """Query RDAP registration metadata with strict timeout and unknown fallback."""
    if not domain:
        return RdapSummary(status="unknown", note="No registered domain provided.")

    try:
        import httpx

        with httpx.Client(timeout=timeout_seconds, follow_redirects=False) as client:
            resp = client.get(f"https://rdap.org/domain/{domain}")
            if resp.status_code != 200:
                return RdapSummary(
                    status="unknown",
                    domain=domain,
                    note=f"RDAP returned HTTP {resp.status_code}.",
                )
            data = resp.json()

        created_at: str | None = None
        expires_at: str | None = None
        for ev in data.get("events") or []:
            action = str(ev.get("eventAction", "")).lower()
            date_val = str(ev.get("eventDate", ""))
            if action == "registration" and date_val:
                created_at = date_val
            elif action == "expiration" and date_val:
                expires_at = date_val

        age_days: int | None = None
        if created_at:
            try:
                dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                age_days = max(0, (datetime.now(timezone.utc) - dt).days)
            except ValueError:
                pass

        registrar: str | None = None
        for ent in data.get("entities") or []:
            if "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray") or []
                if len(vcard) >= 2 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar = str(item[3])
                            break

        flags = [str(s) for s in (data.get("status") or [])]
        return RdapSummary(
            status="ok",
            domain=domain,
            registrar=registrar,
            created_at=created_at,
            expires_at=expires_at,
            domain_age_days=age_days,
            status_flags=flags,
        )
    except Exception as exc:  # noqa: BLE001
        return RdapSummary(
            status="unknown",
            domain=domain,
            note=f"RDAP lookup failed: {type(exc).__name__}",
        )


def extract_behavior_indicators(
    info: NormalizedUrlInfo,
    body_preview: bytes = b"",
    *,
    tls_issuer: str | None = None,
    tls_days_valid: int | None = None,
) -> UrlBehaviorIndicators:
    """Extract structural URL + HTML behavior cues without ever treating HTTPS as safe."""
    html = body_preview.decode("utf-8", errors="ignore") if body_preview else ""
    form_actions = [scrub_text(match)[:200] for match in _FORM_ACTION_RE.findall(html)[:10]]

    script_hosts: list[str] = []
    for src in _SCRIPT_SRC_RE.findall(html)[:20]:
        parsed = urlparse(urljoin(info.normalized_url, src))
        host = (parsed.hostname or "").lower()
        if host and host != info.ascii_hostname and host not in script_hosts:
            script_hosts.append(host)

    return UrlBehaviorIndicators(
        uses_https=info.uses_https,
        has_punycode=info.has_punycode,
        has_mixed_script=info.has_mixed_script,
        has_ip_literal=info.has_ip_literal,
        has_suspicious_tld=info.has_suspicious_tld,
        has_at_symbol=info.has_at_symbol,
        subdomain_depth=info.subdomain_depth,
        query_secrets_redacted=info.query_secrets_redacted,
        form_actions=form_actions,
        external_script_hosts=script_hosts,
        has_password_input=bool(_PASSWORD_INPUT_RE.search(html)),
        tls_issuer=tls_issuer,
        tls_days_valid=tls_days_valid,
        https_safety_note=HTTPS_SAFETY_NOTE,
    )
