"""Unit tests for Agent 1 (URL & Website Intelligence) Phase 1 tools and service."""

from __future__ import annotations

import asyncio
import re
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HEX_COLOR_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")


def test_normalize_url_idna_homograph_and_secret_scrubbing() -> None:
    pytest.importorskip("pydantic")
    from app.agents.url_intelligence.tools import normalize_url_safe
    from app.integrations.safe_fetcher import UnsafeTargetError

    # Cyrillic 'а' (\u0430) mixed with Latin "pple.com" -> homograph + punycode.
    info = normalize_url_safe(
        "https://user:pass@\u0430pple.com:443/login?token=sk-live-secret123456&tab=home"
    )
    assert info.has_punycode is True
    assert info.has_mixed_script is True
    assert info.has_at_symbol is True
    assert info.uses_https is True
    assert info.query_secrets_redacted == 1
    assert "sk-live-secret123456" not in info.normalized_url
    assert "user:pass" not in info.normalized_url
    assert "xn--" in info.normalized_url

    with pytest.raises(UnsafeTargetError):
        normalize_url_safe("file:///etc/passwd")
    with pytest.raises(UnsafeTargetError):
        normalize_url_safe("javascript:alert(1)")


def test_ssrf_blocks_loopback_rfc1918_ipv6_ula_link_local_and_metadata() -> None:
    pytest.importorskip("pydantic")
    from app.agents.url_intelligence.tools import (
        is_blocked_ip_strict,
        validate_target_ssrf_safe,
    )
    from app.integrations.safe_fetcher import UnsafeTargetError

    for ip in (
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.10",
        "169.254.169.254",
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ):
        assert is_blocked_ip_strict(ip) is True, f"Expected blocked IP: {ip}"

    assert is_blocked_ip_strict("93.184.216.34") is False

    for bad_url in (
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://service.internal/secret",
        "http://[::1]:8000/",
        "http://[fd00::1]/",
        "http://[fe80::1]/",
    ):
        with pytest.raises(UnsafeTargetError):
            validate_target_ssrf_safe(bad_url)


def test_redirect_loop_cap_and_internal_redirect_blocking(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("pydantic")
    pytest.importorskip("httpx")
    from app.agents.url_intelligence import tools as tools_mod

    # Mock DNS validation so tests run deterministically offline while still blocking private IPs.
    monkeypatch.setattr(
        tools_mod,
        "validate_target_ssrf_safe",
        lambda url, resolve_dns=True: url
        if "169.254.169.254" not in url and "127.0.0.1" not in url
        else (_ for _ in ()).throw(tools_mod.UnsafeTargetError("Blocked internal target")),
    )

    def make_client(responses: dict[str, tuple[int, dict[str, str], bytes]]):  # type: ignore[no-untyped-def]
        @asynccontextmanager
        async def _factory():  # type: ignore[no-untyped-def]
            class FakeClient:
                async def get(self, url: str):  # type: ignore[no-untyped-def]
                    code, hdrs, body = responses[url]
                    return SimpleNamespace(status_code=code, headers=hdrs, content=body)

            yield FakeClient()

        return _factory

    # 1. Redirect loop detection.
    loop_res = asyncio.run(
        tools_mod.trace_redirects_safe(
            "https://a.example/1",
            http_client_factory=make_client(
                {
                    "https://a.example/1": (302, {"location": "https://b.example/2"}, b""),
                    "https://b.example/2": (302, {"location": "https://a.example/1"}, b""),
                }
            ),
        )
    )
    assert loop_res.blocked_reason == "Redirect loop detected."
    assert len(loop_res.hops) == 2

    # 2. Redirect cap enforcement.
    cap_res = asyncio.run(
        tools_mod.trace_redirects_safe(
            "https://r.example/0",
            max_redirects=2,
            http_client_factory=make_client(
                {
                    "https://r.example/0": (301, {"location": "https://r.example/1"}, b""),
                    "https://r.example/1": (301, {"location": "https://r.example/2"}, b""),
                    "https://r.example/2": (301, {"location": "https://r.example/3"}, b""),
                }
            ),
        )
    )
    assert cap_res.blocked_reason is not None and "cap exceeded" in cap_res.blocked_reason.lower()

    # 3. Redirect to cloud metadata IP MUST be blocked.
    ssrf_redir = asyncio.run(
        tools_mod.trace_redirects_safe(
            "https://evil.example/start",
            http_client_factory=make_client(
                {
                    "https://evil.example/start": (
                        302,
                        {"location": "http://169.254.169.254/latest/meta-data/"},
                        b"",
                    ),
                }
            ),
        )
    )
    assert ssrf_redir.blocked_reason is not None and "ssrf" in ssrf_redir.blocked_reason.lower()


def test_dns_rdap_fallback_behavior_and_service() -> None:
    pytest.importorskip("pydantic")
    from app.agents.url_intelligence.schemas import HTTPS_SAFETY_NOTE, UrlScanInput
    from app.agents.url_intelligence.service import UrlIntelligenceService
    from app.agents.url_intelligence.tools import (
        extract_behavior_indicators,
        lookup_dns_summary,
        lookup_rdap_summary,
        normalize_url_safe,
    )

    dns = lookup_dns_summary("nonexistent.invalid", timeout_seconds=0.5)
    assert dns.status == "unknown"

    rdap = lookup_rdap_summary("nonexistent.invalid", timeout_seconds=0.5)
    assert rdap.status == "unknown"

    info = normalize_url_safe("http://example.com/login")
    behavior = extract_behavior_indicators(
        info,
        b'<form action="https://collect.example/post"><input type="password"></form>'
        b'<script src="https://cdn.other.example/app.js"></script>',
    )
    assert behavior.has_password_input is True
    assert behavior.form_actions == ["https://collect.example/post"]
    assert behavior.external_script_hosts == ["cdn.other.example"]
    assert behavior.https_safety_note == HTTPS_SAFETY_NOTE

    svc = UrlIntelligenceService()
    ssrf_out = asyncio.run(
        svc.analyze(UrlScanInput(url="http://169.254.169.254/latest/meta-data/"))
    )
    assert ssrf_out.status == "unknown"
    assert ssrf_out.risk_signal is None
    assert ssrf_out.confidence is None
    assert HTTPS_SAFETY_NOTE in ssrf_out.limitations

    # Confirm zero hardcoded hex colors in agent package.
    pkg_dir = ROOT / "app/agents/url_intelligence"
    for py_file in pkg_dir.glob("*.py"):
        assert HEX_COLOR_RE.search(py_file.read_text(encoding="utf-8")) is None
