"""Unit tests for Agent 12 (Chrome Protection) caching, lookalike warnings, and privacy filter."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_fast_path_caching_lookalike_and_query_secret_stripping() -> None:
    pytest.importorskip("pydantic")
    from app.agents.chrome_protection import (
        ChromeProtectionService,
        ExtensionUrlCheckRequest,
    )
    from app.integrations.redis_client import InMemoryCacheClient

    cache = InMemoryCacheClient()
    svc = ChromeProtectionService(cache=cache)

    secret = "sk-live-1234567890abcdefghijklmnop"
    first = svc.check_url(
        "alice",
        ExtensionUrlCheckRequest(url=f"https://micros0ft.com/login?token={secret}&tab=1"),
    )
    assert first.cached is False
    assert first.risk_level == "critical"
    assert first.warning_type == "lookalike"
    assert first.lookalike_target == "microsoft.com"
    assert secret not in first.normalized_url

    # Second call hits Redis fast-path cache.
    second = svc.check_url(
        "alice",
        ExtensionUrlCheckRequest(url=f"https://micros0ft.com/login?token={secret}&tab=1"),
    )
    assert second.cached is True
    assert second.lookalike_target == "microsoft.com"
    assert all("micros0ft" not in k for k in cache._store.keys())  # noqa: SLF001

    # SSRF / internal URL returns unknown cleanly.
    ssrf = svc.check_url("alice", ExtensionUrlCheckRequest(url="http://169.254.169.254/latest/meta-data/"))
    assert ssrf.risk_level == "unknown"
    assert ssrf.warning_type == "ssrf_blocked"


def test_forbidden_payload_rejection_settings_and_rate_limit() -> None:
    pytest.importorskip("pydantic")
    from app.agents.chrome_protection import (
        ChromeProtectionService,
        ExtensionRateLimitError,
        ExtensionSettingsPatch,
        InMemoryExtensionRepository,
        PrivacyBoundaryError,
        sanitize_extension_payload,
    )

    # Rejects password / form_values / page_html when strict_reject=True.
    for bad_key in ("password", "form_values", "page_html", "cookies"):
        with pytest.raises(PrivacyBoundaryError):
            sanitize_extension_payload({"url": "https://example.com", bad_key: "secret-data"})

    # Strips forbidden keys when strict_reject=False.
    cleaned, stripped = sanitize_extension_payload(
        {"url": "https://example.com", "password": "123", "form_values": "abc"},
        strict_reject=False,
    )
    assert "password" not in cleaned and "form_values" not in cleaned
    assert stripped == ["form_values", "password"]

    # Settings persistence + tenant-isolated permissions.
    repo = InMemoryExtensionRepository()
    svc = ChromeProtectionService(repo=repo, rate_limit_per_min=2)
    cfg = svc.get_settings("alice")
    assert cfg.minimum_permissions is True
    patched = svc.patch_settings("alice", ExtensionSettingsPatch(sync_history=True))
    assert patched.sync_history is True
    assert len(repo.get_permissions("alice", requester_id="alice")) == 3
    with pytest.raises(PermissionError):
        repo.get_permissions("alice", requester_id="bob")

    # Strict payload rejection via service.check_url.
    with pytest.raises(PrivacyBoundaryError):
        svc.check_url("alice", {"url": "https://example.com", "password": "secret"})

    # Rate limit enforcement.
    svc.check_url("bob", {"url": "https://example.com"})
    svc.check_url("bob", {"url": "https://example.org"})
    with pytest.raises(ExtensionRateLimitError):
        svc.check_url("bob", {"url": "https://example.net"})
