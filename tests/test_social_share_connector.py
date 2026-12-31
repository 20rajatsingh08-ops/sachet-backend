"""Unit tests for unified Social Media Share-to-Check connector (Part 3)."""

from __future__ import annotations

import socket

import pytest

from app.integrations.connectors.registry import get_connector
from app.integrations.connectors.schemas import IntegrationPlatform
from app.integrations.connectors.social_share import (
    FacebookShareConnector,
    InstagramShareConnector,
    UnsafeTargetError,
)


def _mock_public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_getaddrinfo(host: str, port: int, *_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("157.240.22.174", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)


def test_instagram_and_facebook_connectors_registered() -> None:
    ig = get_connector(IntegrationPlatform.INSTAGRAM)
    fb = get_connector(IntegrationPlatform.FACEBOOK)
    assert isinstance(ig, InstagramShareConnector)
    assert isinstance(fb, FacebookShareConnector)


@pytest.mark.asyncio
async def test_instagram_url_routes_to_website_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    _mock_public_dns(monkeypatch)
    connector = InstagramShareConnector()
    item = connector.normalize_payload(
        {
            "shared_url": "https://instagram.com/p/C9ExamplePost",
            "consent_verified": True,
        }
    )
    result = await connector.route_workflow(item)
    assert result.platform == IntegrationPlatform.INSTAGRAM
    assert result.workflow_used == "website_scan"
    assert item.metadata["share_to_check_only"] is True
    assert item.metadata["private_dms_accessed"] is False


@pytest.mark.asyncio
async def test_facebook_caption_scam_routes_to_comms_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mock_public_dns(monkeypatch)
    connector = FacebookShareConnector()
    item = connector.normalize_payload(
        {
            "sender_handle": "@giveaway_official_help",
            "caption": "Claim your cash reward now! Verify account at https://facebook.com/help-fake",
            "consent_verified": True,
        }
    )
    result = await connector.route_workflow(item)
    assert result.platform == IntegrationPlatform.FACEBOOK
    assert result.workflow_used == "comms_scan"
    assert "does not mean safe" in result.reply_text.lower()


@pytest.mark.asyncio
async def test_social_screenshot_handoff_routes_to_media_scan_with_uncertainty() -> None:
    connector = InstagramShareConnector()
    item = connector.normalize_payload(
        {
            "media_refs": ["s3://cyberguard-uploads/user-1/ig-story-screenshot.png"],
            "social_label": "other_social",
            "consent_verified": True,
        }
    )
    result = await connector.route_workflow(item)
    assert result.workflow_used == "media_scan"
    assert item.metadata["social_platform_label"] == "other_social"
    assert any("no single-model verdict" in u.lower() for u in result.unknowns)
    assert any("no single-model verdict" in l.lower() for l in result.limitations)


def test_social_share_rejects_ssrf_internal_and_metadata_urls() -> None:
    connector = FacebookShareConnector()
    for bad_url in (
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://localhost:8000/secret",
    ):
        with pytest.raises(UnsafeTargetError):
            connector.normalize_payload(
                {
                    "shared_url": bad_url,
                    "consent_verified": True,
                }
            )


def test_social_share_rejects_private_dm_and_missing_consent() -> None:
    connector = InstagramShareConnector()
    assert (
        connector.validate_consent(
            {
                "shared_url": "https://instagram.com/p/test",
                "is_private_dm": True,
                "consent_verified": True,
            }
        )
        is False
    )
    assert (
        connector.validate_consent(
            {
                "shared_url": "https://instagram.com/p/test",
                "consent_verified": False,
            }
        )
        is False
    )
