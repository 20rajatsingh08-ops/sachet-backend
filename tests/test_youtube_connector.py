"""Unit tests for the YouTube Link & Scam Analyzer connector."""

from __future__ import annotations

import asyncio

from app.integrations.connectors import get_connector
from app.integrations.connectors.youtube import (
    YouTubeConnector,
    analyze_youtube_indicators,
    extract_youtube_video_id,
    fetch_youtube_metadata,
)


def test_extract_youtube_video_id_valid_and_ssrf_rejected() -> None:
    assert extract_youtube_video_id("https://www.youtube.com/watch?v=dQw4w9WgXcQ") == "dQw4w9WgXcQ"
    assert extract_youtube_video_id("https://youtu.be/dQw4w9WgXcQ") == "dQw4w9WgXcQ"
    assert extract_youtube_video_id("https://youtube.com/shorts/AbCdEf12345") == "AbCdEf12345"
    assert extract_youtube_video_id("https://www.youtube.com/live/LiveId_9988") == "LiveId_9988"

    # SSRF / spoofed hostnames must be rejected
    assert extract_youtube_video_id("https://youtube.com.evil.com/watch?v=dQw4w9WgXcQ") is None
    assert extract_youtube_video_id("https://127.0.0.1/watch?v=dQw4w9WgXcQ") is None
    assert extract_youtube_video_id("file:///etc/passwd") is None
    assert extract_youtube_video_id("https://evil-youtube.com/shorts/AbCdEf12345") is None


def test_giveaway_keyword_detection_and_external_link_extraction() -> None:
    indicators = analyze_youtube_indicators(
        title="LIVE Crypto Doubling Giveaway — Claim Your Reward Now!",
        description=(
            "Send BTC and claim bonus at https://bit.ly/claim-btc-now or "
            "message us on WhatsApp via https://t.me/crypto_support_help. "
            "Original stream: https://www.youtube.com/watch?v=dQw4w9WgXcQ"
        ),
    )
    assert "https://bit.ly/claim-btc-now" in indicators.shortener_urls
    assert "https://t.me/crypto_support_help" in indicators.contact_bait_urls
    assert "https://www.youtube.com/watch?v=dQw4w9WgXcQ" not in indicators.external_urls
    assert "fake_giveaway" in indicators.scam_cues
    assert "claim_reward_lure" in indicators.scam_cues
    assert "contact_bait" in indicators.scam_cues


def test_offline_no_key_fallback_and_connector_routing() -> None:
    meta = asyncio.run(fetch_youtube_metadata("dQw4w9WgXcQ", api_key=""))
    assert meta.live_fetched is False
    assert any("not configured" in u.lower() for u in meta.unknowns)

    connector = get_connector("youtube")
    assert isinstance(connector, YouTubeConnector)

    item = connector.normalize_payload(
        {
            "url": "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "title": "Crypto Giveaway",
            "description": "Claim reward at https://bit.ly/fake-drop",
            "consent_verified": True,
        }
    )
    result = asyncio.run(connector.route_workflow(item))
    assert result.workflow_used in {"website_scan", "comms_scan"}
    assert any("not configured" in u.lower() for u in result.unknowns)
    assert any("never proves safety" in lim.lower() for lim in result.limitations)
