"""Integration tests for Part 1 connector API endpoints (YouTube, status, disconnect)."""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.core.security import AuthenticatedUser, get_current_user
from app.main import app


def test_part1_endpoints_require_auth_in_production() -> None:
    app.dependency_overrides[get_settings] = lambda: Settings(
        app_env="production",
        use_mock_ai=False,
    )
    try:
        client = TestClient(app)
        assert client.post("/api/v1/integrations/youtube/analyze", json={"url": "https://youtu.be/dQw4w9WgXcQ"}).status_code == 401
        assert client.get("/api/v1/integrations/connectors/status").status_code == 401
        assert client.post("/api/v1/integrations/telegram/disconnect").status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_youtube_analyze_status_and_disconnect_audit_safety(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        user_id="part1-user-1",
        email="alice@example.test",
        role="analyst",
        workspace_id="ws-1",
        raw_claims_sub="part1-user-1",
    )
    app.dependency_overrides[get_settings] = lambda: Settings(
        app_env="test",
        telegram_bot_token="secret-tg-token-never-exposed",
        youtube_api_key="",
    )
    client = TestClient(app)

    try:
        # 1. Spoofed YouTube URL rejected with 400
        spoofed = client.post(
            "/api/v1/integrations/youtube/analyze",
            json={"url": "https://youtube.com.evil.com/watch?v=dQw4w9WgXcQ"},
        )
        assert spoofed.status_code == 400

        # 2. Happy path with manual_description fallback
        ok = client.post(
            "/api/v1/integrations/youtube/analyze",
            json={
                "url": "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                "include_description_scan": True,
                "manual_description": "Crypto giveaway! Claim reward at https://bit.ly/fake-drop",
            },
        )
        assert ok.status_code == 200
        data = ok.json()
        assert data["video_id"] == "dQw4w9WgXcQ"
        assert data["metadata_source"] == "manual_input"
        assert "https://bit.ly/fake-drop" in data["external_urls"]
        assert "fake_giveaway" in data["scam_indicators"]
        assert data["scan_id"]

        # 3. Connector status returns cards without exposing secrets
        st = client.get("/api/v1/integrations/connectors/status")
        assert st.status_code == 200
        cards = st.json()
        assert {"telegram", "youtube"}.issubset({c["platform"] for c in cards})
        assert "secret-tg-token-never-exposed" not in str(cards)
        for card in cards:
            assert card["consent_required"] is True
            assert "privacy_scope" in card
            assert "setup_docs_key" in card

        # 4. Disconnect revokes consent and logs safely
        disc = client.post("/api/v1/integrations/telegram/disconnect")
        assert disc.status_code == 200
        assert disc.json()["disconnected"] is True
        assert disc.json()["consent_revoked"] is True

        log_blob = " ".join(
            rec.getMessage() + " " + str(getattr(rec, "extra_fields", {}))
            for rec in caplog.records
        )
        assert "secret-tg-token-never-exposed" not in log_blob
        assert "alice@example.test" not in log_blob
    finally:
        app.dependency_overrides.clear()
