"""Integration tests for Part 3 API endpoints (SMS, Social Share, Correlations, Status)."""

from __future__ import annotations

import socket

import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints import integrations_part3
from app.core.security import AuthenticatedUser, get_current_user
from app.main import app


def test_part3_sms_social_correlations_and_status(monkeypatch: pytest.MonkeyPatch) -> None:
    integrations_part3._CORRELATION_REPO._candidates.clear()
    integrations_part3._CORRELATION_REPO._saved.clear()

    def _fake_getaddrinfo(host: str, port: int, *_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("157.240.22.174", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    current_uid = {"id": "user-part3-a"}
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        user_id=current_uid["id"],
        email="usera@example.com",
        role="user",
        workspace_id="ws-part3",
        raw_claims_sub=current_uid["id"],
    )
    try:
        client = TestClient(app)

        # 1. SMS unconsented rejected
        bad_sms = client.post(
            "/api/v1/integrations/sms/intake",
            json={
                "sender_handle": "+15550001111",
                "message_text": "Parcel delayed https://scam-link.example/pay",
                "source_mode": "share_sheet",
                "consent_verified": False,
            },
        )
        assert bad_sms.status_code == 403

        # 2. Consented SMS intake redacts OTP/phone & extracts indicators
        sms_resp = client.post(
            "/api/v1/integrations/sms/intake",
            json={
                "sender_handle": "+15550102030",
                "message_text": "URGENT KYC blocked! Pay at https://scam-link.example/kyc OTP 847291",
                "source_mode": "share_sheet",
                "consent_verified": True,
            },
        )
        assert sms_resp.status_code == 200
        sms_data = sms_resp.json()
        assert sms_data["workflow_used"] == "comms_scan"
        assert "847291" not in sms_data["indicators"]["redacted_text"]
        assert "[REDACTED_OTP]" in sms_data["indicators"]["redacted_text"]

        # 3. Social share rejects SSRF
        ssrf_resp = client.post(
            "/api/v1/integrations/social/share",
            json={
                "platform": "instagram",
                "shared_url": "http://169.254.169.254/latest/meta-data/",
                "consent_verified": True,
            },
        )
        assert ssrf_resp.status_code == 400

        # 4. Social share with overlapping domain links with SMS in AG-08
        soc_resp = client.post(
            "/api/v1/integrations/social/share",
            json={
                "platform": "facebook",
                "shared_url": "https://scam-link.example/giveaway",
                "caption": "Win reward now",
                "sender_handle": "@fb_giveaway",
                "consent_verified": True,
            },
        )
        assert soc_resp.status_code == 200
        soc_data = soc_resp.json()
        assert soc_data["share_to_check_only"] is True
        assert soc_data["scraping_performed"] is False
        assert set(soc_data["correlation_hits"]["matched_platforms"]) == {"facebook", "sms"}

        # 5. GET /correlations returns user-scoped correlations
        corr_resp = client.get("/api/v1/integrations/correlations")
        assert corr_resp.status_code == 200
        corr_data = corr_resp.json()
        assert corr_data["status"] == "complete"
        assert corr_data["relationship_label"] == "possible_relationship"
        assert set(corr_data["matched_platforms"]) == {"facebook", "sms"}

        # 6. Cross-user isolation: another user sees no correlations
        current_uid["id"] = "user-part3-b"
        corr_b = client.get("/api/v1/integrations/correlations")
        assert corr_b.status_code == 200
        assert corr_b.json()["status"] == "unknown"
        assert corr_b.json()["matched_platforms"] == []

        # 7. Connector status includes all 6 integration areas (8 platforms)
        st = client.get("/api/v1/integrations/connectors/status")
        assert st.status_code == 200
        platforms = {c["platform"] for c in st.json()}
        assert {
            "telegram",
            "youtube",
            "gmail",
            "outlook",
            "whatsapp",
            "sms",
            "instagram",
            "facebook",
        }.issubset(platforms)
    finally:
        app.dependency_overrides.clear()
