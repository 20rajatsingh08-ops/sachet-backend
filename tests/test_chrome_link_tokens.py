"""Unit and API tests for Chrome extension link-token & revoke endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.core.security import AuthenticatedUser, get_current_user
from app.main import app
from app.services.chrome_link_tokens import chrome_link_service


def test_chrome_link_endpoints_require_auth_when_unauthenticated() -> None:
    app.dependency_overrides[get_settings] = lambda: Settings(
        app_env="production",
        use_mock_ai=False,
        supabase_jwks_url="https://example.supabase.co/auth/v1/.well-known/jwks.json",
    )
    client = TestClient(app)
    try:
        r1 = client.post("/api/v1/integrations/chrome/link-token")
        r2 = client.post("/api/v1/integrations/chrome/revoke")
        assert r1.status_code == 401
        assert r2.status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_chrome_link_token_scope_and_revoke_lifecycle() -> None:
    app.dependency_overrides[get_settings] = lambda: Settings(
        app_env="test",
        use_mock_ai=False,
        supabase_jwks_url="https://example.supabase.co/auth/v1/.well-known/jwks.json",
    )
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        user_id="chrome-link-user-1",
        email="chrome@example.test",
        role="analyst",
        workspace_id="ws-1",
        raw_claims_sub="chrome-link-user-1",
    )
    client = TestClient(app)

    try:
        # 1. Issue short-lived scoped token
        resp = client.post(
            "/api/v1/integrations/chrome/link-token",
            json={"ttl_hours": 24},
        )
        assert resp.status_code == 200
        data = resp.json()
        token = data["token"]
        assert token.startswith("cg_ext_")
        assert data["scope"] == "extension:scan"
        assert "expires_at" in data

        # Raw token is never stored in vault records or audit logs
        for rec in chrome_link_service._vault._records.values():
            assert rec.encrypted_secret != token
        for entry in chrome_link_service._vault.audit_logs:
            assert token not in str(entry)

        # Remove dashboard user override so extension & non-extension routes test real token auth
        app.dependency_overrides.pop(get_current_user, None)

        # 2. Token works on allowed extension routes
        ext_settings = client.get(
            "/api/v1/extension/settings",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert ext_settings.status_code == 200

        ext_check = client.post(
            "/api/v1/extension/check-url",
            headers={"Authorization": f"Bearer {token}"},
            json={"url": "https://example.com", "source": "manual-test"},
        )
        assert ext_check.status_code == 200

        # 3. Scoped extension token is rejected on non-extension routes
        dash = client.get(
            "/api/v1/dashboard",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert dash.status_code == 401

        # 4. Revoke token as authenticated dashboard user
        app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
            user_id="chrome-link-user-1",
            email="chrome@example.test",
            role="analyst",
            workspace_id="ws-1",
            raw_claims_sub="chrome-link-user-1",
        )
        rev = client.post("/api/v1/integrations/chrome/revoke")
        assert rev.status_code == 200
        assert rev.json()["revoked"] is True

        # 5. Token stops working immediately after revoke
        app.dependency_overrides.pop(get_current_user, None)
        ext_after = client.post(
            "/api/v1/extension/check-url",
            headers={"Authorization": f"Bearer {token}"},
            json={"url": "https://example.com", "source": "manual-test"},
        )
        assert ext_after.status_code == 401
    finally:
        app.dependency_overrides.clear()
