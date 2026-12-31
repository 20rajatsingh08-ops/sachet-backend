"""Unit tests for the official Telegram Bot API connector."""

from __future__ import annotations

import asyncio

from app.integrations.connectors.telegram import (
    TELEGRAM_HELP_MESSAGE,
    TELEGRAM_START_MESSAGE,
    TelegramConnector,
    send_telegram_reply,
    verify_telegram_webhook_secret,
)


def test_verify_telegram_webhook_secret_constant_time() -> None:
    assert verify_telegram_webhook_secret("my-secret-123", "my-secret-123") is True
    assert verify_telegram_webhook_secret("wrong-secret", "my-secret-123") is False
    assert verify_telegram_webhook_secret(None, "my-secret-123") is False
    assert verify_telegram_webhook_secret("anything", "") is False


def test_telegram_privacy_group_chatter_ignored_and_commands_handled() -> None:
    connector = TelegramConnector(bot_username="cyberguard_bot")

    group_chatter = {
        "update_id": 100,
        "message": {
            "message_id": 10,
            "chat": {"id": -100123, "type": "supergroup"},
            "from": {"id": 11, "username": "bob", "first_name": "Bob"},
            "text": "Hey everyone, what is for lunch?",
        },
    }
    assert connector.validate_consent(group_chatter) is False
    assert connector.normalize_payload(group_chatter).consent_verified is False

    start_payload = {
        "message": {
            "message_id": 11,
            "chat": {"id": 55, "type": "private"},
            "from": {"id": 55, "username": "alice"},
            "text": "/start",
        }
    }
    assert connector.handle_command_text(start_payload) == TELEGRAM_START_MESSAGE

    help_payload = {
        "message": {
            "message_id": 12,
            "chat": {"id": 55, "type": "private"},
            "from": {"id": 55, "username": "alice"},
            "text": "/help",
        }
    }
    assert connector.handle_command_text(help_payload) == TELEGRAM_HELP_MESSAGE


def test_telegram_check_command_routes_and_formats_reply() -> None:
    connector = TelegramConnector()
    check_payload = {
        "message": {
            "message_id": 13,
            "chat": {"id": -100999, "type": "group"},
            "from": {"id": 77, "username": "alice"},
            "text": "/check https://micros0ft-verify.example/login",
        }
    }
    item = connector.normalize_payload(check_payload)
    assert item.consent_verified is True
    assert item.extracted_urls == ["https://micros0ft-verify.example/login"]

    result = asyncio.run(connector.route_workflow(item))
    reply = connector.format_reply(result)
    assert "Risk Level:" in reply
    assert "Confidence:" in reply
    assert "Missing threat-intel match does not mean safe." in reply
    assert "is 100% safe" not in reply.lower()
    assert "guaranteed safe" not in reply.lower()

    dry_run = asyncio.run(send_telegram_reply(chat_id=77, text=reply, bot_token=""))
    assert dry_run["ok"] is True
    assert dry_run["dry_run"] is True


def test_telegram_webhook_endpoints_and_security_controls() -> None:
    from fastapi.testclient import TestClient

    from app.core.config import Settings, get_settings
    from app.core.security import AuthenticatedUser, get_current_user
    from app.main import app

    app.dependency_overrides[get_settings] = lambda: Settings(
        app_env="test",
        telegram_bot_token="",
        telegram_webhook_secret="tg-hook-secret-xyz",
        telegram_bot_username="cyberguard_bot",
    )
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        user_id="tg-status-user",
        email="tg@example.test",
        role="analyst",
        workspace_id="ws-1",
        raw_claims_sub="tg-status-user",
    )
    client = TestClient(app)

    try:
        # 1. Status endpoint never leaks token or secret
        st = client.get("/api/v1/integrations/telegram/status")
        assert st.status_code == 200
        st_json = st.json()
        assert st_json["webhook_secret_set"] is True
        assert st_json["privacy_mode"] == "user_submitted_only"
        assert "tg-hook-secret-xyz" not in str(st_json)

        # 2. Invalid webhook secret -> 403
        bad = client.post(
            "/api/v1/integrations/telegram/webhook",
            headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"},
            json={"update_id": 9001, "message": {"message_id": 1, "chat": {"id": 1, "type": "private"}, "text": "/start"}},
        )
        assert bad.status_code == 403

        # 3. /start and /help replies
        headers = {"X-Telegram-Bot-Api-Secret-Token": "tg-hook-secret-xyz"}
        r_start = client.post(
            "/api/v1/integrations/telegram/webhook",
            headers=headers,
            json={"update_id": 9002, "message": {"message_id": 2, "chat": {"id": 10, "type": "private"}, "text": "/start"}},
        )
        assert r_start.status_code == 200
        assert r_start.json()["status"] == "command_replied"

        r_help = client.post(
            "/api/v1/integrations/telegram/webhook",
            headers=headers,
            json={"update_id": 9003, "message": {"message_id": 3, "chat": {"id": 10, "type": "private"}, "text": "/help"}},
        )
        assert r_help.status_code == 200
        assert r_help.json()["status"] == "command_replied"

        # 4. Forwarded phishing message with URL routed to comms_scan
        r_phish = client.post(
            "/api/v1/integrations/telegram/webhook",
            headers=headers,
            json={
                "update_id": 9004,
                "message": {
                    "message_id": 4,
                    "chat": {"id": 10, "type": "private"},
                    "from": {"id": 10, "username": "alice"},
                    "forward_date": 1700000000,
                    "text": "URGENT: Verify bank at https://micros0ft-verify.example/pay",
                },
            },
        )
        assert r_phish.status_code == 200
        phish_json = r_phish.json()
        assert phish_json["status"] == "processed"
        assert phish_json["workflow_used"] == "comms_scan"
        assert phish_json["replied"] is True

        # 5. Duplicate update_id replay ignored
        r_dup = client.post(
            "/api/v1/integrations/telegram/webhook",
            headers=headers,
            json={
                "update_id": 9004,
                "message": {
                    "message_id": 4,
                    "chat": {"id": 10, "type": "private"},
                    "text": "duplicate retry",
                },
            },
        )
        assert r_dup.status_code == 200
        assert r_dup.json()["status"] == "duplicate_ignored"
        assert r_dup.json()["replied"] is False

        # 6. Unrelated group chatter without /check ignored
        r_group = client.post(
            "/api/v1/integrations/telegram/webhook",
            headers=headers,
            json={
                "update_id": 9005,
                "message": {
                    "message_id": 5,
                    "chat": {"id": -100777, "type": "supergroup"},
                    "from": {"id": 22, "username": "bob"},
                    "text": "Random group chatter without /check",
                },
            },
        )
        assert r_group.status_code == 200
        assert r_group.json()["status"] == "ignored_no_consent"
        assert r_group.json()["replied"] is False
    finally:
        app.dependency_overrides.clear()
