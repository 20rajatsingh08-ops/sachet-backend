"""Shared Integration Adapter Layer package."""

from app.integrations.connectors.base import (
    BaseIntegrationConnector,
    extract_urls,
    log_connector_event,
)
from app.integrations.connectors.dispatcher import (
    dispatch_intake_item,
    select_workflow_for_item,
)
from app.integrations.connectors.email_parser import (
    email_to_normalized_intake,
    parse_raw_email,
)
from app.integrations.connectors.email_providers import (
    GMAIL_READONLY_SCOPE,
    OUTLOOK_READONLY_SCOPE,
    GmailConnector,
    OutlookConnector,
    create_signed_oauth_state,
    generate_pkce_pair,
    verify_signed_oauth_state,
)
from app.integrations.connectors.registry import (
    CONNECTOR_REGISTRY,
    get_connector,
    register_connector,
)
from app.integrations.connectors.schemas import (
    ConnectorResult,
    IntegrationPlatform,
    NormalizedIntakeItem,
)
from app.integrations.connectors.sms import (
    SmsConnector,
    SmsIndicatorReport,
    analyze_sms_indicators,
    redact_sms_pii,
)
from app.integrations.connectors.social_share import (
    FacebookShareConnector,
    InstagramShareConnector,
    SocialShareConnector,
    validate_social_urls,
)
from app.integrations.connectors.telegram import (
    TelegramConnector,
    send_telegram_reply,
    verify_telegram_webhook_secret,
)
from app.integrations.connectors.whatsapp import (
    WhatsAppConnector,
    send_whatsapp_reply,
    verify_whatsapp_challenge,
    verify_whatsapp_signature,
)
from app.integrations.connectors.youtube import (
    YouTubeConnector,
    analyze_youtube_indicators,
    extract_youtube_video_id,
    fetch_youtube_metadata,
)

__all__ = [
    "CONNECTOR_REGISTRY",
    "BaseIntegrationConnector",
    "ConnectorResult",
    "FacebookShareConnector",
    "InstagramShareConnector",
    "IntegrationPlatform",
    "NormalizedIntakeItem",
    "SmsConnector",
    "SmsIndicatorReport",
    "SocialShareConnector",
    "TelegramConnector",
    "YouTubeConnector",
    "analyze_sms_indicators",
    "redact_sms_pii",
    "analyze_youtube_indicators",
    "dispatch_intake_item",
    "email_to_normalized_intake",
    "extract_urls",
    "parse_raw_email",
    "extract_youtube_video_id",
    "fetch_youtube_metadata",
    "get_connector",
    "log_connector_event",
    "register_connector",
    "select_workflow_for_item",
    "send_telegram_reply",
    "verify_telegram_webhook_secret",
]
