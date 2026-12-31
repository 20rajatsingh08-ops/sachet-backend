"""SMS Protection connector (Android Share-Sheet / explicit-permission / manual paste)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.core.logging import scrub_text
from app.integrations.connectors.base import (
    BaseIntegrationConnector,
    extract_urls,
    log_connector_event,
)
from app.integrations.connectors.dispatcher import dispatch_intake_item
from app.integrations.connectors.registry import register_connector
from app.integrations.connectors.schemas import (
    ConnectorResult,
    IntegrationPlatform,
    NormalizedIntakeItem,
)

SmsSourceMode = Literal["share_sheet", "explicit_permission", "manual_paste"]
_ALLOWED_SOURCE_MODES: set[str] = {
    "share_sheet",
    "explicit_permission",
    "manual_paste",
}

_URL_SHORTENERS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "rb.gy",
    "is.gd",
    "goo.gl",
    "ow.ly",
)

_DELIVERY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "parcel_delivery_lure",
        re.compile(
            r"\b(parcel|package|shipment|courier|delivery|usps|fedex|dhl|ups|indiapost|bluedart)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "reschedule_or_fee_prompt",
        re.compile(
            r"\b(reschedule|re-schedule|redeliver|customs\s*fee|shipping\s*fee|address\s*incomplete|unclaimed\s*parcel)\b",
            re.IGNORECASE,
        ),
    ),
]

_BANKING_KYC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "kyc_or_pan_urgency",
        re.compile(
            r"\b(kyc|pan\s*card|aadhaar|re-?verify|update\s*your\s*(kyc|account|details))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "account_suspension_threat",
        re.compile(
            r"\b(account\s*(suspended|blocked|frozen|locked|deactivated)|will\s*be\s*blocked|within\s*24\s*hours|immediately)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "banking_or_card_lure",
        re.compile(
            r"\b(netbanking|debit\s*card|credit\s*card|upi|bank\s*account|unauthorized\s*transaction)\b",
            re.IGNORECASE,
        ),
    ),
]

_PHONE_RE = re.compile(r"(?:\+?\d[\d\s\-()]{7,16}\d)")
_OTP_CONTEXT_RE = re.compile(
    r"((?:otp|verification\s*code|security\s*code|one[-\s]*time\s*password|passcode|pin)\s*(?:is|:|-)?\s*)(\d{4,8})\b",
    re.IGNORECASE,
)
_OTP_PREFIX_RE = re.compile(
    r"\b(\d{4,8})(\s+(?:is\s+your\s+)?(?:otp|verification\s*code|security\s*code|pin))\b",
    re.IGNORECASE,
)


class SmsIndicatorReport(BaseModel):
    """Deterministic SMS scam indicators and redacted text."""

    delivery_scam_cues: list[str] = Field(default_factory=list)
    banking_kyc_cues: list[str] = Field(default_factory=list)
    extracted_urls: list[str] = Field(default_factory=list)
    callback_numbers: list[str] = Field(default_factory=list)
    sender_anomalies: list[str] = Field(default_factory=list)
    redacted_text: str = ""
    evidence_only_note: str = (
        "SMS indicators and sender-ID anomalies are supporting evidence only, "
        "never confirmed campaign attribution."
    )


def redact_sms_pii(text: str) -> str:
    """Redact OTP codes and phone numbers before any external LLM call or telemetry write."""
    if not text:
        return ""
    masked = _OTP_CONTEXT_RE.sub(r"\1[REDACTED_OTP]", text)
    masked = _OTP_PREFIX_RE.sub(r"[REDACTED_OTP]\2", masked)
    masked = _PHONE_RE.sub("[REDACTED_PHONE]", masked)
    return scrub_text(masked)


def analyze_sms_indicators(text: str, sender: str = "") -> SmsIndicatorReport:
    """Extract deterministic delivery, banking/KYC, URL, and sender-ID cues from SMS text."""
    delivery_cues: list[str] = []
    for label, pattern in _DELIVERY_PATTERNS:
        if pattern.search(text):
            delivery_cues.append(label)

    urls = extract_urls(text)
    if any(short in u.lower() for u in urls for short in _URL_SHORTENERS):
        delivery_cues.append("url_shortener_in_sms")

    banking_cues: list[str] = []
    for label, pattern in _BANKING_KYC_PATTERNS:
        if pattern.search(text):
            banking_cues.append(label)

    raw_phones = [m.strip() for m in _PHONE_RE.findall(text)]
    callback_numbers = list(dict.fromkeys(p for p in raw_phones if len(re.sub(r"\D", "", p)) >= 8))

    sender_anomalies: list[str] = []
    clean_sender = sender.strip()
    lower_text = text.lower()
    if clean_sender:
        if clean_sender.startswith("+") and any(
            kw in lower_text for kw in ("bank", "kyc", "fedex", "dhl", "usps", "customs")
        ):
            sender_anomalies.append(
                "Numeric/international sender used for claimed institutional or courier notice (evidence only)"
            )
        elif re.fullmatch(r"[A-Za-z0-9\-]{3,15}", clean_sender) and any(
            short in u.lower() for u in urls for short in _URL_SHORTENERS
        ):
            sender_anomalies.append(
                "Alphanumeric sender paired with shortened URL (evidence only)"
            )

    return SmsIndicatorReport(
        delivery_scam_cues=list(dict.fromkeys(delivery_cues)),
        banking_kyc_cues=list(dict.fromkeys(banking_cues)),
        extracted_urls=urls,
        callback_numbers=callback_numbers,
        sender_anomalies=sender_anomalies,
        redacted_text=redact_sms_pii(text),
    )


class SmsConnector(BaseIntegrationConnector):
    """Explicit-consent SMS Protection connector (Share-Sheet / permission / manual paste)."""

    platform = IntegrationPlatform.SMS

    def validate_consent(self, payload: dict[str, Any]) -> bool:
        if payload.get("consent_verified") is not True:
            return False
        source_mode = str(payload.get("source_mode", "")).strip()
        if source_mode not in _ALLOWED_SOURCE_MODES:
            return False
        message_text = str(
            payload.get("message_text") or payload.get("text") or ""
        ).strip()
        return bool(message_text)

    def normalize_payload(self, raw_payload: dict[str, Any]) -> NormalizedIntakeItem:
        consent_ok = self.validate_consent(raw_payload)
        sender = str(raw_payload.get("sender_handle") or "").strip()
        raw_text = str(
            raw_payload.get("message_text") or raw_payload.get("text") or ""
        ).strip()
        source_mode = str(raw_payload.get("source_mode") or "manual_paste").strip()
        received_at = str(
            raw_payload.get("received_at") or datetime.now(timezone.utc).isoformat()
        )
        msg_id = str(
            raw_payload.get("external_message_id")
            or f"sms_{abs(hash((sender, received_at))) % 10_000_000}"
        )

        indicators = analyze_sms_indicators(raw_text, sender)

        return NormalizedIntakeItem(
            platform=self.platform,
            external_message_id=msg_id,
            user_id=str(raw_payload["user_id"]) if raw_payload.get("user_id") else None,
            sender_handle=redact_sms_pii(sender) if sender else "",
            sender_display_name="",
            text_content=indicators.redacted_text,
            extracted_urls=indicators.extracted_urls,
            metadata={
                "source_mode": source_mode,
                "delivery_scam_cues": indicators.delivery_scam_cues,
                "banking_kyc_cues": indicators.banking_kyc_cues,
                "callback_number_count": len(indicators.callback_numbers),
                "sender_anomalies": indicators.sender_anomalies,
                "evidence_only_note": indicators.evidence_only_note,
                "consent_policy": "explicit_user_submission_only",
            },
            received_at=received_at,
            consent_verified=consent_ok,
        )

    async def route_workflow(self, item: NormalizedIntakeItem) -> ConnectorResult:
        if not item.consent_verified:
            raise PermissionError(
                "Explicit user consent (consent_verified=True) is required for SMS scanning."
            )

        redacted_item = item.model_copy(
            update={"text_content": redact_sms_pii(item.text_content)}
        )
        result = await dispatch_intake_item(redacted_item)
        unknowns = list(
            dict.fromkeys(
                result.unknowns
                + [
                    "Missing threat-intel match never proves an SMS is safe.",
                ]
            )
        )
        updated = result.model_copy(update={"unknowns": unknowns})
        updated = updated.model_copy(update={"reply_text": self.format_reply(updated)})

        log_connector_event(
            "sms.intake.processed",
            platform=self.platform,
            extra={
                "source_mode": item.metadata.get("source_mode"),
                "risk_level": updated.risk_level,
                "scan_id": updated.scan_id,
            },
        )
        return updated

    def format_reply(self, result: ConnectorResult) -> str:
        conf = (
            f"{round(result.confidence_percent)}% ({result.confidence_band})"
            if result.confidence_percent is not None
            else "Unverified"
        )
        return (
            f"SACHET (SMS Protection)\n"
            f"Risk Level: {result.risk_level.upper()}\n"
            f"Confidence: {conf}\n"
            f"Summary: {result.summary}\n"
            f"Notice: Missing threat-intel match does not mean safe.\n"
            f"Next Step: Do not tap links, share OTPs, or call back numbers until verified directly."
        )


register_connector(IntegrationPlatform.SMS, SmsConnector)
