"""YouTube Link & Scam Analyzer connector implementing BaseIntegrationConnector."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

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

_ALLOWED_YOUTUBE_HOSTS = frozenset(
    {"youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be", "www.youtu.be"}
)
_VIDEO_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,20}$")

_URL_SHORTENERS = frozenset(
    {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at"}
)
_CONTACT_BAIT_HOSTS = frozenset({"t.me", "telegram.me", "wa.me", "chat.whatsapp.com"})

_SCAM_PHRASE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fake_giveaway", re.compile(r"\b(?:giveaway|airdrop|double your crypto|crypto doubling)\b", re.I)),
    ("claim_reward_lure", re.compile(r"\b(?:claim (?:your )?reward|claim bonus|free (?:btc|eth|usdt|sol))\b", re.I)),
    ("contact_bait", re.compile(r"\b(?:message us on whatsapp|telegram support|dm on telegram)\b", re.I)),
    ("seed_or_wallet_lure", re.compile(r"\b(?:seed phrase|connect wallet|verify wallet)\b", re.I)),
)


def extract_youtube_video_id(raw_url: str) -> str | None:
    """Strictly parse YouTube video IDs from allowlisted hosts only (SSRF-safe)."""
    try:
        parsed = urlparse(raw_url.strip())
    except Exception:
        return None

    if parsed.scheme.lower() not in {"http", "https"}:
        return None

    host = (parsed.hostname or "").lower().rstrip(".")
    if host not in _ALLOWED_YOUTUBE_HOSTS:
        return None

    path = parsed.path.strip("/")
    candidate: str | None = None

    if host in {"youtu.be", "www.youtu.be"}:
        candidate = path.split("/", 1)[0] if path else None
    elif path == "watch":
        candidate = parse_qs(parsed.query).get("v", [None])[0]
    elif path.startswith("shorts/") or path.startswith("live/"):
        parts = path.split("/")
        candidate = parts[1] if len(parts) >= 2 else None

    if candidate and _VIDEO_ID_RE.match(candidate):
        return candidate
    return None


@dataclass(frozen=True)
class YouTubeMetadata:
    video_id: str | None
    title: str = ""
    description: str = ""
    channel_title: str = ""
    published_at: str = ""
    tags: list[str] = field(default_factory=list)
    live_fetched: bool = False
    unknowns: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class YouTubeScamIndicators:
    external_urls: list[str] = field(default_factory=list)
    shortener_urls: list[str] = field(default_factory=list)
    contact_bait_urls: list[str] = field(default_factory=list)
    scam_cues: list[str] = field(default_factory=list)
    unknowns: list[str] = field(default_factory=list)


async def fetch_youtube_metadata(
    video_id: str | None,
    api_key: str = "",
    *,
    timeout_seconds: float = 6.0,
) -> YouTubeMetadata:
    """Fetch public snippet via YouTube Data API v3 or return explicit offline unknown."""
    if not video_id:
        return YouTubeMetadata(
            video_id=None,
            unknowns=["Invalid or non-YouTube URL; video metadata could not be fetched."],
        )

    clean_key = api_key.strip()
    if not clean_key:
        return YouTubeMetadata(
            video_id=video_id,
            unknowns=[
                "Live YouTube metadata API is not configured (YOUTUBE_API_KEY unset); "
                "only the submitted URL and provided text were analyzed."
            ],
        )

    endpoint = "https://www.googleapis.com/youtube/v3/videos"
    try:
        async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
            resp = await client.get(
                endpoint,
                params={"part": "snippet", "id": video_id, "key": clean_key},
            )
            if resp.status_code == 403:
                return YouTubeMetadata(
                    video_id=video_id,
                    unknowns=["YouTube Data API quota exceeded or forbidden (HTTP 403)."],
                )
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        log_connector_event(
            "youtube.metadata_fetch_failed",
            platform=IntegrationPlatform.YOUTUBE,
            extra={"video_id": video_id, "error_type": type(exc).__name__},
        )
        return YouTubeMetadata(
            video_id=video_id,
            unknowns=[f"YouTube metadata fetch failed ({type(exc).__name__})."],
        )

    items = data.get("items") or []
    if not items:
        return YouTubeMetadata(
            video_id=video_id,
            unknowns=["YouTube video snippet not found or unavailable."],
        )

    snippet = items[0].get("snippet") or {}
    return YouTubeMetadata(
        video_id=video_id,
        title=str(snippet.get("title", "")),
        description=str(snippet.get("description", "")),
        channel_title=str(snippet.get("channelTitle", "")),
        published_at=str(snippet.get("publishedAt", "")),
        tags=[str(t) for t in (snippet.get("tags") or [])[:15]],
        live_fetched=True,
    )


def analyze_youtube_indicators(
    title: str,
    description: str,
) -> YouTubeScamIndicators:
    """Extract external URLs, shorteners, contact-bait, and giveaway/crypto cues."""
    combined = f"{title}\n{description}".strip()
    urls = extract_urls(combined)

    external_urls: list[str] = []
    shortener_urls: list[str] = []
    contact_bait_urls: list[str] = []

    for u in urls:
        host = (urlparse(u).hostname or "").lower().rstrip(".")
        if host in _ALLOWED_YOUTUBE_HOSTS:
            continue
        external_urls.append(u)
        if host in _URL_SHORTENERS:
            shortener_urls.append(u)
        if host in _CONTACT_BAIT_HOSTS:
            contact_bait_urls.append(u)

    scam_cues: list[str] = []
    for label, pattern in _SCAM_PHRASE_PATTERNS:
        if pattern.search(combined):
            scam_cues.append(label)

    unknowns: list[str] = []
    if not scam_cues and not external_urls:
        unknowns.append(
            "No scam cues or external links found in available text; "
            "absence of matches never proves a video is safe."
        )

    return YouTubeScamIndicators(
        external_urls=external_urls,
        shortener_urls=shortener_urls,
        contact_bait_urls=contact_bait_urls,
        scam_cues=scam_cues,
        unknowns=unknowns,
    )


class YouTubeConnector(BaseIntegrationConnector):
    """YouTube link & scam analyzer connector."""

    platform = IntegrationPlatform.YOUTUBE

    def __init__(self, *, api_key: str = "") -> None:
        self.api_key = api_key

    def validate_consent(self, payload: dict[str, Any]) -> bool:
        return bool(payload.get("consent_verified", True)) and bool(
            payload.get("url") or payload.get("text")
        )

    def normalize_payload(self, raw_payload: dict[str, Any]) -> NormalizedIntakeItem:
        raw_url = str(raw_payload.get("url", "")).strip()
        title = str(raw_payload.get("title", "")).strip()
        description = str(raw_payload.get("description", "")).strip()
        video_id = extract_youtube_video_id(raw_url) if raw_url else None

        text = "\n".join(part for part in (title, description, raw_url) if part)
        urls = [raw_url] if (raw_url and video_id) else []
        urls.extend(extract_urls(description))

        return NormalizedIntakeItem(
            platform=self.platform,
            external_message_id=video_id or str(raw_payload.get("id", "yt_0")),
            user_id=str(raw_payload["user_id"]) if raw_payload.get("user_id") else None,
            sender_handle=str(raw_payload.get("channel_title", "")),
            text_content=text,
            extracted_urls=urls,
            metadata={"video_id": video_id or "", "raw_url_valid": video_id is not None},
            consent_verified=self.validate_consent(raw_payload),
        )

    async def route_workflow(self, item: NormalizedIntakeItem) -> ConnectorResult:
        raw_url = item.extracted_urls[0] if item.extracted_urls else ""
        video_id = extract_youtube_video_id(raw_url) if raw_url else None
        meta = await fetch_youtube_metadata(video_id, self.api_key)
        indicators = analyze_youtube_indicators(
            meta.title or item.text_content,
            meta.description,
        )

        # Dispatch through SACHET workflows (AG-01/AG-07/AG-09/AG-10, plus AG-02 if scam cues exist).
        enriched_item = item.model_copy(
            update={
                "extracted_urls": indicators.external_urls or item.extracted_urls,
                "text_content": "\n".join(
                    p for p in (meta.title, meta.description, item.text_content) if p
                ),
            }
        )
        result = await dispatch_intake_item(enriched_item)
        merged_unknowns = list(
            dict.fromkeys(result.unknowns + meta.unknowns + indicators.unknowns)
        )
        return result.model_copy(
            update={
                "unknowns": merged_unknowns,
                "summary": (
                    f"{result.summary} (cues={len(indicators.scam_cues)}, "
                    f"external_links={len(indicators.external_urls)})"
                ),
            }
        )

    def format_reply(self, result: ConnectorResult) -> str:
        return result.reply_text


register_connector(IntegrationPlatform.YOUTUBE, YouTubeConnector)
