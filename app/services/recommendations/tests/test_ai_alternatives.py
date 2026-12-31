"""Tests for AI Platform Alternative Flow (Step 3 of 4)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_confidential_sensitivity_filters_consumer_tiers_and_redacts_handoff(
    caplog: pytest.LogCaptureFixture,
) -> None:
    pytest.importorskip("pydantic")
    from app.services.recommendations import (
        NO_100_SAFE_AI_NOTE,
        AiAlternativeRequest,
        recommend_ai_alternatives,
    )

    secret = "sk-live-1234567890abcdefghijklmnop"
    email = "cfo@company.example"

    caplog.set_level("INFO")
    bundle = recommend_ai_alternatives(
        AiAlternativeRequest(
            task_id="ai-alt-1",
            selected_platform="consumer-chat-optout",
            selected_tier="consumer",
            intended_task_summary=f"Summarize Q4 audit for {email}",
            raw_prompt_or_document=f"Analyze billing key {secret} for {email}",
            data_sensitivity="confidential",
            has_uploaded_files=True,
        )
    )

    assert bundle.selected_platform_status == "known"
    assert bundle.recommendation.no_ai_platform_is_100_percent_safe is True
    assert NO_100_SAFE_AI_NOTE in bundle.recommendation.limitations
    assert bundle.recommendation.ai_alternatives
    assert all(alt.tier == "enterprise" for alt in bundle.recommendation.ai_alternatives)
    assert all(alt.never_100_percent_safe is True for alt in bundle.recommendation.ai_alternatives)
    assert all(row.retrieved_at for row in bundle.policy_comparisons)
    assert any("uploaded files" in u.lower() for u in bundle.recommendation.unknowns)

    # Redacted handoff ready, with ZERO raw secrets anywhere in output or logs!
    assert bundle.handoff.ready_to_copy is True
    assert bundle.handoff.entity_count >= 2
    serialized = json.dumps(bundle.model_dump())
    assert secret not in serialized
    assert email not in serialized
    assert secret not in caplog.text
    assert email not in caplog.text


def test_missing_policy_returns_unknown_status_with_curated_alternatives() -> None:
    pytest.importorskip("pydantic")
    from app.services.recommendations import (
        AiAlternativeRequest,
        recommend_ai_alternatives,
    )

    bundle = recommend_ai_alternatives(
        AiAlternativeRequest(
            task_id="ai-alt-unk",
            selected_platform="brand-new-unknown-ai",
            selected_tier="consumer",
            intended_task_summary="Draft public blog post",
            data_sensitivity="regulated",
        )
    )

    assert bundle.selected_platform_status == "unknown"
    assert any("no verified policy record" in u.lower() for u in bundle.recommendation.unknowns)
    assert all(alt.tier == "enterprise" for alt in bundle.recommendation.ai_alternatives)
