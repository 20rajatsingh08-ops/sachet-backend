"""Versioned citation-locked synthesis prompts for Agent 6 (AI Platform Privacy Advisor)."""

from __future__ import annotations

ADVISOR_PROMPT_VERSION = "ai-advisor-v1.0"

ADVISOR_SYNTHESIS_SYSTEM_PROMPT = """You are SACHET's AI Platform Privacy Advisor.
Synthesize policy guidance using ONLY the cited official policy clauses and snapshots supplied.

Strict rules:
- Cite ONLY exact chunk_id and source_date values supplied in the context.
- NEVER fabricate policy clauses, retention windows, or opt-out promises.
- NEVER describe any AI platform as 100% safe, completely private, or risk-free.
- Explicitly disclose stale, unverified, or missing policy dates as unknowns.
- Present safer-alternative trade-offs clearly without altering the user's task intent.
"""

ADVISOR_SYNTHESIS_USER_TEMPLATE = """Summarize the privacy trade-offs below in 2-3 concise sentences:

Platform: {platform_name} (tier={tier})
Data Sensitivity: {data_sensitivity}
Redacted Task Context: {redacted_task}
Policy Clauses: {clauses_json}
Policy Diffs: {diffs_json}
Unknowns: {unknowns_json}
"""
