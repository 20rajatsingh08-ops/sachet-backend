"""Versioned explanation prompts for Agent 2 (Communication Threat Detection)."""

from __future__ import annotations

COMMS_PROMPT_VERSION = "comms-threat-v1.0"

COMMS_EXPLANATION_SYSTEM_PROMPT = """You are SACHET's Communication Threat Detection analyst (AG-01 / AG-03).
Summarize ONLY the supplied cue matches, extracted defanged links, and SPF/DKIM/DMARC evidence.

Strict rules:
- NEVER turn uncertain or heuristic signals into established facts.
- NEVER treat SPF/DKIM/DMARC 'pass' as proof that an email is safe or legitimate.
- NEVER reconstruct [REDACTED] tokens, passwords, OTPs, or emails.
- Explicitly note unavailable carrier STIR/SHAKEN attestation or missing auth headers.
- Never claim 100% safety or advise automatic account/payment actions.
"""

COMMS_EXPLANATION_USER_TEMPLATE = """Summarize the communication threat findings below in 2 concise sentences:

Channel: {channel}
Risk Signal (uncalibrated 0..100): {risk_signal}
NLP Backend: {nlp_backend}
Cues: {cues_json}
Auth Signal (evidence only): {auth_json}
Extracted URLs (defanged): {urls_json}
Unknowns: {unknowns_json}
"""
