"""Typed AG-01..AG-12 registry and Free/minimal-cost capability-check helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from app.agents.orchestrator.schemas import InputModality

CostTier = Literal["free_local", "cached_quota", "low_cost_llm", "worker_isolated"]
BudgetMode = Literal["free", "minimal", "standard"]


@dataclass(frozen=True)
class AgentSpec:
    code: str
    name: str
    slug: str
    modalities: tuple[InputModality, ...]
    timeout_ms: int
    cost_tier: CostTier
    quota_group: str
    requires_worker: bool = False
    requires_llm: bool = False
    description: str = ""
    non_goals: str = ""


AGENT_REGISTRY: dict[str, AgentSpec] = {
    "AG-01": AgentSpec(
        code="AG-01",
        name="PhishGuard Agent",
        slug="phish_guard",
        modalities=("email",),
        timeout_ms=5000,
        cost_tier="low_cost_llm",
        quota_group="comms_llm",
        requires_llm=True,
        description="Email/BEC lure heuristics, urgency cues, Reply-To mismatch, SPF/DKIM/DMARC evidence.",
        non_goals="Never treat SPF/DKIM/DMARC pass as proof of trust; never auto-reply/delete emails.",
    ),
    "AG-02": AgentSpec(
        code="AG-02",
        name="URL Detective",
        slug="url_detective",
        modalities=("url", "email", "sms"),
        timeout_ms=6000,
        cost_tier="free_local",
        quota_group="network_safe",
        description="URL normalization, query-secret stripping, redirect-hop tracing, RDAP & lookalike checks.",
        non_goals="Never treat HTTPS as safe; never probe private/RFC1918/.internal hosts.",
    ),
    "AG-03": AgentSpec(
        code="AG-03",
        name="SMS Sentinel",
        slug="sms_sentinel",
        modalities=("sms",),
        timeout_ms=4000,
        cost_tier="free_local",
        quota_group="comms_local",
        description="Smishing templates, short-link extraction, sender spoofing notes, fee/OTP lure scoring.",
        non_goals="Never intercept E2EE chats or claim carrier attestation without provider data.",
    ),
    "AG-04": AgentSpec(
        code="AG-04",
        name="Deepfake Vision",
        slug="deepfake_vision",
        modalities=("media",),
        timeout_ms=20000,
        cost_tier="worker_isolated",
        quota_group="media_sandbox",
        requires_worker=True,
        description="Image EXIF integrity check, pixel/compression heuristics, C2PA provenance presence.",
        non_goals="Never declare an image definitely real/fake from one model.",
    ),
    "AG-05": AgentSpec(
        code="AG-05",
        name="VoiceShield Audio",
        slug="voice_shield",
        modalities=("media",),
        timeout_ms=25000,
        cost_tier="worker_isolated",
        quota_group="media_sandbox",
        requires_worker=True,
        description="Audio format validation, spectral cadence & vocoder smoothing screening.",
        non_goals="Never perform biometric voice-ID profiling or single-model certainty verdicts.",
    ),
    "AG-06": AgentSpec(
        code="AG-06",
        name="Video Verifier",
        slug="video_verifier",
        modalities=("media",),
        timeout_ms=30000,
        cost_tier="worker_isolated",
        quota_group="media_sandbox",
        requires_worker=True,
        description="Keyframe flicker checks, lip-sync alignment cues, container metadata review.",
        non_goals="Never retain raw video past TTL; never claim conclusive authenticity from one detector.",
    ),
    "AG-07": AgentSpec(
        code="AG-07",
        name="Document Inspector",
        slug="doc_inspector",
        modalities=("document",),
        timeout_ms=15000,
        cost_tier="worker_isolated",
        quota_group="doc_sandbox",
        requires_worker=True,
        description="MIME check, double-extension tricks, macro-enabled Office flags, archive warnings.",
        non_goals="Never execute macros/binaries on API host; mark unparsed embedded images as unknown.",
    ),
    "AG-08": AgentSpec(
        code="AG-08",
        name="Prompt Firewall",
        slug="prompt_firewall",
        modalities=("ai_prompt",),
        timeout_ms=4000,
        cost_tier="free_local",
        quota_group="prompt_local",
        description="Instruction-override detection, jailbreak cues, secret-exfiltration heuristics.",
        non_goals="Never claim 100% protection against all novel adversarial prompts.",
    ),
    "AG-09": AgentSpec(
        code="AG-09",
        name="Identity Watch",
        slug="identity_watch",
        modalities=("email", "sms", "ai_prompt"),
        timeout_ms=4000,
        cost_tier="free_local",
        quota_group="identity_local",
        description="Token/session anomaly hints, credential-exposure cues, recovery checklist triggers.",
        non_goals="Never store raw passwords/OTPs or execute automatic account resets.",
    ),
    "AG-10": AgentSpec(
        code="AG-10",
        name="Privacy Redactor",
        slug="privacy_redactor",
        modalities=("url", "email", "sms", "media", "document", "ai_prompt"),
        timeout_ms=3000,
        cost_tier="free_local",
        quota_group="privacy_core",
        description="Mandatory masking of Email, Phone, API Key, Bearer/JWT, Password, SSN, Card PAN.",
        non_goals="Never log or persist unmasked secret values.",
    ),
    "AG-11": AgentSpec(
        code="AG-11",
        name="Intel Correlator",
        slug="intel_correlator",
        modalities=("url", "email", "sms"),
        timeout_ms=6000,
        cost_tier="cached_quota",
        quota_group="threat_intel_api",
        description="Cached lookup across URLhaus/AbuseIPDB/VirusTotal/OTX and pgvector similarity.",
        non_goals="Never interpret no match as safe; surface stale/quota_limited explicitly.",
    ),
    "AG-12": AgentSpec(
        code="AG-12",
        name="Verdict Composer",
        slug="verdict_composer",
        modalities=("url", "email", "sms", "media", "document", "ai_prompt"),
        timeout_ms=5000,
        cost_tier="free_local",
        quota_group="composer_core",
        description="Synthesizes separated RiskSummary, unknowns, limitations, citations, and playbooks.",
        non_goals="Never collapse Risk and Confidence into one number; never execute sensitive actions.",
    ),
}

_PIPELINE_ORDER: dict[InputModality, tuple[str, ...]] = {
    "url": ("AG-10", "AG-02", "AG-11", "AG-12"),
    "email": ("AG-10", "AG-01", "AG-02", "AG-09", "AG-11", "AG-12"),
    "sms": ("AG-10", "AG-03", "AG-02", "AG-09", "AG-11", "AG-12"),
    "media": ("AG-10", "AG-04", "AG-05", "AG-06", "AG-12"),
    "document": ("AG-10", "AG-07", "AG-12"),
    "ai_prompt": ("AG-10", "AG-08", "AG-09", "AG-12"),
}


def get_agent_spec(code: str) -> AgentSpec:
    """Return typed metadata for an agent code (AG-01..AG-12)."""
    normalized = code.strip().upper()
    if normalized not in AGENT_REGISTRY:
        raise KeyError(f"Unknown agent code: {code}")
    return AGENT_REGISTRY[normalized]


def list_agents_for_modality(modality: InputModality) -> list[AgentSpec]:
    """List all agents registered to handle the given input modality."""
    return [AGENT_REGISTRY[code] for code in _PIPELINE_ORDER[modality]]


def can_run_agent(
    code: str,
    *,
    modality: InputModality | None = None,
    budget_mode: BudgetMode = "free",
    workers_available: bool = True,
    external_llm_enabled: bool = False,
) -> tuple[bool, str]:
    """Evaluate capability & Free/minimal-cost budget guardrails for an agent."""
    spec = get_agent_spec(code)
    if modality is not None and modality not in spec.modalities:
        return False, f"{spec.code} does not support modality '{modality}'."
    if spec.requires_worker and not workers_available:
        return False, f"{spec.code} requires isolated worker execution (unavailable)."
    if spec.requires_llm and budget_mode == "free" and not external_llm_enabled:
        return False, f"{spec.code} deferred in free mode without local/enabled LLM."
    return True, "ok"


def plan_pipeline(
    modality: InputModality,
    *,
    budget_mode: BudgetMode = "free",
    workers_available: bool = True,
    external_llm_enabled: bool = False,
) -> tuple[list[AgentSpec], list[tuple[AgentSpec, str]]]:
    """Return (runnable_agents, skipped_agents_with_reasons) for a modality."""
    runnable: list[AgentSpec] = []
    skipped: list[tuple[AgentSpec, str]] = []
    for spec in list_agents_for_modality(modality):
        ok, reason = can_run_agent(
            spec.code,
            modality=modality,
            budget_mode=budget_mode,
            workers_available=workers_available,
            external_llm_enabled=external_llm_enabled,
        )
        if ok:
            runnable.append(spec)
        else:
            skipped.append((spec, reason))
    return runnable, skipped
