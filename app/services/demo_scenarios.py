"""Curated, explicitly labeled simulated demo scenarios (non-live, zero history writes)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

DEMO_SIMULATED_LABEL = "Demo Scenarios (Simulated / Non-Live)"

ALL_12_AGENT_NAMES: tuple[tuple[str, str], ...] = (
    ("AG-01", "URL & Website Intelligence"),
    ("AG-02", "Communication Threat Detection"),
    ("AG-03", "Digital Identity Protection"),
    ("AG-04", "Media Authenticity"),
    ("AG-05", "Privacy Guardian"),
    ("AG-06", "AI Platform Privacy Advisor"),
    ("AG-07", "Historical Threat Intelligence"),
    ("AG-08", "Cross-Channel Correlation"),
    ("AG-09", "Risk Assessment"),
    ("AG-10", "Explanation & Recommendation"),
    ("AG-11", "Incident Response"),
    ("AG-12", "Chrome Protection"),
)


class DemoAgentStep(BaseModel):
    code: str
    name: str
    status: Literal["complete", "skipped", "unknown"]
    durationMs: int
    summary: str


class DemoScenarioSummary(BaseModel):
    id: str
    title: str
    modality: Literal["url", "email", "ai_prompt", "media", "incident"]
    badge: str = DEMO_SIMULATED_LABEL
    simulated: Literal[True] = True
    description: str


class DemoReplayResult(BaseModel):
    id: str
    title: str
    modality: Literal["url", "email", "ai_prompt", "media", "incident"]
    description: str = ""
    badge: str = DEMO_SIMULATED_LABEL
    simulated: Literal[True] = True
    doesNotTouchHistory: Literal[True] = True
    targetPreview: str
    riskLevel: Literal["critical", "high", "medium", "low", "unknown"]
    confidencePercent: float | None
    confidenceBand: Literal["high", "moderate", "low", "unverified"]
    summary: str
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    highlights: list[str] = Field(default_factory=list)
    agentSteps: list[DemoAgentStep] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)


def _build_steps(active_notes: dict[str, tuple[Literal["complete", "skipped", "unknown"], int, str]]) -> list[DemoAgentStep]:
    steps: list[DemoAgentStep] = []
    for code, name in ALL_12_AGENT_NAMES:
        if code in active_notes:
            st, dur, msg = active_notes[code]
        else:
            st, dur, msg = ("skipped", 0, f"{name} not required for this modality.")
        steps.append(DemoAgentStep(code=code, name=name, status=st, durationMs=dur, summary=msg))
    return steps


DEMO_SCENARIOS: dict[str, DemoReplayResult] = {
    "demo-phishing-url": DemoReplayResult(
        id="demo-phishing-url",
        title="Phishing URL + Lookalike Domain",
        modality="url",
        description="Simulates homograph domain detection behind HTTPS with official brand alternative.",
        targetPreview="https://micros0ft-verify.example/login?token=[REDACTED]",
        riskLevel="critical",
        confidencePercent=95.0,
        confidenceBand="high",
        summary="Simulated homograph domain ('micros0ft') impersonating microsoft.com behind a valid DV HTTPS certificate.",
        unknowns=[
            "Post-login JavaScript payload was not executed in a live browser.",
            "Simulated scenario: no live network or DNS query was performed.",
        ],
        limitations=[
            "HTTPS encryption alone never proves a website is trustworthy.",
            "Demo Scenarios (Simulated / Non-Live) — does not write to user history.",
        ],
        highlights=[
            "Official alternative: https://account.microsoft.com/",
            "Query secret parameter stripped prior to analysis.",
        ],
        agentSteps=_build_steps(
            {
                "AG-01": ("complete", 95, "Detected homograph '0' for 'o' and stripped query token."),
                "AG-03": ("complete", 60, "Brand similarity match against microsoft.com."),
                "AG-07": ("complete", 110, "Matched simulated lookalike phishing indicator."),
                "AG-09": ("complete", 45, "Risk=Critical (91/100) | Confidence=95% (High)."),
                "AG-10": ("complete", 80, "Recommended official Microsoft portal."),
                "AG-12": ("complete", 25, "Chrome banner rule triggered for lookalike domain."),
            }
        ),
    ),
    "demo-bec-email": DemoReplayResult(
        id="demo-bec-email",
        title="BEC Email with SPF/DKIM/DMARC Evidence",
        modality="email",
        description="Demonstrates why passing SPF/DKIM/DMARC is supporting evidence only when Reply-To mismatches.",
        targetPreview="From: ceo-office@vendor-billing.example | Reply-To: urgent-wire@external.example",
        riskLevel="high",
        confidencePercent=84.0,
        confidenceBand="high",
        summary="Urgent wire-transfer lure with Reply-To domain mismatch despite SPF=pass and DKIM=pass.",
        unknowns=[
            "Upstream mail relaycompromise status is unknown.",
        ],
        limitations=[
            "SPF, DKIM, and DMARC are treated as supporting evidence only — never proof of trustworthiness.",
        ],
        highlights=[
            "SPF: pass (evidence only) | DKIM: pass (evidence only) | Reply-To mismatch flagged.",
        ],
        agentSteps=_build_steps(
            {
                "AG-02": ("complete", 85, "Flagged urgent wire coercion cues + Reply-To mismatch."),
                "AG-03": ("complete", 70, "Display-name impersonation cue detected."),
                "AG-07": ("complete", 90, "No threat-feed hit (no-match != safe)."),
                "AG-08": ("complete", 55, "Possible link to prior invoice-lure pattern."),
                "AG-09": ("complete", 40, "Risk=High | Confidence=84%."),
                "AG-10": ("complete", 75, "Advised out-of-band phone verification before any payment."),
            }
        ),
    ),
    "demo-pii-prompt": DemoReplayResult(
        id="demo-pii-prompt",
        title="PII-Heavy AI Prompt + Redaction Diff",
        modality="ai_prompt",
        description="Shows Agent 5 redacting API keys and emails before Agent 6 policy comparison.",
        targetPreview="Rotate [REDACTED_API_KEY] and notify [REDACTED_EMAIL] before deploy.",
        riskLevel="high",
        confidencePercent=97.0,
        confidenceBand="high",
        summary="Detected 1 live-style API key and 1 email address; masked locally prior to AI platform comparison.",
        unknowns=[
            "Whether downstream team pasted the raw prompt elsewhere cannot be verified.",
        ],
        limitations=[
            "No AI platform is 100% safe for unredacted secrets.",
        ],
        highlights=[
            "Redaction diff: sk-live-*** -> [REDACTED_API_KEY], alice@*** -> [REDACTED_EMAIL]",
        ],
        agentSteps=_build_steps(
            {
                "AG-05": ("complete", 35, "Masked 2 sensitive entities locally (zero raw secret export)."),
                "AG-06": ("complete", 65, "Filtered out consumer training-by-default AI tiers."),
                "AG-09": ("complete", 30, "Risk=High (unredacted draft) | Confidence=97%."),
                "AG-10": ("complete", 50, "Generated sanitized prompt handoff for Enterprise ZDR / Local LLM."),
            }
        ),
        extra={
            "beforePreview": "Rotate sk-live-demo000000000001 and notify alice@example.test",
            "afterPreview": "Rotate [REDACTED_API_KEY] and notify [REDACTED_EMAIL]",
        },
    ),
    "demo-uncertain-media": DemoReplayResult(
        id="demo-uncertain-media",
        title="Uncertain Compressed Media Frame",
        modality="media",
        description="Demonstrates honest uncertainty: compressed video frame returns unknown instead of fake certainty.",
        targetPreview="simulated_clip_reencoded_720p.mp4 (hash: demo_media_04)",
        riskLevel="unknown",
        confidencePercent=42.0,
        confidenceBand="low",
        summary="Re-encoded container stripped EXIF/C2PA provenance; single-model signals remain inconclusive.",
        unknowns=[
            "Original camera/C2PA provenance metadata was stripped during social re-encoding.",
            "Audio track was absent; lip-sync verification could not run.",
        ],
        limitations=[
            "No media file can be declared definitely real or definitely fake from a single model.",
        ],
        highlights=[
            "Preserves explicit Risk=Unknown and Low Confidence (42%).",
        ],
        agentSteps=_build_steps(
            {
                "AG-04": ("unknown", 140, "Metadata stripped; multi-frame signal inconclusive (42%)."),
                "AG-09": ("complete", 35, "Preserved Unknown risk tier due to missing provenance."),
                "AG-10": ("complete", 45, "Advised independent source corroboration."),
            }
        ),
    ),
    "demo-incident-playbook": DemoReplayResult(
        id="demo-incident-playbook",
        title="Exposed Credential Incident Playbook",
        modality="incident",
        description="Stepwise containment & recovery checklist with human-approval enforcement.",
        targetPreview="Incident: Exposed repository API token (Simulated)",
        riskLevel="critical",
        confidencePercent=92.0,
        confidenceBand="high",
        summary="Generated 4-step manual containment playbook; zero automatic account or financial actions executed.",
        unknowns=[
            "Access logs from external third-party integrations were not attached.",
        ],
        limitations=[
            "SACHET never executes automatic password resets, session revocations, or payments.",
        ],
        highlights=[
            "Step 1 (Human Approval Required): Revoke exposed token at https://github.com/settings/security",
            "Step 2 (Human Approval Required): Rotate dependent service credentials and audit access logs.",
        ],
        agentSteps=_build_steps(
            {
                "AG-05": ("complete", 30, "Masked exposed token pattern in incident summary."),
                "AG-09": ("complete", 40, "Risk=Critical | Confidence=92%."),
                "AG-10": ("complete", 55, "Attached official vendor security portal link."),
                "AG-11": ("complete", 50, "Built 4-step human-approved recovery playbook."),
            }
        ),
    ),
}


def list_demo_scenarios() -> list[DemoScenarioSummary]:
    return [
        DemoScenarioSummary(
            id=item.id,
            title=item.title,
            modality=item.modality,
            description=item.description,
        )
        for item in DEMO_SCENARIOS.values()
    ]


def get_demo_replay(scenario_id: str) -> DemoReplayResult | None:
    return DEMO_SCENARIOS.get(scenario_id)
