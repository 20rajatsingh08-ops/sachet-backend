"""Provider-independent LLM gateway with mandatory pre-LLM redaction and fallback routing."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.telemetry import telemetry_tracer
from app.services.redaction_guard import RedactionGuard, RedactionResult, redaction_guard

logger = get_logger("cyberguard.llm_gateway")

_ABSOLUTE_SAFETY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b100%\s*(?:safe|secure|guaranteed|accurate)\b", re.IGNORECASE),
    re.compile(r"\bguaranteed\s+(?:safe|secure|authentic)\b", re.IGNORECASE),
    re.compile(r"\bcompletely\s+risk[- ]free\b", re.IGNORECASE),
)

ABSOLUTE_SAFETY_DISCLAIMER = (
    "No AI platform, scan, or single model can guarantee 100% safety or certainty."
)


class LLMGatewayError(RuntimeError):
    """Raised when all configured LLM providers fail or produce invalid output."""


@dataclass(frozen=True)
class TokenUsage:
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_cost_usd: float = 0.0


@dataclass(frozen=True)
class ProviderRawOutput:
    provider: str
    model: str
    text: str
    input_tokens: int = 0
    output_tokens: int = 0
    cost_per_1k_input_usd: float = 0.0
    cost_per_1k_output_usd: float = 0.0


@dataclass(frozen=True)
class LLMRequest:
    system_prompt: str
    user_prompt: str
    expect_json: bool = False
    max_tokens: int = 512
    temperature: float = 0.0
    timeout_seconds: float = 10.0


@dataclass(frozen=True)
class LLMResponse:
    provider: str
    model: str
    content: str
    parsed_json: dict[str, Any] | None
    usage: TokenUsage
    redaction: RedactionResult
    fallback_used: bool
    attempts: int
    partial_analysis: bool = False
    unknowns: tuple[str, ...] = field(default_factory=tuple)
    warnings: tuple[str, ...] = field(default_factory=tuple)
    limitations: tuple[str, ...] = field(default_factory=lambda: (ABSOLUTE_SAFETY_DISCLAIMER,))


@dataclass(frozen=True)
class BudgetGuardConfig:
    max_tokens_per_scan: int = 4096
    max_cost_per_scan_usd: float = 0.05
    max_daily_tokens: int = 100_000
    max_daily_cost_usd: float = 1.00


class CircuitBreaker:
    """Per-provider circuit breaker preventing repeated calls to unhealthy endpoints."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_timeout_seconds: float = 30.0,
    ) -> None:
        self.failure_threshold = max(1, failure_threshold)
        self.recovery_timeout_seconds = max(0.1, recovery_timeout_seconds)
        self._failures: dict[str, int] = {}
        self._opened_at: dict[str, float] = {}

    def is_open(self, provider_name: str) -> bool:
        opened_ts = self._opened_at.get(provider_name)
        if opened_ts is None:
            return False
        if (time.monotonic() - opened_ts) >= self.recovery_timeout_seconds:
            self._opened_at.pop(provider_name, None)
            self._failures[provider_name] = 0
            return False
        return True

    def record_failure(self, provider_name: str) -> bool:
        count = self._failures.get(provider_name, 0) + 1
        self._failures[provider_name] = count
        if count >= self.failure_threshold:
            self._opened_at[provider_name] = time.monotonic()
            return True
        return False

    def record_success(self, provider_name: str) -> None:
        self._failures[provider_name] = 0
        self._opened_at.pop(provider_name, None)


class LLMProviderAdapter(Protocol):
    name: str
    model: str

    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        expect_json: bool,
        max_tokens: int,
        temperature: float,
        timeout_seconds: float,
    ) -> ProviderRawOutput: ...


class MockLLMAdapter:
    """Zero-cost deterministic mock adapter for Free/dev/test mode."""

    def __init__(self, name: str = "mock", model: str = "cyberguard-mock-v1") -> None:
        self.name = name
        self.model = model

    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        expect_json: bool,
        max_tokens: int,
        temperature: float,
        timeout_seconds: float,
    ) -> ProviderRawOutput:
        _ = (system_prompt, max_tokens, temperature, timeout_seconds)
        in_tokens = max(1, len(user_prompt.split()))
        if expect_json:
            payload = {
                "summary": "Heuristic preview based on redacted input only.",
                "confidence": "moderate",
                "unknowns": ["Live external model inference disabled (mock mode)."],
                "limitations": [ABSOLUTE_SAFETY_DISCLAIMER],
            }
            text = json.dumps(payload)
        else:
            text = "Heuristic preview completed on redacted input. Corroborate independently."
        out_tokens = max(1, len(text.split()))
        return ProviderRawOutput(
            provider=self.name,
            model=self.model,
            text=text,
            input_tokens=in_tokens,
            output_tokens=out_tokens,
            cost_per_1k_input_usd=0.0,
            cost_per_1k_output_usd=0.0,
        )


class OpenAICompatibleAdapter:
    """Calls local Ollama/vLLM or low-cost OpenAI-compatible HTTP endpoints via httpx."""

    def __init__(
        self,
        *,
        name: str,
        base_url: str,
        model: str,
        api_key: str = "",
        cost_per_1k_input_usd: float = 0.0,
        cost_per_1k_output_usd: float = 0.0,
    ) -> None:
        self.name = name
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._api_key = api_key
        self._cost_in = cost_per_1k_input_usd
        self._cost_out = cost_per_1k_output_usd

    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        expect_json: bool,
        max_tokens: int,
        temperature: float,
        timeout_seconds: float,
    ) -> ProviderRawOutput:
        import httpx

        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        body: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        if expect_json:
            body["response_format"] = {"type": "json_object"}

        with httpx.Client(timeout=timeout_seconds) as client:
            resp = client.post(f"{self.base_url}/chat/completions", headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()

        choices = data.get("choices") or []
        text = str(choices[0]["message"]["content"]) if choices else ""
        usage = data.get("usage") or {}
        return ProviderRawOutput(
            provider=self.name,
            model=self.model,
            text=text,
            input_tokens=int(usage.get("prompt_tokens", max(1, len(user_prompt.split())))),
            output_tokens=int(usage.get("completion_tokens", max(1, len(text.split())))),
            cost_per_1k_input_usd=self._cost_in,
            cost_per_1k_output_usd=self._cost_out,
        )


def _sanitize_overclaims(text: str) -> tuple[str, list[str]]:
    warnings: list[str] = []
    cleaned = text
    for pattern in _ABSOLUTE_SAFETY_PATTERNS:
        if pattern.search(cleaned):
            cleaned = pattern.sub("not guaranteed safe", cleaned)
            warnings.append("Absolute safety overclaim neutralized in model output.")
    return cleaned, warnings


def _estimate_cost(raw: ProviderRawOutput) -> float:
    in_cost = (raw.input_tokens / 1000.0) * raw.cost_per_1k_input_usd
    out_cost = (raw.output_tokens / 1000.0) * raw.cost_per_1k_output_usd
    return round(in_cost + out_cost, 6)


def _extract_json_object(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```(?:json)?\s*|\s*```$", "", stripped, flags=re.IGNORECASE).strip()
    parsed = json.loads(stripped)
    if not isinstance(parsed, dict):
        raise ValueError("Expected top-level JSON object from LLM.")
    return parsed


class LLMGateway:
    """Routes redacted prompts across ordered providers with circuit breaker, caps & fallback."""

    def __init__(
        self,
        providers: Sequence[LLMProviderAdapter],
        *,
        guard: RedactionGuard | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        budget: BudgetGuardConfig | None = None,
        max_retries_per_provider: int = 0,
        backoff_seconds: float = 0.02,
        deterministic_fallback_on_failure: bool = False,
    ) -> None:
        if not providers:
            raise ValueError("LLMGateway requires at least one provider adapter.")
        self._providers = list(providers)
        self._guard = guard or redaction_guard
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self.budget = budget or BudgetGuardConfig()
        self.max_retries_per_provider = max(0, max_retries_per_provider)
        self.backoff_seconds = max(0.0, backoff_seconds)
        self.deterministic_fallback_on_failure = deterministic_fallback_on_failure
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self.total_cost_usd = 0.0
        self._daily_date = datetime.now(timezone.utc).date().isoformat()
        self.daily_tokens = 0
        self.daily_cost_usd = 0.0

    def _roll_daily_window(self) -> None:
        today = datetime.now(timezone.utc).date().isoformat()
        if today != self._daily_date:
            self._daily_date = today
            self.daily_tokens = 0
            self.daily_cost_usd = 0.0

    def _deterministic_degraded_response(
        self,
        *,
        request: LLMRequest,
        sys_redaction: RedactionResult,
        user_redaction: RedactionResult,
        attempts: int,
        reason: str,
        latency_ms: float,
    ) -> LLMResponse:
        mock = MockLLMAdapter(name="deterministic_fallback")
        raw = mock.generate(
            system_prompt=sys_redaction.sanitized_text,
            user_prompt=user_redaction.sanitized_text,
            expect_json=request.expect_json,
            max_tokens=request.max_tokens,
            temperature=request.temperature,
            timeout_seconds=request.timeout_seconds,
        )
        parsed = _extract_json_object(raw.text) if request.expect_json else None
        telemetry_tracer.record_provider_call(
            latency_ms=latency_ms,
            fallback_used=True,
            estimated_cost_usd=0.0,
        )
        return LLMResponse(
            provider=raw.provider,
            model=raw.model,
            content=raw.text,
            parsed_json=parsed,
            usage=TokenUsage(input_tokens=0, output_tokens=0, estimated_cost_usd=0.0),
            redaction=user_redaction,
            fallback_used=True,
            attempts=attempts,
            partial_analysis=True,
            unknowns=(reason,),
            warnings=(reason,),
        )

    def invoke(
        self,
        request: LLMRequest,
        *,
        json_validator: Callable[[dict[str, Any]], Any] | None = None,
    ) -> LLMResponse:
        t0 = time.monotonic()
        self._roll_daily_window()

        # Mandatory pre-LLM redaction on BOTH system and user prompts.
        sys_redaction = self._guard.redact(request.system_prompt)
        user_redaction = self._guard.redact(request.user_prompt)

        # Hard fail-closed check before crossing any provider boundary.
        self._guard.assert_no_raw_secrets(sys_redaction.sanitized_text)
        self._guard.assert_no_raw_secrets(user_redaction.sanitized_text)
        if get_settings().app_env == "production":
            redaction_guard.assert_no_raw_secrets(sys_redaction.sanitized_text)
            redaction_guard.assert_no_raw_secrets(user_redaction.sanitized_text)

        approx_in_tokens = len(sys_redaction.sanitized_text.split()) + len(
            user_redaction.sanitized_text.split()
        )
        if (
            (approx_in_tokens + request.max_tokens) > self.budget.max_tokens_per_scan
            or self.daily_tokens >= self.budget.max_daily_tokens
            or self.daily_cost_usd >= self.budget.max_daily_cost_usd
        ):
            return self._deterministic_degraded_response(
                request=request,
                sys_redaction=sys_redaction,
                user_redaction=user_redaction,
                attempts=0,
                reason="Per-scan or daily LLM budget cap reached; degraded to deterministic local fallback.",
                latency_ms=(time.monotonic() - t0) * 1000.0,
            )

        errors: list[str] = []
        attempts = 0

        for idx, provider in enumerate(self._providers):
            if self.circuit_breaker.is_open(provider.name):
                errors.append(f"{provider.name}:CircuitOpen")
                continue

            for retry_idx in range(self.max_retries_per_provider + 1):
                attempts += 1
                try:
                    raw = provider.generate(
                        system_prompt=sys_redaction.sanitized_text,
                        user_prompt=user_redaction.sanitized_text,
                        expect_json=request.expect_json,
                        max_tokens=request.max_tokens,
                        temperature=request.temperature,
                        timeout_seconds=request.timeout_seconds,
                    )

                    safe_text, warnings = _sanitize_overclaims(raw.text)
                    parsed_json: dict[str, Any] | None = None
                    if request.expect_json:
                        parsed_json = _extract_json_object(safe_text)
                        if json_validator is not None:
                            json_validator(parsed_json)

                    cost = _estimate_cost(raw)
                    if cost > self.budget.max_cost_per_scan_usd:
                        return self._deterministic_degraded_response(
                            request=request,
                            sys_redaction=sys_redaction,
                            user_redaction=user_redaction,
                            attempts=attempts,
                            reason="Per-scan cost cap exceeded; degraded to deterministic fallback.",
                            latency_ms=(time.monotonic() - t0) * 1000.0,
                        )

                    self.circuit_breaker.record_success(provider.name)
                    usage = TokenUsage(
                        input_tokens=raw.input_tokens,
                        output_tokens=raw.output_tokens,
                        estimated_cost_usd=cost,
                    )
                    self.total_input_tokens += usage.input_tokens
                    self.total_output_tokens += usage.output_tokens
                    self.total_cost_usd = round(
                        self.total_cost_usd + usage.estimated_cost_usd, 6
                    )
                    self.daily_tokens += usage.input_tokens + usage.output_tokens
                    self.daily_cost_usd = round(
                        self.daily_cost_usd + usage.estimated_cost_usd, 6
                    )

                    latency_ms = (time.monotonic() - t0) * 1000.0
                    telemetry_tracer.record_provider_call(
                        latency_ms=latency_ms,
                        fallback_used=idx > 0,
                        estimated_cost_usd=usage.estimated_cost_usd,
                    )

                    logger.info(
                        "llm.invoke.ok",
                        extra={
                            "extra_fields": {
                                "provider": raw.provider,
                                "model": raw.model,
                                "input_tokens": usage.input_tokens,
                                "output_tokens": usage.output_tokens,
                                "estimated_cost_usd": usage.estimated_cost_usd,
                                "redacted_count": user_redaction.total_count
                                + sys_redaction.total_count,
                                "fallback_used": idx > 0,
                            }
                        },
                    )
                    return LLMResponse(
                        provider=raw.provider,
                        model=raw.model,
                        content=safe_text,
                        parsed_json=parsed_json,
                        usage=usage,
                        redaction=user_redaction,
                        fallback_used=idx > 0,
                        attempts=attempts,
                        warnings=tuple(warnings),
                    )
                except Exception as exc:  # noqa: BLE001
                    err_name = type(exc).__name__
                    errors.append(f"{provider.name}:{err_name}")
                    self.circuit_breaker.record_failure(provider.name)
                    logger.warning(
                        "llm.invoke.fallback",
                        extra={
                            "extra_fields": {
                                "provider": provider.name,
                                "error": err_name,
                                "attempt": attempts,
                            }
                        },
                    )
                    if retry_idx < self.max_retries_per_provider and self.backoff_seconds > 0:
                        time.sleep(self.backoff_seconds * (retry_idx + 1))

        if self.deterministic_fallback_on_failure:
            return self._deterministic_degraded_response(
                request=request,
                sys_redaction=sys_redaction,
                user_redaction=user_redaction,
                attempts=attempts,
                reason=f"External providers unavailable ({', '.join(errors)}); partial analysis via deterministic fallback.",
                latency_ms=(time.monotonic() - t0) * 1000.0,
            )

        raise LLMGatewayError(f"All LLM providers failed: {', '.join(errors)}")


def build_default_gateway(settings: Any | None = None) -> LLMGateway:
    """Build gateway aligned with Free/minimal-cost Hybrid routing rules."""
    if settings is None:
        from app.core.config import get_settings

        settings = get_settings()

    providers: list[LLMProviderAdapter] = []
    if getattr(settings, "use_mock_ai", True):
        providers.append(MockLLMAdapter())
        return LLMGateway(providers)

    if getattr(settings, "open_weight_base_url", ""):
        providers.append(
            OpenAICompatibleAdapter(
                name="local_open_weight",
                base_url=settings.open_weight_base_url,
                model="llama3.1:8b",
            )
        )
    if getattr(settings, "openai_api_key", ""):
        providers.append(
            OpenAICompatibleAdapter(
                name="openai_low_cost",
                base_url="https://api.openai.com/v1",
                model="gpt-4o-mini",
                api_key=settings.openai_api_key,
                cost_per_1k_input_usd=0.00015,
                cost_per_1k_output_usd=0.0006,
            )
        )

    # Safe fallback so the app fails gracefully to mock preview if no keys exist.
    if not providers:
        providers.append(MockLLMAdapter(name="mock_fallback"))
    return LLMGateway(
        providers,
        max_retries_per_provider=1,
        deterministic_fallback_on_failure=True,
    )
