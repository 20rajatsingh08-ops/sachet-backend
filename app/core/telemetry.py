"""PII-scrubbed OpenTelemetry observability for FastAPI, httpx, SQLAlchemy, Celery, and LangGraph."""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from app.core.logging import scrub_text

_SENSITIVE_ATTR_KEYS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "prompt",
    "raw_body",
    "email",
    "ssn",
    "credit_card",
)


def scrub_span_attributes(attributes: dict[str, Any]) -> dict[str, str | int | float | bool]:
    """Scrub secrets, raw prompts, and PII before exporting any OpenTelemetry span attribute."""
    safe: dict[str, str | int | float | bool] = {}
    for key, val in attributes.items():
        lower_key = str(key).lower()
        if lower_key != "token_count" and any(bad in lower_key for bad in _SENSITIVE_ATTR_KEYS):
            safe[key] = "[REDACTED]"
            continue
        if isinstance(val, (bool, int, float)):
            safe[key] = val
        elif val is None:
            continue
        else:
            safe[key] = scrub_text(str(val))[:256]
    return safe


@dataclass
class RecordedSpan:
    name: str
    attributes: dict[str, str | int | float | bool] = field(default_factory=dict)
    status: str = "ok"
    duration_ms: float = 0.0


class TelemetryTracer:
    """OpenTelemetry wrapper with strict attribute scrubbing and in-memory test recorder."""

    def __init__(self, service_name: str = "cyberguard-backend") -> None:
        self.service_name = service_name
        self.recorded_spans: list[RecordedSpan] = []
        self._cache_hits: int = 0
        self._cache_misses: int = 0
        self._provider_latencies_ms: list[float] = []
        self._fallback_count: int = 0
        self._total_estimated_cost_usd: float = 0.0
        self._otel_tracer: Any = None
        self.otlp_endpoint: str = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
        self.otlp_enabled: bool = bool(self.otlp_endpoint)
        if self.otlp_enabled:
            try:
                from opentelemetry import trace  # type: ignore[import-not-found]

                self._otel_tracer = trace.get_tracer(service_name)
            except ImportError:
                self._otel_tracer = None

    def record_cache_lookup(self, hit: bool) -> None:
        if hit:
            self._cache_hits += 1
        else:
            self._cache_misses += 1

    def record_provider_call(
        self,
        *,
        latency_ms: float,
        fallback_used: bool,
        estimated_cost_usd: float,
    ) -> None:
        self._provider_latencies_ms.append(max(0.0, float(latency_ms)))
        if fallback_used:
            self._fallback_count += 1
        self._total_estimated_cost_usd = round(
            self._total_estimated_cost_usd + max(0.0, float(estimated_cost_usd)), 6
        )

    def get_summary_metrics(self) -> dict[str, float | int]:
        total_cache = self._cache_hits + self._cache_misses
        hit_ratio = round(self._cache_hits / total_cache, 4) if total_cache > 0 else 0.0
        avg_latency = (
            round(
                sum(self._provider_latencies_ms) / len(self._provider_latencies_ms), 2
            )
            if self._provider_latencies_ms
            else 0.0
        )
        return {
            "cache_hits": self._cache_hits,
            "cache_misses": self._cache_misses,
            "cache_hit_ratio": hit_ratio,
            "avg_provider_latency_ms": avg_latency,
            "fallback_count": self._fallback_count,
            "total_estimated_cost_usd": self._total_estimated_cost_usd,
        }

    @contextmanager
    def trace_agent_node(
        self,
        *,
        agent_id: str,
        modality: str,
        status: str = "running",
        token_count: int = 0,
        estimated_cost_usd: float = 0.0,
        extra: dict[str, Any] | None = None,
    ) -> Iterator[RecordedSpan]:
        start = time.monotonic()
        base_attrs: dict[str, Any] = {
            "agent_id": agent_id,
            "modality": modality,
            "status": status,
            "token_count": token_count,
            "estimated_cost_usd": round(estimated_cost_usd, 6),
        }
        if extra:
            base_attrs.update(extra)

        span_record = RecordedSpan(
            name=f"cyberguard.agent.{agent_id}",
            attributes=scrub_span_attributes(base_attrs),
        )
        try:
            if self._otel_tracer is not None:
                with self._otel_tracer.start_as_current_span(span_record.name) as otel_span:
                    for k, v in span_record.attributes.items():
                        otel_span.set_attribute(k, v)
                    yield span_record
            else:
                yield span_record
        except Exception as exc:
            span_record.status = "error"
            span_record.attributes["status"] = "error"
            span_record.attributes["error_type"] = type(exc).__name__
            raise
        finally:
            elapsed_ms = round((time.monotonic() - start) * 1000.0, 2)
            span_record.duration_ms = elapsed_ms
            span_record.attributes["latency_ms"] = elapsed_ms
            self.recorded_spans.append(span_record)


telemetry_tracer = TelemetryTracer()


def instrument_fastapi(app: Any) -> bool:
    try:
        from opentelemetry.instrumentation.fastapi import (  # type: ignore[import-not-found]
            FastAPIInstrumentor,
        )

        FastAPIInstrumentor.instrument_app(app)
        return True
    except ImportError:
        return False


def instrument_httpx() -> bool:
    try:
        from opentelemetry.instrumentation.httpx import (  # type: ignore[import-not-found]
            HTTPXClientInstrumentor,
        )

        HTTPXClientInstrumentor().instrument()
        return True
    except ImportError:
        return False


def instrument_sqlalchemy(engine: Any = None) -> bool:
    try:
        from opentelemetry.instrumentation.sqlalchemy import (  # type: ignore[import-not-found]
            SQLAlchemyInstrumentor,
        )

        if engine is not None:
            SQLAlchemyInstrumentor().instrument(engine=engine)
        else:
            SQLAlchemyInstrumentor().instrument()
        return True
    except ImportError:
        return False


def instrument_celery() -> bool:
    try:
        from opentelemetry.instrumentation.celery import (  # type: ignore[import-not-found]
            CeleryInstrumentor,
        )

        CeleryInstrumentor().instrument()
        return True
    except ImportError:
        return False
