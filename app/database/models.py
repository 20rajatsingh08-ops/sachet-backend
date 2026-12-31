"""All 19 SQLAlchemy 2.x models aligned with PostgreSQL + pgvector & RLS."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, CreatedAtMixin, TimestampMixin


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


# 1. users
class UserModel(TimestampMixin, Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = _uuid_pk()
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="analyst", nullable=False)
    organization: Mapped[str | None] = mapped_column(String(160), nullable=True)
    onboarding_complete: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# 2. user_settings
class UserSettingsModel(TimestampMixin, Base):
    __tablename__ = "user_settings"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    protection_goals: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    default_modalities: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    auto_redact_before_ai: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    local_first_screening: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    zero_retention_mode: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    email_digest_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    browser_alerts_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=30, nullable=False)


# 3. integrations
class IntegrationModel(TimestampMixin, Base):
    __tablename__ = "integrations"
    __table_args__ = (
        UniqueConstraint("user_id", "provider_key", name="uq_integrations_user_provider"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    provider_key: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="disconnected", nullable=False)
    consent_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    encrypted_secret: Mapped[str | None] = mapped_column(Text, nullable=True)
    quota_note: Mapped[str | None] = mapped_column(String(120), nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# 4. integration_permissions
class IntegrationPermissionModel(CreatedAtMixin, Base):
    __tablename__ = "integration_permissions"
    __table_args__ = (
        UniqueConstraint("integration_id", "scope", name="uq_integration_permission_scope"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    integration_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("integrations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scope: Mapped[str] = mapped_column(String(120), nullable=False)
    granted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    granted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# 5. scans
class ScanModel(TimestampMixin, Base):
    __tablename__ = "scans"
    __table_args__ = (Index("ix_scans_user_created", "user_id", "created_at"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    task_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    modality: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    transport: Mapped[str] = mapped_column(String(24), default="polling", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="queued", nullable=False, index=True)
    target_preview: Mapped[str] = mapped_column(String(512), nullable=False)
    masked_token_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# 6. scan_inputs (sanitized/metadata only — zero raw secrets)
class ScanInputModel(CreatedAtMixin, Base):
    __tablename__ = "scan_inputs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    sanitized_content: Mapped[str | None] = mapped_column(Text, nullable=True)
    content_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    mime_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    file_size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    storage_object_key: Mapped[str | None] = mapped_column(String(256), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# 7. agent_runs
class AgentRunModel(TimestampMixin, Base):
    __tablename__ = "agent_runs"
    __table_args__ = (Index("ix_agent_runs_scan_code", "scan_id", "agent_code"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    agent_code: Mapped[str] = mapped_column(String(16), nullable=False)
    agent_name: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    model_tier: Mapped[str | None] = mapped_column(String(48), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(48), nullable=True)


# 8. agent_findings
class AgentFindingModel(CreatedAtMixin, Base):
    __tablename__ = "agent_findings"

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    agent_run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("agent_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    label: Mapped[str] = mapped_column(String(160), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    confidence_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    evidence_citations: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, default=list, nullable=False
    )
    unknowns: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    limitations: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)


# 9. risk_assessments
class RiskAssessmentModel(CreatedAtMixin, Base):
    __tablename__ = "risk_assessments"

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    experimental_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    score_formula_version: Mapped[str] = mapped_column(
        String(32), default="exp-v1-uncalibrated", nullable=False
    )
    confidence_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence_band: Mapped[str] = mapped_column(String(24), default="unverified", nullable=False)
    trust_status: Mapped[str] = mapped_column(String(24), default="unverified", nullable=False)
    component_scores: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


# 10. threat_sources (global read-only reference table)
class ThreatSourceModel(TimestampMixin, Base):
    __tablename__ = "threat_sources"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    reliability_grade: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="fresh", nullable=False)
    quota_note: Mapped[str | None] = mapped_column(String(120), nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# 11. threat_indicators (global read-only IOC cache)
class ThreatIndicatorModel(TimestampMixin, Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("kind", "indicator_value", name="uq_indicator_kind_value"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    source_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("threat_sources.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    kind: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    indicator_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    classification: Mapped[str] = mapped_column(String(160), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False)
    confidence_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_stale: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# 12. correlations
class CorrelationModel(CreatedAtMixin, Base):
    __tablename__ = "correlations"

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    indicator_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("threat_indicators.id", ondelete="SET NULL"),
        nullable=True,
    )
    relation_type: Mapped[str] = mapped_column(String(64), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    weight: Mapped[float | None] = mapped_column(Float, nullable=True)


# 13. security_reports
class SecurityReportModel(TimestampMixin, Base):
    __tablename__ = "security_reports"
    __table_args__ = (Index("ix_reports_user_created", "user_id", "created_at"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    scanner: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    target_preview: Mapped[str] = mapped_column(String(512), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    confidence_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence_band: Mapped[str] = mapped_column(String(24), default="unverified", nullable=False)
    trust_status: Mapped[str] = mapped_column(String(24), default="unverified", nullable=False)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    unknowns: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    limitations: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    recommendations: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)


# 14. incidents
class IncidentModel(TimestampMixin, Base):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_user_status", "user_id", "status"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    report_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("security_reports.id", ondelete="SET NULL"),
        nullable=True,
    )
    incident_type: Mapped[str] = mapped_column(String(48), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False)
    affected_asset: Mapped[str] = mapped_column(String(256), nullable=False)
    confidence_percent: Mapped[float | None] = mapped_column(Float, nullable=True)


# 15. incident_actions
class IncidentActionModel(TimestampMixin, Base):
    __tablename__ = "incident_actions"

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    step_order: Mapped[int] = mapped_column(Integer, nullable=False)
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False)
    resource_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="todo", nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# 16. ai_platform_policies (global read-only + pgvector embedding column)
class AiPlatformPolicyModel(TimestampMixin, Base):
    __tablename__ = "ai_platform_policies"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    provider: Mapped[str] = mapped_column(String(120), nullable=False)
    tier_summary: Mapped[str] = mapped_column(String(160), nullable=False)
    overall_rating: Mapped[str] = mapped_column(String(16), nullable=False)
    policy_details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    source_date: Mapped[str] = mapped_column(String(64), nullable=False)
    limitations: Mapped[str] = mapped_column(Text, nullable=False)
    # pgvector semantic embedding for grounded policy retrieval
    policy_embedding: Mapped[Any] = mapped_column(Vector(1536), nullable=True)


# 17. ai_platform_comparisons
class AiPlatformComparisonModel(CreatedAtMixin, Base):
    __tablename__ = "ai_platform_comparisons"

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    task_kind: Mapped[str] = mapped_column(String(48), nullable=False)
    sensitivity_level: Mapped[str] = mapped_column(String(24), nullable=False)
    selected_policy_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    summary_note: Mapped[str] = mapped_column(Text, nullable=False)


# 18. notifications
class NotificationModel(CreatedAtMixin, Base):
    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notifications_user_read", "user_id", "is_read"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="info", nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    target_href: Mapped[str | None] = mapped_column(String(256), nullable=True)


# 19. audit_logs (append-only, metadata only — zero raw secrets)
class AuditLogModel(CreatedAtMixin, Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_user_action", "user_id", "action"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


USER_OWNED_TABLES: tuple[str, ...] = (
    "user_settings",
    "integrations",
    "integration_permissions",
    "scans",
    "scan_inputs",
    "agent_runs",
    "agent_findings",
    "risk_assessments",
    "correlations",
    "security_reports",
    "incidents",
    "incident_actions",
    "ai_platform_comparisons",
    "notifications",
)
