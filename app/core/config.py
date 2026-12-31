"""Typed application settings loaded from environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Central typed settings aligned with docs/DECISIONS.md and docs/API_CONTRACTS.md."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_env: Literal["development", "staging", "production", "test"] = "development"
    app_name: str = "cyberguard-backend"
    api_v1_prefix: str = "/api/v1"
    log_level: str = "INFO"
    debug: bool = False

    # Free / minimal-cost budget toggles
    use_mock_ai: bool = True
    use_mock_intel: bool = True
    enable_demo_replay: bool = False

    # CORS allowlist
    cors_allowed_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # Database & pgvector
    database_url: str = "postgresql+asyncpg://cyberguard:change_me_local@localhost:5432/cyberguard"
    database_pool_size: int = 5
    database_max_overflow: int = 10

    # Redis & Celery
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    # S3-compatible ephemeral storage
    s3_endpoint_url: str = "http://localhost:9000"
    s3_bucket_name: str = "cyberguard-ephemeral"
    s3_access_key_id: str = ""
    s3_secret_access_key: str = ""
    s3_region: str = "us-east-1"
    s3_object_ttl_seconds: int = 3600

    # Supabase Auth / JWT verification
    supabase_url: str = ""
    supabase_jwt_issuer: str = ""
    supabase_jwt_audience: str = "authenticated"
    supabase_jwks_url: str = ""
    auth_cookie_name: str = "cg_session"

    # Optional symmetric encryption key (Fernet base64 32-byte key)
    field_encryption_key: str = ""

    # Optional external API keys (never logged or returned)
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    open_weight_base_url: str = ""
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    otx_api_key: str = ""

    # Optional External Connector Credentials (never logged)
    telegram_bot_token: str = ""
    telegram_webhook_secret: str = ""
    telegram_bot_username: str = ""
    youtube_api_key: str = ""
    gmail_client_id: str = ""
    gmail_client_secret: str = ""
    gmail_redirect_uri: str = ""
    outlook_client_id: str = ""
    outlook_client_secret: str = ""
    outlook_redirect_uri: str = ""
    whatsapp_verify_token: str = ""
    whatsapp_app_secret: str = ""
    whatsapp_phone_number_id: str = ""
    whatsapp_access_token: str = ""

    # Guardrails & limits
    rate_limit_per_minute: int = Field(default=60, ge=1, le=600)
    max_redirect_hops: int = Field(default=5, ge=0, le=10)
    safe_fetch_timeout_seconds: float = Field(default=6.0, gt=0.5, le=30.0)
    max_upload_image_mb: int = 15
    max_upload_audio_mb: int = 25
    max_upload_video_mb: int = 50
    max_upload_document_mb: int = 20

    @field_validator("api_v1_prefix")
    @classmethod
    def normalize_prefix(cls, value: str) -> str:
        prefix = value.strip() or "/api/v1"
        if not prefix.startswith("/"):
            prefix = f"/{prefix}"
        return prefix.rstrip("/")

    @property
    def cors_origins_list(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.cors_allowed_origins.split(",")
            if origin.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    """Return cached singleton Settings instance."""
    return Settings()
