"""Initial 19-table PostgreSQL + pgvector schema with Row-Level Security (RLS).

Revision ID: 0001_initial_schema_and_rls
Revises:
Create Date: 2026-12-27
"""

from __future__ import annotations

from alembic import op

from app.database.base import Base
from app.database import models as _models  # noqa: F401
from app.database.models import USER_OWNED_TABLES

revision = "0001_initial_schema_and_rls"
down_revision = None
branch_labels = None
depends_on = None

GLOBAL_READONLY_TABLES = (
    "threat_sources",
    "threat_indicators",
    "ai_platform_policies",
)


def upgrade() -> None:
    # Enable pgvector extension for semantic policy/threat embeddings
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")

    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)

    # Row-Level Security on users table (self-scoped)
    op.execute("ALTER TABLE users ENABLE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY users_self_isolation ON users
            USING (id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
            WITH CHECK (id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
        """
    )

    # Row-Level Security on all 14 user-owned operational tables
    for table in USER_OWNED_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY {table}_user_isolation ON {table}
                USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
                WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
            """
        )

    # Global reference tables: read-only for authenticated app users
    for table in GLOBAL_READONLY_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_read_all ON {table} FOR SELECT USING (true)")

    # audit_logs: append-only & owner-read (no UPDATE / DELETE policies)
    op.execute("ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY audit_logs_read_own ON audit_logs
            FOR SELECT
            USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
        """
    )
    op.execute(
        """
        CREATE POLICY audit_logs_insert_only ON audit_logs
            FOR INSERT
            WITH CHECK (true)
        """
    )
    op.execute("REVOKE UPDATE, DELETE ON audit_logs FROM PUBLIC")


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
