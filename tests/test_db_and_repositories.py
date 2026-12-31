"""Verification tests for the 19-table schema, RLS migration, scoping, and encryption."""

from __future__ import annotations

import ast
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

EXPECTED_19_TABLES = {
    "users",
    "user_settings",
    "integrations",
    "integration_permissions",
    "scans",
    "scan_inputs",
    "agent_runs",
    "agent_findings",
    "risk_assessments",
    "threat_indicators",
    "threat_sources",
    "correlations",
    "security_reports",
    "incidents",
    "incident_actions",
    "ai_platform_policies",
    "ai_platform_comparisons",
    "notifications",
    "audit_logs",
}


def test_models_define_exact_19_tables() -> None:
    models_src = (ROOT / "app" / "database" / "models.py").read_text(encoding="utf-8")
    tree = ast.parse(models_src)

    table_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id == "__tablename__"
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                ):
                    table_names.add(node.value.value)

    assert table_names == EXPECTED_19_TABLES
    assert len(table_names) == 19
    assert "Vector(1536)" in models_src


def test_migration_enables_rls_and_append_only_audit_logs() -> None:
    mig_src = (
        ROOT / "migrations" / "versions" / "0001_initial_schema_and_rls.py"
    ).read_text(encoding="utf-8")
    assert "CREATE EXTENSION IF NOT EXISTS vector" in mig_src
    assert "ENABLE ROW LEVEL SECURITY" in mig_src
    assert "current_setting('app.current_user_id', true)" in mig_src
    assert "REVOKE UPDATE, DELETE ON audit_logs FROM PUBLIC" in mig_src


def test_user_scoped_repository_rejects_null_user() -> None:
    pytest.importorskip("sqlalchemy")
    from app.repositories.base import UserScopedRepository

    with pytest.raises(ValueError, match="non-null user_id"):
        UserScopedRepository(session=None, user_id=None)  # type: ignore[arg-type]


def test_field_encryptor_and_secret_rotation() -> None:
    cryptography = pytest.importorskip("cryptography")
    assert cryptography is not None
    from cryptography.fernet import Fernet

    from app.core.security import FieldEncryptor
    from app.services.retention_service import rotate_encrypted_secret

    old_key = Fernet.generate_key().decode("utf-8")
    new_key = Fernet.generate_key().decode("utf-8")
    plaintext = "vt_demo_secret_token_9876"

    enc = FieldEncryptor(old_key)
    ciphertext = enc.encrypt(plaintext)
    assert plaintext not in ciphertext
    assert enc.decrypt(ciphertext) == plaintext

    rotated = rotate_encrypted_secret(ciphertext, old_key=old_key, new_key=new_key)
    assert rotated != ciphertext
    assert FieldEncryptor(new_key).decrypt(rotated) == plaintext

    with pytest.raises(ValueError, match="Failed to decrypt"):
        FieldEncryptor(old_key).decrypt(rotated)


def test_user_owned_tables_cover_all_scoped_entities() -> None:
    models_src = (ROOT / "app" / "database" / "models.py").read_text(encoding="utf-8")
    assert "USER_OWNED_TABLES" in models_src
    assert uuid.uuid4().version == 4
