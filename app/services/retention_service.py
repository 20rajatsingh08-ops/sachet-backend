"""Retention, verified deletion, and encrypted secret rotation service."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import FieldEncryptor
from app.repositories.audit_repo import AuditRepository
from app.repositories.report_repo import ReportRepository
from app.repositories.scan_repo import ScanRepository


@dataclass(frozen=True)
class BulkDeleteResult:
    deleted_ids: list[str]
    failed_ids: list[str]


def rotate_encrypted_secret(
    ciphertext: str,
    *,
    old_key: str,
    new_key: str,
) -> str:
    """Re-encrypt an integration secret from old_key to new_key without logging plaintext."""
    old_cipher = FieldEncryptor(old_key)
    new_cipher = FieldEncryptor(new_key)
    plaintext = old_cipher.decrypt(ciphertext)
    return new_cipher.encrypt(plaintext)


class RetentionService:
    """Coordinates user-scoped deletions with immutable audit_logs entries."""

    def __init__(self, session: AsyncSession, user_id: uuid.UUID) -> None:
        self.session = session
        self.user_id = user_id
        self.reports = ReportRepository(session, user_id)
        self.scans = ScanRepository(session, user_id)
        self.audit = AuditRepository(session, user_id)

    async def delete_single_report(
        self,
        report_id: uuid.UUID,
        *,
        request_id: str | None = None,
    ) -> bool:
        deleted = await self.reports.delete_by_id(report_id)
        await self.audit.record(
            action="report.delete",
            resource_type="security_report",
            resource_id=str(report_id),
            request_id=request_id,
            metadata={"deleted": deleted},
        )
        return deleted

    async def bulk_delete_reports(
        self,
        report_ids: list[uuid.UUID],
        *,
        request_id: str | None = None,
    ) -> BulkDeleteResult:
        deleted_ids: list[str] = []
        failed_ids: list[str] = []
        for report_id in report_ids:
            ok = await self.reports.delete_by_id(report_id)
            if ok:
                deleted_ids.append(str(report_id))
            else:
                failed_ids.append(str(report_id))

        await self.audit.record(
            action="report.bulk_delete",
            resource_type="security_report",
            request_id=request_id,
            metadata={"deleted_count": len(deleted_ids), "failed_count": len(failed_ids)},
        )
        return BulkDeleteResult(deleted_ids=deleted_ids, failed_ids=failed_ids)

    async def purge_user_history(
        self,
        *,
        request_id: str | None = None,
    ) -> dict[str, int]:
        reports_removed = await self.reports.delete_all_for_user()
        scans_removed = await self.scans.delete_all_for_user()
        await self.audit.record(
            action="history.purge",
            resource_type="workspace_history",
            request_id=request_id,
            metadata={
                "reports_removed": reports_removed,
                "scans_removed": scans_removed,
            },
        )
        return {
            "reportsRemoved": reports_removed,
            "scansRemoved": scans_removed,
        }
