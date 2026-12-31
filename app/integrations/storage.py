"""Isolated S3/MinIO file storage with per-user prefixes, MIME/size guards, and quarantine."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, Literal, Protocol
from uuid import uuid4

from app.core.logging import get_logger
from app.integrations.malware_scanner import MalwareScanResult, malware_scanner

if TYPE_CHECKING:
    from app.core.config import Settings

logger = get_logger("cyberguard.storage")

MediaKind = Literal["image", "audio", "video", "document"]

_SAFE_SEGMENT_RE = re.compile(r"[^a-zA-Z0-9_-]")

# Strict allowlist: active formats like HTML, JS, SVG, and executables are never permitted.
ALLOWED_MIME_BY_KIND: dict[MediaKind, dict[str, tuple[str, ...]]] = {
    "image": {
        "image/png": (".png",),
        "image/jpeg": (".jpg", ".jpeg"),
        "image/webp": (".webp",),
        "image/gif": (".gif",),
    },
    "audio": {
        "audio/mpeg": (".mp3",),
        "audio/wav": (".wav",),
        "audio/x-wav": (".wav",),
        "audio/ogg": (".ogg",),
        "audio/mp4": (".m4a",),
    },
    "video": {
        "video/mp4": (".mp4",),
        "video/webm": (".webm",),
        "video/quicktime": (".mov",),
    },
    "document": {
        "application/pdf": (".pdf",),
        "text/plain": (".txt",),
        "message/rfc822": (".eml",),
    },
}

_DISALLOWED_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"MZ",  # Windows PE/EXE/DLL
    b"\x7fELF",  # Linux ELF binary
    b"\xfe\xed\xfa",  # Mach-O
    b"\xca\xfe\xba\xbe",  # Mach-O fat / Java class
    b"#!",  # Shell script
    b"<!DOCTYPE html",
    b"<!doctype html",
    b"<html",
    b"<script",
    b"<svg",
)


class QuarantineReason(str, Enum):
    MALWARE_SUSPECTED = "malware_suspected"
    MIME_MISMATCH = "mime_mismatch"
    SCAN_TIMEOUT = "scan_timeout"
    POLICY_VIOLATION = "policy_violation"
    USER_REQUESTED = "user_requested"


class StorageValidationError(ValueError):
    """Raised when an upload violates MIME, magic-byte, path, or size guardrails."""


@dataclass(frozen=True)
class StoredObject:
    key: str
    bucket: str
    user_id: str
    media_kind: MediaKind
    mime_type: str
    size_bytes: int
    sha256: str
    quarantined: bool
    created_at: str
    expires_at: str


def _sanitize_segment(value: str, fallback: str = "anon") -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", value.strip())
    cleaned = cleaned.strip("_.")
    return cleaned[:64] if cleaned else fallback


def _max_bytes_for_kind(media_kind: MediaKind, settings: Settings | None) -> int:
    if settings is None:
        defaults = {"image": 15, "audio": 25, "video": 50, "document": 20}
        return defaults[media_kind] * 1024 * 1024
    mapping = {
        "image": settings.max_upload_image_mb,
        "audio": settings.max_upload_audio_mb,
        "video": settings.max_upload_video_mb,
        "document": settings.max_upload_document_mb,
    }
    return mapping[media_kind] * 1024 * 1024


def _verify_magic_bytes(data: bytes, mime_type: str) -> None:
    head = data[:64]
    head_lower = head.lstrip().lower()

    for bad in _DISALLOWED_MAGIC_PREFIXES:
        if head.startswith(bad) or head_lower.startswith(bad.lower()):
            raise StorageValidationError("Active or executable file content is prohibited.")

    if mime_type == "image/png" and not head.startswith(b"\x89PNG\r\n\x1a\n"):
        raise StorageValidationError("File signature does not match image/png.")
    if mime_type == "image/jpeg" and not head.startswith(b"\xff\xd8\xff"):
        raise StorageValidationError("File signature does not match image/jpeg.")
    if mime_type == "image/gif" and not (head.startswith(b"GIF87a") or head.startswith(b"GIF89a")):
        raise StorageValidationError("File signature does not match image/gif.")
    if mime_type == "image/webp" and not (head.startswith(b"RIFF") and head[8:12] == b"WEBP"):
        raise StorageValidationError("File signature does not match image/webp.")
    if mime_type == "application/pdf" and not head.startswith(b"%PDF-"):
        raise StorageValidationError("File signature does not match application/pdf.")
    if mime_type == "audio/ogg" and not head.startswith(b"OggS"):
        raise StorageValidationError("File signature does not match audio/ogg.")
    if mime_type in {"audio/wav", "audio/x-wav"} and not (
        head.startswith(b"RIFF") and head[8:12] == b"WAVE"
    ):
        raise StorageValidationError("File signature does not match audio/wav.")


def validate_upload(
    *,
    data: bytes,
    media_kind: MediaKind,
    declared_content_type: str,
    original_filename: str = "",
    settings: Settings | None = None,
) -> tuple[str, str, str]:
    """Validate upload bytes, MIME allowlist, extension, and size limits.

    Returns ``(normalized_mime, safe_extension, sha256_hex)``.
    """
    if media_kind not in ALLOWED_MIME_BY_KIND:
        raise StorageValidationError(f"Unsupported media kind: {media_kind}")

    if not data:
        raise StorageValidationError("Empty file uploads are rejected.")

    max_bytes = _max_bytes_for_kind(media_kind, settings)
    if len(data) > max_bytes:
        raise StorageValidationError(
            f"File exceeds maximum size limit ({max_bytes // (1024 * 1024)} MB) for {media_kind}."
        )

    normalized_mime = declared_content_type.split(";")[0].strip().lower()
    allowed_map = ALLOWED_MIME_BY_KIND[media_kind]
    if normalized_mime not in allowed_map:
        raise StorageValidationError(
            f"Content-Type '{normalized_mime}' is not allowed for {media_kind} uploads."
        )

    # Extension is always derived from the allowlisted MIME type (never user input execution).
    allowed_exts = allowed_map[normalized_mime]
    safe_ext = allowed_exts[0]
    lower_name = original_filename.strip().lower()
    if lower_name:
        for ext in allowed_exts:
            if lower_name.endswith(ext):
                safe_ext = ext
                break

    _verify_magic_bytes(data, normalized_mime)
    digest = hashlib.sha256(data).hexdigest()
    return normalized_mime, safe_ext, digest


def build_user_object_key(
    user_id: str,
    extension: str,
    *,
    prefix: Literal["uploads", "quarantine"] = "uploads",
) -> str:
    """Build an isolated, traversal-proof S3 object key scoped to a single user."""
    if not user_id or ".." in user_id or "/" in user_id or "\\" in user_id:
        raise StorageValidationError("Invalid user identifier for storage path.")
    safe_user = _sanitize_segment(user_id)
    safe_ext = extension if extension.startswith(".") else f".{extension}"
    safe_ext = "." + _SAFE_SEGMENT_RE.sub("", safe_ext.lstrip(".")).lower()[:12]
    return f"{prefix}/user_{safe_user}/{uuid4().hex}{safe_ext}"


class ObjectStorageProtocol(Protocol):
    def put_ephemeral(
        self,
        *,
        user_id: str,
        media_kind: MediaKind,
        data: bytes,
        content_type: str,
        original_filename: str = "",
    ) -> StoredObject: ...

    def quarantine_object(self, key: str, user_id: str, reason: QuarantineReason) -> StoredObject: ...

    def delete_object(self, key: str, user_id: str) -> bool: ...

    def cleanup_expired(self, *, now: datetime | None = None) -> int: ...

    def scan_and_quarantine(
        self,
        *,
        stored: StoredObject,
        data: bytes,
        scanner: Any | None = None,
    ) -> MalwareScanResult: ...


class InMemoryObjectStorage:
    """Isolated in-memory storage adapter for local development and tests."""

    def __init__(self, bucket: str = "cyberguard-ephemeral", settings: Settings | None = None) -> None:
        self._bucket = bucket
        self._settings = settings
        self._objects: dict[str, tuple[StoredObject, bytes]] = {}

    def put_ephemeral(
        self,
        *,
        user_id: str,
        media_kind: MediaKind,
        data: bytes,
        content_type: str,
        original_filename: str = "",
    ) -> StoredObject:
        mime, ext, sha256 = validate_upload(
            data=data,
            media_kind=media_kind,
            declared_content_type=content_type,
            original_filename=original_filename,
            settings=self._settings,
        )
        ttl = self._settings.s3_object_ttl_seconds if self._settings else 3600
        now = datetime.now(timezone.utc)
        key = build_user_object_key(user_id, ext, prefix="uploads")
        meta = StoredObject(
            key=key,
            bucket=self._bucket,
            user_id=user_id,
            media_kind=media_kind,
            mime_type=mime,
            size_bytes=len(data),
            sha256=sha256,
            quarantined=False,
            created_at=now.isoformat(),
            expires_at=(now + timedelta(seconds=ttl)).isoformat(),
        )
        self._objects[key] = (meta, bytes(data))
        logger.info(
            "storage.put_ephemeral",
            extra={"extra_fields": {"bucket": self._bucket, "size_bytes": len(data), "sha256": sha256[:12]}},
        )
        return meta

    def scan_and_quarantine(
        self,
        *,
        stored: StoredObject,
        data: bytes,
        scanner: Any | None = None,
    ) -> MalwareScanResult:
        """Scan stored upload bytes with ClamAV + YARA and quarantine immediately if infected."""
        active_scanner = scanner or malware_scanner
        result: MalwareScanResult = active_scanner.scan_bytes(data)
        if result.status == "infected":
            self.quarantine_object(
                stored.key,
                stored.user_id,
                QuarantineReason.MALWARE_SUSPECTED,
            )
            raise StorageValidationError(
                "Upload quarantined: malware or suspicious rule signature detected."
            )
        return result

    def get_metadata(self, key: str, user_id: str) -> StoredObject | None:
        entry = self._objects.get(key)
        if not entry:
            return None
        meta, _ = entry
        if meta.user_id != user_id:
            raise PermissionError("Cross-user object access denied.")
        return meta

    def quarantine_object(self, key: str, user_id: str, reason: QuarantineReason) -> StoredObject:
        entry = self._objects.get(key)
        if not entry:
            raise FileNotFoundError(f"Object not found: {key}")
        meta, payload = entry
        if meta.user_id != user_id:
            raise PermissionError("Cross-user quarantine denied.")
        ext = "." + key.rsplit(".", 1)[-1] if "." in key else ".bin"
        q_key = build_user_object_key(user_id, ext, prefix="quarantine")
        q_meta = StoredObject(
            key=q_key,
            bucket=meta.bucket,
            user_id=meta.user_id,
            media_kind=meta.media_kind,
            mime_type=meta.mime_type,
            size_bytes=meta.size_bytes,
            sha256=meta.sha256,
            quarantined=True,
            created_at=meta.created_at,
            expires_at=meta.expires_at,
        )
        self._objects.pop(key, None)
        self._objects[q_key] = (q_meta, payload)
        logger.warning(
            "storage.quarantined",
            extra={"extra_fields": {"reason": reason.value, "sha256": meta.sha256[:12]}},
        )
        return q_meta

    def delete_object(self, key: str, user_id: str) -> bool:
        entry = self._objects.get(key)
        if not entry:
            return False
        meta, _ = entry
        if meta.user_id != user_id:
            raise PermissionError("Cross-user delete denied.")
        self._objects.pop(key, None)
        logger.info("storage.deleted", extra={"extra_fields": {"sha256": meta.sha256[:12]}})
        return True

    def cleanup_expired(self, *, now: datetime | None = None) -> int:
        ref = now or datetime.now(timezone.utc)
        expired_keys = [
            key
            for key, (meta, _) in self._objects.items()
            if datetime.fromisoformat(meta.expires_at) <= ref
        ]
        for key in expired_keys:
            self._objects.pop(key, None)
        return len(expired_keys)


class S3StorageClient:
    """S3/MinIO storage adapter enforcing attachment disposition and no-cache headers."""

    def __init__(self, settings: Settings) -> None:
        import boto3  # type: ignore[import-untyped]

        self._settings = settings
        self._bucket = settings.s3_bucket_name
        self._client = boto3.client(
            "s3",
            endpoint_url=settings.s3_endpoint_url or None,
            aws_access_key_id=settings.s3_access_key_id or None,
            aws_secret_access_key=settings.s3_secret_access_key or None,
            region_name=settings.s3_region,
        )

    def put_ephemeral(
        self,
        *,
        user_id: str,
        media_kind: MediaKind,
        data: bytes,
        content_type: str,
        original_filename: str = "",
    ) -> StoredObject:
        mime, ext, sha256 = validate_upload(
            data=data,
            media_kind=media_kind,
            declared_content_type=content_type,
            original_filename=original_filename,
            settings=self._settings,
        )
        key = build_user_object_key(user_id, ext, prefix="uploads")
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=self._settings.s3_object_ttl_seconds)

        self._client.put_object(
            Bucket=self._bucket,
            Key=key,
            Body=data,
            ContentType=mime,
            # Ensure uploaded files are never rendered or executed inline by browsers.
            ContentDisposition="attachment",
            CacheControl="no-store",
            Metadata={
                "user-id": _sanitize_segment(user_id),
                "sha256": sha256,
                "quarantined": "false",
                "expires-at": expires_at.isoformat(),
            },
        )
        return StoredObject(
            key=key,
            bucket=self._bucket,
            user_id=user_id,
            media_kind=media_kind,
            mime_type=mime,
            size_bytes=len(data),
            sha256=sha256,
            quarantined=False,
            created_at=now.isoformat(),
            expires_at=expires_at.isoformat(),
        )

    def scan_and_quarantine(
        self,
        *,
        stored: StoredObject,
        data: bytes,
        scanner: Any | None = None,
    ) -> MalwareScanResult:
        """Scan stored upload bytes with ClamAV + YARA and quarantine immediately if infected."""
        active_scanner = scanner or malware_scanner
        result: MalwareScanResult = active_scanner.scan_bytes(data)
        if result.status == "infected":
            self.quarantine_object(
                stored.key,
                stored.user_id,
                QuarantineReason.MALWARE_SUSPECTED,
            )
            raise StorageValidationError(
                "Upload quarantined: malware or suspicious rule signature detected."
            )
        return result

    def quarantine_object(self, key: str, user_id: str, reason: QuarantineReason) -> StoredObject:
        expected_prefix = f"uploads/user_{_sanitize_segment(user_id)}/"
        if not key.startswith(expected_prefix):
            raise PermissionError("Cross-user quarantine denied.")
        ext = "." + key.rsplit(".", 1)[-1] if "." in key else ".bin"
        q_key = build_user_object_key(user_id, ext, prefix="quarantine")
        self._client.copy_object(
            Bucket=self._bucket,
            CopySource={"Bucket": self._bucket, "Key": key},
            Key=q_key,
            MetadataDirective="REPLACE",
            ContentDisposition="attachment",
            CacheControl="no-store",
            Metadata={"quarantined": "true", "reason": reason.value},
        )
        self._client.delete_object(Bucket=self._bucket, Key=key)
        head = self._client.head_object(Bucket=self._bucket, Key=q_key)
        now = datetime.now(timezone.utc)
        return StoredObject(
            key=q_key,
            bucket=self._bucket,
            user_id=user_id,
            media_kind="document",
            mime_type=str(head.get("ContentType", "application/octet-stream")),
            size_bytes=int(head.get("ContentLength", 0)),
            sha256="",
            quarantined=True,
            created_at=now.isoformat(),
            expires_at=(now + timedelta(seconds=self._settings.s3_object_ttl_seconds)).isoformat(),
        )

    def delete_object(self, key: str, user_id: str) -> bool:
        safe_user = _sanitize_segment(user_id)
        if not (
            key.startswith(f"uploads/user_{safe_user}/")
            or key.startswith(f"quarantine/user_{safe_user}/")
        ):
            raise PermissionError("Cross-user delete denied.")
        self._client.delete_object(Bucket=self._bucket, Key=key)
        return True

    def cleanup_expired(self, *, now: datetime | None = None) -> int:
        # Lifecycle rules handle bulk TTL expiration on S3/MinIO; return 0 here.
        _ = now
        return 0


_default_storage: InMemoryObjectStorage | None = None


def get_storage_client(settings: Settings | None = None) -> ObjectStorageProtocol:
    """Return S3/MinIO client when configured with boto3 credentials, else in-memory fallback."""
    global _default_storage
    from app.core.config import get_settings

    cfg = settings or get_settings()
    if cfg.s3_access_key_id and cfg.s3_secret_access_key and cfg.app_env != "test":
        try:
            return S3StorageClient(cfg)
        except ImportError:
            logger.warning("storage.boto3_missing_fallback_memory")
    if _default_storage is None:
        _default_storage = InMemoryObjectStorage(bucket=cfg.s3_bucket_name, settings=cfg)
    return _default_storage
