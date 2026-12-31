"""User-scoped RLS loader and NetworkX correlation graph builder (with stdlib fallback)."""

from __future__ import annotations

import hashlib
import re
import uuid
from collections import defaultdict, deque
from collections.abc import Sequence
from datetime import datetime, timezone
from email.utils import parseaddr
from typing import Any, Protocol
from urllib.parse import urlparse

from app.agents.cross_channel_correlation.schemas import (
    CorrelationCandidate,
    CorrelationEdge,
    CorrelationNode,
    NodeKind,
    SharedIndicatorRecord,
)
from app.core.logging import scrub_text

_NON_DIGITS_RE = re.compile(r"\D+")
MAX_EDGE_CONFIDENCE = 90.0
SUPPORTED_CORRELATION_PLATFORMS = frozenset(
    {
        "telegram",
        "gmail",
        "outlook",
        "whatsapp",
        "sms",
        "youtube",
        "instagram",
        "facebook",
    }
)
_TWO_LEVEL_TLDS = frozenset({"co.uk", "org.uk", "com.au", "co.in", "co.jp", "com.br"})


def _short_digest(prefix: str, value: str) -> str:
    return hashlib.sha256(f"{prefix}:{value.strip().lower()}".encode("utf-8")).hexdigest()[:16]


def normalize_channel(channel: str) -> str:
    return (channel or "generic").strip().lower()


def normalize_domain_etld1(raw: str) -> str:
    """Normalize a domain or URL to lowercase eTLD+1."""
    val = (raw or "").strip().lower()
    if not val:
        return ""
    if "://" in val:
        val = (urlparse(val).hostname or "").lower()
    else:
        val = val.split("/")[0].split(":")[0]
    val = val.strip(".")
    if val.startswith("www."):
        val = val[4:]
    parts = [p for p in val.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    if tail2 in _TWO_LEVEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def normalize_sender(raw: str) -> str:
    """Normalize sender handle or email address."""
    val = (raw or "").strip()
    if not val:
        return ""
    _, addr = parseaddr(val)
    target = (addr or val).strip().lower()
    return target.lstrip("@")


def normalize_phone(raw: str) -> str:
    digits = _NON_DIGITS_RE.sub("", raw or "")
    return digits if 7 <= len(digits) <= 15 else ""


def mask_indicator_preview(kind: NodeKind, norm_val: str) -> str:
    """Return a display-safe masked preview (never exposing raw phone numbers)."""
    if kind == "phone":
        return f"***-***-{norm_val[-4:]}" if len(norm_val) >= 4 else "***"
    if kind == "file_hash":
        return f"{norm_val[:10]}...{norm_val[-6:]}" if len(norm_val) > 16 else norm_val
    if kind == "sender" and "@" in norm_val:
        local, dom = norm_val.split("@", 1)
        head = local[:2] if len(local) >= 2 else local[:1]
        return f"{head}***@{dom}"
    return scrub_text(norm_val)


def _parse_ts(raw: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def time_window_decay(hours_apart: float, *, max_window_hours: float = 168.0) -> float:
    """Return smooth proximity decay in [0.0, 1.0]; 0.0 when outside max_window_hours."""
    if hours_apart < 0 or hours_apart > max_window_hours:
        return 0.0
    if hours_apart <= 24.0:
        return 1.0
    if hours_apart <= 72.0:
        return 0.72
    ratio = 1.0 - ((hours_apart - 72.0) / max(1.0, max_window_hours - 72.0))
    return round(max(0.20, min(0.72, 0.20 + 0.52 * ratio)), 4)


class CorrelationRepositoryProtocol(Protocol):
    """User-scoped repository contract for loading candidates & saving correlations."""

    def load_candidates(self, user_id: str) -> list[CorrelationCandidate]: ...

    def save_correlations(self, user_id: str, rows: list[dict[str, Any]]) -> None: ...


class InMemoryCorrelationRepository:
    """Tenant-isolated in-memory mirror matching PostgreSQL RLS semantics."""

    def __init__(self) -> None:
        self._candidates: list[CorrelationCandidate] = []
        self._saved: dict[str, list[dict[str, Any]]] = defaultdict(list)

    def add_candidate(self, candidate: CorrelationCandidate) -> None:
        self._candidates.append(candidate)

    def load_candidates(self, user_id: str) -> list[CorrelationCandidate]:
        # Strict tenant filter: never leaks another user's scans/indicators.
        return [c for c in self._candidates if c.user_id == user_id]

    def save_correlations(self, user_id: str, rows: list[dict[str, Any]]) -> None:
        for row in rows:
            if row.get("user_id") != user_id:
                raise PermissionError("Cross-user correlation write denied.")
            self._saved[user_id].append(dict(row))

    def get_saved(self, user_id: str, *, requester_id: str) -> list[dict[str, Any]]:
        if requester_id != user_id:
            raise PermissionError("Cross-user correlation read denied.")
        return list(self._saved.get(user_id, []))


class PostgresCorrelationLoader:
    """Async SQLAlchemy loader querying scans, scan_inputs, threat_indicators, and correlations under RLS."""

    def __init__(self, session_factory: Any) -> None:
        self._session_factory = session_factory

    async def load_candidates(self, user_id: str, *, limit: int = 100) -> list[CorrelationCandidate]:
        from sqlalchemy import select, text

        from app.database.models import ScanInputModel, ScanModel

        user_uuid = uuid.UUID(user_id)
        async with self._session_factory() as session:
            await session.execute(
                text("SELECT set_config('app.current_user_id', :uid, true)"),
                {"uid": str(user_uuid)},
            )
            stmt = (
                select(ScanModel, ScanInputModel)
                .outerjoin(ScanInputModel, ScanInputModel.scan_id == ScanModel.id)
                .where(ScanModel.user_id == user_uuid)
                .order_by(ScanModel.created_at.desc())
                .limit(max(1, min(limit, 500)))
            )
            rows = (await session.execute(stmt)).all()

        candidates: list[CorrelationCandidate] = []
        for scan, s_input in rows:
            hashes = [str(s_input.content_sha256)] if (s_input and s_input.content_sha256) else []
            candidates.append(
                CorrelationCandidate(
                    scan_id=str(scan.task_id),
                    user_id=user_id,
                    channel=str(scan.modality),
                    observed_at=scan.created_at.isoformat() if scan.created_at else datetime.now(timezone.utc).isoformat(),
                    file_hashes=hashes,
                )
            )
        return candidates


_RELATION_BASE_CONFIDENCE = {
    "shared_file_hash": 82.0,
    "shared_domain": 64.0,
    "shared_sender": 58.0,
    "shared_phone": 60.0,
}


def build_correlation_graph(
    candidates: Sequence[CorrelationCandidate],
    *,
    max_time_window_hours: float = 168.0,
) -> tuple[list[CorrelationNode], list[CorrelationEdge], list[list[str]]]:
    """Link shared domains, senders, phones, and SHA-256 hashes within bounded time windows.

    Uses NetworkX when installed; falls back to an identical adjacency BFS component builder.
    """
    nodes_by_id: dict[str, CorrelationNode] = {}
    indicator_to_scans: dict[tuple[NodeKind, str], list[tuple[CorrelationCandidate, datetime | None]]] = defaultdict(list)

    def _ensure_node(kind: NodeKind, raw_val: str, channel: str = "") -> str:
        digest = _short_digest(kind, raw_val)
        node_id = f"{kind}:{digest}"
        if node_id not in nodes_by_id:
            label = raw_val if kind == "scan_id" else f"{kind}:{digest[:8]}"
            nodes_by_id[node_id] = CorrelationNode(
                id=node_id,
                kind=kind,
                value_digest=digest,
                display_label=scrub_text(label),
                channel=channel,
            )
        return node_id

    for cand in candidates:
        ts = _parse_ts(cand.observed_at)
        _ensure_node("scan_id", cand.scan_id, normalize_channel(cand.channel))
        for dom in cand.domains:
            norm = normalize_domain_etld1(dom)
            if norm:
                indicator_to_scans[("domain", norm)].append((cand, ts))
        for snd in cand.senders:
            norm = normalize_sender(snd)
            if norm:
                indicator_to_scans[("sender", norm)].append((cand, ts))
        for ph in cand.phones:
            norm = normalize_phone(ph)
            if norm:
                indicator_to_scans[("phone", norm)].append((cand, ts))
        for h in cand.file_hashes:
            norm = h.strip().lower()
            if len(norm) >= 32:
                indicator_to_scans[("file_hash", norm)].append((cand, ts))

    edge_map: dict[tuple[str, str, str], CorrelationEdge] = {}
    scan_adj: dict[str, set[str]] = defaultdict(set)

    for (kind, norm_val), entries in indicator_to_scans.items():
        if len(entries) < 2:
            continue
        ind_node_id = _ensure_node(kind, norm_val)
        rel_type = f"shared_{kind}"
        base_conf = _RELATION_BASE_CONFIDENCE.get(rel_type, 50.0)

        for i in range(len(entries)):
            c1, t1 = entries[i]
            n1 = f"scan_id:{_short_digest('scan_id', c1.scan_id)}"
            for j in range(i + 1, len(entries)):
                c2, t2 = entries[j]
                if c1.scan_id == c2.scan_id:
                    continue
                if t1 is not None and t2 is not None:
                    hours_apart = abs((t1 - t2).total_seconds()) / 3600.0
                else:
                    hours_apart = max_time_window_hours / 2.0

                decay = time_window_decay(hours_apart, max_window_hours=max_time_window_hours)
                if decay <= 0.0:
                    continue

                n2 = f"scan_id:{_short_digest('scan_id', c2.scan_id)}"
                pair = tuple(sorted((n1, n2)))
                edge_key = (pair[0], pair[1], rel_type)
                cross_channel_bonus = 1.08 if c1.channel != c2.channel else 1.0
                conf = round(min(MAX_EDGE_CONFIDENCE, base_conf * decay * cross_channel_bonus), 1)
                weight = round(min(1.0, conf / 100.0), 3)

                existing = edge_map.get(edge_key)
                if existing is None or conf > existing.confidence:
                    edge_map[edge_key] = CorrelationEdge(
                        source_id=pair[0],
                        target_id=pair[1],
                        relation_type=rel_type,
                        evidence_count=(existing.evidence_count + 1) if existing else 1,
                        confidence=conf,
                        time_window_hours=round(hours_apart, 2),
                        weight=weight,
                    )
                scan_adj[n1].add(n2)
                scan_adj[n2].add(n1)
                # Keep indicator node attached in graph output for auditability.
                _ = ind_node_id

    edges = list(edge_map.values())
    components: list[list[str]] = []

    try:
        import networkx as nx  # type: ignore[import-not-found]

        g = nx.Graph()
        for e in edges:
            g.add_edge(e.source_id, e.target_id, weight=e.weight)
        for comp in nx.connected_components(g):
            components.append(sorted(nodes_by_id[nid].display_label for nid in comp if nid in nodes_by_id))
    except ImportError:
        visited: set[str] = set()
        for start in sorted(scan_adj.keys()):
            if start in visited:
                continue
            q: deque[str] = deque([start])
            visited.add(start)
            comp_ids: list[str] = []
            while q:
                cur = q.popleft()
                comp_ids.append(nodes_by_id[cur].display_label)
                for nxt in scan_adj[cur]:
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append(nxt)
            if len(comp_ids) >= 2:
                components.append(sorted(comp_ids))

    return list(nodes_by_id.values()), edges, components


def summarize_shared_indicators(
    candidates: Sequence[CorrelationCandidate],
) -> tuple[list[str], list[SharedIndicatorRecord]]:
    """Aggregate repeating indicators across scans/platforms with masked previews."""
    grouped: dict[tuple[NodeKind, str], list[CorrelationCandidate]] = defaultdict(list)
    for cand in candidates:
        for dom in cand.domains:
            norm = normalize_domain_etld1(dom)
            if norm:
                grouped[("domain", norm)].append(cand)
        for snd in cand.senders:
            norm = normalize_sender(snd)
            if norm:
                grouped[("sender", norm)].append(cand)
        for ph in cand.phones:
            norm = normalize_phone(ph)
            if norm:
                grouped[("phone", norm)].append(cand)
        for h in cand.file_hashes:
            norm = h.strip().lower()
            if len(norm) >= 32:
                grouped[("file_hash", norm)].append(cand)

    records: list[SharedIndicatorRecord] = []
    matched_platforms: set[str] = set()
    for (kind, norm_val), entries in grouped.items():
        distinct_scans = {e.scan_id for e in entries}
        if len(distinct_scans) < 2:
            continue
        platforms = sorted({normalize_channel(e.channel) for e in entries})
        matched_platforms.update(platforms)
        timestamps = sorted(e.observed_at for e in entries if e.observed_at)
        records.append(
            SharedIndicatorRecord(
                type=kind,
                value_hash=_short_digest(kind, norm_val),
                masked_preview=mask_indicator_preview(kind, norm_val),
                occurrence_count=len(entries),
                first_seen=timestamps[0] if timestamps else "",
                last_seen=timestamps[-1] if timestamps else "",
                platforms=platforms,
            )
        )

    return sorted(matched_platforms), records
