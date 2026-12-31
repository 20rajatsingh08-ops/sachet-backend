"""Official AI policy HTML/PDF ingestion, chunking, deterministic embeddings, and citation checks."""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Protocol

EMBEDDING_DIM = 1536

NO_100_PERCENT_SAFE_NOTICE = (
    "No AI platform is 100% safe. Policy snapshots are informational evidence and may change."
)

_SKIP_HTML_TAGS = frozenset({"script", "style", "nav", "footer", "noscript", "svg"})
_CITATION_TAG_RE = re.compile(r"\[(?:citation|chunk):([a-zA-Z0-9_.:-]+)\]")
_ABSOLUTE_SAFETY_RE = re.compile(
    r"\b(?:100%\s*(?:safe|secure)|guaranteed\s+safe|completely\s+risk[- ]free)\b",
    re.IGNORECASE,
)


class OptionalDependencyError(RuntimeError):
    """Raised when an optional parser package (e.g., PyMuPDF) is not installed."""


@dataclass(frozen=True)
class PolicyDocumentSection:
    heading: str
    text: str


@dataclass(frozen=True)
class PolicyChunk:
    chunk_id: str
    platform_id: str
    name: str
    source_url: str
    source_date: str
    retrieved_at: str
    section_title: str
    content: str
    content_sha256: str
    limitations: str = NO_100_PERCENT_SAFE_NOTICE
    embedding: tuple[float, ...] = field(default_factory=tuple)


class EmbeddingProvider(Protocol):
    def embed(self, text: str) -> list[float]: ...


def embed_text_deterministic(text: str, *, dim: int = EMBEDDING_DIM) -> list[float]:
    """Zero-cost local deterministic bag-of-tokens embedding matching pgvector Vector(1536)."""
    vec = [0.0] * dim
    tokens = re.findall(r"[a-z0-9_]{2,}", text.lower())
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:4], "big") % dim
        sign = 1.0 if digest[4] % 2 == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def cosine_similarity(a: list[float] | tuple[float, ...], b: list[float] | tuple[float, ...]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class _StdlibPolicyHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._in_heading = False
        self._current_heading = "General Policy"
        self._heading_buf: list[str] = []
        self._text_buf: list[str] = []
        self.sections: list[PolicyDocumentSection] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        _ = attrs
        t = tag.lower()
        if t in _SKIP_HTML_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t in {"h1", "h2", "h3"}:
            self._flush_section()
            self._in_heading = True
            self._heading_buf.clear()

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _SKIP_HTML_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if t in {"h1", "h2", "h3"} and self._in_heading:
            self._in_heading = False
            heading = " ".join("".join(self._heading_buf).split())
            if heading:
                self._current_heading = heading

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_heading:
            self._heading_buf.append(data)
        else:
            self._text_buf.append(data)

    def _flush_section(self) -> None:
        text = " ".join("".join(self._text_buf).split())
        self._text_buf.clear()
        if text:
            self.sections.append(PolicyDocumentSection(heading=self._current_heading, text=text))

    def finalize(self) -> list[PolicyDocumentSection]:
        self._flush_section()
        return self.sections


def parse_html_policy(html: str) -> list[PolicyDocumentSection]:
    """Parse official policy HTML using BeautifulSoup (bs4), with stdlib fallback."""
    try:
        from bs4 import BeautifulSoup  # type: ignore[import-untyped]
    except ImportError:
        parser = _StdlibPolicyHTMLParser()
        parser.feed(html)
        return parser.finalize()

    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "nav", "footer", "noscript", "svg"]):
        tag.decompose()

    sections: list[PolicyDocumentSection] = []
    heading = "General Policy"
    buffer: list[str] = []

    for node in soup.find_all(["h1", "h2", "h3", "p", "li"]):
        txt = " ".join(node.get_text(" ", strip=True).split())
        if not txt:
            continue
        if node.name in {"h1", "h2", "h3"}:
            if buffer:
                sections.append(PolicyDocumentSection(heading=heading, text=" ".join(buffer)))
                buffer.clear()
            heading = txt
        else:
            buffer.append(txt)

    if buffer:
        sections.append(PolicyDocumentSection(heading=heading, text=" ".join(buffer)))
    return sections


def parse_pdf_policy(pdf_bytes: bytes) -> list[PolicyDocumentSection]:
    """Parse official policy PDF bytes using PyMuPDF (fitz)."""
    try:
        import fitz  # type: ignore[import-untyped]
    except ImportError as exc:
        raise OptionalDependencyError(
            "PyMuPDF (pymupdf) is required to parse PDF policy documents."
        ) from exc

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    sections: list[PolicyDocumentSection] = []
    try:
        for idx, page in enumerate(doc, start=1):
            text = " ".join(page.get_text("text").split())
            if text:
                sections.append(PolicyDocumentSection(heading=f"Page {idx}", text=text))
    finally:
        doc.close()
    return sections


def chunk_policy_document(
    *,
    platform_id: str,
    name: str,
    source_url: str,
    source_date: str,
    sections: list[PolicyDocumentSection],
    max_chunk_chars: int = 800,
    overlap_chars: int = 100,
    retrieved_at: str | None = None,
    limitations: str = NO_100_PERCENT_SAFE_NOTICE,
    embedder: EmbeddingProvider | None = None,
) -> list[PolicyChunk]:
    """Split parsed policy sections into grounded chunks with provenance metadata + embeddings."""
    ts = retrieved_at or datetime.now(timezone.utc).isoformat()
    step = max(100, max_chunk_chars - max(0, overlap_chars))
    chunks: list[PolicyChunk] = []
    counter = 0

    for section in sections:
        body = section.text.strip()
        if not body:
            continue
        start = 0
        while start < len(body):
            piece = body[start : start + max_chunk_chars].strip()
            if not piece:
                break
            counter += 1
            digest = hashlib.sha256(piece.encode("utf-8")).hexdigest()
            chunk_id = f"{platform_id}:{counter}:{digest[:8]}"
            vec = (
                embedder.embed(f"{section.heading}\n{piece}")
                if embedder is not None
                else embed_text_deterministic(f"{section.heading}\n{piece}")
            )
            chunks.append(
                PolicyChunk(
                    chunk_id=chunk_id,
                    platform_id=platform_id,
                    name=name,
                    source_url=source_url,
                    source_date=source_date,
                    retrieved_at=ts,
                    section_title=section.heading,
                    content=piece,
                    content_sha256=digest,
                    limitations=limitations,
                    embedding=tuple(vec),
                )
            )
            if start + max_chunk_chars >= len(body):
                break
            start += step

    return chunks


@dataclass(frozen=True)
class CitationValidationResult:
    valid: bool
    cited_ids: tuple[str, ...]
    fabricated_ids: tuple[str, ...]
    has_safety_overclaim: bool


def validate_policy_answer_citations(
    answer_text: str,
    valid_chunk_ids: set[str],
) -> CitationValidationResult:
    """Reject fabricated policy clause IDs and absolute 100%-safety overclaims."""
    found = tuple(dict.fromkeys(_CITATION_TAG_RE.findall(answer_text)))
    fabricated = tuple(cid for cid in found if cid not in valid_chunk_ids)
    overclaim = bool(_ABSOLUTE_SAFETY_RE.search(answer_text))
    return CitationValidationResult(
        valid=(len(fabricated) == 0 and not overclaim),
        cited_ids=found,
        fabricated_ids=fabricated,
        has_safety_overclaim=overclaim,
    )
