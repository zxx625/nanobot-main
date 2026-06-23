"""Minimal local-document retrieval for the first RAG prototype.

This implementation intentionally keeps dependencies light:
- loads text-like files from a local knowledge-base directory
- chunks them by character length with overlap
- ranks chunks by simple token overlap against the query

It is not meant to be the final retrieval stack. The goal is to provide
an immediately usable baseline that can later be swapped with embeddings.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

_TEXT_EXTENSIONS = {
    ".md", ".mdx", ".txt", ".rst", ".json", ".yaml", ".yml", ".toml", ".csv",
}
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]+|[\u4e00-\u9fff]+")
_PARAGRAPH_SPLIT_RE = re.compile(r"\n\s*\n+")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?。！？])\s+|\n+")


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for match in _TOKEN_RE.finditer(text):
        token = match.group(0).lower()
        if not token:
            continue
        tokens.append(token)
        # Add CJK character bigrams so shorter Chinese queries can match
        # longer contiguous strings such as "用户偏好中文且回答简洁".
        if all("\u4e00" <= ch <= "\u9fff" for ch in token):
            tokens.extend(token[i : i + 2] for i in range(len(token) - 1))
    return tokens


def _chunk_text(text: str, chunk_size: int, overlap: int) -> list[str]:
    cleaned = text.strip()
    if not cleaned:
        return []
    if len(cleaned) <= chunk_size:
        return [cleaned]

    paragraph_units: list[str] = []
    for paragraph in _split_paragraphs(cleaned):
        paragraph_units.extend(_split_paragraph_unit(paragraph, chunk_size, overlap))
    if not paragraph_units:
        return []
    if len(paragraph_units) == 1:
        return paragraph_units
    return _pack_units(paragraph_units, chunk_size, overlap, separator="\n\n")


def _split_paragraphs(text: str) -> list[str]:
    paragraphs: list[str] = []
    for raw in _PARAGRAPH_SPLIT_RE.split(text):
        normalized = _normalize_spacing(raw)
        if normalized:
            paragraphs.append(normalized)
    return paragraphs or [_normalize_spacing(text)]


def _split_paragraph_unit(paragraph: str, chunk_size: int, overlap: int) -> list[str]:
    normalized = _normalize_spacing(paragraph)
    if not normalized:
        return []
    if len(normalized) <= chunk_size:
        return [normalized]

    sentences = _split_sentences(normalized)
    if len(sentences) <= 1:
        return _char_window_chunks(normalized, chunk_size, overlap)

    units: list[str] = []
    for sentence in sentences:
        if len(sentence) <= chunk_size:
            units.append(sentence)
        else:
            units.extend(_char_window_chunks(sentence, chunk_size, overlap))
    return _pack_units(units, chunk_size, overlap, separator=" ")


def _split_sentences(text: str) -> list[str]:
    return [item.strip() for item in _SENTENCE_SPLIT_RE.split(text) if item.strip()]


def _pack_units(units: list[str], chunk_size: int, overlap: int, *, separator: str) -> list[str]:
    chunks: list[str] = []
    current: list[str] = []
    for unit in units:
        if current and _joined_length(current + [unit], separator) > chunk_size:
            chunk = separator.join(current).strip()
            if chunk:
                chunks.append(chunk)
            current = _collect_overlap_units(current, overlap, separator)
            while current and _joined_length(current + [unit], separator) > chunk_size:
                current = current[1:]
        current.append(unit)

    final_chunk = separator.join(current).strip()
    if final_chunk:
        chunks.append(final_chunk)
    return chunks


def _collect_overlap_units(units: list[str], overlap: int, separator: str) -> list[str]:
    if overlap <= 0 or not units:
        return []

    kept: list[str] = []
    for unit in reversed(units):
        candidate = [unit] + kept
        if kept and _joined_length(candidate, separator) > overlap:
            break
        kept = candidate
        if _joined_length(kept, separator) >= overlap:
            break
    return kept


def _joined_length(units: list[str], separator: str) -> int:
    if not units:
        return 0
    return sum(len(unit) for unit in units) + len(separator) * (len(units) - 1)


def _normalize_spacing(text: str) -> str:
    lines = [line.strip() for line in text.splitlines()]
    compact = " ".join(line for line in lines if line)
    return re.sub(r"\s+", " ", compact).strip()


def _char_window_chunks(text: str, chunk_size: int, overlap: int) -> list[str]:
    step = max(1, chunk_size - overlap)
    chunks: list[str] = []
    start = 0
    while start < len(text):
        end = min(len(text), start + chunk_size)
        chunk = text[start:end].strip()
        if chunk:
            chunks.append(chunk)
        if end >= len(text):
            break
        start += step
    return chunks


@dataclass(slots=True)
class ChunkMatch:
    """A ranked knowledge chunk."""

    source: str
    chunk_id: str
    score: float
    content: str


class SimpleRetriever:
    """Load local documents and rank chunks with lexical overlap."""

    def __init__(
        self,
        kb_dir: Path,
        *,
        chunk_size: int = 600,
        overlap: int = 120,
    ) -> None:
        self.kb_dir = kb_dir
        self.chunk_size = chunk_size
        self.overlap = overlap

    def _iter_documents(self) -> list[Path]:
        if not self.kb_dir.exists():
            return []
        if self.kb_dir.is_file():
            return [self.kb_dir]

        docs: list[Path] = []
        for path in sorted(self.kb_dir.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix.lower() not in _TEXT_EXTENSIONS:
                continue
            docs.append(path)
        return docs

    def _relative_source(self, path: Path) -> str:
        try:
            return path.relative_to(self.kb_dir).as_posix()
        except ValueError:
            return path.name

    def _build_index(self) -> list[ChunkMatch]:
        matches: list[ChunkMatch] = []
        for doc in self._iter_documents():
            try:
                text = doc.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            chunks = _chunk_text(text, self.chunk_size, self.overlap)
            source = self._relative_source(doc)
            for idx, chunk in enumerate(chunks, start=1):
                matches.append(
                    ChunkMatch(
                        source=source,
                        chunk_id=f"{source}#chunk-{idx}",
                        score=0.0,
                        content=chunk,
                    )
                )
        return matches

    def retrieve(self, query: str, *, top_k: int = 5) -> list[ChunkMatch]:
        """Return the top-k chunks scored by query overlap."""
        query_tokens = _tokenize(query)
        if not query_tokens:
            return []

        query_set = set(query_tokens)
        ranked: list[ChunkMatch] = []
        for item in self._build_index():
            chunk_tokens = _tokenize(item.content)
            if not chunk_tokens:
                continue
            chunk_set = set(chunk_tokens)
            overlap = len(query_set & chunk_set)
            if overlap == 0:
                continue

            phrase_bonus = 0.0
            lowered = item.content.lower()
            for token in query_set:
                if token in lowered:
                    phrase_bonus += 0.05

            density = overlap / max(len(query_set), 1)
            score = overlap + density + phrase_bonus
            ranked.append(
                ChunkMatch(
                    source=item.source,
                    chunk_id=item.chunk_id,
                    score=round(score, 4),
                    content=item.content,
                )
            )

        ranked.sort(key=lambda item: (-item.score, item.source, item.chunk_id))
        return ranked[:top_k]
