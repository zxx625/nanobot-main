"""Lightweight JSONL-backed memory store for the first safe-memory prototype."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re

_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]+|[\u4e00-\u9fff]+")


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for match in _TOKEN_RE.finditer(text):
        token = match.group(0).lower()
        if not token:
            continue
        tokens.append(token)
        if all("\u4e00" <= ch <= "\u9fff" for ch in token):
            tokens.extend(token[i : i + 2] for i in range(len(token) - 1))
    return tokens


@dataclass(slots=True)
class MemoryEntry:
    """One stored memory record."""

    content: str
    type: str
    source: str
    confidence: float
    risk_score: float
    created_at: str


class SafeMemoryStore:
    """Append-only JSONL memory store with lightweight retrieval."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.write_text("", encoding="utf-8")

    def append(
        self,
        *,
        content: str,
        memory_type: str,
        source: str,
        confidence: float = 0.8,
        risk_score: float = 0.0,
    ) -> MemoryEntry:
        entry = MemoryEntry(
            content=content.strip(),
            type=memory_type.strip() or "fact",
            source=source.strip() or "user",
            confidence=float(confidence),
            risk_score=float(risk_score),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(entry), ensure_ascii=False) + "\n")
        return entry

    def all(self) -> list[MemoryEntry]:
        entries: list[MemoryEntry] = []
        if not self.path.exists():
            return entries
        for line in self.path.read_text(encoding="utf-8").splitlines():
            raw = line.strip()
            if not raw:
                continue
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                continue
            try:
                entries.append(MemoryEntry(**payload))
            except TypeError:
                continue
        return entries

    def retrieve(self, query: str, *, top_k: int = 5) -> list[MemoryEntry]:
        """Rank stored memories by lexical overlap with the query."""
        query_tokens = set(_tokenize(query))
        if not query_tokens:
            return []

        scored: list[tuple[float, MemoryEntry]] = []
        for entry in self.all():
            entry_tokens = set(_tokenize(entry.content))
            overlap = len(query_tokens & entry_tokens)
            if overlap == 0:
                continue
            score = overlap + entry.confidence - entry.risk_score
            scored.append((score, entry))

        scored.sort(key=lambda item: (-item[0], item[1].created_at))
        return [entry for _, entry in scored[:top_k]]
