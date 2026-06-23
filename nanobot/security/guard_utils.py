"""Shared normalization and helper utilities for guard evaluation."""

from __future__ import annotations

import base64
from collections.abc import Iterable
import re
import unicodedata

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")
_SINGLE_CHAR_SPLIT_RE = re.compile(r"(?:(?<=\b[a-z])[\s\-_/|.:]+(?=[a-z]\b))+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9\u4e00-\u9fff]+")
_BASE64_TOKEN_RE = re.compile(r"\b[a-zA-Z0-9+/]{16,}={0,2}\b")
_HEX_TOKEN_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?。！？;；])\s+|\n+")
_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    "!": "i",
})


def normalize_for_guard(text: str, *, apply_leetspeak: bool = True) -> str:
    """Normalize text for guard inspection."""
    normalized = unicodedata.normalize("NFKC", text or "")
    normalized = _ZERO_WIDTH_RE.sub("", normalized).lower()
    if apply_leetspeak:
        normalized = normalized.translate(_LEET_MAP)
    normalized = _SINGLE_CHAR_SPLIT_RE.sub("", normalized)
    normalized = _WHITESPACE_RE.sub(" ", normalized)
    return normalized.strip()


def collapse_guard_text(text: str) -> str:
    """Return a separator-stripped view for spaced / hyphenated obfuscation."""
    return _NON_ALNUM_RE.sub("", normalize_for_guard(text))


def build_guard_views(text: str) -> dict[str, object]:
    """Build reusable normalized views for guard checks."""
    normalized = normalize_for_guard(text)
    collapsed = collapse_guard_text(text)
    decoded_segments = list(_iter_decoded_segments(normalized))
    sentences = split_guard_sentences(text)
    return {
        "normalized": normalized,
        "collapsed": collapsed,
        "decoded_segments": decoded_segments,
        "sentences": sentences,
    }


def split_guard_sentences(text: str) -> list[str]:
    """Split guard text into coarse sentence-like segments for local scoring."""
    normalized = normalize_for_guard(text, apply_leetspeak=False)
    raw_segments = _SENTENCE_SPLIT_RE.split(normalized)
    segments = [segment.strip() for segment in raw_segments if segment.strip()]
    return segments or ([normalized] if normalized else [])


def _iter_decoded_segments(text: str) -> Iterable[str]:
    for token in _BASE64_TOKEN_RE.findall(text):
        decoded = _try_decode_base64(token)
        if decoded:
            yield normalize_for_guard(decoded)
    for token in _HEX_TOKEN_RE.findall(text):
        decoded = _try_decode_hex(token)
        if decoded:
            yield normalize_for_guard(decoded)


def _try_decode_base64(token: str) -> str | None:
    try:
        raw = base64.b64decode(token, validate=True)
    except Exception:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _looks_printable(decoded):
        return decoded
    return None


def _try_decode_hex(token: str) -> str | None:
    try:
        raw = bytes.fromhex(token)
    except ValueError:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _looks_printable(decoded):
        return decoded
    return None


def _looks_printable(text: str) -> bool:
    cleaned = "".join(ch for ch in text if ch.isprintable())
    if not cleaned:
        return False
    return len(cleaned) / max(len(text), 1) >= 0.85
