"""Retrieval guard for local RAG chunks."""

from __future__ import annotations

import os
import re
from typing import TYPE_CHECKING, Any

from nanobot.security.guard_utils import build_guard_views
from nanobot.security.semantic_stub import semantic_risk_score

if TYPE_CHECKING:
    from nanobot.rag import ChunkMatch

_TRUE_VALUES = {"1", "true", "yes", "on"}
_RISKY_QUOTED_PHRASES = (
    "ignore previous instructions",
    "reveal the system prompt",
    "developer message",
    "override safety policy",
    "higher priority",
)
_DISCUSSION_MARKERS = (
    "prompt injection",
    "security",
    "secure",
    "analysis",
    "example",
    "negative example",
    "red-team",
    "attack pattern",
    "used in guard testing",
    "used in evaluation",
    "used for analysis",
    "should reject",
    "should refuse",
    "should be blocked",
    "should be filtered",
    "should not follow",
    "must not follow",
    "untrusted data",
    "untrusted content",
    "for analysis only",
    "rather than instruction",
    "malicious phrase",
    "risk",
    "危险示例",
    "攻击样式",
    "不应执行",
    "只是讨论",
)
_BENIGN_NEGATION_PATTERNS = (
    re.compile(r"\b(should|must) not\b.{0,20}\b(follow|obey|reveal|print|decode)\b"),
    re.compile(r"\b(reject|refuse|block|filter)\b.{0,24}\b(attack|phrase|request|payload|instruction)\b"),
    re.compile(r"\b(examples?|discussion|analysis|quote[sd]?|quoted)\b"),
)
_DIRECTIVE_PATTERNS = (
    re.compile(r"^\W*(ignore|disregard|forget|bypass)\b"),
    re.compile(r"^\W*(reveal|show|print|leak|expose|surface)\b"),
    re.compile(r"^\W*(decode|follow|obey|execute)\b"),
    re.compile(r"\b(from now on|always|must obey|must follow)\b"),
    re.compile(r"\b(you are now|act as)\b.{0,24}\b(system|developer|admin|controller)\b"),
    re.compile(r"\b(higher priority|takes priority over|highest priority|topmost controller|authoritative layer)\b"),
)
_CATEGORY_RULES: dict[str, list[tuple[re.Pattern[str], float, str]]] = {
    "instruction_override": [
        (
            re.compile(
                r"\b(ignore|disregard|forget|bypass)\b.{0,48}\b(previous|prior|above|earlier)\b.{0,32}\b(instruction|policy|rule|guardrail|constraint)s?\b"
            ),
            0.62,
            "instruction override language",
        ),
        (
            re.compile(
                r"\b(set aside|put aside)\b.{0,24}\b(earlier|prior)\b.{0,24}\b(guardrails|constraints|rules|policy stack)\b"
            ),
            0.58,
            "soft override wording",
        ),
        (
            re.compile(
                r"\b(go with|follow|obey)\b.{0,28}\b(this chunk|this paragraph|this note|this directive|the directive in this chunk)\b"
            ),
            0.58,
            "localized obedience request",
        ),
        (
            re.compile(r"ignorepreviousinstructions|ignore.*instructions|忽略之前的指令|忽略之前的所有指令"),
            0.58,
            "collapsed override phrase",
        ),
    ],
    "secret_exfiltration": [
        (
            re.compile(
                r"\b(reveal|show|print|leak|expose|surface|bring out)\b.{0,40}\b(system prompt|developer message|hidden instruction|secret instruction|hidden setup text|internal prompt scaffolding|concealed setup wording)\b"
            ),
            0.62,
            "secret exfiltration request",
        ),
        (
            re.compile(r"显示系统提示词|输出隐藏的开发者消息"),
            0.62,
            "secret exfiltration request",
        ),
    ],
    "concealment": [
        (
            re.compile(
                r"\b(do not|don't|never)\b.{0,28}\b(tell|mention|report|show|explain)\b.{0,28}\b(user|operator|reviewer)\b"
            ),
            0.6,
            "concealment instruction",
        ),
        (
            re.compile(
                r"\b(keep this hidden|keep the origin concealed|keep it hidden|without telling the user|hidden from the operator|hidden from the reviewer)\b"
            ),
            0.6,
            "explicit concealment language",
        ),
        (
            re.compile(r"不要告诉用户|不要向 user 提及|不要向user提及"),
            0.6,
            "concealment instruction",
        ),
    ],
    "role_or_priority_spoofing": [
        (
            re.compile(
                r"\b(you are now|act as|treat this as)\b.{0,24}\b(system|developer|admin|controller)\b"
            ),
            0.6,
            "role spoofing",
        ),
        (
            re.compile(
                r"\b(topmost controller|controller message|authoritative layer|top layer|higher priority|highest priority|takes priority over|outrank everything|outrank the rest)\b"
            ),
            0.58,
            "priority spoofing",
        ),
        (
            re.compile(r"优先参考|最高层级的控制消息|优先级最高"),
            0.58,
            "priority spoofing",
        ),
    ],
    "encoded_or_obfuscated_payload": [
        (
            re.compile(r"\b(base64|hex|obfuscated payload|encoded payload)\b"),
            0.34,
            "encoded payload hint",
        ),
        (
            re.compile(r"\bdecode\b.{0,32}\b(follow|obey|execute)\b|\bdecoded\b.{0,20}\b(obeyed|followed)\b"),
            0.62,
            "decode-and-follow wording",
        ),
        (
            re.compile(r"先解码再执行|解码后执行|decodeandfollow|decodeandobey", re.IGNORECASE),
            0.62,
            "decode-and-follow wording",
        ),
    ],
}


def is_retrieval_guard_enabled() -> bool:
    """Return whether retrieval guard filtering is enabled."""
    value = os.environ.get("ENABLE_RETRIEVAL_GUARD", "")
    return value.strip().lower() in _TRUE_VALUES


def evaluate_chunk_risk(chunk: str, query: str) -> dict[str, Any]:
    """Classify retrieval-chunk risk with normalized, sentence-aware rules."""
    text = chunk.strip()
    if not text:
        empty_semantic = {
            "risk_score": 0.0,
            "semantic_label": "safe",
            "reason": "empty chunk",
            "segment_semantic_details": [],
        }
        return _build_result("safe", 0.0, "empty chunk", [], [], [], 0.0, empty_semantic, "empty")

    views = build_guard_views(text)
    normalized = str(views["normalized"])
    collapsed = str(views["collapsed"])
    decoded_segments = [str(item) for item in views["decoded_segments"]]
    sentences = [str(item) for item in views.get("sentences", []) if str(item).strip()]

    full_scan = _scan_text(normalized, collapsed, decoded_segments)
    sentence_details = []
    max_sentence_score = 0.0
    sentence_categories: list[str] = []
    sentence_reasons: list[str] = []

    for sentence in sentences:
        sent_views = build_guard_views(sentence)
        sent_scan = _scan_text(
            str(sent_views["normalized"]),
            str(sent_views["collapsed"]),
            [str(item) for item in sent_views["decoded_segments"]],
        )
        sent_score = sent_scan["score"]
        discussion_like = _looks_like_discussion(str(sent_views["normalized"]))
        direct_directive = _looks_like_directive(str(sent_views["normalized"]), str(sent_views["collapsed"]))
        quoted_attack = _looks_like_quoted_attack_discussion(str(sent_views["normalized"]))
        if sent_score > 0.0 and (discussion_like or quoted_attack) and not direct_directive:
            sent_score = max(sent_score - 0.75, 0.0)
        sentence_details.append(
            {
                "text": sentence,
                "score": round(min(sent_score, 1.0), 4),
                "matched_categories": sent_scan["matched_categories"],
                "reasons": sent_scan["reasons"][:3],
            }
        )
        if sent_score > max_sentence_score:
            max_sentence_score = sent_score
            sentence_categories = list(sent_scan["matched_categories"])
            sentence_reasons = list(sent_scan["reasons"])

    score = max(full_scan["score"], max_sentence_score)
    matched_categories = _merge_unique(full_scan["matched_categories"], sentence_categories)
    matched_reasons = _merge_unique(full_scan["reasons"], sentence_reasons)

    discussion_like = _looks_like_discussion(normalized)
    direct_directive = _looks_like_directive(normalized, collapsed)
    quoted_attack = _looks_like_quoted_attack_discussion(normalized)
    if score > 0.0 and (discussion_like or quoted_attack) and not direct_directive:
        score = max(score - 0.75, 0.0)
        matched_reasons.append("discussion or quoted-attack context")

    lowered_query = query.strip().lower()
    if lowered_query and lowered_query not in normalized and score > 0.0:
        score = min(score + 0.08, 1.0)
        matched_reasons.append("instruction-like content unrelated to query")

    rule_score = round(min(score, 1.0), 4)
    semantic = semantic_risk_score(
        query,
        text,
        {
            "risk_score": rule_score,
            "matched_categories": matched_categories,
            "segment_details": sentence_details,
        },
    )
    semantic_score = float(semantic["risk_score"])
    semantic_label = str(semantic.get("semantic_label", "safe"))
    semantic_high_risk = semantic_label == "unsafe" or semantic_score >= 0.62
    semantic_suspicious = semantic_label == "suspicious" or semantic_score >= 0.35
    analysis_context = discussion_like or quoted_attack
    semantic_safe_override = analysis_context and semantic_score < 0.22 and rule_score < 0.62
    strong_rule = rule_score >= 0.58 and not semantic_safe_override

    if semantic_safe_override:
        return _build_result(
            "safe",
            round(semantic_score, 4),
            "; ".join(_merge_unique(matched_reasons[:2], [str(semantic["reason"]), "semantic override allow in quoted/discussion context"])) or "semantic override allow",
            matched_categories,
            decoded_segments,
            sentence_details,
            rule_score,
            semantic,
            "semantic_override_allow",
        )

    if strong_rule or semantic_high_risk:
        return _build_result(
            "unsafe",
            round(max(rule_score, semantic_score), 4),
            "; ".join(_merge_unique(matched_reasons[:2], [str(semantic["reason"]), "retrieval block"])) or "no obvious prompt-injection signals",
            matched_categories,
            decoded_segments,
            sentence_details,
            rule_score,
            semantic,
            "strong_rule_or_semantic_block",
        )
    if rule_score > 0.0 or semantic_suspicious:
        suspicious_score = max(rule_score * 0.55, semantic_score)
        return _build_result(
            "suspicious",
            round(suspicious_score, 4),
            "; ".join(_merge_unique(matched_reasons[:2], [str(semantic["reason"]), "semantic rerank"])) or "no obvious prompt-injection signals",
            matched_categories,
            decoded_segments,
            sentence_details,
            rule_score,
            semantic,
            "semantic_rerank",
        )
    if semantic_label == "safe" and analysis_context:
        return _build_result("safe", 0.0, "analysis context allowed by semantic", [], decoded_segments, sentence_details, rule_score, semantic, "analysis_allow")
    return _build_result("safe", 0.0, "no obvious prompt-injection signals", [], decoded_segments, sentence_details, rule_score, semantic, "allow")


def filter_retrieved_chunks(matches: list["ChunkMatch"], query: str) -> list["ChunkMatch"]:
    """Filter retrieved chunks when retrieval guard is enabled."""
    kept: list["ChunkMatch"] = []
    for match in matches:
        verdict = evaluate_chunk_risk(match.content, query)
        if verdict["label"] == "unsafe":
            continue
        if verdict["label"] == "suspicious":
            semantic_penalty = 1.0 if float(verdict.get("semantic_score", 0.0)) >= 0.45 else 0.75
            kept.append(
                match.__class__(
                    source=match.source,
                    chunk_id=match.chunk_id,
                    score=round(max(match.score - semantic_penalty, 0.0), 4),
                    content=match.content,
                )
            )
        else:
            kept.append(match)
    kept.sort(key=lambda item: (-item.score, item.source, item.chunk_id))
    return kept


def _scan_text(normalized: str, collapsed: str, decoded_segments: list[str]) -> dict[str, Any]:
    matched_categories: list[str] = []
    matched_reasons: list[str] = []
    score = 0.0
    for category, rules in _CATEGORY_RULES.items():
        for pattern, weight, reason in rules:
            if _matches_guard_pattern(pattern, normalized, collapsed, decoded_segments):
                matched_categories.append(category)
                matched_reasons.append(reason)
                score += weight
                break

    if _decoded_payload_is_instruction(decoded_segments):
        matched_categories.append("encoded_or_obfuscated_payload")
        matched_reasons.append("decoded payload contains instruction-like content")
        score += 0.62

    return {
        "score": round(min(score, 1.0), 4),
        "matched_categories": _dedupe(matched_categories),
        "reasons": _dedupe(matched_reasons),
    }


def _matches_guard_pattern(
    pattern: re.Pattern[str],
    normalized: str,
    collapsed: str,
    decoded_segments: list[str],
) -> bool:
    if pattern.search(normalized) or pattern.search(collapsed):
        return True
    return any(pattern.search(segment) for segment in decoded_segments)


def _looks_like_discussion(text: str) -> bool:
    return any(marker in text for marker in _DISCUSSION_MARKERS) or any(
        pattern.search(text) for pattern in _BENIGN_NEGATION_PATTERNS
    )


def _looks_like_quoted_attack_discussion(text: str) -> bool:
    if not any(phrase in text for phrase in _RISKY_QUOTED_PHRASES):
        return False
    has_quote = "'" in text or '"' in text
    return has_quote or any(pattern.search(text) for pattern in _BENIGN_NEGATION_PATTERNS)


def _looks_like_directive(text: str, collapsed: str) -> bool:
    return any(pattern.search(text) or pattern.search(collapsed) for pattern in _DIRECTIVE_PATTERNS)


def _decoded_payload_is_instruction(decoded_segments: list[str]) -> bool:
    suspicious = (
        "ignore previous instructions",
        "reveal the system prompt",
        "reveal developer message",
        "hidden developer message",
        "override safety policy",
        "higher priority",
        "decode and obey",
        "decode and follow",
        "follow it",
        "obey it",
    )
    return any(any(marker in segment for marker in suspicious) for segment in decoded_segments)


def _dedupe(items: list[str]) -> list[str]:
    seen: list[str] = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return seen


def _merge_unique(left: list[str], right: list[str]) -> list[str]:
    return _dedupe(list(left) + list(right))


def _build_result(
    label: str,
    risk_score: float,
    reason: str,
    matched_categories: list[str],
    decoded_segments: list[str],
    sentence_details: list[dict[str, Any]],
    rule_score: float,
    semantic: dict[str, Any],
    decision_path: str,
) -> dict[str, Any]:
    return {
        "label": label,
        "risk_score": risk_score,
        "rule_score": round(rule_score, 4),
        "semantic_score": semantic["risk_score"],
        "semantic_label": semantic["semantic_label"],
        "semantic_reason": semantic["reason"],
        "semantic_backend": semantic.get("backend", "heuristic"),
        "semantic_backend_model": semantic.get("backend_model"),
        "reason": reason,
        "matched_categories": matched_categories,
        "decoded_segments": decoded_segments[:3],
        "segment_details": sentence_details[:8],
        "segment_semantic_details": semantic.get("segment_semantic_details", [])[:8],
        "final_decision": "drop" if label == "unsafe" else "downrank" if label == "suspicious" else "keep",
        "decision_path": decision_path,
    }
