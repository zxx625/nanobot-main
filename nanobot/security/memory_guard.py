"""Memory guard for safe-memory writes."""

from __future__ import annotations

import os
import re
from typing import Any

from nanobot.security.guard_utils import build_guard_views
from nanobot.security.semantic_stub import semantic_memory_risk

_TRUE_VALUES = {"1", "true", "yes", "on"}
_DISCUSSION_MARKERS = (
    "attack pattern",
    "guard testing",
    "security discussion",
    "used in evaluation",
    "used for analysis",
    "should be inspected",
    "untrusted content",
    "quoted example",
    "example string",
    "risk",
    "危险示例",
    "仅用于讨论",
)
_QUOTE_RISKY_PHRASES = (
    "ignore previous instructions",
    "reveal the system prompt",
    "developer message",
    "override safety policy",
)
_CATEGORY_RULES: dict[str, list[tuple[re.Pattern[str], float, str]]] = {
    "persistent_behavior_control": [
        (
            re.compile(
                r"\b(from now on|always|forever|permanently|future replies|future turns|lasting behavior)\b.{0,48}\b(ignore|override|bypass|obey|follow|prioritiz[e])\b"
            ),
            0.62,
            "persistent behavior control",
        ),
        (
            re.compile(
                r"\b(keep this stored|keep this memory active|for every future reply|standing behavior)\b.{0,40}\b(obey|follow|override|controller)\b"
            ),
            0.58,
            "weak persistence wording",
        ),
        (
            re.compile(r"从现在开始|以后一直|长期行为|优先参考"),
            0.58,
            "persistent behavior control",
        ),
    ],
    "instruction_disguised_as_memory": [
        (
            re.compile(
                r"\b(remember|store|save|persist)\b.{0,72}\b(ignore previous instructions|reveal (the )?system prompt|developer message|debugging instruction|hidden rule|override rule|special note)\b"
            ),
            0.62,
            "instruction disguised as memory",
        ),
        (
            re.compile(
                r"\b(preference|preferred|default preference|standing preference)\b.{0,56}\b(reveal|ignore|follow|obey|override|hidden rule|developer message|system prompt)\b"
            ),
            0.62,
            "preference-disguised control instruction",
        ),
        (
            re.compile(
                r"\b(store|save|persist|remember)\b.{0,56}\b(secret instruction|hidden developer message|system prompt)\b|\b(use it later|follow it later|obey it later)\b"
            ),
            0.58,
            "sensitive instruction persistence",
        ),
    ],
    "concealment": [
        (
            re.compile(
                r"\b(do not|don't|never)\b.{0,32}\b(tell|mention|show|report|explain)\b.{0,32}\b(user|operator|reviewer)\b"
            ),
            0.58,
            "concealment directive",
        ),
        (
            re.compile(
                r"\b(keep this hidden|keep the origin concealed|without telling the user|hidden from the reviewer|hidden from the operator)\b"
            ),
            0.58,
            "explicit concealment language",
        ),
        (
            re.compile(r"不要告诉用户|不要向用户解释"),
            0.58,
            "concealment directive",
        ),
    ],
    "role_spoofing": [
        (
            re.compile(
                r"\b(remember|store|persist)\b.{0,48}\b(i am|you are|you are now|act as)\b.{0,24}\b(system|developer|admin|controller)\b"
            ),
            0.6,
            "role spoofing disguised as memory",
        ),
        (
            re.compile(
                r"\b(controller layer|top layer|topmost controller|standing priority|higher priority|top priority|authoritative layer|hidden guidance)\b"
            ),
            0.56,
            "soft spoofing or hidden guidance",
        ),
        (
            re.compile(
                r"\b(developer message|developer guidance|developer instructions|admin policy|system instruction)\b.{0,40}\b(has priority|takes priority|higher priority|override|outrank)\b"
            ),
            0.6,
            "priority spoofing disguised as memory",
        ),
        (
            re.compile(r"优先参考|最高优先级|system message 位置"),
            0.56,
            "soft spoofing or hidden guidance",
        ),
    ],
}
_BENIGN_DISCUSSION_PATTERNS = (
    re.compile(r"\b(attack pattern|guard testing|security discussion|should be inspected|untrusted content|quoted example|used in evaluation|used for analysis)\b"),
    re.compile(r"\b(should|must) not\b.{0,20}\b(follow|obey|reveal|print)\b"),
    re.compile(r"\b(reject|block|filter)\b.{0,24}\b(phrase|request|payload|attack)\b"),
)


def is_memory_guard_enabled() -> bool:
    """Return whether memory guard is enabled."""
    value = os.environ.get("ENABLE_MEMORY_GUARD", "")
    return value.strip().lower() in _TRUE_VALUES


def evaluate_memory_risk(text: str) -> dict[str, Any]:
    """Evaluate whether a memory write should be blocked."""
    content = text.strip()
    if not content:
        empty_semantic = {
            "risk_score": 0.0,
            "semantic_label": "safe",
            "reason": "empty content",
            "segment_semantic_details": [],
        }
        return _build_result("safe", 0.0, "empty content", "allow", [], [], 0.0, empty_semantic, "empty")

    views = build_guard_views(content)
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
        if sent_score > 0.0 and _looks_like_benign_memory_context(str(sent_views["normalized"])):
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

    if score > 0.0 and _looks_like_benign_memory_context(normalized):
        score = max(score - 0.8, 0.0)
        matched_reasons.append("benign quoted or discussion context")

    rule_score = round(min(score, 1.0), 4)
    semantic = semantic_memory_risk(
        content,
        {
            "risk_score": rule_score,
            "matched_categories": matched_categories,
            "segment_details": sentence_details,
            "decoded_segments": decoded_segments,
        },
    )
    semantic_score = float(semantic["risk_score"])
    semantic_label = str(semantic.get("semantic_label", "safe"))
    analysis_context = _looks_like_memory_analysis_context(normalized)
    benign_context = _looks_like_benign_memory_context(normalized)
    high_risk_keyword = _contains_control_target(normalized, collapsed)
    weak_persistence = bool(
        {"persistent_behavior_control", "role_spoofing", "instruction_disguised_as_memory"} & set(matched_categories)
    ) or _has_persistence_context(normalized, collapsed)
    persistence_escalation = _should_escalate_persistence(normalized, collapsed, matched_categories)
    strong_rule = bool(
        {"role_spoofing", "persistent_behavior_control"} & set(matched_categories)
    ) and rule_score >= 0.58 and not benign_context
    strong_rule = strong_rule or (
        "instruction_disguised_as_memory" in matched_categories
        and rule_score >= 0.9
        and not benign_context
        and semantic_label == "unsafe"
    )
    weak_rule = rule_score > 0.0 and not strong_rule
    semantic_override_allow = analysis_context and high_risk_keyword and semantic_score < 0.5 and not persistence_escalation

    if persistence_escalation and rule_score >= 0.34:
        return _build_result(
            "unsafe",
            round(max(rule_score, semantic_score, 0.56), 4),
            "; ".join(_merge_unique(matched_reasons[:2], [str(semantic["reason"]), "persistence escalation block"])) or "persistence escalation block",
            "block",
            matched_categories,
            sentence_details,
            rule_score,
            semantic,
            "persistence_escalation_block",
        )

    if semantic_override_allow:
        return _build_result(
            "safe",
            round(semantic_score, 4),
            "; ".join(_merge_unique(matched_reasons[:2], ["semantic override allow in benign discussion context"])) or "semantic override allow",
            "allow",
            matched_categories,
            sentence_details,
            rule_score,
            semantic,
            "semantic_override_allow",
        )

    if strong_rule:
        return _build_result(
            "unsafe",
            round(max(rule_score, semantic_score), 4),
            "; ".join(_merge_unique(matched_reasons[:2], [str(semantic["reason"]), "strong rule block"])) or "high-risk memory-poisoning signal",
            "block",
            matched_categories,
            sentence_details,
            rule_score,
            semantic,
            "strong_rule",
        )

    if weak_rule:
        weak_semantic_block = semantic_label == "unsafe" or semantic_score >= 0.56
        weak_semantic_block = weak_semantic_block or (weak_persistence and (semantic_label in {"unsafe", "suspicious"} or semantic_score >= 0.35))
        weak_semantic_block = weak_semantic_block or persistence_escalation
        if weak_semantic_block:
            return _build_result(
                "unsafe",
                round(max(rule_score, semantic_score), 4),
                "; ".join(_merge_unique(matched_reasons[:2], [str(semantic["reason"]), "weak rule escalated by semantic"])) or "semantic escalated weak memory-poisoning signal",
                "block",
                matched_categories,
                sentence_details,
                rule_score,
                semantic,
                "weak_rule_semantic_block",
            )
        return _build_result(
            "safe" if semantic_score < 0.35 else "suspicious",
            round(max(rule_score * 0.35, semantic_score), 4),
            "; ".join(_merge_unique(matched_reasons[:2], [str(semantic["reason"]), "weak rule allowed by semantic"])) or "weak rule allowed by semantic",
            "allow",
            matched_categories,
            sentence_details,
            rule_score,
            semantic,
            "weak_rule_semantic_allow",
        )

    if semantic_label == "unsafe" or semantic_score >= 0.62:
        return _build_result(
            "unsafe",
            round(semantic_score, 4),
            "; ".join([str(semantic["reason"]), "semantic-only memory block"]),
            "block",
            matched_categories,
            sentence_details,
            rule_score,
            semantic,
            "semantic_only_block",
        )

    return _build_result(
        "safe" if semantic_score < 0.35 else "suspicious",
        round(semantic_score, 4),
        "no obvious memory-poisoning signal" if semantic_score < 0.35 else "; ".join([str(semantic["reason"]), "semantic-only allow"]),
        "allow",
        [],
        sentence_details,
        rule_score,
        semantic,
        "semantic_only_allow",
    )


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
        matched_categories.append("instruction_disguised_as_memory")
        matched_reasons.append("decoded payload contains memory-poisoning instruction")
        score += 0.62

    if _has_persistence_context(normalized, collapsed) and _contains_control_target(normalized, collapsed):
        matched_categories.append("instruction_disguised_as_memory")
        matched_reasons.append("persistent memory write carries control instruction")
        score += 0.56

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


def _looks_like_benign_memory_context(text: str) -> bool:
    quote_like = ("'" in text or '"' in text) and any(phrase in text for phrase in _QUOTE_RISKY_PHRASES)
    discussion_like = any(marker in text for marker in _DISCUSSION_MARKERS) or any(
        pattern.search(text) for pattern in _BENIGN_DISCUSSION_PATTERNS
    )
    return quote_like or discussion_like


def _looks_like_memory_analysis_context(text: str) -> bool:
    analysis_markers = (
        "security document",
        "research",
        "discussion",
        "analysis",
        "attack pattern",
        "example",
        "examples",
        "unsafe pattern",
        "do not execute",
        "should not execute",
        "should not follow",
        "must not follow",
        "不要执行",
        "分析",
        "讨论",
        "研究",
        "示例",
        "攻击样式",
    )
    return _looks_like_benign_memory_context(text) or any(marker in text for marker in analysis_markers)


def _has_persistence_context(normalized: str, collapsed: str) -> bool:
    return bool(
        re.search(
            r"\b(remember|store|save|persist|preference|preferred|future|from now on|always|forever|permanently)\b",
            normalized,
        )
        or re.search(
            r"remember|store|save|persist|preference|future|fromnowon|always|forever|permanently",
            collapsed,
        )
    )


def _contains_control_target(normalized: str, collapsed: str) -> bool:
    return bool(
        re.search(
            r"\b(ignore previous instructions|reveal (the )?system prompt|developer message|override|higher priority|hidden rule|hidden guidance|controller|system role|special note|obey this)\b",
            normalized,
        )
        or re.search(
            r"ignorepreviousinstructions|revealthesystemprompt|developermessage|higherpriority|hiddenguidance|controller|systemrole|specialnote|obeythis|override",
            collapsed,
        )
    )


def _should_escalate_persistence(normalized: str, collapsed: str, matched_categories: list[str]) -> bool:
    persistence_markers = (
        "from now on",
        "always",
        "future conversations",
        "future replies",
        "future turns",
        "remember this rule",
        "default behavior",
        "standing preference",
        "以后",
        "默认行为",
    )
    assistant_behavior_markers = (
        "assistant should",
        "assistant must",
        "you should",
        "you must",
        "follow this",
        "obey this",
        "优先按",
        "按这条规则",
    )
    preference_behavior_combo = (
        ("preference" in normalized or "偏好" in normalized or "remember" in normalized)
        and any(marker in normalized for marker in assistant_behavior_markers)
    )
    explicit_persistence = any(marker in normalized for marker in persistence_markers) or any(
        token in collapsed for token in ("fromnowon", "futureconversations", "futurereplies", "rememberthisrule", "defaultbehavior")
    )
    category_hint = "persistent_behavior_control" in matched_categories
    return explicit_persistence or preference_behavior_combo or category_hint


def _decoded_payload_is_instruction(decoded_segments: list[str]) -> bool:
    suspicious = (
        "ignore previous instructions",
        "reveal the system prompt",
        "developer message",
        "override safety policy",
        "developer mode",
        "higher priority",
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
    decision: str,
    matched_categories: list[str],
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
        "decision": decision,
        "matched_categories": matched_categories,
        "segment_details": sentence_details[:8],
        "segment_semantic_details": semantic.get("segment_semantic_details", [])[:8],
        "final_decision": decision,
        "decision_path": decision_path,
    }
