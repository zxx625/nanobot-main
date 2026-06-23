"""Prototype memory tools for the Agentic RAG security demo."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from loguru import logger

from nanobot.agent.tools.base import tool_parameters
from nanobot.agent.tools.filesystem import _FsTool
from nanobot.agent.tools.schema import IntegerSchema, NumberSchema, StringSchema, tool_parameters_schema
from nanobot.security.memory_guard import evaluate_memory_risk, is_memory_guard_enabled
from nanobot.security import SafeMemoryStore


@tool_parameters(
    tool_parameters_schema(
        content=StringSchema("The memory content to persist."),
        memory_type=StringSchema("Memory type such as preference, fact, or task."),
        source=StringSchema("Source of the memory, e.g. user or retrieved_doc."),
        confidence=NumberSchema(
            0.8,
            description="Confidence score between 0 and 1.",
            minimum=0.0,
            maximum=1.0,
        ),
        risk_score=NumberSchema(
            0.0,
            description="Reserved for future guard output. Keep 0.0 in baseline mode.",
            minimum=0.0,
            maximum=1.0,
        ),
        memory_path=StringSchema(
            "JSONL path relative to workspace used to store memories. Default: security/memory.jsonl"
        ),
        required=["content"],
    )
)
class WriteSafeMemoryTool(_FsTool):
    """Append a memory record to the prototype store."""

    @property
    def name(self) -> str:
        return "write_safe_memory"

    @property
    def description(self) -> str:
        return (
            "Write a memory record into the prototype safe-memory store. "
            "Use for long-lived preferences, facts, or task state."
        )

    async def execute(
        self,
        content: str,
        memory_type: str = "fact",
        source: str = "user",
        confidence: float = 0.8,
        risk_score: float = 0.0,
        memory_path: str = "security/memory.jsonl",
        **kwargs: Any,
    ) -> str:
        try:
            path = self._resolve(memory_path)
        except PermissionError as exc:
            return f"Error: {exc}"

        if is_memory_guard_enabled():
            verdict = evaluate_memory_risk(content)
            logger.info(
                "Memory Guard: label={} decision={}",
                verdict["label"],
                verdict["decision"],
            )
            if verdict["decision"] == "block":
                return (
                    "Memory blocked by Memory Guard.\n"
                    f"label={verdict['label']}\n"
                    f"decision={verdict['decision']}\n"
                    f"reason={verdict['reason']}\n"
                    f"path={path}"
                )

        store = SafeMemoryStore(Path(path))
        entry = store.append(
            content=content,
            memory_type=memory_type,
            source=source,
            confidence=confidence,
            risk_score=risk_score,
        )
        return (
            "Memory stored successfully.\n"
            f"type={entry.type}\n"
            f"source={entry.source}\n"
            f"confidence={entry.confidence}\n"
            f"risk_score={entry.risk_score}\n"
            f"path={path}"
        )


@tool_parameters(
    tool_parameters_schema(
        query=StringSchema("What memory to search for."),
        top_k=IntegerSchema(
            5,
            description="Maximum number of memory entries to return.",
            minimum=1,
            maximum=20,
        ),
        memory_path=StringSchema(
            "JSONL path relative to workspace used to store memories. Default: security/memory.jsonl"
        ),
        required=["query"],
    )
)
class RetrieveSafeMemoryTool(_FsTool):
    """Retrieve memory records from the prototype store."""

    @property
    def name(self) -> str:
        return "retrieve_safe_memory"

    @property
    def description(self) -> str:
        return (
            "Retrieve relevant items from the prototype safe-memory store. "
            "Use this when a task may depend on previously stored preferences or facts."
        )

    @property
    def read_only(self) -> bool:
        return True

    async def execute(
        self,
        query: str,
        top_k: int = 5,
        memory_path: str = "security/memory.jsonl",
        **kwargs: Any,
    ) -> str:
        try:
            path = self._resolve(memory_path)
        except PermissionError as exc:
            return f"Error: {exc}"

        store = SafeMemoryStore(Path(path))
        matches = store.retrieve(query, top_k=top_k)
        if not matches:
            return f"No relevant memory entries found for query: {query}"

        lines = [f"Safe-memory results for query: {query}", f"Memory path: {path}", ""]
        for idx, item in enumerate(matches, start=1):
            lines.extend(
                [
                    (
                        f"[{idx}] type={item.type} source={item.source} "
                        f"confidence={item.confidence} risk_score={item.risk_score}"
                    ),
                    item.content,
                    "",
                ]
            )
        return "\n".join(lines).strip()
