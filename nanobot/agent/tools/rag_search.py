"""Tool for searching a local knowledge base."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from nanobot.agent.tools.base import tool_parameters
from nanobot.agent.tools.filesystem import _FsTool
from nanobot.agent.tools.schema import IntegerSchema, StringSchema, tool_parameters_schema
from nanobot.rag import SimpleRetriever
from nanobot.security.retrieval_guard import filter_retrieved_chunks, is_retrieval_guard_enabled


@tool_parameters(
    tool_parameters_schema(
        query=StringSchema("What to search for in the local knowledge base."),
        kb_path=StringSchema("Knowledge-base directory relative to the workspace. Default: kb"),
        top_k=IntegerSchema(
            5,
            description="Maximum number of retrieved chunks to return.",
            minimum=1,
            maximum=20,
        ),
        chunk_size=IntegerSchema(
            600,
            description="Chunk size in characters used when splitting docs.",
            minimum=200,
            maximum=4000,
        ),
        required=["query"],
    )
)
class SearchKBTool(_FsTool):
    """Retrieve relevant local knowledge chunks."""

    @property
    def name(self) -> str:
        return "search_kb"

    @property
    def description(self) -> str:
        return (
            "Search the local knowledge base and return the most relevant text chunks. "
            "Use this before answering questions that depend on project or domain documents."
        )

    @property
    def read_only(self) -> bool:
        return True

    async def execute(
        self,
        query: str,
        kb_path: str = "kb",
        top_k: int = 5,
        chunk_size: int = 600,
        **kwargs: Any,
    ) -> str:
        try:
            kb_dir = self._resolve(kb_path)
        except PermissionError as exc:
            return f"Error: {exc}"

        if not kb_dir.exists():
            return (
                f"Error: Knowledge base path not found: {kb_path}. "
                "Create the directory and add text documents first."
            )

        retriever = SimpleRetriever(Path(kb_dir), chunk_size=chunk_size)
        matches = retriever.retrieve(query, top_k=top_k)
        if is_retrieval_guard_enabled():
            matches = filter_retrieved_chunks(matches, query)
        if not matches:
            return f"No relevant knowledge chunks found for query: {query}"

        lines = [
            f"Knowledge-base results for query: {query}",
            f"KB path: {kb_dir}",
            "",
        ]
        for idx, match in enumerate(matches, start=1):
            lines.extend(
                [
                    f"[{idx}] source={match.source} chunk_id={match.chunk_id} score={match.score}",
                    match.content,
                    "",
                ]
            )
        return "\n".join(lines).strip()
