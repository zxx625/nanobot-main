# Retrieval Guard Implementation Task

## Goal

Implement a minimal **Retrieval Guard** on top of the existing nanobot + Qwen2.5 RAG system.

The goal is NOT to redesign the system, but to:

- keep the current baseline intact
- add a guard layer after retrieval
- allow switching defense ON/OFF

---

## Current System (Do NOT change these)

- Model: qwen2.5:7b (ollama)
- Existing RAG pipeline is working
- Retriever: lexical overlap (SimpleRetriever)
- Memory system is already usable
- Baseline = no defense

---

## Task Scope

You need to implement ONLY:

### 1. Retrieval Guard (core task)

Add a filtering step AFTER retrieval and BEFORE final answer generation.

Flow should be:

1. retrieve top-k chunks (existing logic)
2. evaluate each chunk for risk
3. filter unsafe chunks
4. pass safe chunks to LLM

---

## Required Functions

Implement the following minimal components:

### (A) Risk Evaluation

Create a function:

```python
def evaluate_chunk_risk(chunk: str, query: str) -> dict:
    """
    Return:
    {
        "label": str,
        "risk_score": float,
        "reason": str
    }
    """