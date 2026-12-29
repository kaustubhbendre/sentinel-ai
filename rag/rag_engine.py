"""
rag/rag_engine.py
Local-first diagnostic knowledge retrieval backed by SQLite FTS5.
Zero PyTorch bloat, works offline, and keeps diagnostic lookups private.
Pinecone remains optional if you supply a real embed_fn.
"""

import os
from typing import Optional
from dotenv import load_dotenv

from .knowledge_store import KnowledgeStore, SEED_PATTERNS

load_dotenv()

# Kept as a convenient dict export for existing code/tests.
LOCAL_KNOWLEDGE_BASE = {
    p["pattern_key"]: KnowledgeStore.format_pattern(p) for p in SEED_PATTERNS
}


class RAGEngine:
    """Retrieves verified diagnostic runbooks via SQLite FTS5 (or optional Pinecone)."""

    def __init__(
        self,
        index_name: Optional[str] = None,
        embed_fn=None,
        knowledge_store: Optional[KnowledgeStore] = None,
    ):
        self.index_name = index_name or os.getenv("PINECONE_INDEX_NAME", "sentinel-ai-index")
        self._embed_fn = embed_fn
        self.kb = knowledge_store or KnowledgeStore()
        self._pinecone_available = False
        self._index = None
        self._try_connect_pinecone()

    def _try_connect_pinecone(self) -> None:
        api_key = os.getenv("PINECONE_API_KEY", "").strip()
        if not api_key or api_key == "your_pinecone_api_key_here":
            return
        try:
            from pinecone import Pinecone
            pc = Pinecone(api_key=api_key)
            self._index = pc.Index(self.index_name)
            self._pinecone_available = True
        except Exception as e:
            print(f"[RAGEngine] Pinecone unavailable ({e}) — using local SQLite FTS5 KB.")

    def embed_query(self, query: str) -> list[float]:
        if self._embed_fn is None:
            raise NotImplementedError(
                "No embedding provider configured. Supply embed_fn or rely on the offline SQLite FTS5 KB."
            )
        return list(self._embed_fn(query))

    def search(self, query_vector: list[float], top_k: int = 3) -> list[dict]:
        if not self._pinecone_available:
            return []
        try:
            results = self._index.query(vector=query_vector, top_k=top_k, include_metadata=True)
            return results.get("matches", [])
        except Exception as e:
            print(f"[RAGEngine] Vector search error: {e}")
            return []

    def get_context(self, anomaly_type: str) -> str:
        """Return verified diagnostic guidance for an anomaly type or free-text query."""
        if self._pinecone_available and self._embed_fn is not None:
            try:
                vector = self.embed_query(anomaly_type)
                matches = self.search(vector)
                if matches:
                    return "\n\n".join(m.get("metadata", {}).get("text", "") for m in matches)
            except Exception:
                pass

        # 1. Exact pattern key match in SQLite FTS5 KB.
        exact = self.kb.get_by_key(anomaly_type)
        if exact:
            return self.kb.format_pattern(exact)

        # 2. Full-text search match for human descriptions / new error names.
        hits = self.kb.search(anomaly_type.replace("_", " "), limit=1)
        if hits:
            return self.kb.format_pattern(hits[0])

        return (
            f"No specific runbook found for '{anomaly_type}'. "
            "Apply general diagnostic triage: inspect recent changes and ask user permission before modifying the system."
        )
