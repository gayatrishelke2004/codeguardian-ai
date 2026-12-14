"""retrieve(query, language, k): hybrid search over the knowledge base.

Azure AI Search (keyword + vector, filterable metadata) when SEARCH_ENDPOINT is set;
otherwise a local BM25 search over rag/data so everything works offline.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from functools import lru_cache

from common.config import get_settings
from rag.chunking import load_chunks

_TOKEN = re.compile(r"[a-z0-9]+(?:[-_][a-z0-9]+)*")


def _tok(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


class _BM25:
    def __init__(self, docs: list[dict], k1: float = 1.4, b: float = 0.75):
        self.docs = docs
        self.tfs = [
            Counter(_tok(d["content"] + " " + (d.get("cwe_id") or "") + " " + (d.get("owasp_id") or ""))) for d in docs
        ]
        self.lens = [sum(tf.values()) for tf in self.tfs]
        self.avg = sum(self.lens) / max(len(self.lens), 1)
        df = Counter(t for tf in self.tfs for t in tf)
        n = len(docs)
        self.idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}
        self.k1, self.b = k1, b

    def search(self, query: str, k: int, flt=None) -> list[tuple[float, dict]]:
        q = _tok(query)
        scored = []
        for doc, tf, ln in zip(self.docs, self.tfs, self.lens, strict=True):
            if flt and not flt(doc):
                continue
            s = sum(
                self.idf.get(t, 0) * tf[t] * (self.k1 + 1) / (tf[t] + self.k1 * (1 - self.b + self.b * ln / self.avg))
                for t in q
                if t in tf
            )
            if s > 0:
                scored.append((s, doc))
        return sorted(scored, key=lambda x: -x[0])[:k]


@lru_cache
def _local() -> _BM25:
    return _BM25(load_chunks())


def retrieve(query: str, language: str | None = None, k: int = 5, cwe_id: str | None = None) -> list[dict]:
    """Return up to k passages: {content, source, title, url, cwe_id, owasp_id, score}."""
    s = get_settings()
    if s.search_endpoint:
        return _azure_search(query, language, k, cwe_id)

    def flt(d):
        if language and d["language"] not in ("any", language):
            return False
        return True

    hits = _local().search(f"{query} {cwe_id or ''}", k * 2, flt)
    if cwe_id:  # boost exact CWE matches (like a metadata filter, but softer)
        hits.sort(key=lambda h: (h[1].get("cwe_id") != cwe_id, -h[0]))
    return [
        {
            **{k2: d.get(k2) for k2 in ("content", "source", "title", "url", "cwe_id", "owasp_id", "rule_id")},
            "score": round(sc, 3),
        }
        for sc, d in hits[:k]
    ]


def get_by_rule(rule_id: str) -> dict | None:
    """Exact lookup of an organisation standard by rule id (metadata filter, no ranking)."""
    s = get_settings()
    if s.search_endpoint:
        from azure.identity import DefaultAzureCredential
        from azure.search.documents import SearchClient

        client = SearchClient(s.search_endpoint, s.search_index, DefaultAzureCredential())
        hits = list(
            client.search(
                search_text="*",
                filter=f"rule_id eq '{rule_id}'",
                top=1,
                select=["content", "source", "title", "url", "rule_id"],
            )
        )
        return dict(hits[0]) if hits else None
    return next(
        (
            {k: c.get(k) for k in ("content", "source", "title", "url", "rule_id", "cwe_id", "owasp_id")}
            for c in load_chunks()
            if c.get("rule_id") == rule_id
        ),
        None,
    )


def _azure_search(query: str, language: str | None, k: int, cwe_id: str | None) -> list[dict]:
    from azure.identity import DefaultAzureCredential
    from azure.search.documents import SearchClient
    from azure.search.documents.models import VectorizedQuery

    from common.llm import get_embeddings

    s = get_settings()
    client = SearchClient(s.search_endpoint, s.search_index, DefaultAzureCredential())
    filters = []
    if language:
        filters.append(f"(language eq '{language}' or language eq 'any')")
    if cwe_id:
        filters.append(f"cwe_id eq '{cwe_id}'")
    vector = get_embeddings().embed_query(query)
    results = client.search(
        search_text=query,
        vector_queries=[VectorizedQuery(vector=vector, k_nearest_neighbors=k, fields="content_vector")],
        filter=" and ".join(filters) or None,
        top=k,
        select=["content", "source", "title", "url", "cwe_id", "owasp_id", "rule_id"],
    )
    out = [dict(r) | {"score": r.get("@search.score")} for r in results]
    if not out and cwe_id:  # filter too strict: retry without the CWE filter
        return _azure_search(query, language, k, None)
    return out


def security_knowledge_tool():
    """LangChain tool wrapper so agents can call the knowledge base."""
    from langchain_core.tools import tool

    @tool
    def security_knowledge_search(query: str, language: str = "python", cwe_id: str = "") -> str:
        """Search OWASP, CWE, secure-coding and organisation standards. Returns passages with sources."""
        hits = retrieve(query, language, 5, cwe_id or None)
        return "\n\n".join(f"[{h['source']} | {h['title']}]\n{h['content']}" for h in hits)

    return security_knowledge_search
