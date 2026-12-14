"""Create the Azure AI Search index and upload embedded chunks.

    python -m rag.ingest            # needs SEARCH_ENDPOINT + AOAI_ENDPOINT, az login or managed identity
    python -m rag.ingest --dry-run  # just print chunks (works offline)

Index fields: id, content, content_vector, title, source, url, topic, language,
cwe_id, owasp_id, rule_id, mandatory.
"""

from __future__ import annotations

import argparse

from common.config import get_settings
from rag.chunking import load_chunks

VECTOR_DIM = int(__import__("os").environ.get("EMBED_DIMENSIONS", "1536"))  # 1536 for text-embedding-3-small / ada-002


def create_index():
    from azure.identity import DefaultAzureCredential
    from azure.search.documents.indexes import SearchIndexClient
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration,
        SearchableField,
        SearchField,
        SearchFieldDataType,
        SearchIndex,
        SimpleField,
        VectorSearch,
        VectorSearchProfile,
    )

    s = get_settings()
    fields = [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True),
        SearchableField(name="content", type=SearchFieldDataType.String),
        SearchableField(name="title", type=SearchFieldDataType.String),
        SimpleField(name="source", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="url", type=SearchFieldDataType.String),
        SimpleField(name="topic", type=SearchFieldDataType.String, filterable=True, facetable=True),
        SimpleField(name="language", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="cwe_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="owasp_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="rule_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="mandatory", type=SearchFieldDataType.Boolean, filterable=True),
        SearchField(
            name="content_vector",
            type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
            searchable=True,
            vector_search_dimensions=VECTOR_DIM,
            vector_search_profile_name="hnsw",
        ),
    ]
    index = SearchIndex(
        name=s.search_index,
        fields=fields,
        vector_search=VectorSearch(
            algorithms=[HnswAlgorithmConfiguration(name="hnsw-algo")],
            profiles=[VectorSearchProfile(name="hnsw", algorithm_configuration_name="hnsw-algo")],
        ),
    )
    SearchIndexClient(s.search_endpoint, DefaultAzureCredential()).create_or_update_index(index)
    print(f"index {s.search_index} ready")


def upload(chunks: list[dict], batch: int = 50):
    from azure.identity import DefaultAzureCredential
    from azure.search.documents import SearchClient

    from common.llm import get_embeddings

    s = get_settings()
    emb = get_embeddings()
    client = SearchClient(s.search_endpoint, s.search_index, DefaultAzureCredential())
    for i in range(0, len(chunks), batch):
        part = chunks[i : i + batch]
        vectors = emb.embed_documents([c["content"] for c in part])
        docs = [{**c, "content_vector": v} for c, v in zip(part, vectors, strict=True)]
        client.upload_documents(docs)
        print(f"uploaded {i + len(part)}/{len(chunks)}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    chunks = load_chunks()
    if args.dry_run or not get_settings().search_endpoint:
        for c in chunks:
            print(f"{c['id'][:8]}  {c['cwe_id'] or c['owasp_id'] or c['rule_id'] or '-':12} {c['title']}")
        print(f"{len(chunks)} chunks (dry run; set SEARCH_ENDPOINT to upload)")
    else:
        create_index()
        upload(chunks)
