"""Heading-based chunking that keeps metadata (shared by ingest and local retrieval)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

DATA = Path(__file__).parent / "data"
MAX_CHARS = 3000  # ~ 700 tokens
OVERLAP_CHARS = 400  # ~ 12 percent


def _front_matter(text: str) -> tuple[dict, str]:
    meta: dict = {}
    if text.startswith("---"):
        _, fm, body = text.split("---", 2)
        for line in fm.strip().splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip()
        return meta, body
    return meta, text


def load_chunks(folder: Path = DATA) -> list[dict]:
    chunks = []
    for f in sorted(folder.glob("*.md")):
        doc_meta, body = _front_matter(f.read_text(encoding="utf-8"))
        for section in re.split(r"(?m)^## ", body):
            section = section.strip()
            if not section:
                continue
            title, _, content = section.partition("\n")
            meta = dict(re.findall(r"(\w+)=([^;>]+?)\s*(?:;|-->)", content))
            content = re.sub(r"<!--.*?-->", "", content, flags=re.S).strip()
            pieces = (
                [content]
                if len(content) <= MAX_CHARS
                else [content[i : i + MAX_CHARS] for i in range(0, len(content), MAX_CHARS - OVERLAP_CHARS)]
            )
            for n, piece in enumerate(pieces):
                cid = hashlib.md5(f"{f.name}|{title}|{n}".encode(), usedforsecurity=False).hexdigest()
                chunks.append(
                    {
                        "id": cid,
                        "title": title.strip(),
                        "content": f"{title.strip()}\n{piece}",
                        "source": doc_meta.get("source", f.name),
                        "url": doc_meta.get("url"),
                        "topic": doc_meta.get("topic", ""),
                        "language": meta.get("language", "any"),
                        "cwe_id": meta.get("cwe_id"),
                        "owasp_id": meta.get("owasp_id"),
                        "rule_id": meta.get("rule_id"),
                        "mandatory": meta.get("mandatory") == "true",
                    }
                )
    return chunks
