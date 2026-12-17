"""Long-term memory and report storage.

Cosmos DB containers (partition key /repo for findings + feedback, /id for runs):
    findings   - validated findings history with fingerprint and status
    feedback   - false positive / accepted risk / fixed decisions
    runs       - scan runs, gate decisions and human overrides
Reports go to Blob Storage. Both fall back to local JSON files when Azure is not configured.
"""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Protocol

from common.config import get_settings


def _key(repo: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", repo)[-120:]


class Store(Protocol):
    def upsert(self, container: str, item: dict) -> None: ...
    def get(self, container: str, item_id: str, partition: str) -> dict | None: ...
    def query(self, container: str, partition: str) -> list[dict]: ...
    def list_all(self, container: str, limit: int = 200) -> list[dict]: ...


class JsonFileStore:
    """Local stand-in for Cosmos DB: one JSON file per container+partition."""

    def __init__(self, root: str):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _file(self, container: str, partition: str) -> Path:
        d = self.root / container
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{_key(partition)}.json"

    def _read(self, f: Path) -> dict:
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}

    def upsert(self, container: str, item: dict) -> None:
        partition = item.get("repo") or item["id"]
        with self._lock:
            f = self._file(container, partition)
            data = self._read(f)
            data[item["id"]] = item
            f.write_text(json.dumps(data, indent=1, default=str), encoding="utf-8")

    def get(self, container: str, item_id: str, partition: str) -> dict | None:
        return self._read(self._file(container, partition)).get(item_id)

    def query(self, container: str, partition: str) -> list[dict]:
        return list(self._read(self._file(container, partition)).values())

    def list_all(self, container: str, limit: int = 200) -> list[dict]:
        d = self.root / container
        if not d.exists():
            return []
        files = sorted(d.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True)[:limit]
        return [item for f in files for item in self._read(f).values()]


class CosmosStore:
    def __init__(self, endpoint: str, database: str):
        from azure.cosmos import CosmosClient, PartitionKey
        from azure.identity import DefaultAzureCredential

        client = CosmosClient(endpoint, credential=DefaultAzureCredential())
        # Data-plane RBAC cannot create databases/containers: infra/deploy.sh creates them.
        # The create_* calls only succeed with key/control-plane access (e.g. local emulator).
        try:
            self.db = client.create_database_if_not_exists(database)
        except Exception:
            self.db = client.get_database_client(database)
        self._containers = {}
        for name, pk in (("findings", "/repo"), ("feedback", "/repo"), ("runs", "/id")):
            try:
                self._containers[name] = self.db.create_container_if_not_exists(
                    id=name, partition_key=PartitionKey(path=pk)
                )
            except Exception:
                self._containers[name] = self.db.get_container_client(name)

    def upsert(self, container: str, item: dict) -> None:
        self._containers[container].upsert_item(item)

    def get(self, container: str, item_id: str, partition: str) -> dict | None:
        try:
            return self._containers[container].read_item(item_id, partition_key=partition)
        except Exception:
            return None

    def query(self, container: str, partition: str) -> list[dict]:
        return list(
            self._containers[container].query_items(
                "SELECT * FROM c WHERE c.repo = @r",
                parameters=[{"name": "@r", "value": partition}],
                partition_key=partition,
            )
        )

    def list_all(self, container: str, limit: int = 200) -> list[dict]:
        return list(
            self._containers[container].query_items(
                "SELECT TOP @limit * FROM c ORDER BY c._ts DESC",
                parameters=[{"name": "@limit", "value": int(limit)}],
                enable_cross_partition_query=True,
            )
        )


_store: Store | None = None


def get_store() -> Store:
    global _store
    if _store is None:
        s = get_settings()
        _store = CosmosStore(s.cosmos_endpoint, s.cosmos_db) if s.cosmos_endpoint else JsonFileStore(s.state_dir)
    return _store


def reset_store() -> None:  # used by tests
    global _store
    _store = None


# ---------------------------------------------------------------- reports
class ReportStore:
    def __init__(self):
        s = get_settings()
        self.blob = None
        if s.blob_account_url:
            from azure.identity import DefaultAzureCredential
            from azure.storage.blob import BlobServiceClient

            svc = BlobServiceClient(s.blob_account_url, credential=DefaultAzureCredential())
            self.blob = svc.get_container_client(s.report_container)
            try:
                self.blob.create_container()
            except Exception:
                pass
        self.local = Path(s.report_dir)
        self.local.mkdir(parents=True, exist_ok=True)

    def save(self, scan_id: str, name: str, data: bytes) -> str:
        if self.blob is not None:
            self.blob.upload_blob(f"{scan_id}/{name}", data, overwrite=True)
            return f"{self.blob.url}/{scan_id}/{name}"
        d = self.local / scan_id
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(data)
        return str(d / name)

    def load(self, scan_id: str, name: str) -> bytes | None:
        if self.blob is not None:
            try:
                return self.blob.download_blob(f"{scan_id}/{name}").readall()
            except Exception:
                return None
        f = self.local / scan_id / name
        return f.read_bytes() if f.exists() else None
