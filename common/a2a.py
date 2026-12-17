"""Minimal Agent2Agent (A2A) protocol helpers.

Implements the parts of the A2A spec this project needs, with no SDK lock-in:
  * Agent card at GET /.well-known/agent-card.json (name, description, skills, url, auth)
  * JSON-RPC 2.0 `message/send` at POST /  -> returns a Task with status + artifacts
  * Bearer auth on every call (shared INTERNAL_TOKEN in dev; swap in Entra ID tokens in Azure)

Payloads travel as a DataPart: {"kind": "data", "data": {"skill": ..., "input": {...}}}.
To move to the official SDK later (pip install a2a-sdk), keep the same agent cards and
skills; only this file changes.
"""

from __future__ import annotations

import time
import uuid
from typing import Callable

import httpx
from fastapi import FastAPI, HTTPException, Request

from common import telemetry
from common.config import get_settings
from common.logging import correlation_id, setup

log = setup("a2a")


def build_agent_app(
    name: str,
    description: str,
    skills: dict[str, Callable[[dict], dict]],
    skill_docs: dict[str, str] | None = None,
    url_env: str = "",
) -> FastAPI:
    app = FastAPI(title=name)
    telemetry.instrument_app(app)
    skill_docs = skill_docs or {}

    @app.get("/health")
    def health():
        return {"status": "ok", "agent": name}

    @app.get("/.well-known/agent-card.json")
    @app.get("/.well-known/agent.json")  # older spec path
    def card():
        return {
            "name": name,
            "description": description,
            "url": url_env or "/",
            "version": "1.0.0",
            "protocolVersion": "0.3.0",
            "capabilities": {"streaming": False, "pushNotifications": False},
            "defaultInputModes": ["application/json"],
            "defaultOutputModes": ["application/json"],
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
            "security": [{"bearer": []}],
            "skills": [
                {"id": sid, "name": sid, "description": skill_docs.get(sid, ""), "tags": ["codeguardian"]}
                for sid in skills
            ],
        }

    @app.post("/")
    async def rpc(req: Request):
        _check_auth(req)
        body = await req.json()
        rpc_id = body.get("id")
        if body.get("method") != "message/send":
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": "method not found"}}
        msg = body.get("params", {}).get("message", {})
        data = next((p.get("data") for p in msg.get("parts", []) if p.get("kind") == "data"), {}) or {}
        skill, payload = data.get("skill"), data.get("input", {})
        correlation_id.set(msg.get("contextId") or "-")
        task_id = str(uuid.uuid4())
        if skill not in skills:
            return _task(rpc_id, task_id, msg, "failed", error=f"unknown skill {skill}")
        t0 = time.perf_counter()
        try:
            out = skills[skill](payload)
            telemetry.record_agent_call(name, skill, time.perf_counter() - t0, "ok")
            return _task(rpc_id, task_id, msg, "completed", output=out)
        except Exception as exc:  # report failure as a failed task, not an HTTP 500
            log.exception("skill %s failed", skill)
            telemetry.record_agent_call(name, skill, time.perf_counter() - t0, "error")
            return _task(rpc_id, task_id, msg, "failed", error=str(exc))

    return app


def _check_auth(req: Request) -> None:
    token = get_settings().internal_token
    if not token:
        return  # dev mode without auth; Container Apps internal ingress still isolates
    if req.headers.get("authorization") != f"Bearer {token}":
        raise HTTPException(status_code=401, detail="invalid agent token")


def _task(rpc_id, task_id, msg, state, output=None, error=None):
    result = {
        "kind": "task",
        "id": task_id,
        "contextId": msg.get("contextId"),
        "status": {"state": state, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
        "artifacts": [],
    }
    if output is not None:
        result["artifacts"].append({"artifactId": str(uuid.uuid4()), "parts": [{"kind": "data", "data": output}]})
    if error:
        result["status"]["message"] = {"role": "agent", "parts": [{"kind": "text", "text": error}]}
    return {"jsonrpc": "2.0", "id": rpc_id, "result": result}


class A2AClient:
    """Discovers an agent card, sends a task, returns the first data artifact."""

    def __init__(self, base_url: str, timeout: float = 300, retries: int = 1):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.retries = retries
        self._card: dict | None = None

    def _headers(self) -> dict:
        token = get_settings().internal_token
        return {"Authorization": f"Bearer {token}"} if token else {}

    def card(self) -> dict:
        if self._card is None:
            r = httpx.get(f"{self.base_url}/.well-known/agent-card.json", timeout=10)
            r.raise_for_status()
            self._card = r.json()
        return self._card

    def send(self, skill: str, payload: dict) -> dict:
        skills = {s["id"] for s in self.card().get("skills", [])}
        if skill not in skills:
            raise ValueError(f"{self.card()['name']} does not advertise skill {skill}")
        body = {
            "jsonrpc": "2.0",
            "id": str(uuid.uuid4()),
            "method": "message/send",
            "params": {
                "message": {
                    "role": "user",
                    "messageId": str(uuid.uuid4()),
                    "contextId": correlation_id.get(),
                    "parts": [{"kind": "data", "data": {"skill": skill, "input": payload}}],
                }
            },
        }
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                r = httpx.post(self.base_url + "/", json=body, headers=self._headers(), timeout=self.timeout)
                r.raise_for_status()
                result = r.json()["result"]
                if result["status"]["state"] != "completed":
                    parts = result["status"].get("message", {}).get("parts", [{}])
                    raise RuntimeError(f"{skill} failed: {parts[0].get('text')}")
                return result["artifacts"][0]["parts"][0]["data"]
            except (httpx.HTTPError, RuntimeError) as exc:
                last = exc
                log.warning("A2A %s attempt %d failed: %s", skill, attempt + 1, exc)
                time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"A2A call {skill} to {self.base_url} failed: {last}")
