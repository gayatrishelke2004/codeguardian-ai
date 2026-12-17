"""Webhook signature, REST API, A2A protocol and RAG retrieval."""

import hashlib
import hmac
import json

from conftest import SEEDED
from fastapi.testclient import TestClient


def _client():
    from services.orchestrator import main

    return TestClient(main.app)


def _sign(body: bytes, secret="test-secret"):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_unsigned_webhook_rejected():
    r = _client().post("/webhooks/github", content=b"{}", headers={"X-GitHub-Event": "pull_request"})
    assert r.status_code == 401


def test_signed_ping_and_ignored_events():
    c = _client()
    body = b'{"zen": "hi"}'
    assert (
        c.post(
            "/webhooks/github", content=body, headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": _sign(body)}
        ).json()["status"]
        == "pong"
    )
    body = json.dumps({"action": "closed"}).encode()
    assert (
        c.post(
            "/webhooks/github",
            content=body,
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": _sign(body)},
        ).json()["status"]
        == "ignored"
    )


def test_signed_pr_webhook_accepted_and_deduplicated(monkeypatch):
    from services.orchestrator import main

    started = []
    monkeypatch.setattr(main, "start_scan", lambda req, wait=False: started.append(req) or {"scan_id": "x1"})
    payload = {
        "action": "opened",
        "repository": {"full_name": "local/demo"},
        "pull_request": {"number": 9, "head": {"sha": "abc123", "repo": {"clone_url": str(SEEDED)}}},
    }
    body = json.dumps(payload).encode()
    headers = {"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": _sign(body), "X-GitHub-Delivery": "d-1"}
    c = _client()
    assert c.post("/webhooks/github", content=body, headers=headers).json()["status"] == "accepted"
    assert c.post("/webhooks/github", content=body, headers=headers).json()["status"] == "duplicate"
    assert started[0].mode == "pr" and started[0].pr_number == 9


def test_scan_api_sync_and_report_download():
    c = _client()
    r = c.post("/scans?wait=true", json={"repo": str(SEEDED)})
    assert r.status_code == 202
    scan_id = r.json()["scan_id"]
    assert c.get(f"/scans/{scan_id}").json()["status"] == "completed"
    assert b"CodeGuardian AI" in c.get(f"/scans/{scan_id}/report.html").content
    assert c.get(f"/scans/{scan_id}/report.json").json()["findings"]


def test_override_requires_reviewer_token():
    r = _client().post("/scans/none/override", json={"user": "x", "reason": "long enough reason"})
    assert r.status_code == 403


def test_a2a_agent_card_and_message_send():
    from services.pr_gate_agent.main import app

    c = TestClient(app)
    card = c.get("/.well-known/agent-card.json").json()
    assert card["name"] == "pr-gate-agent" and {"decide_pr", "publish_result"} <= {s["id"] for s in card["skills"]}
    msg = {
        "jsonrpc": "2.0",
        "id": "1",
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "messageId": "m1",
                "contextId": "scan-1",
                "parts": [{"kind": "data", "data": {"skill": "decide_pr", "input": {"findings": []}}}],
            }
        },
    }
    res = c.post("/", json=msg).json()["result"]
    assert res["status"]["state"] == "completed"
    assert res["artifacts"][0]["parts"][0]["data"]["decision"] == "approve"


def test_a2a_rejects_bad_token(monkeypatch):
    monkeypatch.setenv("INTERNAL_TOKEN", "s3cret")
    from common import config

    config.get_settings.cache_clear()
    from services.pr_gate_agent.main import app

    assert TestClient(app).post("/", json={"method": "message/send"}).status_code == 401


def test_a2a_client_round_trip(monkeypatch):
    """A2AClient -> agent service, routed through FastAPI's TestClient instead of the network."""
    import common.a2a as a2a
    from services.pr_gate_agent.main import app

    tc = TestClient(app)
    monkeypatch.setattr(a2a.httpx, "get", lambda url, **kw: tc.get(url.replace("http://agent", "")))
    monkeypatch.setattr(
        a2a.httpx,
        "post",
        lambda url, json=None, headers=None, timeout=None: tc.post(
            url.replace("http://agent", ""), json=json, headers=headers
        ),
    )
    out = a2a.A2AClient("http://agent").send(
        "decide_pr", {"findings": [{"severity": "critical", "category": "vulnerability", "id": "a"}]}
    )
    assert out["decision"] == "block"


def test_rag_retrieval_quality():
    from rag.retrieve import retrieve

    cases = {
        "How should SQL queries be built safely in Python?": "CWE-89",
        "user input passed to a shell command": "CWE-78",
        "API key written in source code": "CWE-798",
        "unpickling data from a cookie": "CWE-502",
        "md5 for storing passwords": "CWE-327",
        "calling a method on the result of dict.get": "CWE-476",
        "loop index past end of list": "CWE-193",
        "file handle not closed": "CWE-772",
        "outdated library with a CVE": "CWE-1395",
        "certificate verification disabled": "CWE-295",
    }
    hits = sum(any(h.get("cwe_id") == cwe for h in retrieve(q, "python", 4)) for q, cwe in cases.items())
    assert hits >= 9, hits


def test_web_console_and_scan_list():
    c = _client()
    assert c.get("/", follow_redirects=False).status_code in (302, 307)
    assert b"CodeGuardian" in c.get("/ui/").content
    assert c.get("/ui/app.js").status_code == 200
    scan_id = c.post("/scans?wait=true", json={"repo": str(SEEDED)}).json()["scan_id"]
    runs = c.get("/scans").json()
    assert runs[0]["id"] == scan_id and runs[0]["counts"]["critical"] == 7
    report = c.get(f"/scans/{scan_id}/report.json").json()
    assert all(f.get("fingerprint") for f in report["findings"])
