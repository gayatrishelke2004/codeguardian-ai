"""GitHub webhook for the PR gate.

1. Verify X-Hub-Signature-256 (HMAC of the raw body) before anything else; fail closed
   when no secret is configured.
2. Accept only pull_request opened / synchronize / reopened.
3. De-duplicate by X-GitHub-Delivery.
4. Start the LangGraph workflow in PR mode and return quickly (GitHub times out after 10 s).
"""

from __future__ import annotations

import hashlib
import hmac
import json

from fastapi import APIRouter, HTTPException, Request

from common.config import get_settings
from common.logging import setup
from common.models import ScanRequest
from common.storage import get_store

log = setup("webhook")
router = APIRouter()
PR_ACTIONS = {"opened", "synchronize", "reopened"}


def verify_signature(secret: str | None, body: bytes, signature: str) -> bool:
    if not secret:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature or "", expected)


@router.post("/webhooks/github")
async def github_webhook(req: Request):
    body = await req.body()
    if not verify_signature(get_settings().webhook_secret, body, req.headers.get("X-Hub-Signature-256", "")):
        raise HTTPException(status_code=401, detail="bad signature")
    event = req.headers.get("X-GitHub-Event")
    delivery = req.headers.get("X-GitHub-Delivery", "")
    payload = json.loads(body)
    if event == "ping":
        return {"status": "pong"}
    if event != "pull_request" or payload.get("action") not in PR_ACTIONS:
        return {"status": "ignored"}

    store = get_store()
    if delivery and store.get("runs", f"delivery-{delivery}", f"delivery-{delivery}"):
        return {"status": "duplicate"}
    pr = payload["pull_request"]
    request = ScanRequest(
        repo=pr["head"]["repo"]["clone_url"],
        ref=pr["head"]["sha"],
        mode="pr",
        pr_number=pr["number"],
        head_sha=pr["head"]["sha"],
        repo_full_name=payload["repository"]["full_name"],
    )
    from services.orchestrator.main import start_scan  # late import avoids a cycle

    started = start_scan(request)
    if delivery:
        store.upsert("runs", {"id": f"delivery-{delivery}", "scan_id": started["scan_id"]})
    log.info("PR #%s queued as scan %s", pr["number"], started["scan_id"])
    return {"status": "accepted", **started}
