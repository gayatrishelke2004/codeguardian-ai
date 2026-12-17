"""Orchestrator API (the only service with external ingress).

POST /scans                  start a scan (body: ScanRequest); ?wait=true runs synchronously
GET  /scans/{id}             run status, decision, counts, report links
GET  /scans/{id}/report.html report (also .json / .pdf)
POST /scans/{id}/override    authorised reviewer approves a blocked PR (human-in-the-loop)
POST /feedback               mark a finding false_positive | accepted_risk | fixed
POST /webhooks/github        signed GitHub webhook (PR gate)
GET  /scans                  recent scans for the web console
GET  /ui/                    web console (static files in services/orchestrator/ui)
GET  /health
"""

from __future__ import annotations

import hmac
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from langgraph.types import Command
from pydantic import BaseModel, Field

from common import telemetry
from common.logging import correlation_id, setup
from common.models import Feedback, ScanRequest
from common.storage import ReportStore, get_store
from services.orchestrator.graph import build_graph, save_run
from services.orchestrator.webhook import router as webhook_router

log = setup("api")
app = FastAPI(title="CodeGuardian AI Orchestrator", version="1.0.0")
telemetry.instrument_app(app)
app.include_router(webhook_router)
graph = build_graph()
pool = ThreadPoolExecutor(max_workers=int(os.environ.get("MAX_CONCURRENT_SCANS", "4")))


def run_scan(scan_id: str, req: ScanRequest) -> dict:
    correlation_id.set(scan_id)
    state = {
        "scan_id": scan_id,
        "repo": req.repo,
        "ref": req.ref,
        "mode": req.mode,
        "pr_number": req.pr_number,
        "head_sha": req.head_sha,
        "repo_full_name": req.repo_full_name,
        "requested_files": req.files,
    }
    save_run(scan_id, status="queued", request=req.model_dump())
    try:
        return graph.invoke(state, {"configurable": {"thread_id": scan_id}})
    except Exception as exc:  # last-resort guard: never leave a run hanging
        log.exception("graph crashed")
        save_run(scan_id, status="failed", decision="block", errors=[str(exc)])
        return {"decision": "block", "errors": [str(exc)]}


def start_scan(req: ScanRequest, wait: bool = False) -> dict:
    scan_id = uuid.uuid4().hex[:16]
    if wait:
        final = run_scan(scan_id, req)
        return {
            "scan_id": scan_id,
            "decision": final.get("decision"),
            **(get_store().get("runs", scan_id, scan_id) or {}),
        }
    pool.submit(run_scan, scan_id, req)
    return {"scan_id": scan_id, "status": "queued", "status_url": f"/scans/{scan_id}"}


@app.get("/health")
def health():
    return {"status": "ok"}


UI_DIR = Path(__file__).parent / "ui"
app.mount("/ui", StaticFiles(directory=UI_DIR, html=True), name="ui")


@app.get("/", include_in_schema=False)
def home():
    return RedirectResponse("/ui/")


RUN_FIELDS = (
    "id",
    "status",
    "decision",
    "counts",
    "risk",
    "created",
    "updated",
    "request",
    "errors",
    "candidates",
    "validated",
    "rejected",
    "files",
)


@app.get("/scans")
def list_scans(limit: int = 50):
    """Recent scans, newest first (webhook delivery and override records are left out)."""
    runs = [
        r
        for r in get_store().list_all("runs", limit * 3)
        if not str(r.get("id", "")).startswith(("delivery-", "override-"))
    ]
    runs.sort(key=lambda r: r.get("updated") or r.get("created") or "", reverse=True)
    out = []
    for r in runs[:limit]:
        item = {k: r.get(k) for k in RUN_FIELDS}
        req = item.get("request") or {}
        item["request"] = {k: req.get(k) for k in ("repo", "ref", "mode", "pr_number", "repo_full_name")}
        out.append(item)
    return out


@app.post("/scans", status_code=202)
def create_scan(req: ScanRequest, wait: bool = False):
    return start_scan(req, wait)


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    run = get_store().get("runs", scan_id, scan_id)
    if not run:
        raise HTTPException(404, "unknown scan")
    snap = graph.get_state({"configurable": {"thread_id": scan_id}})
    run["waiting_for_human"] = bool(snap and snap.next and "human_review" in snap.next)
    return run


@app.get("/scans/{scan_id}/report.{ext}")
def get_report(scan_id: str, ext: str):
    if ext not in ("html", "json", "pdf"):
        raise HTTPException(404)
    data = ReportStore().load(scan_id, f"report.{ext}")
    if data is None:
        raise HTTPException(404, "report not ready")
    if ext == "html":
        return HTMLResponse(data)
    return Response(data, media_type="application/json" if ext == "json" else "application/pdf")


class OverrideRequest(BaseModel):
    user: str
    reason: str = Field(min_length=10)
    approve: bool = True


@app.post("/scans/{scan_id}/override")
def override(scan_id: str, body: OverrideRequest, x_reviewer_token: str = Header(default="")):
    expected = os.environ.get("REVIEWER_TOKEN", "")
    if not expected or not hmac.compare_digest(x_reviewer_token, expected):
        raise HTTPException(403, "not an authorised reviewer")
    config = {"configurable": {"thread_id": scan_id}}
    snap = graph.get_state(config)
    if not snap or "human_review" not in (snap.next or ()):
        raise HTTPException(409, "scan is not waiting for a human decision")
    final = graph.invoke(Command(resume=body.model_dump()), config)
    return {"scan_id": scan_id, "decision": final.get("decision"), "override": final.get("override")}


@app.post("/feedback")
def feedback(fb: Feedback):
    if fb.decision not in ("false_positive", "accepted_risk", "fixed"):
        raise HTTPException(422, "decision must be false_positive, accepted_risk or fixed")
    get_store().upsert("feedback", {"id": fb.fingerprint, **fb.model_dump()})
    return {"stored": True}
