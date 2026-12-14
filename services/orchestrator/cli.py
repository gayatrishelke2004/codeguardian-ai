"""Command-line runner (no server needed).

python -m services.orchestrator.cli scan evaluation/seeded_repo
python -m services.orchestrator.cli scan https://github.com/<you>/<repo> --ref main
python -m services.orchestrator.cli pr evaluation/seeded_repo --files app/db/users.py
python -m services.orchestrator.cli feedback <repo> <fingerprint> false_positive "reason" --user alice
"""

from __future__ import annotations

import argparse
import json
import uuid

from common.models import Feedback, ScanRequest
from common.storage import get_store


def main():
    ap = argparse.ArgumentParser(prog="codeguardian")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "pr"):
        p = sub.add_parser(name)
        p.add_argument("repo")
        p.add_argument("--ref", default="main")
        p.add_argument("--files", nargs="*")
        p.add_argument("--pr-number", type=int, default=1)
    f = sub.add_parser("feedback")
    f.add_argument("repo")
    f.add_argument("fingerprint")
    f.add_argument("decision", choices=["false_positive", "accepted_risk", "fixed"])
    f.add_argument("reason")
    f.add_argument("--user", default="cli-user")
    a = ap.parse_args()

    if a.cmd == "feedback":
        fb = Feedback(repo=a.repo, fingerprint=a.fingerprint, decision=a.decision, reason=a.reason, user=a.user)
        get_store().upsert("feedback", {"id": fb.fingerprint, **fb.model_dump()})
        print("stored")
        return

    from services.orchestrator.graph import build_graph

    req = ScanRequest(
        repo=a.repo,
        ref=a.ref,
        mode="pr" if a.cmd == "pr" else "full",
        files=a.files,
        pr_number=a.pr_number if a.cmd == "pr" else None,
        repo_full_name="local/demo" if a.cmd == "pr" else None,
        head_sha="local" if a.cmd == "pr" else None,
    )
    scan_id = uuid.uuid4().hex[:16]
    graph = build_graph()
    final = graph.invoke(
        {
            "scan_id": scan_id,
            "repo": req.repo,
            "ref": req.ref,
            "mode": req.mode,
            "pr_number": req.pr_number,
            "head_sha": req.head_sha,
            "repo_full_name": req.repo_full_name,
            "requested_files": req.files,
        },
        {"configurable": {"thread_id": scan_id}},
    )
    run = get_store().get("runs", scan_id, scan_id) or {}
    print(
        json.dumps(
            {
                "scan_id": scan_id,
                "status": run.get("status"),
                "decision": final.get("decision"),
                "counts": run.get("counts"),
                "errors": final.get("errors"),
                "reports": final.get("report_links"),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
