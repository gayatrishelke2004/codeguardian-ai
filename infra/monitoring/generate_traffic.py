"""Produce real dashboard data: N full scans + M PR checks (+ optional human override) through the API.

Local (docker compose; the orchestrator sees evaluation/ at /samples):
    python infra/monitoring/generate_traffic.py --base-url http://localhost:8000 --scans 10 --prs 3

Azure (repos must be git URLs). Full scans go through the API. For the PR checks, open three real PRs on a
repo where the GitHub App is installed (the webhook runs the gate), or let this script send PR-mode scans:
    python infra/monitoring/generate_traffic.py --base-url https://<orchestrator-fqdn> \
        --repo https://github.com/<you>/codeguardian-demo --scans 10 --prs 0

Exercise the override path (fills the Overrides tiles): --reviewer-token <Key Vault reviewer-token>
Uses only the standard library.
"""

from __future__ import annotations

import argparse
import itertools
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
PR_CASES = json.loads((HERE.parent.parent / "evaluation" / "pr_test_cases.json").read_text())


def call(
    base: str, method: str, path: str, body: dict | None = None, headers: dict | None = None, timeout: int = 900
) -> dict:
    if urllib.parse.urlsplit(base).scheme not in ("http", "https"):
        raise SystemExit(f"--base-url must be http:// or https://, got {base!r}")
    req = urllib.request.Request(
        base.rstrip("/") + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"content-type": "application/json", **(headers or {})},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - scheme checked above  # nosec B310
        return json.loads(r.read() or b"{}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://localhost:8000")
    ap.add_argument("--repo", action="append", help="repo for full scans (repeatable); default: local samples")
    ap.add_argument("--scans", type=int, default=10)
    ap.add_argument("--prs", type=int, default=3, help="PR-mode scans built from evaluation/pr_test_cases.json")
    ap.add_argument("--pr-repo", default="/samples/seeded_repo", help="repo the PR-mode scans read")
    ap.add_argument("--clean-repo", default="/samples/clean_repo")
    ap.add_argument("--reviewer-token", default="", help="also approve the first blocked PR as a reviewer")
    a = ap.parse_args()

    repos = a.repo or ["/samples/seeded_repo", "/samples/clean_repo"]
    results = []
    for _i, repo in zip(range(a.scans), itertools.cycle(repos), strict=False):
        t0 = time.time()
        try:
            r = call(a.base_url, "POST", "/scans?wait=true", {"repo": repo})
            results.append(("full", repo, r.get("decision"), r.get("status"), r["scan_id"], time.time() - t0))
        except urllib.error.HTTPError as e:
            results.append(("full", repo, "http-error", e.code, "-", time.time() - t0))
        print(*results[-1])

    blocked = []
    for n, case in zip(range(a.prs), PR_CASES, strict=False):
        repo = a.clean_repo if case.get("repo") == "clean_repo" else a.pr_repo
        body = {
            "repo": repo,
            "mode": "pr",
            "pr_number": 100 + n,
            "files": case["files"],
            "repo_full_name": "local/demo",
            "head_sha": f"demo{n}",
        }
        t0 = time.time()
        r = call(a.base_url, "POST", "/scans?wait=true", body)
        results.append(("pr", f"{case['name']}", r.get("decision"), r.get("status"), r["scan_id"], time.time() - t0))
        print(*results[-1])
        if r.get("decision") == "block":
            blocked.append(r["scan_id"])

    if a.reviewer_token and blocked:
        sid = blocked[0]
        r = call(
            a.base_url,
            "POST",
            f"/scans/{sid}/override",
            {"user": "reviewer-demo", "reason": "Accepted for the dashboard demo (test data)", "approve": True},
            headers={"x-reviewer-token": a.reviewer_token},
        )
        print("override", sid, r.get("decision"))

    full = sum(1 for r in results if r[0] == "full")
    prs = sum(1 for r in results if r[0] == "pr")
    print(f"\n{full} full scans, {prs} PR checks. Prometheus scrapes every 15 s; App Insights ingestion takes 2-5 min.")


if __name__ == "__main__":
    main()
