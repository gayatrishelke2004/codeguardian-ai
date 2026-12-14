"""github-mcp tool implementations (GitHub REST API).

Auth, in order of preference:
  1. GitHub App (GITHUB_APP_ID + GITHUB_PRIVATE_KEY + GITHUB_INSTALLATION_ID) - recommended
  2. GITHUB_TOKEN (fine-grained PAT, for testing only)
  3. Dry-run: no credentials -> every write call is appended to .codeguardian/github_calls.jsonl
     so the PR gate can be demonstrated and tested offline.

Least privilege: the App needs pull requests (rw), checks (rw), contents (r) only.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

from common.config import get_settings

API = "https://api.github.com"
_token_cache: dict = {}


def _dry_log(action: str, **data) -> dict:
    s = get_settings()
    f = Path(s.state_dir).parent / "github_calls.jsonl"
    f.parent.mkdir(parents=True, exist_ok=True)
    entry = {"ts": time.time(), "action": action, **data}
    with f.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, default=str) + "\n")
    return {"dry_run": True, "id": int(time.time() * 1000) % 10_000_000, **data}


def _installation_token() -> str:
    s = get_settings()
    if s.github_token:
        return s.github_token
    if _token_cache.get("exp", 0) > time.time() + 60:
        return _token_cache["token"]
    import jwt  # PyJWT[crypto]

    now = int(time.time())
    app_jwt = jwt.encode(
        {"iat": now - 60, "exp": now + 540, "iss": s.github_app_id},
        s.github_private_key.replace("\\n", "\n"),
        algorithm="RS256",
    )
    r = httpx.post(
        f"{API}/app/installations/{s.github_installation_id}/access_tokens",
        headers={"Authorization": f"Bearer {app_jwt}", "Accept": "application/vnd.github+json"},
        timeout=20,
    )
    r.raise_for_status()
    _token_cache.update(token=r.json()["token"], exp=time.time() + 3300)
    return _token_cache["token"]


def _gh(method: str, path: str, accept: str = "application/vnd.github+json", **kw):
    headers = {
        "Authorization": f"Bearer {_installation_token()}",
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    r = httpx.request(method, f"{API}{path}", headers=headers, timeout=30, **kw)
    r.raise_for_status()
    return r


def _dry(repo: str = "") -> bool:
    # "local/..." repos are used by the CLI, tests and evaluation: never call GitHub for them
    return get_settings().github_dry_run or repo.startswith("local/")


def get_pr_files(repo: str, pr_number: int) -> list[dict] | None:
    """Changed files of a PR: filename, status, additions, deletions, patch. None in dry-run."""
    if _dry(repo):
        return None
    files, page = [], 1
    while True:
        batch = _gh("GET", f"/repos/{repo}/pulls/{pr_number}/files", params={"per_page": 100, "page": page}).json()
        files.extend({k: f.get(k) for k in ("filename", "status", "additions", "deletions", "patch")} for f in batch)
        if len(batch) < 100:
            return files
        page += 1


def get_pr_diff(repo: str, pr_number: int) -> str:
    """Unified diff of a PR."""
    if _dry(repo):
        return ""
    return _gh("GET", f"/repos/{repo}/pulls/{pr_number}", accept="application/vnd.github.diff").text


def create_check_run(repo: str, head_sha: str, name: str = "CodeGuardian AI", details_url: str | None = None) -> dict:
    """Create an in-progress check run on the PR head commit."""
    body = {"name": name, "head_sha": head_sha, "status": "in_progress"}
    if details_url:
        body["details_url"] = details_url
    if _dry(repo):
        return _dry_log("create_check_run", repo=repo, **body)
    return {"id": _gh("POST", f"/repos/{repo}/check-runs", json=body).json()["id"]}


def update_check_run(
    repo: str, check_run_id: int, conclusion: str, title: str, summary: str, annotations: list[dict] | None = None
) -> dict:
    """Complete a check run (conclusion: success | failure | neutral) with up to 50 annotations."""
    body = {
        "status": "completed",
        "conclusion": conclusion,
        "output": {"title": title, "summary": summary[:65000], "annotations": (annotations or [])[:50]},
    }
    if _dry(repo):
        return _dry_log("update_check_run", repo=repo, check_run_id=check_run_id, **body)
    _gh("PATCH", f"/repos/{repo}/check-runs/{check_run_id}", json=body)
    return {"id": check_run_id, "conclusion": conclusion}


def submit_review(repo: str, pr_number: int, event: str, body: str, commit_id: str | None = None) -> dict:
    """Submit a PR review. event: APPROVE | REQUEST_CHANGES | COMMENT."""
    payload = {"event": event, "body": body}
    if commit_id:
        payload["commit_id"] = commit_id
    if _dry(repo):
        return _dry_log("submit_review", repo=repo, pr_number=pr_number, **payload)
    return {"id": _gh("POST", f"/repos/{repo}/pulls/{pr_number}/reviews", json=payload).json()["id"]}


def post_comment(repo: str, pr_number: int, body: str) -> dict:
    """Post a conversation comment on the PR."""
    if _dry(repo):
        return _dry_log("post_comment", repo=repo, pr_number=pr_number, body=body)
    return {"id": _gh("POST", f"/repos/{repo}/issues/{pr_number}/comments", json={"body": body}).json()["id"]}
