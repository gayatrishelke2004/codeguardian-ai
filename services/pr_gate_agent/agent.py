"""PR Gate Agent: applies the policy and publishes the check run + review to GitHub (via github-mcp)."""

from __future__ import annotations

from common.logging import log_event, setup
from common.tools import ToolClient
from services.pr_gate_agent.policy import decide, is_blocking

log = setup("pr_gate")


class PRGateAgent:
    def __init__(self, tools: ToolClient | None = None):
        self.tools = tools or ToolClient()

    def decide_pr(
        self, findings: list[dict], scan_ok: bool = True, report_ok: bool = True, error: str | None = None
    ) -> dict:
        return decide(findings, scan_ok, report_ok, error)

    def publish_result(
        self,
        repo: str,
        pr_number: int,
        head_sha: str | None,
        check_run_id: int | None,
        gate: dict,
        findings: list[dict],
        report_url: str | None,
    ) -> dict:
        d = gate["decision"]
        counts = gate.get("counts", {})
        count_txt = ", ".join(f"{counts.get(s, 0)} {s}" for s in ("critical", "major", "minor", "info"))
        link = f"\n\nFull report: {report_url}" if report_url else ""
        blocking = [f for f in findings if is_blocking(f)]
        lines = [f"- **{f['severity']}** {f['title']} — `{f['file_path']}:{f['start_line']}`" for f in blocking[:15]]
        warnings = [
            f"- {f['severity']} {f['title']} — `{f['file_path']}:{f['start_line']}`"
            for f in findings
            if not is_blocking(f)
        ][:15]

        if d == "block":
            title = "Blocked: " + (
                "scan did not complete (fail closed)"
                if gate.get("fail_closed")
                else f"{len(blocking)} blocking finding(s)"
            )
            summary = (
                f"**CodeGuardian AI blocked this PR.** {'; '.join(gate['reasons'])}\n\nFindings: {count_txt}\n\n"
                + "\n".join(lines)
                + link
            )
            conclusion, event = "failure", "REQUEST_CHANGES"
        else:
            title = "Approved" + (" with warnings" if d == "approve_with_warnings" else "")
            summary = f"**CodeGuardian AI approved this PR.** Findings: {count_txt}\n\n" + "\n".join(warnings) + link
            conclusion, event = "success", "APPROVE"

        annotations = [
            {
                "path": f["file_path"],
                "start_line": f["start_line"],
                "end_line": f["end_line"],
                "annotation_level": "failure" if is_blocking(f) else "warning",
                "title": f"{f['id']}: {f['title']}"[:255],
                "message": f"{f['explanation']}\nFix: {f['suggested_fix']}"[:64000],
            }
            for f in findings
            if f.get("severity") != "info"
        ][:50]
        result = {}
        if check_run_id is not None:
            result["check"] = self.tools.call(
                "github",
                "update_check_run",
                {
                    "repo": repo,
                    "check_run_id": check_run_id,
                    "conclusion": conclusion,
                    "title": title,
                    "summary": summary,
                    "annotations": annotations,
                },
            )
        result["review"] = self.tools.call(
            "github",
            "submit_review",
            {"repo": repo, "pr_number": pr_number, "event": event, "body": summary[:60000], "commit_id": head_sha},
        )
        log_event(log, "gate published", decision=d, repo=repo, pr=pr_number, blocking=len(blocking))
        return {"conclusion": conclusion, "event": event, **result}

    def publish_override(
        self, repo: str, pr_number: int, head_sha: str | None, check_run_id: int | None, user: str, reason: str
    ) -> dict:
        body = (
            f"**Blocked result overridden by @{user}.** Reason: {reason}\n\nThis override is recorded in the audit log."
        )
        if check_run_id is not None:
            self.tools.call(
                "github",
                "update_check_run",
                {
                    "repo": repo,
                    "check_run_id": check_run_id,
                    "conclusion": "success",
                    "title": "Approved by override",
                    "summary": body,
                },
            )
        return self.tools.call(
            "github",
            "submit_review",
            {"repo": repo, "pr_number": pr_number, "event": "APPROVE", "body": body, "commit_id": head_sha},
        )
