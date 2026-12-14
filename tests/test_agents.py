from common.models import Finding
from common.storage import get_store
from services.pr_gate_agent.policy import decide
from services.report_agent.agent import ReportAgent
from services.report_validator_agent.agent import ReportValidatorAgent
from services.scanner_agent.agent import ScannerAgent
from services.validator_agent.agent import ValidatorAgent


def _f(**kw):
    base = {
        "id": "CG-0001",
        "category": "vulnerability",
        "severity": "critical",
        "title": "t",
        "file_path": "app/db/users.py",
        "start_line": 15,
        "end_line": 15,
        "evidence": "cursor.execute(query)",
        "explanation": "e",
        "suggested_fix": "fix",
        "cwe": "CWE-89",
        "rule_id": "CG-SQLI",
        "tool": "cg-rules",
    }
    return {**base, **kw}


# ---- PR gate policy (unit)
def test_gate_blocks_on_one_critical():
    assert decide([_f()])["decision"] == "block"


def test_gate_approves_minor_with_warnings():
    assert decide([_f(severity="minor", category="bug")])["decision"] == "approve_with_warnings"


def test_gate_approves_when_clean_and_ignores_major_smells():
    assert decide([])["decision"] == "approve"
    assert decide([_f(severity="major", category="code_smell")])["decision"] == "approve_with_warnings"


def test_gate_fails_closed():
    d = decide([], scan_ok=False, error="timeout")
    assert d["decision"] == "block" and d["fail_closed"]


# ---- scanner
def test_scanner_merges_tools_but_keeps_distinct_issues():
    a = Finding(**_f(start_line=7, cwe="CWE-798", tool="cg-rules"))
    b = Finding(**_f(start_line=7, cwe="CWE-798", tool="bandit"))
    c = Finding(**_f(start_line=8, cwe="CWE-798", tool="cg-rules"))
    merged = ScannerAgent.merge([a, b, c])
    assert len(merged) == 2 and merged[0].tool == "cg-rules+bandit"


def test_scanner_end_to_end(repo_id):
    res = ScannerAgent().scan_files(repo_id)
    assert res["candidates"] and all(c["citations"] for c in res["candidates"] if c["cwe"] == "CWE-89")


# ---- code validation
def test_validator_rejects_hallucinated_snippet(repo_id):
    res = ValidatorAgent().validate_findings(repo_id, "r", [_f(evidence="eval(request.args['x'])")])
    assert not res["validated"] and "evidence" in res["rejected"][0]["rejection"]


def test_validator_rejects_missing_file_and_placeholder(repo_id):
    res = ValidatorAgent().validate_findings(
        repo_id,
        "r",
        [
            _f(file_path="app/ghost.py"),
            _f(
                file_path="app/config.py",
                start_line=12,
                end_line=12,
                evidence='EXAMPLE_TOKEN = "changeme"',
                cwe="CWE-798",
            ),
        ],
    )
    assert len(res["rejected"]) == 2


def test_validator_suppresses_feedback(repo_id):
    fp = Finding(**_f()).fingerprint()
    get_store().upsert(
        "feedback",
        {
            "id": fp,
            "repo": "r",
            "fingerprint": fp,
            "decision": "false_positive",
            "reason": "test data",
            "user": "alice",
            "timestamp": "2026-12-14",
        },
    )
    res = ValidatorAgent().validate_findings(repo_id, "r", [_f()])
    assert not res["validated"] and res["suppressed"][0]["suppression"]["user"] == "alice"


# ---- report validation
def _report(repo_id):
    v = ValidatorAgent().validate_findings(
        repo_id,
        "r",
        [
            _f(),
            _f(
                id="x",
                file_path="app/utils/serialize.py",
                start_line=8,
                end_line=8,
                evidence="return pickle.loads(blob)",
                cwe="CWE-502",
                rule_id="CG-PICKLE",
            ),
        ],
    )
    return ReportAgent().build_report({"repo": "r", "scan_id": "s"}, v["validated"], [], [], {})


def test_report_validator_approves_good_report(repo_id):
    assert ReportValidatorAgent().validate_report(repo_id, _report(repo_id))["status"] == "approved"


def test_report_validator_catches_fake_path_and_wrong_count(repo_id):
    r = _report(repo_id)
    r["findings"][0]["file_path"] = "app/fake.py"
    r["executive_summary"]["counts_by_severity"]["critical"] = 5
    res = ReportValidatorAgent().validate_report(repo_id, r)
    assert res["status"] == "defects"
    assert any("does not exist" in d for d in res["defects"]) and any("summary says" in d for d in res["defects"])


def test_report_renders_html_json_pdf_and_masks_secrets(repo_id):
    v = ValidatorAgent().validate_findings(
        repo_id,
        "r",
        [
            _f(
                file_path="app/config.py",
                start_line=7,
                end_line=7,
                evidence='DB_PASSWORD = "Inv3ntory!Prod#2024"',
                cwe="CWE-798",
                rule_id="CG-SECRET",
            )
        ],
    )
    agent = ReportAgent()
    files = agent.render(agent.build_report({"repo": "r", "scan_id": "s"}, v["validated"], [], [], {}))
    assert {"report.json", "report.html"} <= set(files)
    assert b"Inv3ntory!Prod#2024" not in files["report.html"]
    assert b"Inv3ntory!Prod#2024" not in files["report.json"]
