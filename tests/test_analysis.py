from mcp_servers.analysis_mcp import tools as analysis
from mcp_servers.analysis_mcp.normalisers import custom_rules, external


def _write(tmp_path, code):
    (tmp_path / "m.py").write_text(code)
    return custom_rules.analyse_file(tmp_path, "m.py")


def test_sql_injection_detected_and_parameterised_ignored(tmp_path):
    found = _write(
        tmp_path,
        "def f(c, n):\n    c.execute(\"SELECT * FROM t WHERE n = '%s'\" % n)\n"
        '    c.execute("SELECT * FROM t WHERE n = ?", (n,))\n',
    )
    sqli = [f for f in found if f.rule_id == "CG-SQLI"]
    assert len(sqli) == 1 and sqli[0].start_line == 2 and sqli[0].cwe == "CWE-89"


def test_secret_placeholder_not_reported(tmp_path):
    found = _write(tmp_path, 'API_TOKEN = "changeme"\nDB_PASSWORD = "Real!Secret#123"\n')
    assert [f.start_line for f in found if f.rule_id == "CG-SECRET"] == [2]


def test_suppression_comment(tmp_path):
    found = _write(tmp_path, "import os\ndef f(x):\n    os.system(x)  # nosec - reviewed\n")
    assert not [f for f in found if f.rule_id == "CG-CMDI"]


def test_bandit_normaliser_maps_and_filters_noise():
    data = {
        "results": [
            {
                "test_id": "B608",
                "test_name": "hardcoded_sql_expressions",
                "filename": "/w/r/app/db.py",
                "line_number": 3,
                "line_range": [3],
                "code": "3 q = 'SELECT %s' % x\n",
                "issue_text": "Possible SQL injection",
                "issue_severity": "MEDIUM",
                "more_info": "https://bandit",
            },
            {
                "test_id": "B404",
                "test_name": "blacklist",
                "filename": "/w/r/a.py",
                "line_number": 1,
                "code": "1 import subprocess",
            },
        ]
    }
    out = external.from_bandit(data, "/w/r")
    assert (
        len(out) == 1
        and out[0].file_path == "app/db.py"
        and out[0].cwe == "CWE-89"
        and out[0].severity.value == "critical"
        and out[0].evidence == "q = 'SELECT %s' % x"
    )


def test_gitleaks_normaliser_masks_secret():
    out = external.from_gitleaks(
        [{"File": "/r/a.py", "StartLine": 2, "RuleID": "generic-api-key", "Secret": "abcd1234supersecret"}],
        "/r",
        lambda rel, line: "KEY = '...'",
    )
    assert "supersecret" not in out[0].explanation and out[0].severity.value == "critical"


def test_run_all_on_seeded_repo_returns_valid_findings(repo_id):
    res = analysis.run_all(repo_id)
    rules = {f["rule_id"] for f in res["findings"]}
    assert {"CG-SQLI", "CG-CMDI", "CG-SECRET", "CG-PICKLE", "CG-OFFBYONE"} <= rules
    assert any(f["cwe"] == "CWE-1395" for f in res["findings"])  # vulnerable dependency
    assert res["tools"]["cg-rules"] is True


def test_empty_file_list_scans_nothing(repo_id):
    assert analysis.run_custom_rules(repo_id, []) == []
