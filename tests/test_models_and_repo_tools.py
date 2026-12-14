import pytest
from pydantic import ValidationError

from common.models import Finding
from mcp_servers.repo_mcp import tools as repo

SAMPLE = {
    "id": "CG-0001",
    "category": "vulnerability",
    "severity": "critical",
    "title": "SQL injection",
    "file_path": "app/db/users.py",
    "start_line": 15,
    "end_line": 15,
    "evidence": "cursor.execute(query)",
    "explanation": "x",
    "cwe": "CWE-89",
    "suggested_fix": "parameterise",
}


def test_finding_validates_sample_json():
    f = Finding(**SAMPLE)
    assert f.severity.value == "critical" and f.confidence == 0.0 and not f.validated


def test_finding_rejects_bad_severity():
    with pytest.raises(ValidationError):
        Finding(**{**SAMPLE, "severity": "huge"})


def test_fingerprint_ignores_whitespace_and_id():
    a = Finding(**SAMPLE)
    b = Finding(**{**SAMPLE, "id": "CG-0099", "evidence": "  cursor.execute(query)  "})
    c = Finding(**{**SAMPLE, "file_path": "app/other.py"})
    assert a.fingerprint() == b.fingerprint()
    assert a.fingerprint() != c.fingerprint()


def test_path_traversal_rejected(repo_id):
    with pytest.raises(ValueError):
        repo.read_file(repo_id, "../../etc/passwd")
    with pytest.raises(ValueError):
        repo.list_files("../")


def test_read_file_line_range(repo_id):
    text = repo.read_file(repo_id, "app/db/users.py", 15, 15)
    assert text == "15:     cursor.execute(query)"


def test_snippet_exists(repo_id):
    assert repo.snippet_exists(repo_id, "app/db/users.py", 15, 15, "cursor.execute(query)")
    assert not repo.snippet_exists(repo_id, "app/db/users.py", 15, 15, "eval(user_input)")
    assert not repo.snippet_exists(repo_id, "app/nope.py", 1, 1, "x")


def test_list_files_skips_denied(repo_id, tmp_path):
    (tmp_path / "work" / repo_id / "server.pem").write_text("key")
    files = repo.list_files(repo_id)
    assert "app/db/users.py" in files and "requirements.txt" in files and "server.pem" not in files
