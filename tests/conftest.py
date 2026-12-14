import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
SEEDED = ROOT / "evaluation" / "seeded_repo"


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Every test gets its own workspace, state and report folders; no Azure, no GitHub writes."""
    monkeypatch.setenv("WORK_ROOT", str(tmp_path / "work"))
    monkeypatch.setenv("STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("GITHUB_DRY_RUN", "1")
    monkeypatch.setenv("LLM_MODE", "off")
    monkeypatch.setenv("TOOL_TRANSPORT", "inproc")
    monkeypatch.setenv("AGENT_TRANSPORT", "inproc")
    monkeypatch.setenv("WEBHOOK_SECRET", "test-secret")
    monkeypatch.setenv("REVIEWER_TOKEN", "reviewer-token")
    for var in (
        "AOAI_ENDPOINT",
        "SEARCH_ENDPOINT",
        "COSMOS_ENDPOINT",
        "BLOB_ACCOUNT_URL",
        "KEYVAULT_URL",
        "INTERNAL_TOKEN",
        "CG_CORRUPT_REPORT",
    ):
        monkeypatch.delenv(var, raising=False)
    from common import config, storage

    config.get_settings.cache_clear()
    storage.reset_store()
    yield
    config.get_settings.cache_clear()
    storage.reset_store()


@pytest.fixture
def repo_id(tmp_path):
    """The seeded repo copied into the sandbox workspace."""
    dest = tmp_path / "work" / "seeded"
    shutil.copytree(SEEDED, dest)
    return "seeded"
