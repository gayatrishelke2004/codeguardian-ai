"""Configuration loader.

Every value comes from environment variables (see .env.example / Appendix B).
When an Azure value is missing, the matching local fallback is used so that the
whole system runs offline for development, tests and demos:

    Azure OpenAI missing   -> deterministic mode (static analysis + templates)
    AI Search missing      -> local keyword search over rag/data
    Cosmos DB missing      -> JSON files under .codeguardian/state
    Blob Storage missing   -> files under .codeguardian/reports
    GitHub creds missing   -> dry-run (calls recorded to .codeguardian/github_calls.jsonl)
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    env = ROOT / ".env"
    if not env.exists():
        return
    for line in env.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


class Settings(BaseModel):
    # Azure OpenAI
    aoai_endpoint: str | None = None
    aoai_api_version: str = "2024-10-21"
    chat_deployment: str = "chat"
    embed_deployment: str = "embed"
    llm_mode: str = "auto"  # auto | on | off
    # Azure AI Search
    search_endpoint: str | None = None
    search_index: str = "codeguardian-knowledge"
    memory_index: str = "codeguardian-memory"
    # Cosmos / Blob / Key Vault
    cosmos_endpoint: str | None = None
    cosmos_db: str = "codeguardian"
    blob_account_url: str | None = None
    report_container: str = "reports"
    keyvault_url: str | None = None
    # GitHub
    webhook_secret: str | None = None
    github_app_id: str | None = None
    github_private_key: str | None = None
    github_installation_id: str | None = None
    github_token: str | None = None
    github_dry_run: bool = True
    # MCP + A2A
    tool_transport: str = "inproc"  # inproc | mcp
    agent_transport: str = "inproc"  # inproc | a2a
    repo_mcp_url: str = "http://localhost:8101/mcp"
    analysis_mcp_url: str = "http://localhost:8102/mcp"
    github_mcp_url: str = "http://localhost:8103/mcp"
    scanner_a2a_url: str = "http://localhost:8201"
    validator_a2a_url: str = "http://localhost:8202"
    report_a2a_url: str = "http://localhost:8203"
    report_validator_a2a_url: str = "http://localhost:8204"
    prgate_a2a_url: str = "http://localhost:8205"
    internal_token: str | None = None  # shared secret for A2A calls in dev
    # Foundry
    foundry_project_endpoint: str | None = None
    foundry_agent_id: str | None = None
    # limits
    max_files: int = 200
    max_tokens_per_file: int = 6000
    max_llm_files: int = 8
    scan_timeout_seconds: int = 600
    max_report_retries: int = 2
    # local state
    work_root: str = str(ROOT / ".codeguardian" / "work")
    state_dir: str = str(ROOT / ".codeguardian" / "state")
    report_dir: str = str(ROOT / ".codeguardian" / "reports")
    public_base_url: str = "http://localhost:8000"

    @property
    def llm_enabled(self) -> bool:
        if self.llm_mode == "off":
            return False
        return bool(self.aoai_endpoint) or self.llm_mode == "on"


@lru_cache
def get_settings() -> Settings:
    _load_dotenv()
    e = os.environ.get
    secret = e("WEBHOOK_SECRET") or _from_keyvault("webhook-secret")
    return Settings(
        aoai_endpoint=e("AOAI_ENDPOINT") or None,
        aoai_api_version=e("AOAI_API_VERSION", "2024-10-21"),
        chat_deployment=e("CHAT_DEPLOYMENT", "chat"),
        embed_deployment=e("EMBED_DEPLOYMENT", "embed"),
        llm_mode=e("LLM_MODE", "auto"),
        search_endpoint=e("SEARCH_ENDPOINT") or None,
        search_index=e("SEARCH_INDEX", "codeguardian-knowledge"),
        memory_index=e("MEMORY_INDEX", "codeguardian-memory"),
        cosmos_endpoint=e("COSMOS_ENDPOINT") or None,
        cosmos_db=e("COSMOS_DB", "codeguardian"),
        blob_account_url=e("BLOB_ACCOUNT_URL") or None,
        report_container=e("REPORT_CONTAINER", "reports"),
        keyvault_url=e("KEYVAULT_URL") or None,
        webhook_secret=secret,
        github_app_id=e("GITHUB_APP_ID") or None,
        github_private_key=e("GITHUB_PRIVATE_KEY") or _from_keyvault("github-private-key"),
        github_installation_id=e("GITHUB_INSTALLATION_ID") or None,
        github_token=e("GITHUB_TOKEN") or None,
        github_dry_run=e("GITHUB_DRY_RUN", "auto") in ("1", "true", "yes")
        or (e("GITHUB_DRY_RUN", "auto") == "auto" and not (e("GITHUB_TOKEN") or e("GITHUB_APP_ID"))),
        tool_transport=e("TOOL_TRANSPORT", "inproc"),
        agent_transport=e("AGENT_TRANSPORT", "inproc"),
        repo_mcp_url=e("REPO_MCP_URL", "http://localhost:8101/mcp"),
        analysis_mcp_url=e("ANALYSIS_MCP_URL", "http://localhost:8102/mcp"),
        github_mcp_url=e("GITHUB_MCP_URL", "http://localhost:8103/mcp"),
        scanner_a2a_url=e("SCANNER_A2A_URL", "http://localhost:8201"),
        validator_a2a_url=e("VALIDATOR_A2A_URL", "http://localhost:8202"),
        report_a2a_url=e("REPORT_A2A_URL", "http://localhost:8203"),
        report_validator_a2a_url=e("REPORT_VALIDATOR_A2A_URL", "http://localhost:8204"),
        prgate_a2a_url=e("PRGATE_A2A_URL", "http://localhost:8205"),
        internal_token=e("INTERNAL_TOKEN") or None,
        foundry_project_endpoint=e("FOUNDRY_PROJECT_ENDPOINT") or None,
        foundry_agent_id=e("FOUNDRY_AGENT_ID") or None,
        max_files=_int("MAX_FILES", 200),
        max_tokens_per_file=_int("MAX_TOKENS_PER_FILE", 6000),
        max_llm_files=_int("MAX_LLM_FILES", 8),
        scan_timeout_seconds=_int("SCAN_TIMEOUT_SECONDS", 600),
        max_report_retries=_int("MAX_REPORT_RETRIES", 2),
        work_root=e("WORK_ROOT", str(ROOT / ".codeguardian" / "work")),
        state_dir=e("STATE_DIR", str(ROOT / ".codeguardian" / "state")),
        report_dir=e("REPORT_DIR", str(ROOT / ".codeguardian" / "reports")),
        public_base_url=e("PUBLIC_BASE_URL", "http://localhost:8000"),
    )


def _from_keyvault(name: str) -> str | None:
    """Read a secret from Key Vault with managed identity when KEYVAULT_URL is set.

    In Container Apps prefer `secretref:` env vars backed by Key Vault; this is a
    fallback for local runs signed in with `az login`.
    """
    url = os.environ.get("KEYVAULT_URL")
    if not url:
        return None
    try:
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.secrets import SecretClient

        return SecretClient(vault_url=url, credential=DefaultAzureCredential()).get_secret(name).value
    except Exception:
        return None
