# CodeGuardian AI

Agentic code review, vulnerability scanning and pull request security gate on Microsoft Azure.
A team of cooperating agents scans a repository, validates every finding against the real code,
writes a report (HTML, PDF and JSON), checks that report independently, and approves or blocks pull requests.

The design follows one rule: **deterministic tools find the evidence, the LLM explains and validates, code makes the gate decision.**

```mermaid
flowchart LR
  GH[GitHub PR webhook] -->|signed| O
  U[User / scheduler] -->|POST /scans| O[Orchestrator<br/>LangGraph]
  O -- A2A --> S[Scanner agent]
  O -- A2A --> V[Code Validation agent]
  O -- A2A --> R[Report Generator agent]
  O -- A2A --> RV[Report Validation agent<br/>local or Foundry Agent Service]
  O -- A2A --> G[PR Gate agent]
  S & V & RV -- MCP --> RM[repo-mcp]
  S -- MCP --> AM[analysis-mcp<br/>Bandit, Semgrep, Ruff, Gitleaks, pip-audit, cg-rules]
  G -- MCP --> GM[github-mcp]
  S & V & R -.-> AOAI[Azure OpenAI]
  S -.-> AIS[Azure AI Search<br/>OWASP, CWE, standards]
  V & O -.-> COS[Cosmos DB<br/>findings, feedback, runs]
  R -.-> BLOB[Blob Storage<br/>reports]
```

## Quick start (Windows, no Azure needed)

Every Azure dependency has a local fallback, so the full system runs on a laptop first.
You need Python 3.11 or newer (the pinned FastAPI no longer supports 3.10) and Git.

```powershell
cd C:\capstone
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
copy .env.example .env

pytest                                                     # 42 tests
python -m services.orchestrator.cli scan evaluation\seeded_repo
python -m evaluation.evaluate                              # precision / recall vs ground truth
python -m evaluation.evaluate --pr-tests                   # 10-PR gate decision test set
```

The CLI prints the paths of `report.html`, `report.pdf` and `report.json` under `.codeguardian\reports\`.

Run the API:

```powershell
uvicorn services.orchestrator.main:app --port 8000
# another terminal
curl -X POST "http://localhost:8000/scans?wait=true" -H "content-type: application/json" -d "{\"repo\": \"evaluation/seeded_repo\"}"
```

Open **`http://localhost:8000/`** for the web console, or `http://localhost:8000/docs` for the interactive API.

### Web console

The orchestrator serves a browser console at `/ui/` (plain HTML, CSS and JavaScript in `services/orchestrator/ui/`, no build step):

* **Overview**: the latest result, totals, and recent scans with a severity strip for each.
* **New scan**: scan a whole repository, or check only a pull request's changed files and see the gate decision.
* **Scan page**: the workflow steps live while a scan runs, the decision, every finding with evidence, fix and sources, and links to the HTML, PDF and JSON reports.
* **Mark as false positive**: records feedback, so the next scan lists that finding under "Suppressed".
* **Reviewer override**: approve a blocked pull request with the reviewer token (`REVIEWER_TOKEN` in `.env`) and a reason.

Anyone who can reach the orchestrator can open the console and start scans. Overrides always need the reviewer token.

| Missing Azure setting | Local fallback |
|---|---|
| `AOAI_ENDPOINT` | Deterministic mode: static analysis plus knowledge-base explanations, no LLM calls |
| `SEARCH_ENDPOINT` | BM25 keyword search over `rag/data` |
| `COSMOS_ENDPOINT` | JSON files in `.codeguardian/state` |
| `BLOB_ACCOUNT_URL` | Files in `.codeguardian/reports` |
| GitHub credentials | Dry run: every check run and review is written to `.codeguardian/github_calls.jsonl` |

Switching on Azure is only a matter of filling in `.env`; no code changes.

## Three ways to run

| Mode | Settings | Use |
|---|---|---|
| One process | `TOOL_TRANSPORT=inproc`, `AGENT_TRANSPORT=inproc` | Development, tests, notebooks |
| Docker Compose | set by `docker-compose.yml` (`mcp` + `a2a`) | Phase 9 checkpoint: every hop over MCP and A2A |
| Azure Container Apps | `infra/deploy.sh` | Phase 12: same images, managed identity, Key Vault |

```powershell
docker compose up --build
curl -X POST "http://localhost:8000/scans?wait=true" -H "content-type: application/json" -d "{\"repo\": \"/samples/seeded_repo\"}"
```

All logs carry the scan id as a correlation id, so one scan can be followed through every service.

## Where each phase lives

| Phase | What | Files |
|---|---|---|
| 1 | Azure foundation | `infra/deploy.sh` (resource group, ACR, Log Analytics, Container Apps env, Azure OpenAI, AI Search, Cosmos DB, Storage, Key Vault, managed identity and roles) |
| 2 | Skeleton, schema, config | `common/models.py` (Finding schema), `common/config.py`, `common/logging.py`, `.env.example`, `.pre-commit-config.yaml` |
| 3 | MCP servers | `mcp_servers/repo_mcp`, `mcp_servers/analysis_mcp` (normalisers for every tool + `cg-rules`), `mcp_servers/github_mcp` |
| 4 | RAG knowledge base | `rag/data/*.md`, `rag/chunking.py`, `rag/ingest.py`, `rag/retrieve.py` (hybrid search + `security_knowledge_search` LangChain tool) |
| 5 | Scanner agent | `services/scanner_agent/agent.py` (planning loop, risky-file ranking, structured LLM output, limits) |
| 6 | Validation agents | `services/validator_agent/agent.py`, `services/report_validator_agent/agent.py` |
| 7 | Memory | `common/storage.py`, feedback API, new / existing / fixed tagging, LangGraph checkpointer |
| 8 | LangGraph orchestration | `services/orchestrator/graph.py` (fan-out, reducers, retries, fail closed, human-in-the-loop interrupt) |
| 9 | A2A services | `common/a2a.py`, `services/*/main.py` (agent cards, `message/send`, bearer auth), `docker-compose.yml` |
| 10 | PR gate | `services/orchestrator/webhook.py`, `services/pr_gate_agent/policy.py` and `agent.py`, override endpoint |
| 11 | Microsoft agent platform | `services/report_validator_agent/foundry_client.py` (Foundry Agent Service), `services/pr_gate_agent/maf_agent.py` (Agent Framework) |
| 12 | Containers and Azure | one `Dockerfile` per service, `infra/deploy.sh`, `infra/teardown.sh` |
| 13 | Evaluation and hardening | `evaluation/`, `tests/`, App Insights hooks in `common/logging.py`, `.github/workflows/ci.yml` |
| 14 | Demo and handover | `docs/demo_script.md`, `docs/design_note.md` |

## Turning on Azure step by step

1. **Deploy** (Azure Cloud Shell, WSL or Git Bash): set `CHAT_MODEL`, `CHAT_MODEL_VERSION` and the GitHub variables listed at the top of `infra/deploy.sh`, then run `bash infra/deploy.sh`. It is safe to re-run.
2. **Fill the knowledge base**: set `SEARCH_ENDPOINT` and `AOAI_ENDPOINT` in `.env`, run `az login`, then `python -m rag.ingest`.
3. **Use the LLM locally** against the same resources: give your own user the *Cognitive Services OpenAI User* role on the Azure OpenAI resource and set `AOAI_ENDPOINT`. The code authenticates with `DefaultAzureCredential`; there are no keys anywhere.
4. **GitHub App**: permissions *Pull requests* (read/write), *Checks* (read/write), *Contents* (read); subscribe to *Pull request* events; webhook URL `https://<orchestrator>/webhooks/github`. Store the private key in Key Vault (the deploy script does this from `GITHUB_PRIVATE_KEY_FILE`).
5. **Branch protection**: on `main`, require the status check **CodeGuardian AI** to pass before merging.
6. **Foundry (Phase 11A)**: in a separate virtualenv, `pip install -r requirements-phase11.txt`, then `python -m services.report_validator_agent.foundry_client --create`, add repo-mcp as an MCP tool in the Foundry portal, and set `FOUNDRY_PROJECT_ENDPOINT` and `FOUNDRY_AGENT_ID`.

## PR gate policy (code, not the LLM)

| Validated findings in the PR | Decision |
|---|---|
| Any critical or major vulnerability, bug or error | **Block**: check failure, review *request changes*, annotations |
| Only minor findings or code smells | **Approve with warnings** |
| No findings | **Approve** |
| Scan failed, timed out, or report validation failed | **Block (fail closed)** |
| Authorised reviewer override (`POST /scans/{id}/override` with `X-Reviewer-Token`) | **Approve**, with user, reason and time stored |

## Testing and evaluation

* `pytest` covers schema, path traversal, normalisers, every agent, the gate policy, report corruption and retry, fail-closed behaviour, memory and false-positive suppression, prompt injection, the human override, webhook signatures, the REST API, the A2A protocol and RAG retrieval quality.
* `python -m evaluation.evaluate --label <name>` appends precision, recall, F1, false-positive rate and report validity to `evaluation/results.csv`. Use different labels to compare prompt versions and retrieval settings (section 8.3).
* `evaluation/seeded_repo` has 25 documented defects (`ground_truth.csv`), including a comment that tries to talk the reviewer into approving the PR.

**Read the evaluation numbers with care.** The deterministic rules (`cg-rules`) and the seeded repository were written together, so the baseline scores 100% on it. That proves the pipeline works end to end. It does not measure how well the scanner generalises. For the evaluation you submit, add defects written by someone else, or a deliberately vulnerable public project you have permission to scan, and measure on that.

## Security notes

* Repository content is treated as untrusted data: prompts separate instructions from code, file text never changes tool permissions, and the gate decision is pure Python.
* Every finding must quote code that exists at the reported lines. The Code Validation Agent and the Report Validation Agent both check this.
* Secrets are masked in published reports. Only the orchestrator has external ingress. A2A calls carry a bearer token. Analysers never execute scanned code.

## Versions

Pinned in `requirements*.txt`. Notable: `mcp` 2.3 (the server code also runs on 1.x), `langgraph` 1.3, `langchain-openai` 1.8, `agent-framework` 1.27 and `azure-ai-agents` 1.1 (Phase 11, separate virtualenv because their pins clash with the service pins). Semgrep is installed in its own virtualenv inside the analysis image for the same reason.
