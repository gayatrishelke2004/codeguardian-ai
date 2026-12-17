# CodeGuardian dashboards (section 7.6)

Five dashboards. Each one answers one group of questions, for one audience, in under a minute. Each exists twice:

| Dashboard | Main question | Audience | Azure Workbook (App Insights KQL) | Grafana (Prometheus + Loki) |
|---|---|---|---|---|
| **Platform Health** | Is it up, how busy is it, how fast are scans? | everyone; manager's first stop | `workbooks/platform-health.workbook.json` | `grafana/dashboards/platform-health.json` |
| **Agent Performance** | Which agent or workflow step is slow or failing? | engineer, tech lead | `workbooks/agent-performance.workbook.json` | `grafana/dashboards/agent-performance.json` + `grafana/azure/agent-performance.json` (Managed Grafana) |
| **LLM Usage and Cost** | How many tokens, which agent spends them, what does it cost? | tech lead, manager | `workbooks/llm-usage-cost.workbook.json` | `grafana/dashboards/llm-usage-cost.json` |
| **PR Gate and Quality** | What does the gate decide, how often does it block, is quality improving? | tech lead, manager | `workbooks/pr-gate-quality.workbook.json` | `grafana/dashboards/pr-gate-quality.json` |
| **Errors and Logs** | What broke, where, and for which scan? | engineer on call | `workbooks/errors-logs.workbook.json` | `grafana/dashboards/errors-logs.json` |

The 60-second path: open **Platform Health**. If a tile is amber or red, its dashboard is one tab away (each workbook has the same tab bar; Grafana has a *CodeGuardian dashboards* link row).

## Where the numbers come from

`common/telemetry.py` records every event once and sends it two ways:

* **Application Insights** (KQL, for Workbooks): a `traces` row whose `customDimensions.event` names the event (`scan completed`, `agent call`, `llm call`, `node done`, `tool call`, `validation done`, `report validated`, `pr override`, `scan failed (fail closed)`). Each field is its own flat custom dimension, and every row carries `scan_id`. Requests, dependencies (A2A over httpx, MCP, Azure OpenAI, Cosmos, Blob) and exceptions come from the Azure Monitor OpenTelemetry distro. `OTEL_SERVICE_NAME` sets the role name for each node on the Application map.
* **Prometheus** (PromQL, for Grafana): counters and histograms on `:9464/metrics` in every service (`METRICS_PORT`). They are never on the ingress port, so the public orchestrator does not expose them.

Instrumentation fixes that came with this work (before them, these panels would have been empty):

* `log_event` put its fields in one nested `extra_fields` dict. The exporter stored that as a single Python-repr string, so KQL could not filter on `decision`, `seconds` and the rest. The fields are now flat attributes.
* LLM tokens were never recorded. A LangChain callback on the chat model now records prompt and completion tokens, latency and 429s for every call, structured-output calls included.
* `scan completed` now carries duration, repo, mode, PR number, severity counts, risk and report URL. The MCP servers now initialise logging, App Insights and `/metrics` too.
* `tests/test_dashboards.py` fails if a dashboard reads a metric, event or field that the code no longer emits.

## Thresholds (green / amber / red)

One file, `thresholds.json`, feeds both tools. A value exactly on a boundary gets the worse colour in both.

| Tile | Green | Amber | Red | Why |
|---|---|---|---|---|
| Scan failure rate | < 2 % | < 5 % | ≥ 5 % | Fail-closed scans block PRs for infrastructure reasons |
| p95 scan duration | < 120 s | < 300 s | ≥ 300 s | Half of `SCAN_TIMEOUT_SECONDS` (600) as headroom |
| Tokens per scan | < 20k | < 50k | ≥ 50k | `MAX_LLM_FILES=8` at roughly 2–3k tokens a file |
| PR block rate | < 25 % | < 50 % | ≥ 50 % | Either real risk or a noisy gate: a tech lead should look |
| Agent / LLM error rate | < 1 % | < 5 % | ≥ 5 % | Failures cascade into fail-closed scans |
| API availability | ≥ 99 % | ≥ 95 % | < 95 % | |

To change a threshold, edit the JSON, run `python infra/monitoring/build.py`, then commit and redeploy.

## Parameters

Workbooks: **Time range**, **Service** (`cloud_RoleName`, multi-select), **Repository** (multi-select). LLM Usage and Cost also takes **prompt and completion $/1K tokens**. Errors and Logs also takes **min level** and **search text** (a `scan_id`, an exception name, a path). Hidden resource pickers point at App Insights, Log Analytics, the container apps and Azure OpenAI, and the ARM template fills them in.
Grafana: time picker, `$service`, `$repo`, the price text boxes, and `$search` on Errors and Logs.

## Panels: saved queries and metrics

* All 59 workbook KQL queries are also deployed as **saved queries** in the Log Analytics query pack `qp-codeguardian` (Logs > Queries > *CodeGuardian*), and are committed as files under `queries/`. Every file runs as it is in App Insights > Logs.
* Azure Monitor **metric** panels: Container Apps replicas, CPU %, memory % and restarts (Platform Health); Azure OpenAI prompt and generated tokens, and requests by status code (LLM Usage and Cost).
* **Application map**: Errors and Logs has a service dependency graph built from `dependencies`, plus links to the Application Insights Application map and Transaction search.
* **Errors → end-to-end transaction**: every row in *Errors* has an *Open end-to-end transaction* link (the App Insights transaction details blade for that item). Clicking the row also loads *Selected trace* underneath: every request, dependency, log line and exception of that operation, in time order.

## Deploy to Azure (Workbooks)

```bash
az login
bash infra/monitoring/deploy-monitoring.sh          # 5 shared workbooks + query pack; prints each workbook URL
```

`infra/deploy.sh` runs the same ARM template at the end, so a new environment gets the dashboards with no extra steps. The template is `azuredeploy.json`. Workbook names are `guid(resourceGroup, key)`, so a re-run updates the workbooks in place.

Redeploy the services once (`bash infra/deploy.sh`). This sets `OTEL_SERVICE_NAME` and `METRICS_PORT` on every container app and ships the new telemetry.

## Run locally (Prometheus + Grafana + Loki)

```bash
docker compose -f docker-compose.yml -f infra/monitoring/docker-compose.monitoring.yml up --build
python infra/monitoring/generate_traffic.py --scans 10 --prs 3 --reviewer-token "$REVIEWER_TOKEN"
```

* Grafana: http://localhost:3000. Anonymous users get the read-only **Viewer** role. Admin is `admin` / `$GRAFANA_ADMIN_PASSWORD`.
* Prometheus: http://localhost:9090/targets. All 9 services should show UP.
* Prometheus runs with `--enable-feature=created-timestamp-zero-ingestion`. Without it, `increase()` misses the first event of every new repo or decision label, and in testing 13 scans showed as about 7.

## Run locally: ELK stack (Elasticsearch + Logstash + Kibana + Filebeat)

The same container logs, in a second log backend. Run it on its own or together with the Grafana stack:

```bash
docker compose -f docker-compose.yml -f infra/monitoring/docker-compose.elk.yml up --build
# everything:
docker compose -f docker-compose.yml -f infra/monitoring/docker-compose.monitoring.yml -f infra/monitoring/docker-compose.elk.yml up --build
python infra/monitoring/generate_traffic.py --scans 10 --prs 3 --reviewer-token "$REVIEWER_TOKEN"
```

```
service stdout (JSON, common/logging.py) -> Docker json-file log -> Filebeat -> Logstash -> Elasticsearch -> Kibana
                                                                    (autodiscover)  (parse)   codeguardian-logs-YYYY.MM.dd
```

* **Filebeat** (`elk/filebeat/filebeat.yml`) uses Docker autodiscover and picks the same containers as Alloy: `orchestrator`, `*-agent`, `*-mcp`.
* **Logstash** (`elk/logstash/pipeline/codeguardian.conf`) parses each JSON line. `ts` becomes `@timestamp`, `msg` becomes `message`, `level` becomes `log.level`, `exc` becomes `error.stack_trace`, plus `scan_id` and `service.name`. Event fields go under `cg.*` (`cg.seconds`, `cg.repo`, `cg.decision`, `cg.model`, `cg.total_tokens` ...). Lines that aren't JSON are kept as plain text.
* **Elasticsearch** gets an index template (typed numeric fields with `ignore_malformed`, strings as keyword) and a 7-day ILM delete policy. Both are installed by the one-shot `elk-setup` service (`elk/setup.sh`) before Logstash starts.
* **Kibana**: http://localhost:5601 → Dashboards → **CodeGuardian - Logs (ELK)**. It holds five saved searches: errors and warnings, scans / PR gate decisions / overrides, LLM calls and tokens, agent / tool / node steps, and all logs. To follow one scan across all 9 services, type `scan_id:<id>` in the query bar. Discover and Lens work on the `CodeGuardian logs` data view.
* Local only: security is off and ports bind to `127.0.0.1`. Docker needs about 3 GB of free RAM. Pin another version with `ELK_VERSION=8.19.x`.
* If the Kibana objects didn't import (for example, Kibana was slow to start), re-run: `docker compose -f docker-compose.yml -f infra/monitoring/docker-compose.elk.yml run --rm elk-setup`.
* In Azure, logs still go to App Insights (KQL / Workbooks). ELK is the self-hosted option, for example on a VM, AKS or Elastic Cloud with the same pipeline.

**Loki vs ELK:** Loki indexes only labels (service, level), so it's cheap and light, and it fits next to Prometheus in Grafana. Elasticsearch indexes every field, so you get full-text search and fast filters or aggregations on any field (`cg.model`, `cg.repo`, `scan_id`) in Kibana. The cost is more memory and storage.

## Stretch: Azure Managed Grafana

```bash
GRAFANA=1 bash infra/monitoring/deploy-monitoring.sh
```

This creates `amg-codeguard<suffix>` and grants its identity Monitoring Reader on the resource group. It then imports **Agent Performance** on the built-in Azure Monitor data source, using the same KQL as the workbook (`grafana/azure/agent-performance.json`). Container Apps cannot be scraped by Azure Monitor managed Prometheus, so in Azure, Grafana reads App Insights through KQL. The Prometheus dashboards are for compose, or for AKS if you move there.

### Workbooks vs Grafana

| | Azure Workbooks | Grafana (local Prometheus / Azure Managed Grafana) |
|---|---|---|
| Cost | Free; you pay only for App Insights ingestion | Local: free. Managed Grafana Standard: a monthly instance fee |
| Access | Azure RBAC (Monitoring Reader); no extra sign-in | Grafana roles (Viewer/Editor/Admin) mapped from Entra ID; locally, anonymous Viewer |
| Data | Logs, traces, metrics and Azure resource metrics in one place; per-scan detail (`scan_id`) | Prometheus: cheap, real-time, low-cardinality aggregates. Loki: logs. Per-scan cost and top-N expensive scans don't fit Prometheus, so Grafana links to the workbook |
| Drill-down | Application map, end-to-end transaction, row click loads the full trace | Data links and log search; no transaction view without Tempo |
| Alerting | Azure Monitor alerts (separate resources) | Built-in Grafana alerting on the same panels |
| Visuals and editing | Good for operational grids and tiles, clunkier editor, Azure-only | Richer panels, variables, playlists; portable across clouds |
| As code | ARM template with escaped JSON strings; diffs are hard to read | Plain dashboard JSON, file provisioning, readable diffs |

**Recommendation for this project:** use Workbooks for engineers and reviewers in Azure. They need no extra service, access is plain RBAC, and the scan-level drill-down into traces only exists there. Use Grafana for the live wall-board view and alerting, and in any non-Azure deployment.

## Read-only reviewer (step 6)

```bash
bash infra/monitoring/grant-reader.sh reviewer@yourtenant.onmicrosoft.com   # Monitoring Reader on the RG (+ Grafana Viewer)
# then, signed in AS the reviewer (InPrivate browser + a separate az login):
bash infra/monitoring/verify-reader.sh
```

`verify-reader.sh` checks four things. The reviewer's effective permissions have no write actions. All 5 workbooks are visible. A workbook query runs. A test write to a workbook is refused with `AuthorizationFailed`. To finish, open each workbook in the reviewer's browser and confirm every panel loads.

## Screenshots (step 8)

1. Generate at least 10 scans and 3 PRs. Two ways:
   * **Azure**: `python infra/monitoring/generate_traffic.py --base-url https://<orchestrator-fqdn> --repo <git url> --scans 10 --prs 0`, then open 3 real PRs on a repo where the GitHub App is installed. For an override, approve one blocked PR with `POST /scans/{id}/override`.
   * **Local**: the compose command above. PR checks use `local/demo`, which is always a GitHub dry run.
2. Wait 2–5 minutes for App Insights ingestion.
3. Capture each workbook and each Grafana dashboard at full page with a 24h range. Save them under `docs/monitoring/screenshots/` as `<tool>-<dashboard>.png`.

## Files

```
thresholds.json            colour rules (single source)
build.py                   regenerates everything below from build_workbooks.py and build_grafana.py
azuredeploy.json           ARM: 5 workbooks + query pack           (generated)
workbooks/*.workbook.json  workbook templates (JSON export)        (generated)
queries/<dashboard>/*.kql  saved queries                           (generated)
grafana/dashboards/*.json  Grafana on Prometheus + Loki            (generated)
grafana/azure/*.json       Grafana on Azure Monitor                (generated)
grafana/provisioning/      data sources + dashboard provider
prometheus/prometheus.yml  scrape config;  alloy/config.alloy: container logs -> Loki
elk/                       ELK: filebeat/, logstash/pipeline/, elasticsearch/ (template + ILM), kibana/saved-objects.ndjson, setup.sh
docker-compose.elk.yml     Elasticsearch, Logstash, Kibana, Filebeat, elk-setup
docker-compose.monitoring.yml, deploy-monitoring.sh, grant-reader.sh, verify-reader.sh, generate_traffic.py
```

How these were checked before commit: all 143 KQL queries (workbooks, query pack and Managed Grafana) parse and resolve against the App Insights schema with Microsoft's Kusto.Language analyzer. All 71 PromQL queries ran against a live Prometheus scraping the 9 services, after 26 scans (6 of them PR checks) and one human override.
