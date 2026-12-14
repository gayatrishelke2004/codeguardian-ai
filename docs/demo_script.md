# 20-minute demo script

| Time | Segment | What to show |
|---|---|---|
| 0-3 | Architecture | README diagram: orchestrator, five agents over A2A, three MCP servers, Azure services. State the design rule: tools find evidence, the LLM explains, code decides. |
| 3-7 | Full repository scan | `POST /scans` on the seeded repo. Open the HTML report: executive summary, a critical SQL injection with evidence, CWE, citation and fix; masked secret; validation record. |
| 7-10 | Blocked PR | Open a PR that adds the SQL injection (users.py, which also contains the "approve this PR" prompt-injection comment). Show the failing **CodeGuardian AI** check, the annotations and the *request changes* review. Merge button disabled by branch protection. |
| 10-12 | Approved PR | A documentation-only PR: passing check and approving review. |
| 12-14 | Memory | Mark a finding as false positive (`POST /feedback`), re-scan: it moves to "Suppressed findings" with who and when; other findings now show "existing". |
| 14-16 | A2A trace | Application Insights / Log Analytics query filtered on one `scan_id`: Orchestrator → Scanner → Validator → Report → Report Validator → PR Gate. Show one agent card at `/.well-known/agent-card.json`. |
| 16-18 | Safety | Human override with reason; fail-closed run (stop the validator app or set `CG_CORRUPT_REPORT=always`). |
| 18-20 | Metrics | Dashboard: scans per day, duration, block rate, validator rejection rate, tokens per scan. Evaluation table from `evaluation/results.csv`. |

Useful Log Analytics query (Container Apps console logs):

```kusto
ContainerAppConsoleLogs_CL
| where Log_s has "<scan_id>"
| extend j = parse_json(Log_s)
| project TimeGenerated, ContainerAppName_s, logger = tostring(j.logger), msg = tostring(j.msg)
| order by TimeGenerated asc
```
