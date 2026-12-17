"""Generate the Grafana dashboards.

    python infra/monitoring/build.py

Outputs (generated - edit this file, not the outputs):
    grafana/dashboards/<key>.json                 5 dashboards on Prometheus (+ Loki for logs), provisioned by
                                                  docker-compose.monitoring.yml
    grafana/azure/agent-performance.json          Agent Performance re-created for Azure Managed Grafana on the
                                                  Azure Monitor data source (same KQL as the workbook)

Metric names come from common/telemetry.py. Thresholds come from thresholds.json (same as the workbooks).
"""

from __future__ import annotations

import json
from pathlib import Path

from build_workbooks import DASHBOARDS, TH, Workbook, agent_performance, compose

HERE = Path(__file__).resolve().parent
PROM = {"type": "prometheus", "uid": "prometheus"}
LOKI = {"type": "loki", "uid": "loki"}
AZ = {"type": "grafana-azure-monitor-datasource", "uid": "${ds}"}

R = 'repo=~"$repo"'
S = 'service=~"$service"'
RANGE = "[$__range]"
RATE = "[$__rate_interval]"


def inc(metric: str, sel: str = "", by: str = "", window: str = RANGE) -> str:
    agg = f"sum by ({by})" if by else "sum"
    return f"{agg}(increase({metric}{{{sel}}}{window}))"


def hq(q: float, metric: str, sel: str = "", by: str = "", window: str = RANGE) -> str:
    labels = f"{by}, le" if by else "le"
    return f"histogram_quantile({q}, sum by ({labels})(increase({metric}_bucket{{{sel}}}{window})))"


def pct(num: str, den: str) -> str:
    # `or (den * 0)`: a labelled counter (status="failed") has no series until its first increment, so
    # without this the ratio would read "No data" instead of 0 % when nothing has failed yet.
    return f"100 * (({num}) or ({den} * 0)) / ({den})"


def orzero(expr: str, like: str) -> str:
    """expr, or 0 for every label set that `like` has (keeps rows in tables before the first error)."""
    return f"({expr}) or ({like} * 0)"


def steps(key: str) -> list[dict]:
    t = TH[key]
    if t["direction"] == "lower_is_better":
        return [
            {"color": "green", "value": None},
            {"color": "orange", "value": t["green"]},
            {"color": "red", "value": t["amber"]},
        ]
    return [
        {"color": "red", "value": None},
        {"color": "orange", "value": t["amber"]},
        {"color": "green", "value": t["green"]},
    ]


def target_text(key: str) -> str:
    t = TH[key]
    u = t["unit"]
    if t["direction"] == "lower_is_better":
        return f"Green < {t['green']:,}{u}, amber < {t['amber']:,}{u}, red >= {t['amber']:,}{u}. {t['why']}"
    return f"Green >= {t['green']}{u}, amber >= {t['amber']}{u}, red < {t['amber']}{u}. {t['why']}"


class Dash:
    def __init__(self, key: str, description: str, variables: list[dict], ds: dict = PROM):
        self.key, self.ds = key, ds
        self.title = DASHBOARDS[key]
        self.panels: list[dict] = []
        self.x = self.y = self.row_h = 0
        self.pid = 0
        self.variables = variables
        self.description = description

    # ---- layout
    def _place(self, w: int, h: int) -> dict:
        if self.x + w > 24:
            self.x, self.y, self.row_h = 0, self.y + self.row_h, 0
        pos = {"x": self.x, "y": self.y, "w": w, "h": h}
        self.x += w
        self.row_h = max(self.row_h, h)
        return pos

    def _add(self, p: dict, w: int, h: int) -> dict:
        self.pid += 1
        p.update({"id": self.pid, "gridPos": self._place(w, h)})
        p.setdefault("datasource", self.ds)
        self.panels.append(p)
        return p

    def _targets(self, exprs, instant=False, fmt="time_series"):
        out = []
        for i, e in enumerate(exprs):
            expr, legend = (e, "") if isinstance(e, str) else e
            t = {
                "refId": chr(65 + i),
                "datasource": self.ds,
                "expr": expr,
                "legendFormat": legend,
                "range": not instant,
                "instant": instant,
            }
            if fmt == "table":
                t["format"] = "table"
            out.append(t)
        return out

    # ---- panel types
    def stat(self, title, expr, unit="none", threshold=None, decimals=1, desc="", w=5, h=4, legend=""):
        if expr and expr.startswith("sum(increase(") and " / " not in expr:
            expr = f"{expr} or vector(0)"  # a counter that has never moved is 0, not "No data"
        fc = {
            "defaults": {
                "unit": unit,
                "decimals": decimals,
                "color": {"mode": "thresholds"},
                "thresholds": {
                    "mode": "absolute",
                    "steps": steps(threshold) if threshold else [{"color": "blue", "value": None}],
                },
                "noValue": "No data",
            },
            "overrides": [],
        }
        return self._add(
            {
                "type": "stat",
                "title": title,
                "description": target_text(threshold) if threshold else desc,
                "targets": self._targets([(expr, legend)], instant=True),
                "fieldConfig": fc,
                "options": {
                    "colorMode": "background" if threshold else "value",
                    "graphMode": "none",
                    "justifyMode": "center",
                    "textMode": "auto",
                    "orientation": "auto",
                    "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                },
            },
            w,
            h,
        )

    def ts(self, title, exprs, unit="none", stack=False, bars=False, w=12, h=8, desc="", threshold=None):
        custom = {
            "drawStyle": "bars" if bars else "line",
            "fillOpacity": 70 if bars else 10,
            "lineWidth": 2,
            "stacking": {"mode": "normal" if stack else "none", "group": "A"},
            "showPoints": "never",
            "spanNulls": True,
        }
        d = {"unit": unit, "custom": custom, "color": {"mode": "palette-classic"}}
        if threshold:
            d["thresholds"] = {"mode": "absolute", "steps": steps(threshold)}
            custom["thresholdsStyle"] = {"mode": "dashed"}
        return self._add(
            {
                "type": "timeseries",
                "title": title,
                "description": desc,
                "targets": self._targets(exprs),
                "fieldConfig": {"defaults": d, "overrides": []},
                "options": {
                    "legend": {"displayMode": "table", "placement": "bottom", "calcs": ["lastNotNull", "max"]},
                    "tooltip": {"mode": "multi", "sort": "desc"},
                },
            },
            w,
            h,
        )

    def table(self, title, columns, w=12, h=8, desc="", sort=None):
        """columns: list of (header, expr, unit, threshold_key|None). Rows are joined on their labels."""
        targets = self._targets([c[1] for c in columns], instant=True, fmt="table")
        rename = {f"Value #{chr(65 + i)}": c[0] for i, c in enumerate(columns)}
        overrides = []
        for header, _, unit, th in columns:
            props = [{"id": "unit", "value": unit}, {"id": "decimals", "value": 2}]
            if th:
                props += [
                    {"id": "thresholds", "value": {"mode": "absolute", "steps": steps(th)}},
                    {"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                ]
            overrides.append({"matcher": {"id": "byName", "options": header}, "properties": props})
        return self._add(
            {
                "type": "table",
                "title": title,
                "description": desc,
                "targets": targets,
                "transformations": [
                    {"id": "merge", "options": {}},
                    {"id": "organize", "options": {"excludeByName": {"Time": True}, "renameByName": rename}},
                ],
                "fieldConfig": {"defaults": {"custom": {"align": "auto", "filterable": True}}, "overrides": overrides},
                "options": {
                    "showHeader": True,
                    "cellHeight": "sm",
                    "sortBy": [{"displayName": sort or columns[0][0], "desc": True}],
                },
            },
            w,
            h,
        )

    def bars(self, title, expr, legend, unit="none", w=8, h=8, desc="", threshold=None):
        d = {"unit": unit, "color": {"mode": "thresholds" if threshold else "palette-classic"}, "min": 0}
        d["thresholds"] = {
            "mode": "absolute",
            "steps": steps(threshold) if threshold else [{"color": "blue", "value": None}],
        }
        return self._add(
            {
                "type": "bargauge",
                "title": title,
                "description": desc,
                "targets": self._targets([(expr, legend)], instant=True),
                "fieldConfig": {"defaults": d, "overrides": []},
                "options": {
                    "orientation": "horizontal",
                    "displayMode": "gradient",
                    "showUnfilled": True,
                    "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                },
            },
            w,
            h,
        )

    def pie(self, title, expr, legend, w=8, h=8, desc=""):
        return self._add(
            {
                "type": "piechart",
                "title": title,
                "description": desc,
                "targets": self._targets([(expr, legend)], instant=True),
                "fieldConfig": {"defaults": {"unit": "none", "color": {"mode": "palette-classic"}}, "overrides": []},
                "options": {
                    "pieType": "donut",
                    "legend": {"displayMode": "table", "placement": "right", "values": ["value", "percent"]},
                    "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                },
            },
            w,
            h,
        )

    def logs(self, title, expr, w=24, h=10, desc=""):
        return self._add(
            {
                "type": "logs",
                "title": title,
                "description": desc,
                "datasource": LOKI,
                "targets": [{"refId": "A", "datasource": LOKI, "expr": expr, "queryType": "range"}],
                "options": {
                    "showTime": True,
                    "wrapLogMessage": True,
                    "prettifyLogMessage": False,
                    "enableLogDetails": True,
                    "sortOrder": "Descending",
                    "dedupStrategy": "none",
                },
            },
            w,
            h,
        )

    def text(self, md, w=24, h=3):
        return self._add(
            {"type": "text", "title": "", "options": {"mode": "markdown", "content": md}, "datasource": None}, w, h
        )

    def document(self) -> dict:
        return {
            "uid": f"cg-{self.key}",
            "title": self.title,
            "description": self.description,
            "tags": ["codeguardian"],
            "timezone": "browser",
            "editable": True,
            "graphTooltip": 1,
            "schemaVersion": 39,
            "version": 1,
            "refresh": "30s",
            "time": {"from": "now-24h", "to": "now"},
            "links": [
                {
                    "type": "dashboards",
                    "tags": ["codeguardian"],
                    "asDropdown": False,
                    "includeVars": True,
                    "keepTime": True,
                    "title": "CodeGuardian dashboards",
                }
            ],
            "templating": {"list": self.variables},
            "panels": self.panels,
            "annotations": {"list": []},
        }


def var_query(name, label, query, ds=PROM):
    return {
        "name": name,
        "label": label,
        "type": "query",
        "datasource": ds,
        "definition": query,
        "query": {"query": query, "refId": f"{name}-var"},
        "refresh": 2,
        "multi": True,
        "includeAll": True,
        "allValue": ".*",
        "current": {"selected": True, "text": ["All"], "value": ["$__all"]},
        "sort": 1,
    }


def var_text(name, label, value):
    return {
        "name": name,
        "label": label,
        "type": "textbox",
        "query": value,
        "current": {"text": value, "value": value},
        "hide": 0,
    }


SERVICE = var_query("service", "Service", 'label_values(up{app="codeguardian"}, service)')
REPO = var_query("repo", "Repository", "label_values(codeguardian_scans_total, repo)")


# ============================================================================= 1. Platform Health
def platform_health() -> Dash:
    d = Dash("platform-health", "Is CodeGuardian up, how busy is it, and how fast are scans?", [SERVICE, REPO])
    scans = inc("codeguardian_scans_total", R)
    d.stat("Scans", scans, decimals=0, desc="Completed + failed scans in the time range")
    d.stat(
        "Scan failure rate (%)",
        pct(inc("codeguardian_scans_total", R + ',status="failed"'), scans),
        unit="percent",
        threshold="scan_failure_rate_pct",
    )
    d.stat(
        "p95 scan duration", hq(0.95, "codeguardian_scan_duration_seconds", R), unit="s", threshold="p95_scan_seconds"
    )
    d.stat(
        "API availability (%)",
        "100 - "
        + pct(
            inc("codeguardian_http_requests_total", S + ',status=~"5.."'), inc("codeguardian_http_requests_total", S)
        ),
        unit="percent",
        threshold="availability_pct",
        decimals=2,
    )
    d.stat(
        "Services up",
        f'sum(up{{app="codeguardian",{S}}})',
        decimals=0,
        w=4,
        desc="Prometheus scrape targets answering /metrics",
    )
    d.ts(
        "Scans over time by outcome",
        [
            (
                f"sum by (decision, status)(increase(codeguardian_scans_total{{{R}}}[$__interval]))",
                "{{decision}} ({{status}})",
            )
        ],
        bars=True,
        stack=True,
    )
    d.ts(
        "Scan duration p50 / p95",
        [
            (hq(0.5, "codeguardian_scan_duration_seconds", R, window=RATE), "p50"),
            (hq(0.95, "codeguardian_scan_duration_seconds", R, window=RATE), "p95"),
        ],
        unit="s",
        threshold="p95_scan_seconds",
    )
    d.table(
        "Service health",
        [
            ("Up", f'max by (service)(up{{app="codeguardian",{S}}})', "none", None),
            ("Requests", inc("codeguardian_http_requests_total", S, "service"), "none", None),
            (
                "5xx %",
                pct(
                    inc("codeguardian_http_requests_total", S + ',status=~"5.."', "service"),
                    inc("codeguardian_http_requests_total", S, "service"),
                ),
                "percent",
                "agent_error_rate_pct",
            ),
            ("p95 latency", hq(0.95, "codeguardian_http_request_duration_seconds", S, "service"), "s", None),
            (
                "Errors logged",
                orzero(
                    inc("codeguardian_log_records_total", S + ',level=~"ERROR|CRITICAL"', "service"),
                    f'max by (service)(up{{app="codeguardian",{S}}})',
                ),
                "none",
                None,
            ),
        ],
        w=12,
        sort="Requests",
    )
    d.ts(
        "Requests per second by service",
        [(f"sum by (service)(rate(codeguardian_http_requests_total{{{S}}}{RATE}))", "{{service}}")],
        unit="reqps",
    )
    d.ts(
        "CPU by service (cores)",
        [(f"sum by (service)(rate(process_cpu_seconds_total{{{S}}}{RATE}))", "{{service}}")],
        w=12,
    )
    d.ts(
        "Memory by service",
        [(f"sum by (service)(process_resident_memory_bytes{{{S}}})", "{{service}}")],
        unit="bytes",
        w=12,
    )
    return d


# ============================================================================= 2. Agent Performance
def agent_performance_prom() -> Dash:
    d = Dash("agent-performance", "Which agent or workflow step is slow or failing?", [SERVICE])
    calls = inc("codeguardian_agent_calls_total", S)
    d.stat("Agent calls", calls, decimals=0, desc="A2A skill calls handled by the agents")
    d.stat(
        "Agent error rate (%)",
        pct(inc("codeguardian_agent_calls_total", S + ',outcome!="ok"'), calls),
        unit="percent",
        threshold="agent_error_rate_pct",
        decimals=2,
    )
    d.stat("p95 agent call", hq(0.95, "codeguardian_agent_call_duration_seconds", S), unit="s", decimals=2)
    d.stat(
        "Validator rejection rate (%)",
        pct(
            inc("codeguardian_validator_findings_total", 'outcome="rejected"'),
            inc("codeguardian_validator_findings_total", 'outcome="candidates"'),
        ),
        unit="percent",
        desc="Candidate findings rejected as false positives",
    )
    d.stat(
        "Report first-pass approval (%)",
        pct(
            inc("codeguardian_report_validations_total", 'status="approved"'),
            inc("codeguardian_report_validations_total"),
        ),
        unit="percent",
        w=4,
    )
    d.table(
        "Agents and skills",
        [
            ("Calls", inc("codeguardian_agent_calls_total", S, "agent, skill"), "none", None),
            (
                "Error %",
                pct(
                    inc("codeguardian_agent_calls_total", S + ',outcome!="ok"', "agent, skill"),
                    inc("codeguardian_agent_calls_total", S, "agent, skill"),
                ),
                "percent",
                "agent_error_rate_pct",
            ),
            ("p50", hq(0.5, "codeguardian_agent_call_duration_seconds", S, "agent, skill"), "s", None),
            ("p95", hq(0.95, "codeguardian_agent_call_duration_seconds", S, "agent, skill"), "s", None),
        ],
        w=14,
        sort="p95",
    )
    d.ts(
        "p95 skill latency by agent",
        [(hq(0.95, "codeguardian_agent_call_duration_seconds", S, "agent", RATE), "{{agent}}")],
        unit="s",
        w=10,
    )
    d.bars(
        "Where scan time goes: node p95",
        hq(0.95, "codeguardian_node_duration_seconds", "", "node"),
        "{{node}}",
        unit="s",
        w=8,
        h=9,
    )
    d.bars(
        "Node failures",
        orzero(
            inc("codeguardian_node_failures_total", "", "node"),
            inc("codeguardian_node_duration_seconds_count", "", "node"),
        ),
        "{{node}}",
        w=8,
        h=9,
        desc="Failures here become fail-closed scans",
    )
    d.bars("Validator funnel", inc("codeguardian_validator_findings_total", "", "outcome"), "{{outcome}}", w=8, h=9)
    d.pie("Report validator verdicts", inc("codeguardian_report_validations_total", "", "status"), "{{status}}")
    d.table(
        "MCP tool calls (seen by the calling agent)",
        [
            ("Calls", inc("codeguardian_tool_calls_total", S, "server, tool"), "none", None),
            (
                "Errors",
                orzero(
                    inc("codeguardian_tool_calls_total", S + ',outcome!="ok"', "server, tool"),
                    inc("codeguardian_tool_calls_total", S, "server, tool"),
                ),
                "none",
                None,
            ),
            ("p95", hq(0.95, "codeguardian_tool_call_duration_seconds", S, "server, tool"), "s", None),
        ],
        w=16,
        sort="p95",
    )
    return d


# ============================================================================= 3. LLM Usage and Cost
def llm_usage_cost() -> Dash:
    d = Dash(
        "llm-usage-cost",
        "How many tokens do scans use, which agent spends them, and what does it cost?",
        [
            SERVICE,
            REPO,
            var_text("prompt_price", "Prompt $/1K", "0.0025"),
            var_text("completion_price", "Completion $/1K", "0.01"),
        ],
    )
    tokens = inc("codeguardian_llm_tokens_total", S)
    prompt = inc("codeguardian_llm_tokens_total", S + ',kind="prompt"')
    completion = inc("codeguardian_llm_tokens_total", S + ',kind="completion"')
    cost = f"({prompt} * $prompt_price + {completion} * $completion_price) / 1000"
    d.stat("LLM calls", inc("codeguardian_llm_calls_total", S), decimals=0)
    d.stat("Total tokens", tokens, decimals=0)
    d.stat(
        "Tokens per scan",
        f"({tokens}) / ({inc('codeguardian_scans_total', R)})",
        threshold="tokens_per_scan",
        decimals=0,
    )
    d.stat("Estimated cost", cost, unit="currencyUSD", decimals=2, desc="From the two price variables")
    d.stat(
        "Throttled / failed calls (%)",
        pct(inc("codeguardian_llm_calls_total", S + ',outcome!="ok"'), inc("codeguardian_llm_calls_total", S)),
        unit="percent",
        threshold="agent_error_rate_pct",
        decimals=2,
        w=4,
    )
    d.ts(
        "Tokens over time by agent",
        [(f"sum by (agent)(increase(codeguardian_llm_tokens_total{{{S}}}[$__interval]))", "{{agent}}")],
        stack=True,
        bars=True,
    )
    d.ts(
        "Tokens per scan (1h window)",
        [
            (
                f"sum(increase(codeguardian_llm_tokens_total{{{S}}}[1h])) / sum(increase(codeguardian_scans_total{{{R}}}[1h]))",
                "tokens / scan",
            )
        ],
        threshold="tokens_per_scan",
    )
    d.table(
        "Usage by agent and model",
        [
            ("Calls", inc("codeguardian_llm_calls_total", S, "agent, model"), "none", None),
            ("Prompt", inc("codeguardian_llm_tokens_total", S + ',kind="prompt"', "agent, model"), "none", None),
            (
                "Completion",
                inc("codeguardian_llm_tokens_total", S + ',kind="completion"', "agent, model"),
                "none",
                None,
            ),
            ("p95 latency", hq(0.95, "codeguardian_llm_call_duration_seconds", S, "agent, model"), "s", None),
            (
                "Throttled",
                inc("codeguardian_llm_calls_total", S + ',outcome="throttled"', "agent, model"),
                "none",
                None,
            ),
        ],
        w=14,
        sort="Prompt",
    )
    d.pie("Token share by agent", inc("codeguardian_llm_tokens_total", S, "agent"), "{{agent}}", w=10)
    d.ts(
        "LLM latency p50 / p95",
        [
            (hq(0.5, "codeguardian_llm_call_duration_seconds", S, window=RATE), "p50"),
            (hq(0.95, "codeguardian_llm_call_duration_seconds", S, window=RATE), "p95"),
        ],
        unit="s",
    )
    d.text(
        "**Per-scan cost and the most expensive scans** need a `scan_id` per data point. That is too many "
        "series for Prometheus, so they are in the Azure Workbook *LLM Usage and Cost*, which reads the per-call "
        "events from Application Insights.",
        w=12,
        h=8,
    )
    return d


# ============================================================================= 4. PR Gate and Quality
def pr_gate_quality() -> Dash:
    d = Dash("pr-gate-quality", "What is the gate deciding, how often does it block, and is quality improving?", [REPO])
    gated = inc("codeguardian_pr_gate_decisions_total", R)
    d.stat("PR checks", gated, decimals=0, desc="PR-mode scans that reached a gate decision")
    d.stat(
        "Block rate (%)",
        pct(inc("codeguardian_pr_gate_decisions_total", R + ',decision="block"'), gated),
        unit="percent",
        threshold="block_rate_pct",
    )
    d.stat(
        "Fail-closed blocks",
        inc("codeguardian_scans_total", R + ',mode="pr",status="failed"'),
        decimals=0,
        desc="Blocked by an error, not by findings",
    )
    d.stat(
        "Overrides",
        inc("codeguardian_pr_overrides_total", R + ',approved="true"'),
        decimals=0,
        desc="Human approvals of a blocked PR",
    )
    d.stat("Critical findings", inc("codeguardian_findings_total", R + ',severity="critical"'), decimals=0, w=4)
    d.ts(
        "Gate decisions over time",
        [(f"sum by (decision)(increase(codeguardian_pr_gate_decisions_total{{{R}}}[$__interval]))", "{{decision}}")],
        bars=True,
        stack=True,
    )
    d.ts(
        "Findings by severity over time",
        [(f"sum by (severity)(increase(codeguardian_findings_total{{{R}}}[$__interval]))", "{{severity}}")],
        bars=True,
        stack=True,
    )
    d.table(
        "Block rate by repository",
        [
            ("PR checks", inc("codeguardian_pr_gate_decisions_total", R, "repo"), "none", None),
            (
                "Blocks",
                orzero(
                    inc("codeguardian_pr_gate_decisions_total", R + ',decision="block"', "repo"),
                    inc("codeguardian_pr_gate_decisions_total", R, "repo"),
                ),
                "none",
                None,
            ),
            (
                "Block %",
                pct(
                    inc("codeguardian_pr_gate_decisions_total", R + ',decision="block"', "repo"),
                    inc("codeguardian_pr_gate_decisions_total", R, "repo"),
                ),
                "percent",
                "block_rate_pct",
            ),
            (
                "Overrides",
                orzero(
                    inc("codeguardian_pr_overrides_total", R + ',approved="true"', "repo"),
                    inc("codeguardian_pr_gate_decisions_total", R, "repo"),
                ),
                "none",
                None,
            ),
            (
                "p95 duration",
                hq(0.95, "codeguardian_scan_duration_seconds", R + ',mode="pr"', "repo"),
                "s",
                "p95_scan_seconds",
            ),
        ],
        w=14,
        sort="Block %",
    )
    d.pie("Decisions", inc("codeguardian_pr_gate_decisions_total", R, "decision"), "{{decision}}", w=10)
    ok_scans = inc("codeguardian_scans_total", R + ',status!="failed"', "repo")
    critical = inc("codeguardian_findings_total", R + ',severity="critical"', "repo")
    major = inc("codeguardian_findings_total", R + ',severity="major"', "repo")
    d.table(
        "Findings per scan by repository",
        [
            ("Critical / scan", f"{critical} / {ok_scans}", "none", None),
            ("Major / scan", f"{major} / {ok_scans}", "none", None),
        ],
        w=12,
        sort="Critical / scan",
    )
    d.ts(
        "Validator: validated vs rejected findings",
        [
            (
                'sum by (outcome)(increase(codeguardian_validator_findings_total{outcome=~"validated|rejected|suppressed"}'
                "[$__interval]))",
                "{{outcome}}",
            )
        ],
        bars=True,
        stack=True,
    )
    d.logs(
        "Latest PR decisions (orchestrator log)",
        '{app="codeguardian", service="orchestrator"} |= "scan completed" | json | mode="pr" '
        '| line_format "{{.repo}} #{{.pr}}  {{.decision}}  critical={{.sev_critical}} major={{.sev_major}}  '
        '{{.seconds}}s  scan_id={{.scan_id}}"',
        h=8,
    )
    return d


# ============================================================================= 5. Errors and Logs
def errors_logs() -> Dash:
    d = Dash(
        "errors-logs",
        "What broke, where, and for which scan?",
        [SERVICE, var_text("search", "Search (scan_id, text)", "")],
    )
    d.stat("HTTP 5xx", inc("codeguardian_http_requests_total", S + ',status=~"5.."'), decimals=0)
    d.stat("Agent call errors", inc("codeguardian_agent_calls_total", S + ',outcome!="ok"'), decimals=0)
    d.stat("MCP tool errors", inc("codeguardian_tool_calls_total", S + ',outcome!="ok"'), decimals=0)
    d.stat("Error log lines", inc("codeguardian_log_records_total", S + ',level=~"ERROR|CRITICAL"'), decimals=0)
    d.stat("Fail-closed scans", inc("codeguardian_scans_total", 'status="failed"'), decimals=0, w=4)
    d.ts(
        "Errors and warnings over time by service",
        [
            (
                f"sum by (service, level)(increase(codeguardian_log_records_total{{{S}}}[$__interval]))",
                "{{service}} {{level}}",
            )
        ],
        bars=True,
        stack=True,
    )
    d.table(
        "Top error sources",
        [
            ("Records", inc("codeguardian_log_records_total", S, "service, logger, level"), "none", None),
        ],
        w=12,
        sort="Records",
    )
    d.logs(
        "Errors and warnings (click a line for scan_id, then search it)",
        '{app="codeguardian", service=~"$service"} | json | level=~"WARNING|ERROR|CRITICAL" |= "$search"',
        h=12,
    )
    d.logs(
        "All logs for the search text (e.g. a scan_id: the whole scan across services)",
        '{app="codeguardian", service=~"$service"} |= "$search"',
        h=12,
    )
    d.text(
        "**Traces:** Grafana here has metrics and logs. For the end-to-end transaction view and the Application "
        "map, open the Azure Workbook *Errors and Logs* (Application Insights).",
        h=2,
    )
    return d


# ============================================================================= Azure Managed Grafana version
def azure_agent_performance() -> dict:
    """Agent Performance on the Azure Monitor data source: the workbook's own KQL, Grafana panels."""
    wb: Workbook = agent_performance()
    d = Dash(
        "agent-performance",
        "Agent Performance on Azure Monitor (Application Insights KQL). Same queries as the Azure Workbook.",
        [
            {
                "name": "ds",
                "label": "Data source",
                "type": "datasource",
                "query": "grafana-azure-monitor-datasource",
                "current": {},
                "hide": 0,
            },
            var_text("appi", "Application Insights resource id", "__APPI_ID__"),
        ],
        ds=AZ,
    )
    d.title = "CodeGuardian - Agent Performance (Azure Monitor)"
    overrides = {"Grain": "$__interval"}
    for p in wb.panels:
        kql = compose(p["body"], workbook=False, overrides=overrides)
        if p["viz"] == "timechart":
            kql += "\n| order by timestamp asc"
        fmt = "time_series" if p["viz"] == "timechart" else "table"
        target = {
            "refId": "A",
            "datasource": AZ,
            "queryType": "Azure Log Analytics",
            "azureLogAnalytics": {
                "query": kql,
                "resources": ["$appi"],
                "resultFormat": fmt,
                "dashboardTime": True,
                "timeColumn": "timestamp",
            },
        }
        w = max(4, round(p["width"] * 24 / 100))
        if p["viz"] == "tiles":
            panel = d.stat(p["title"], "", threshold=p["threshold"], w=w)
            panel["options"]["reduceOptions"]["fields"] = "/^Value$/"
        elif p["viz"] == "timechart":
            panel = d.ts(p["title"], [""], w=w)
        elif p["viz"] == "piechart":
            panel = d.pie(p["title"], "", "", w=w)
            panel["options"]["reduceOptions"]["values"] = True
        elif p["viz"] == "barchart":
            panel = d._add(
                {
                    "type": "barchart",
                    "title": p["title"],
                    "fieldConfig": {"defaults": {}, "overrides": []},
                    "options": {
                        "orientation": "horizontal",
                        "showValue": "auto",
                        "legend": {"displayMode": "list", "placement": "bottom"},
                    },
                },
                w,
                8,
            )
        else:
            panel = d._add(
                {
                    "type": "table",
                    "title": p["title"],
                    "fieldConfig": {"defaults": {}, "overrides": []},
                    "options": {"showHeader": True},
                },
                w,
                8,
            )
        panel["targets"] = [target]
    doc = d.document()
    doc["uid"] = "cg-agent-performance-azmon"
    doc["tags"] = ["codeguardian", "azure-monitor"]
    return doc


BUILDERS = [platform_health, agent_performance_prom, llm_usage_cost, pr_gate_quality, errors_logs]


def build() -> list[Dash]:
    out = HERE / "grafana" / "dashboards"
    out.mkdir(parents=True, exist_ok=True)
    dashes = [b() for b in BUILDERS]
    for d in dashes:
        (out / f"{d.key}.json").write_text(json.dumps(d.document(), indent=2) + "\n")
    az = HERE / "grafana" / "azure"
    az.mkdir(parents=True, exist_ok=True)
    (az / "agent-performance.json").write_text(json.dumps(azure_agent_performance(), indent=2) + "\n")
    return dashes


def all_promql() -> list[tuple[str, str]]:
    """Every PromQL expression (for scripts/check_promql.py)."""
    out = []
    for b in BUILDERS:
        d = b()
        for p in d.panels:
            for t in p.get("targets", []):
                if p["datasource"] == PROM and t.get("expr"):
                    out.append((f"{d.key}/{p['title']}", t["expr"]))
    return out


if __name__ == "__main__":
    for d in build():
        print(f"{d.key}: {len(d.panels)} panels")
