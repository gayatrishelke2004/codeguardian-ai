"""Generate the five Azure Workbooks, their saved Kusto queries and the ARM template.

    python infra/monitoring/build.py          (runs this and build_grafana.py)

Outputs (all generated - edit this file, not the outputs):
    workbooks/<key>.workbook.json   workbook templates (Advanced editor / gallery format, placeholders below)
    queries/<key>/<panel>.kql       every panel query, runnable as-is in App Insights > Logs
    azuredeploy.json                ARM: 5 shared workbooks + query pack "qp-codeguardian" (saved queries)

Placeholders replaced by the ARM template at deploy time:
    __APPI_ID__  Application Insights resource id     __LAW_ID__  Log Analytics workspace resource id
    __SUB__      subscription id                       __RG__      resource group name
    __WB_<key>__ workbook resource ids (navigation links between dashboards)

Telemetry contract: common/telemetry.py writes `traces` rows whose customDimensions.event is one of
"scan completed", "scan failed (fail closed)", "node done", "agent call", "llm call", "tool call",
"validation done", "report validated", "gate published", "pr override".
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
TH = {k: v for k, v in json.loads((HERE / "thresholds.json").read_text()).items() if not k.startswith("_")}

APPI = "microsoft.insights/components"
LAW = "microsoft.operationalinsights/workspaces"

DASHBOARDS = {
    "platform-health": "CodeGuardian - Platform Health",
    "agent-performance": "CodeGuardian - Agent Performance",
    "llm-usage-cost": "CodeGuardian - LLM Usage and Cost",
    "pr-gate-quality": "CodeGuardian - PR Gate and Quality",
    "errors-logs": "CodeGuardian - Errors and Logs",
}

# ----------------------------------------------------------------------------- shared KQL fragments
# Each fragment becomes `let <Name> = ...;` in front of any query that mentions it.
FRAGMENTS = {
    "Scans": """traces
| where tostring(customDimensions.event) in ("scan completed", "scan failed (fail closed)")
| extend repo = tostring(customDimensions.repo), mode = tostring(customDimensions.mode),
    decision = tostring(customDimensions.decision), status = tostring(customDimensions.status),
    seconds = todouble(customDimensions.seconds), scan_id = tostring(customDimensions.scan_id),
    pr = tostring(customDimensions.pr), risk = tostring(customDimensions.risk),
    report_url = tostring(customDimensions.report_url),
    critical = toint(customDimensions.sev_critical), major = toint(customDimensions.sev_major),
    minor = toint(customDimensions.sev_minor), info = toint(customDimensions.sev_info)
| where set_has_element(RepoSel, "*") or repo in (RepoSel)""",
    "LlmCalls": """traces
| where tostring(customDimensions.event) == "llm call"
| extend agent = tostring(customDimensions.agent), model = tostring(customDimensions.model),
    prompt_tokens = tolong(customDimensions.prompt_tokens), completion_tokens = tolong(customDimensions.completion_tokens),
    total_tokens = tolong(customDimensions.total_tokens), seconds = todouble(customDimensions.seconds),
    outcome = tostring(customDimensions.outcome), scan_id = tostring(customDimensions.scan_id)
| where set_has_element(SvcSel, "*") or cloud_RoleName in (SvcSel)
| lookup kind=leftouter (Scans | distinct scan_id, repo) on scan_id
| where set_has_element(RepoSel, "*") or repo in (RepoSel)""",
    "AgentCalls": """traces
| where tostring(customDimensions.event) == "agent call"
| extend agent = tostring(customDimensions.agent), skill = tostring(customDimensions.skill),
    seconds = todouble(customDimensions.seconds), outcome = tostring(customDimensions.outcome),
    scan_id = tostring(customDimensions.scan_id)
| where set_has_element(SvcSel, "*") or cloud_RoleName in (SvcSel)""",
    "Nodes": """traces
| where tostring(customDimensions.event) == "node done"
| extend node = tostring(customDimensions.node), seconds = todouble(customDimensions.seconds),
    ok = tostring(customDimensions.ok) =~ "true", scan_id = tostring(customDimensions.scan_id)""",
    "ToolCalls": """traces
| where tostring(customDimensions.event) == "tool call"
| extend server = tostring(customDimensions.server), tool = tostring(customDimensions.tool),
    seconds = todouble(customDimensions.seconds), outcome = tostring(customDimensions.outcome)
| where set_has_element(SvcSel, "*") or cloud_RoleName in (SvcSel)""",
    "Validation": """traces
| where tostring(customDimensions.event) == "validation done"
| extend candidates = toint(customDimensions.candidates), validated = toint(customDimensions.validated),
    rejected = toint(customDimensions.rejected), suppressed = toint(customDimensions.suppressed),
    fixed = toint(customDimensions.fixed), scan_id = tostring(customDimensions.scan_id)""",
    "ReportChecks": """traces
| where tostring(customDimensions.event) == "report validated"
| extend status = tostring(customDimensions.status), defects = toint(customDimensions.defects),
    validator = tostring(customDimensions.validator), scan_id = tostring(customDimensions.scan_id)""",
    "Overrides": """traces
| where tostring(customDimensions.event) == "pr override"
| extend repo = tostring(customDimensions.repo), approved = tostring(customDimensions.approved) =~ "true",
    pr = tostring(customDimensions.pr), user = tostring(customDimensions.user)
| where set_has_element(RepoSel, "*") or repo in (RepoSel)""",
}
FRAGMENT_DEPS = {"LlmCalls": ["Scans"]}

# Parameter-backed variables: (workbook expansion, query-pack default)
VARS = {
    "RepoSel": ("dynamic([{Repository}])", 'dynamic(["*"])'),
    "SvcSel": ("dynamic([{Service}])", 'dynamic(["*"])'),
    "Grain": ("{TimeRange:grain}", "1h"),
    "PromptPrice": ("todouble('{PromptPricePer1K}')", "0.0025"),
    "CompletionPrice": ("todouble('{CompletionPricePer1K}')", "0.01"),
    "MinLevel": ("toint('{MinLevel}')", "2"),
    "SearchText": ("'{SearchText:escape}'", "''"),
    "AppiId": ("'{AppInsights}'", "''"),
    "SelectedOp": ("'{SelectedOp}'", "''  // paste an operation_Id here"),
    "LB": ("make_string(123)", "make_string(123)"),
    "RB": ("make_string(125)", "make_string(125)"),
}


def _uses(body: str, name: str) -> bool:
    return re.search(rf"\b{name}\b", body) is not None


def compose(body: str, workbook: bool, overrides: dict | None = None) -> str:
    """Prefix `let` statements for every variable and fragment the body uses (dependencies first)."""
    frags: list[str] = []

    def need(name):
        for dep in FRAGMENT_DEPS.get(name, []):
            need(dep)
        if name not in frags:
            frags.append(name)

    for name in FRAGMENTS:
        if _uses(body, name):
            need(name)
    text_for_vars = body + "\n".join(FRAGMENTS[f] for f in frags)
    lines = []
    for var, (wb, default) in VARS.items():
        if _uses(text_for_vars, var):
            value = (overrides or {}).get(var, wb if workbook else default)
            lines.append(f"let {var} = {value};")
    for f in frags:
        lines.append(f"let {f} = {FRAGMENTS[f]};")
    return "\n".join(lines + [body.strip()])


# ----------------------------------------------------------------------------- workbook item helpers
def _id() -> str:
    return str(uuid.uuid4())


def threshold_grid(key: str) -> list[dict]:
    t = TH[key]
    if t["direction"] == "lower_is_better":
        return [
            {"operator": "<", "thresholdValue": str(t["green"]), "representation": "green", "text": "{0}{1}"},
            {"operator": "<", "thresholdValue": str(t["amber"]), "representation": "orange", "text": "{0}{1}"},
            {"operator": "Default", "thresholdValue": None, "representation": "redBright", "text": "{0}{1}"},
        ]
    return [
        {"operator": ">=", "thresholdValue": str(t["green"]), "representation": "green", "text": "{0}{1}"},
        {"operator": ">=", "thresholdValue": str(t["amber"]), "representation": "orange", "text": "{0}{1}"},
        {"operator": "Default", "thresholdValue": None, "representation": "redBright", "text": "{0}{1}"},
    ]


def target_text(key: str) -> str:
    t = TH[key]
    u = t["unit"]
    if t["direction"] == "lower_is_better":
        return f"green < {t['green']:,}{u} | amber < {t['amber']:,}{u} | red >= {t['amber']:,}{u}"
    return f"green >= {t['green']}{u} | amber >= {t['amber']}{u} | red < {t['amber']}{u}"


class Workbook:
    def __init__(
        self,
        key: str,
        intro: str,
        extra_params: list[dict] | None = None,
        needs_law=False,
        needs_aca=False,
        needs_aoai=False,
    ):
        self.key = key
        self.title = DASHBOARDS[key]
        self.items: list[dict] = []
        self.queries: dict[str, str] = {}  # panel name -> query-pack KQL
        self.panels: list[dict] = []  # raw specs, reused by build_grafana.py for Azure Managed Grafana
        self.n = 0
        self.items.append(self._nav(intro))
        self.items.append(self._params(extra_params or [], needs_law, needs_aca, needs_aoai))

    # -- header and parameters
    def _nav(self, intro: str) -> dict:
        links = [
            {
                "id": _id(),
                "cellValue": f"https://portal.azure.com/#@/resource__WB_{k}__/workbook",
                "linkTarget": "Url",
                "linkLabel": t.replace("CodeGuardian - ", ""),
                "style": "secondary" if k != self.key else "primary",
            }
            for k, t in DASHBOARDS.items()
        ]
        return {
            "type": 12,
            "content": {
                "version": "NotebookGroup/1.0",
                "groupType": "editable",
                "items": [
                    {"type": 1, "content": {"json": f"# {self.title}\n{intro}"}, "name": "title"},
                    {
                        "type": 11,
                        "content": {"version": "LinkItem/1.0", "style": "tabs", "links": links},
                        "name": "nav",
                    },
                ],
            },
            "name": "header",
        }

    def _params(self, extra: list[dict], needs_law: bool, needs_aca: bool, needs_aoai: bool) -> dict:
        params = [
            {
                "id": _id(),
                "version": "KqlParameterItem/1.0",
                "name": "TimeRange",
                "label": "Time range",
                "type": 4,
                "isRequired": True,
                "value": {"durationMs": 86400000},
                "typeSettings": {
                    "selectableValues": [
                        {"durationMs": d}
                        for d in (3600000, 14400000, 43200000, 86400000, 259200000, 604800000, 2592000000)
                    ],
                    "allowCustom": True,
                },
            },
            {
                "id": _id(),
                "version": "KqlParameterItem/1.0",
                "name": "AppInsights",
                "label": "Application Insights",
                "type": 5,
                "isRequired": True,
                "isHiddenWhenLocked": True,
                "value": "__APPI_ID__",
                "jsonData": json.dumps([{"value": "__APPI_ID__", "selected": True}]),
                "typeSettings": {
                    "resourceTypeFilter": {APPI: True},
                    "additionalResourceOptions": [],
                    "showDefault": False,
                },
            },
            {
                "id": _id(),
                "version": "KqlParameterItem/1.0",
                "name": "Service",
                "label": "Service",
                "type": 2,
                "isRequired": True,
                "multiSelect": True,
                "quote": '"',
                "delimiter": ",",
                "query": "union traces, requests\n| where timestamp {TimeRange}\n| distinct cloud_RoleName\n"
                "| where isnotempty(cloud_RoleName)\n| order by cloud_RoleName asc",
                "crossComponentResources": ["{AppInsights}"],
                "queryType": 0,
                "resourceType": APPI,
                "typeSettings": {
                    "additionalResourceOptions": ["value::all"],
                    "selectAllValue": "*",
                    "showDefault": False,
                },
                "defaultValue": "value::all",
                "value": ["value::all"],
            },
            {
                "id": _id(),
                "version": "KqlParameterItem/1.0",
                "name": "Repository",
                "label": "Repository",
                "type": 2,
                "isRequired": True,
                "multiSelect": True,
                "quote": '"',
                "delimiter": ",",
                "query": "traces\n| where timestamp {TimeRange}\n"
                '| where tostring(customDimensions.event) in ("scan completed", "scan failed (fail closed)")\n'
                "| distinct repo = tostring(customDimensions.repo)\n| where isnotempty(repo)\n| order by repo asc",
                "crossComponentResources": ["{AppInsights}"],
                "queryType": 0,
                "resourceType": APPI,
                "typeSettings": {
                    "additionalResourceOptions": ["value::all"],
                    "selectAllValue": "*",
                    "showDefault": False,
                },
                "defaultValue": "value::all",
                "value": ["value::all"],
            },
        ]
        if needs_law:
            params.append(
                {
                    "id": _id(),
                    "version": "KqlParameterItem/1.0",
                    "name": "Workspace",
                    "label": "Log Analytics",
                    "type": 5,
                    "isRequired": True,
                    "isHiddenWhenLocked": True,
                    "value": "__LAW_ID__",
                    "jsonData": json.dumps([{"value": "__LAW_ID__", "selected": True}]),
                    "typeSettings": {
                        "resourceTypeFilter": {LAW: True},
                        "additionalResourceOptions": [],
                        "showDefault": False,
                    },
                }
            )
        if needs_aca:
            params.append(self._arg_param("ContainerApps", "Container apps", "microsoft.app/containerapps", multi=True))
        if needs_aoai:
            params.append(
                self._arg_param(
                    "OpenAI",
                    "Azure OpenAI",
                    "microsoft.cognitiveservices/accounts",
                    extra_where="| where kind =~ 'OpenAI' or kind =~ 'AIServices'\n",
                )
            )
        params.extend(extra)
        for p in params:
            p.setdefault("timeContext", {"durationMs": 86400000})
        return {
            "type": 9,
            "content": {
                "version": "KqlParameterItem/1.0",
                "crossComponentResources": ["{AppInsights}"],
                "parameters": params,
                "style": "pills",
                "queryType": 0,
                "resourceType": APPI,
            },
            "name": "parameters",
        }

    @staticmethod
    def _arg_param(name, label, rtype, multi=False, extra_where=""):
        p = {
            "id": _id(),
            "version": "KqlParameterItem/1.0",
            "name": name,
            "label": label,
            "type": 5,
            "isRequired": True,
            "multiSelect": multi,
            "query": f"resources\n| where type =~ '{rtype}'\n| where resourceGroup =~ '__RG__'\n{extra_where}| project id",
            "crossComponentResources": ["/subscriptions/__SUB__"],
            "queryType": 1,
            "resourceType": "microsoft.resourcegraph/resources",
            "typeSettings": {
                "additionalResourceOptions": ["value::all"] if multi else ["value::1"],
                "showDefault": False,
            },
        }
        p["defaultValue"] = "value::all" if multi else "value::1"
        if multi:
            p["quote"], p["delimiter"] = "", ","
        return p

    # -- items
    def _name(self, title: str) -> str:
        self.n += 1
        return f"{self.n:02d}-" + re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:50]

    def text(self, md: str):
        self.items.append({"type": 1, "content": {"json": md}, "name": self._name("text")})

    def query(
        self,
        title: str,
        body: str,
        viz: str = "table",
        width: int = 50,
        size: int = 0,
        resource: str = APPI,
        save: bool = True,
        threshold: str | None = None,
        **content,
    ) -> dict:
        name = self._name(title)
        item = {
            "type": 3,
            "content": {
                "version": "KqlItem/1.0",
                "query": compose(body, workbook=True),
                "size": size,
                "title": title,
                "timeContextFromParameter": "TimeRange",
                "queryType": 0,
                "resourceType": resource,
                "crossComponentResources": ["{AppInsights}"] if resource == APPI else ["{Workspace}"],
                "visualization": viz,
                **content,
            },
            "customWidth": str(width),
            "name": name,
        }
        self.items.append(item)
        self.panels.append(
            {"title": title, "body": body, "viz": viz, "width": width, "resource": resource, "threshold": threshold}
        )
        if save:
            self.queries[name] = (
                f"// {self.title} / {title}\n// Run in Application Insights > Logs"
                f"{' (Log Analytics workspace)' if resource == LAW else ''}; "
                f"pick the time range in the Logs time picker.\n" + compose(body, workbook=False)
            )
        return item

    def kpi(
        self, title: str, body: str, threshold: str | None = None, width: int = 20, subtitle: str = "", digits: int = 1
    ):
        """One tile. body must produce a single column `Value`."""
        sub = target_text(threshold) if threshold else subtitle
        q = f'{body.strip()}\n| extend Name = "{title}", Target = "{sub}"'
        value_fmt = {
            "columnMatch": "Value",
            "formatter": 18 if threshold else 12,
            "numberFormat": {"unit": 0, "options": {"style": "decimal", "maximumFractionDigits": digits}},
        }
        if threshold:
            value_fmt["formatOptions"] = {"thresholdsOptions": "colors", "thresholdsGrid": threshold_grid(threshold)}
        else:
            value_fmt["formatOptions"] = {"palette": "blue"}
        self.query(
            title,
            q,
            viz="tiles",
            width=width,
            size=4,
            threshold=threshold,
            tileSettings={
                "titleContent": {"columnMatch": "Name", "formatter": 1},
                "leftContent": value_fmt,
                "secondaryContent": {"columnMatch": "Target", "formatter": 1},
                "showBorder": True,
                "size": "auto",
            },
        )

    def chart(self, title: str, body: str, viz: str = "timechart", width: int = 50, **kw):
        return self.query(title, body, viz=viz, width=width, **kw)

    def grid(self, title: str, body: str, width: int = 50, formatters: list | None = None, **kw):
        return self.query(
            title,
            body,
            viz="table",
            width=width,
            gridSettings={"formatters": formatters or [], "rowLimit": 500, "filter": True},
            **kw,
        )

    def metric(
        self,
        title: str,
        resource_param: str,
        namespace: str,
        metric: str,
        aggregation: int,
        width: int = 25,
        split: str | None = None,
        chart_type: int = 2,
    ):
        """Azure Monitor metric chart. aggregation: 1 Sum, 3 Max, 4 Average."""
        m = {"namespace": namespace, "metric": f"{namespace}--{metric}", "aggregation": aggregation}
        if split:
            m["splitBy"] = [{"dimension": split, "limit": 10}]
        self.items.append(
            {
                "type": 10,
                "content": {
                    "chartId": "workbook" + _id(),
                    "version": "MetricsItem/2.0",
                    "size": 0,
                    "chartType": chart_type,
                    "resourceType": namespace,
                    "metricScope": 0,
                    "resourceParameter": resource_param,
                    "resourceIds": [f"{{{resource_param}}}"],
                    "timeContextFromParameter": "TimeRange",
                    "timeContext": {"durationMs": 86400000},
                    "metrics": [m],
                    "title": title,
                    "gridSettings": {"rowLimit": 10000},
                },
                "customWidth": str(width),
                "name": self._name(title),
            }
        )

    def links(self, links: list[tuple[str, str]]):
        self.items.append(
            {
                "type": 11,
                "content": {
                    "version": "LinkItem/1.0",
                    "style": "list",
                    "links": [
                        {"id": _id(), "cellValue": url, "linkTarget": "Url", "linkLabel": label, "style": "link"}
                        for label, url in links
                    ],
                },
                "name": self._name("links"),
            }
        )

    def document(self) -> dict:
        return {
            "version": "Notebook/1.0",
            "items": self.items,
            "fallbackResourceIds": ["__APPI_ID__"],
            "$schema": "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json",
        }


def svc(col: str = "cloud_RoleName") -> str:
    return f'| where set_has_element(SvcSel, "*") or {col} in (SvcSel)'


def th_fmt(column: str, key: str) -> dict:
    return {
        "columnMatch": column,
        "formatter": 18,
        "formatOptions": {"thresholdsOptions": "colors", "thresholdsGrid": threshold_grid(key)},
    }


def bar_fmt(column: str, palette: str = "blue") -> dict:
    return {"columnMatch": column, "formatter": 4, "formatOptions": {"palette": palette}}


def link_fmt(column: str, label: str) -> dict:
    return {"columnMatch": column, "formatter": 7, "formatOptions": {"linkTarget": "Url", "linkLabel": label}}


APP_MAP_URL = "https://portal.azure.com/#@/resource{AppInsights}/applicationMap"
TXN_SEARCH_URL = "https://portal.azure.com/#@/resource{AppInsights}/searchV1"

# end-to-end transaction blade for a row with itemId + timestamp (braces built with LB/RB so the
# workbook does not mistake them for parameters)
TXN_URL = """| extend _sub = tostring(split(AppiId, "/")[2]), _rg = tostring(split(AppiId, "/")[4]), _app = tostring(split(AppiId, "/")[8])
| extend Transaction = iff(isempty(AppiId), "", strcat("https://portal.azure.com/#blade/AppInsightsExtension/DetailsV2Blade/DataModel/",
    url_encode_component(strcat(LB, '"eventId":"', itemId, '","timestamp":"', tostring(timestamp), '"', RB)),
    "/ComponentId/",
    url_encode_component(strcat(LB, '"Name":"', _app, '","ResourceGroup":"', _rg, '","SubscriptionId":"', _sub, '"', RB))))"""


# ============================================================================= 1. Platform Health
def platform_health() -> Workbook:
    w = Workbook(
        "platform-health",
        "Is CodeGuardian up, how busy is it, and how fast are scans? Audience: everyone, first stop for a "
        "manager. Filters: time range, service, repository.",
        needs_aca=True,
    )
    w.kpi("Scans", "Scans | summarize Value = count()", subtitle="completed + failed", digits=0)
    w.kpi(
        "Scan failure rate (%)",
        'Scans | summarize Value = iff(count() == 0, real(null), round(100.0 * countif(status == "failed") / count(), 1))',
        threshold="scan_failure_rate_pct",
    )
    w.kpi(
        "p95 scan duration (s)",
        "Scans | summarize Value = round(percentile(seconds, 95), 1)",
        threshold="p95_scan_seconds",
    )
    w.kpi(
        "API availability (%)",
        f"requests\n{svc()}\n| summarize Value = iff(count() == 0, real(null), round(100.0 * countif(success == true) / count(), 2))",
        threshold="availability_pct",
        digits=2,
    )
    w.kpi("Exceptions", f"exceptions\n{svc()}\n| summarize Value = count()", subtitle="all services", digits=0)

    w.chart(
        "Scans over time by outcome",
        'Scans\n| extend outcome = iff(status == "failed", "failed (fail closed)", decision)\n'
        "| summarize Scans = count() by outcome, bin(timestamp, Grain)",
        viz="barchart",
        width=50,
        chartSettings={"group": "outcome", "createOtherGroup": 0},
    )
    w.chart(
        "Scan duration p50 / p95 (s)",
        "Scans\n| summarize p50 = percentile(seconds, 50), p95 = percentile(seconds, 95) by bin(timestamp, Grain)",
        width=50,
    )
    w.grid(
        "Service health (last seen, requests, failures, latency)",
        f"""union traces, requests
{svc()}
| summarize LastSeen = max(timestamp) by Service = cloud_RoleName
| join kind=leftouter (requests {svc()}
    | summarize Requests = count(), Failed = countif(success == false), p95ms = round(percentile(duration, 95), 0)
      by Service = cloud_RoleName) on Service
| extend MinutesSinceSeen = datetime_diff("minute", now(), LastSeen),
    FailedPct = iff(Requests == 0, real(0), round(100.0 * Failed / Requests, 2))
| project Service, MinutesSinceSeen, Requests = coalesce(Requests, 0), Failed = coalesce(Failed, 0), FailedPct, p95ms
| order by Service asc""",
        width=60,
        formatters=[
            {
                "columnMatch": "MinutesSinceSeen",
                "formatter": 18,
                "formatOptions": {
                    "thresholdsOptions": "colors",
                    "thresholdsGrid": [
                        {"operator": "<=", "thresholdValue": "15", "representation": "green", "text": "{0} min"},
                        {"operator": "<=", "thresholdValue": "60", "representation": "orange", "text": "{0} min"},
                        {
                            "operator": "Default",
                            "thresholdValue": None,
                            "representation": "redBright",
                            "text": "{0} min",
                        },
                    ],
                },
            },
            th_fmt("FailedPct", "agent_error_rate_pct"),
            bar_fmt("Requests"),
            bar_fmt("p95ms", "orange"),
        ],
    )
    w.chart(
        "Requests per minute by service",
        f"requests\n{svc()}\n| summarize Requests = count() by cloud_RoleName, bin(timestamp, Grain)",
        width=40,
    )
    w.metric("Replicas (max)", "ContainerApps", "microsoft.app/containerapps", "Replicas", 3)
    w.metric("CPU % (avg)", "ContainerApps", "microsoft.app/containerapps", "CpuPercentage", 4)
    w.metric("Memory % (avg)", "ContainerApps", "microsoft.app/containerapps", "MemoryPercentage", 4)
    w.metric("Container restarts", "ContainerApps", "microsoft.app/containerapps", "RestartCount", 1)
    w.links(
        [
            ("Open Application map (all services and their calls)", APP_MAP_URL),
            ("Open Transaction search", TXN_SEARCH_URL),
        ]
    )
    return w


# ============================================================================= 2. Agent Performance
def agent_performance() -> Workbook:
    w = Workbook(
        "agent-performance",
        "Which agent or workflow step is slow or failing? Audience: engineer and tech lead. A2A skill calls "
        "are measured inside each agent; node times come from the LangGraph orchestrator.",
    )
    w.kpi("Agent calls", "AgentCalls | summarize Value = count()", subtitle="A2A skill calls", digits=0)
    w.kpi(
        "Agent error rate (%)",
        'AgentCalls | summarize Value = iff(count() == 0, real(null), round(100.0 * countif(outcome != "ok") / count(), 2))',
        threshold="agent_error_rate_pct",
        digits=2,
    )
    w.kpi(
        "p95 agent call (s)",
        "AgentCalls | summarize Value = round(percentile(seconds, 95), 2)",
        subtitle="all agents",
        digits=2,
    )
    w.kpi(
        "Validator rejection rate (%)",
        "Validation | summarize c = sum(candidates), r = sum(rejected)\n"
        "| project Value = iff(c == 0, real(null), round(100.0 * r / c, 1))",
        subtitle="candidates rejected as false positives",
    )
    w.kpi(
        "Report first-pass approval (%)",
        'ReportChecks | summarize Value = iff(count() == 0, real(null), round(100.0 * countif(status == "approved") / count(), 1))',
        subtitle="report validator verdicts",
    )

    w.grid(
        "Agents and skills",
        """AgentCalls
| summarize Calls = count(), Errors = countif(outcome != "ok"), p50s = round(percentile(seconds, 50), 2),
    p95s = round(percentile(seconds, 95), 2), MaxS = round(max(seconds), 2) by agent, skill
| extend ErrorPct = round(100.0 * Errors / Calls, 2)
| project agent, skill, Calls, Errors, ErrorPct, p50s, p95s, MaxS
| order by p95s desc""",
        width=60,
        formatters=[bar_fmt("Calls"), th_fmt("ErrorPct", "agent_error_rate_pct"), bar_fmt("p95s", "orange")],
    )
    w.chart(
        "p95 skill latency by agent (s)",
        "AgentCalls | summarize p95 = percentile(seconds, 95) by agent, bin(timestamp, Grain)",
        width=40,
    )
    w.chart(
        "Where scan time goes: LangGraph node p50 / p95 (s)",
        "Nodes | summarize p50 = round(percentile(seconds, 50), 2), p95 = round(percentile(seconds, 95), 2) by node\n"
        "| order by p95 desc",
        viz="barchart",
        width=50,
    )
    w.grid(
        "Node failures (fail-closed causes)",
        "Nodes | summarize Runs = count(), Failures = countif(not(ok)) by node\n"
        "| extend FailurePct = round(100.0 * Failures / Runs, 2) | order by Failures desc",
        width=50,
        formatters=[th_fmt("FailurePct", "agent_error_rate_pct")],
    )
    w.chart(
        "Validator funnel (findings)",
        "Validation\n| summarize Candidates = sum(candidates), Validated = sum(validated), "
        "Rejected = sum(rejected), Suppressed = sum(suppressed), Fixed = sum(fixed)\n"
        "| evaluate narrow() | project Stage = Column, Findings = toint(Value)",
        viz="barchart",
        width=33,
    )
    w.chart(
        "Report validator verdicts",
        "ReportChecks | summarize Reports = count() by status, validator",
        viz="piechart",
        width=33,
    )
    w.grid(
        "MCP tool calls (as seen by the calling agent)",
        """ToolCalls
| summarize Calls = count(), Errors = countif(outcome != "ok"), p95s = round(percentile(seconds, 95), 2) by server, tool
| order by p95s desc""",
        width=34,
        formatters=[bar_fmt("p95s", "orange")],
    )
    w.grid(
        "Slowest scans: per-node breakdown",
        """Nodes
| summarize Total = round(sum(seconds), 1), arg_max(seconds, node) by scan_id
| top 15 by Total desc
| project scan_id, TotalNodeSeconds = Total, SlowestNode = node, SlowestNodeSeconds = round(seconds, 1)""",
        width=50,
        formatters=[bar_fmt("TotalNodeSeconds", "orange")],
    )
    w.chart(
        "A2A / HTTP dependency latency p95 by target (ms)",
        f"""dependencies
{svc()}
| extend target_service = extract("^([^.:/]+)", 1, target)
| summarize p95ms = percentile(duration, 95) by target_service, bin(timestamp, Grain)""",
        width=50,
    )
    return w


# ============================================================================= 3. LLM Usage and Cost
def llm_usage_cost() -> Workbook:
    prices = [
        {
            "id": _id(),
            "version": "KqlParameterItem/1.0",
            "name": "PromptPricePer1K",
            "label": "Prompt $/1K tokens",
            "type": 1,
            "isRequired": True,
            "value": "0.0025",
            "description": "Set to your deployment's input price (Azure pricing page). Used only for the estimate.",
        },
        {
            "id": _id(),
            "version": "KqlParameterItem/1.0",
            "name": "CompletionPricePer1K",
            "label": "Completion $/1K tokens",
            "type": 1,
            "isRequired": True,
            "value": "0.01",
        },
    ]
    w = Workbook(
        "llm-usage-cost",
        "How many tokens do scans use, which agent spends them, and what does it cost? Audience: tech lead "
        "and manager. Tokens are measured from every chat-model response (common/telemetry.py); the cost is an "
        "estimate from the two price parameters.",
        extra_params=prices,
        needs_aoai=True,
    )
    w.kpi("LLM calls", "LlmCalls | summarize Value = count()", subtitle="all agents", digits=0)
    w.kpi("Total tokens", "LlmCalls | summarize Value = sum(total_tokens)", subtitle="prompt + completion", digits=0)
    w.kpi(
        "Tokens per scan",
        "Scans | distinct scan_id\n| join kind=leftouter (LlmCalls | summarize t = sum(total_tokens) by scan_id) on scan_id\n"
        "| summarize Value = round(avg(coalesce(t, 0)), 0)",
        threshold="tokens_per_scan",
        digits=0,
    )
    w.kpi(
        "Estimated cost ($)",
        "LlmCalls | summarize Value = round(sum(prompt_tokens) / 1000.0 * PromptPrice + "
        "sum(completion_tokens) / 1000.0 * CompletionPrice, 2)",
        subtitle="for the selected time range",
        digits=2,
    )
    w.kpi(
        "Throttled / failed calls (%)",
        'LlmCalls | summarize Value = iff(count() == 0, real(null), round(100.0 * countif(outcome != "ok") / count(), 2))',
        threshold="agent_error_rate_pct",
        digits=2,
    )

    w.chart(
        "Tokens over time by agent",
        "LlmCalls | summarize Tokens = sum(total_tokens) by agent, bin(timestamp, Grain)",
        viz="areachart",
        width=50,
    )
    w.chart(
        "Tokens per scan over time",
        "Scans | distinct scan_id, timestamp\n"
        "| join kind=leftouter (LlmCalls | summarize t = sum(total_tokens) by scan_id) on scan_id\n"
        "| summarize TokensPerScan = avg(coalesce(t, 0)) by bin(timestamp, Grain)",
        width=50,
    )
    w.grid(
        "Usage by agent and model",
        """LlmCalls
| summarize Calls = count(), Prompt = sum(prompt_tokens), Completion = sum(completion_tokens),
    AvgTokensPerCall = round(avg(total_tokens), 0), p95LatencyS = round(percentile(seconds, 95), 2),
    Throttled = countif(outcome == "throttled"), Errors = countif(outcome == "error") by agent, model
| extend CostUSD = round(Prompt / 1000.0 * PromptPrice + Completion / 1000.0 * CompletionPrice, 3)
| order by CostUSD desc""",
        width=60,
        formatters=[bar_fmt("CostUSD", "green"), bar_fmt("AvgTokensPerCall")],
    )
    w.chart(
        "Cost share by agent ($)",
        "LlmCalls | summarize CostUSD = round(sum(prompt_tokens) / 1000.0 * PromptPrice + "
        "sum(completion_tokens) / 1000.0 * CompletionPrice, 3) by agent",
        viz="piechart",
        width=40,
    )
    w.grid(
        "Most expensive scans",
        """LlmCalls
| summarize Calls = count(), Tokens = sum(total_tokens),
    CostUSD = round(sum(prompt_tokens) / 1000.0 * PromptPrice + sum(completion_tokens) / 1000.0 * CompletionPrice, 3)
    by scan_id, repo
| top 20 by Tokens desc""",
        width=50,
        formatters=[th_fmt("Tokens", "tokens_per_scan")],
    )
    w.chart(
        "LLM latency p50 / p95 (s)",
        'LlmCalls | where outcome == "ok"\n'
        "| summarize p50 = percentile(seconds, 50), p95 = percentile(seconds, 95) by bin(timestamp, Grain)",
        width=50,
    )
    w.text(
        "**Azure OpenAI service metrics** (Azure Monitor, measured by the service itself: use them to cross-check "
        "the app-side token counts and to see 429 throttling)."
    )
    w.metric(
        "Prompt tokens (Azure OpenAI)",
        "OpenAI",
        "microsoft.cognitiveservices/accounts",
        "ProcessedPromptTokens",
        1,
        width=33,
        split="ModelDeploymentName",
    )
    w.metric(
        "Generated tokens (Azure OpenAI)",
        "OpenAI",
        "microsoft.cognitiveservices/accounts",
        "GeneratedTokens",
        1,
        width=33,
        split="ModelDeploymentName",
    )
    w.metric(
        "Requests by status code (Azure OpenAI)",
        "OpenAI",
        "microsoft.cognitiveservices/accounts",
        "AzureOpenAIRequests",
        1,
        width=34,
        split="StatusCode",
    )
    return w


# ============================================================================= 4. PR Gate and Quality
def pr_gate_quality() -> Workbook:
    w = Workbook(
        "pr-gate-quality",
        "What is the gate deciding, how often does it block, and is code quality improving? Audience: tech "
        "lead and manager. PR rows are scans with mode = pr.",
    )
    w.kpi(
        "PRs gated",
        'Scans | where mode == "pr" | summarize Value = dcount(strcat(repo, "#", pr))',
        subtitle="distinct repo + PR",
        digits=0,
    )
    w.kpi(
        "Block rate (%)",
        'Scans | where mode == "pr"\n'
        '| summarize Value = iff(count() == 0, real(null), round(100.0 * countif(decision == "block") / count(), 1))',
        threshold="block_rate_pct",
    )
    w.kpi(
        "Fail-closed blocks",
        'Scans | where mode == "pr" and status == "failed" | summarize Value = count()',
        subtitle="blocked by errors, not findings",
        digits=0,
    )
    w.kpi(
        "Overrides", "Overrides | summarize Value = countif(approved)", subtitle="human approvals of a block", digits=0
    )
    w.kpi("Critical findings", "Scans | summarize Value = sum(critical)", subtitle="in finished scans", digits=0)

    w.chart(
        "Gate decisions over time",
        'Scans | where mode == "pr" | summarize PRs = count() by decision, bin(timestamp, Grain)',
        viz="barchart",
        width=50,
    )
    w.chart(
        "Findings by severity over time",
        "Scans | summarize Critical = sum(critical), Major = sum(major), Minor = sum(minor), Info = sum(info) "
        "by bin(timestamp, Grain)",
        viz="barchart",
        width=50,
    )
    w.grid(
        "Block rate by repository",
        """Scans
| where mode == "pr"
| summarize PRChecks = count(), Blocks = countif(decision == "block"), Warnings = countif(decision == "approve_with_warnings"),
    FailClosed = countif(status == "failed"), p95s = round(percentile(seconds, 95), 1) by repo
| join kind=leftouter (Overrides | summarize Overrides = countif(approved) by repo) on repo
| extend BlockRatePct = round(100.0 * Blocks / PRChecks, 1), Overrides = coalesce(Overrides, 0)
| project repo, PRChecks, Blocks, BlockRatePct, Warnings, FailClosed, Overrides, p95s
| order by BlockRatePct desc""",
        width=50,
        formatters=[th_fmt("BlockRatePct", "block_rate_pct"), th_fmt("p95s", "p95_scan_seconds")],
    )
    w.grid(
        "Latest PR decisions",
        """Scans
| where mode == "pr"
| top 50 by timestamp desc
| project timestamp, repo, pr, decision, status, critical, major, minor, seconds, scan_id, report_url""",
        width=50,
        formatters=[link_fmt("report_url", "Report"), th_fmt("seconds", "p95_scan_seconds")],
    )
    w.grid(
        "Findings per scan by repository (quality trend)",
        """Scans
| where status != "failed"
| summarize Scans = count(), CriticalPerScan = round(avg(critical), 2), MajorPerScan = round(avg(major), 2),
    MinorPerScan = round(avg(minor), 2) by repo
| order by CriticalPerScan desc""",
        width=50,
        formatters=[bar_fmt("CriticalPerScan", "red"), bar_fmt("MajorPerScan", "orange")],
    )
    w.grid(
        "Overrides (who approved a blocked PR)",
        "Overrides | project timestamp, repo, pr, approved, user | order by timestamp desc",
        width=50,
    )
    w.chart(
        "Validator precision proxy: rejected vs validated findings",
        "Validation | summarize Validated = sum(validated), Rejected = sum(rejected), Suppressed = sum(suppressed) "
        "by bin(timestamp, Grain)",
        viz="barchart",
        width=50,
    )
    w.chart(
        "Overall risk of finished scans",
        "Scans | where isnotempty(risk) | summarize Scans = count() by risk",
        viz="piechart",
        width=50,
    )
    return w


# ============================================================================= 5. Errors and Logs
def errors_logs() -> Workbook:
    params = [
        {
            "id": _id(),
            "version": "KqlParameterItem/1.0",
            "name": "MinLevel",
            "label": "Min level",
            "type": 2,
            "isRequired": True,
            "value": "2",
            "jsonData": json.dumps(
                [
                    {"value": "1", "label": "Information"},
                    {"value": "2", "label": "Warning"},
                    {"value": "3", "label": "Error"},
                    {"value": "4", "label": "Critical"},
                ]
            ),
        },
        {
            "id": _id(),
            "version": "KqlParameterItem/1.0",
            "name": "SearchText",
            "label": "Search text",
            "type": 1,
            "value": "",
            "description": "Free text, e.g. a scan_id, an exception name or a file path",
        },
    ]
    w = Workbook(
        "errors-logs",
        "What broke, where, and for which scan? Audience: engineer on call. Click a row in **Errors** to load "
        "that operation's full trace below, or open it in the end-to-end transaction view.",
        extra_params=params,
        needs_law=True,
    )
    w.kpi("Exceptions", f"exceptions\n{svc()}\n| summarize Value = count()", digits=0)
    w.kpi("Failed requests", f"requests\n{svc()}\n| summarize Value = countif(success == false)", digits=0)
    w.kpi("Failed dependencies", f"dependencies\n{svc()}\n| summarize Value = countif(success == false)", digits=0)
    w.kpi("Warning+ log lines", f"traces\n{svc()}\n| summarize Value = countif(severityLevel >= 2)", digits=0)
    w.kpi(
        "Fail-closed scans",
        'Scans | summarize Value = countif(status == "failed")',
        digits=0,
        subtitle="scans blocked by an error",
    )

    w.chart(
        "Errors over time by service",
        f"""union
    (exceptions | extend Kind = "exception"),
    (requests | where success == false | extend Kind = "failed request"),
    (dependencies | where success == false | extend Kind = "failed dependency")
{svc()}
| summarize Errors = count() by cloud_RoleName, bin(timestamp, Grain)""",
        viz="barchart",
        width=50,
    )
    w.grid(
        "Top problems",
        f"""exceptions
{svc()}
| summarize Count = count(), Services = make_set(cloud_RoleName, 5), LastSeen = max(timestamp),
    Sample = take_any(outerMessage) by problemId
| order by Count desc
| take 25""",
        width=50,
        formatters=[bar_fmt("Count", "red")],
    )

    errors = w.grid(
        "Errors (click a row to load its trace)",
        f"""union
    (exceptions | project timestamp, itemId, operation_Id, cloud_RoleName, Kind = "exception",
        Summary = strcat(type, ": ", outerMessage)),
    (requests | where success == false | project timestamp, itemId, operation_Id, cloud_RoleName,
        Kind = "failed request", Summary = strcat(name, " -> ", resultCode)),
    (dependencies | where success == false | project timestamp, itemId, operation_Id, cloud_RoleName,
        Kind = "failed dependency", Summary = strcat(type, " ", target, " ", name, " -> ", resultCode))
{svc()}
| where isempty(SearchText) or Summary has SearchText or operation_Id == SearchText
| top 200 by timestamp desc
| join kind=leftouter (traces | where tostring(customDimensions.scan_id) !in ("", "-")
    | summarize scan_id = take_any(tostring(customDimensions.scan_id)) by operation_Id) on operation_Id
{TXN_URL}
| project timestamp, Kind, Service = cloud_RoleName, Summary, scan_id, operation_Id, Transaction""",
        width=100,
        formatters=[
            link_fmt("Transaction", "Open end-to-end transaction"),
            {
                "columnMatch": "Kind",
                "formatter": 18,
                "formatOptions": {
                    "thresholdsOptions": "icons",
                    "thresholdsGrid": [
                        {"operator": "==", "thresholdValue": "exception", "representation": "4", "text": "{0}"},
                        {"operator": "Default", "thresholdValue": None, "representation": "2", "text": "{0}"},
                    ],
                },
            },
        ],
    )
    errors["content"].update(
        {"exportFieldName": "operation_Id", "exportParameterName": "SelectedOp", "exportDefaultValue": ""}
    )
    sel = w.grid(
        "Selected trace: every request, dependency, log and exception in the operation",
        """union requests, dependencies, traces, exceptions
| where operation_Id == SelectedOp
| extend Detail = case(
    itemType == "request", strcat(name, "  ", resultCode, "  ", round(duration, 0), " ms"),
    itemType == "dependency", strcat(type, "  ", target, "  ", name, "  ", resultCode, "  ", round(duration, 0), " ms"),
    itemType == "exception", strcat(type, ": ", outerMessage),
    message)
| project timestamp, Service = cloud_RoleName, itemType, severityLevel, Detail
| order by timestamp asc""",
        width=100,
        save=False,
    )
    sel["conditionalVisibility"] = {"parameterName": "SelectedOp", "comparison": "isNotEqualTo", "value": ""}

    w.grid(
        "Application logs (warning and above, with scan_id)",
        f"""traces
{svc()}
| where severityLevel >= MinLevel
| where isempty(SearchText) or message has SearchText or tostring(customDimensions.scan_id) == SearchText
| project timestamp, Service = cloud_RoleName, severityLevel, message, scan_id = tostring(customDimensions.scan_id),
    operation_Id
| top 300 by timestamp desc""",
        width=100,
        formatters=[
            {
                "columnMatch": "severityLevel",
                "formatter": 18,
                "formatOptions": {
                    "thresholdsOptions": "colors",
                    "thresholdsGrid": [
                        {"operator": ">=", "thresholdValue": "3", "representation": "redBright", "text": "{0}"},
                        {"operator": ">=", "thresholdValue": "2", "representation": "orange", "text": "{0}"},
                        {"operator": "Default", "thresholdValue": None, "representation": "gray", "text": "{0}"},
                    ],
                },
            }
        ],
    )
    w.grid(
        "Container console logs (stdout JSON, includes crashes before App Insights starts)",
        f"""ContainerAppConsoleLogs_CL
{svc("ContainerAppName_s")}
| extend j = parse_json(Log_s)
| extend level = tostring(j.level), msg = tostring(j.msg), scan_id = tostring(j.scan_id)
| where level in ("WARNING", "ERROR", "CRITICAL") or Log_s has_any ("Traceback", "Error", "Exception")
| where isempty(SearchText) or Log_s has SearchText
| project TimeGenerated, App = ContainerAppName_s, level, scan_id, Message = iff(isempty(msg), Log_s, msg)
| top 200 by TimeGenerated desc""",
        width=60,
        resource=LAW,
    )
    w.grid(
        "Container platform events (restarts, probes, scaling)",
        f"""ContainerAppSystemLogs_CL
{svc("ContainerAppName_s")}
| summarize Events = count(), LastSeen = max(TimeGenerated), Sample = take_any(Log_s)
    by App = ContainerAppName_s, Reason = Reason_s, Type = Type_s
| order by LastSeen desc""",
        width=40,
        resource=LAW,
    )

    w.text(
        "### Application map\nDependency graph built from `dependencies` (A2A, MCP, Azure OpenAI, Cosmos, Blob). "
        "Each node is a service (`cloud_RoleName` = `OTEL_SERVICE_NAME`)."
    )
    w.query(
        "Service dependency graph",
        f"""let edges = dependencies
    {svc()}
    | extend Target = extract("^([^.:/]+)", 1, target)
    | where isnotempty(Target)
    | summarize Calls = count(), Failed = countif(success == false) by Source = cloud_RoleName, Target;
let nodes = union (edges | project Id = Source), (edges | project Id = Target)
    | distinct Id
    | join kind=leftouter (requests | summarize Requests = count(), FailedRequests = countif(success == false)
        by Id = cloud_RoleName) on Id
    | project Id, Name = Id, Requests = coalesce(Requests, 0), FailedRequests = coalesce(FailedRequests, 0);
union nodes, (edges | project SourceId = Source, TargetId = Target, Calls, Failed)""",
        viz="graph",
        width=70,
        size=1,
        graphSettings={
            "type": 0,
            "topContent": {"columnMatch": "Name", "formatter": 1},
            "centerContent": {
                "columnMatch": "Requests",
                "formatter": 1,
                "numberFormat": {"unit": 17, "options": {"maximumSignificantDigits": 3}},
            },
            "bottomContent": {"columnMatch": "FailedRequests", "formatter": 1},
            "nodeIdField": "Id",
            "sourceIdField": "SourceId",
            "targetIdField": "TargetId",
            "graphOrientation": 3,
            "showOrientationToggles": False,
            "staticNodeSize": 100,
            "hivesMargin": 5,
        },
    )
    w.links(
        [
            ("Open the Application Insights Application map", APP_MAP_URL),
            ("Open Transaction search (all operations)", TXN_SEARCH_URL),
        ]
    )
    return w


BUILDERS = [platform_health, agent_performance, llm_usage_cost, pr_gate_quality, errors_logs]


# ============================================================================= outputs
def arm_template(books: list[Workbook]) -> dict:
    params = {
        "appInsightsName": {"type": "string", "defaultValue": "appi-codeguardian"},
        "workspaceName": {"type": "string", "defaultValue": "law-codeguardian"},
        "location": {"type": "string", "defaultValue": "[resourceGroup().location]"},
        "queryPackName": {"type": "string", "defaultValue": "qp-codeguardian"},
    }
    variables = {
        "appiId": "[resourceId('microsoft.insights/components', parameters('appInsightsName'))]",
        "lawId": "[resourceId('microsoft.operationalinsights/workspaces', parameters('workspaceName'))]",
    }
    for k in DASHBOARDS:
        variables[f"wb_{k}"] = f"[guid(resourceGroup().id, 'codeguardian-workbook', '{k}')]"
    resources = []
    for b in books:
        var = f"data_{b.key}"
        variables[var] = json.dumps(b.document(), separators=(",", ":"))
        expr = f"variables('{var}')"
        for ph, val in [
            ("__APPI_ID__", "variables('appiId')"),
            ("__LAW_ID__", "variables('lawId')"),
            ("__SUB__", "subscription().subscriptionId"),
            ("__RG__", "resourceGroup().name"),
        ]:
            expr = f"replace({expr}, '{ph}', {val})"
        for k in DASHBOARDS:
            expr = f"replace({expr}, '__WB_{k}__', resourceId('microsoft.insights/workbooks', variables('wb_{k}')))"
        resources.append(
            {
                "type": "microsoft.insights/workbooks",
                "apiVersion": "2023-06-01",
                "name": f"[variables('wb_{b.key}')]",
                "location": "[parameters('location')]",
                "kind": "shared",
                "tags": {"hidden-title": b.title, "app": "codeguardian"},
                "properties": {
                    "displayName": b.title,
                    "serializedData": f"[{expr}]",
                    "version": "Notebook/1.0",
                    "sourceId": "[variables('appiId')]",
                    "category": "workbook",
                },
            }
        )
    resources.append(
        {
            "type": "Microsoft.OperationalInsights/queryPacks",
            "apiVersion": "2019-09-01",
            "name": "[parameters('queryPackName')]",
            "location": "[parameters('location')]",
            "tags": {"app": "codeguardian"},
            "properties": {},
        }
    )
    for b in books:
        for name, kql in b.queries.items():
            resources.append(
                {
                    "type": "Microsoft.OperationalInsights/queryPacks/queries",
                    "apiVersion": "2019-09-01",
                    "name": f"[concat(parameters('queryPackName'), '/', guid(resourceGroup().id, '{b.key}', '{name}'))]",
                    "dependsOn": [
                        "[resourceId('Microsoft.OperationalInsights/queryPacks', parameters('queryPackName'))]"
                    ],
                    "properties": {
                        "displayName": f"CodeGuardian {b.key} {name[3:]}"[:64],
                        "description": kql.splitlines()[0].lstrip("/ "),
                        "body": kql,
                        "related": {"categories": ["applications"], "resourceTypes": [APPI, LAW]},
                        "tags": {"labels": ["codeguardian", b.key]},
                    },
                }
            )
    outputs = {
        f"workbook_{k.replace('-', '_')}": {
            "type": "string",
            "value": f"[resourceId('microsoft.insights/workbooks', variables('wb_{k}'))]",
        }
        for k in DASHBOARDS
    }
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": params,
        "variables": variables,
        "resources": resources,
        "outputs": outputs,
    }


def build() -> list[Workbook]:
    uuid_seed = uuid.uuid5(uuid.NAMESPACE_URL, "codeguardian")  # stable ids => clean git diffs
    counter = iter(range(10**6))
    global _id

    def _stable_id():
        return str(uuid.uuid5(uuid_seed, str(next(counter))))

    _id = _stable_id  # noqa: F811
    books = [b() for b in BUILDERS]
    (HERE / "workbooks").mkdir(exist_ok=True)
    for b in books:
        (HERE / "workbooks" / f"{b.key}.workbook.json").write_text(json.dumps(b.document(), indent=2) + "\n")
        qdir = HERE / "queries" / b.key
        qdir.mkdir(parents=True, exist_ok=True)
        for old in qdir.glob("*.kql"):
            old.unlink()
        for name, kql in b.queries.items():
            (qdir / f"{name}.kql").write_text(kql + "\n")
    (HERE / "azuredeploy.json").write_text(json.dumps(arm_template(books), indent=2) + "\n")
    return books


if __name__ == "__main__":
    for b in build():
        print(f"{b.key}: {len(b.items)} items, {len(b.queries)} saved queries")
