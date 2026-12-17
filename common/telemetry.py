"""Dashboard metrics, emitted two ways from one call site.

* Prometheus: counters and histograms served on http://<service>:$METRICS_PORT/metrics
  (default 9464; never on the app's ingress port, so the public orchestrator does not expose it).
  Scraped by Prometheus in docker compose and read by Grafana.
* Application Insights: every record_* helper also writes a structured log event whose fields land
  as flat customDimensions on the `traces` table. The Azure Workbooks query those with KQL.

Event names (customDimensions.event) used by the workbooks:
  scan completed | scan failed (fail closed) | node done | agent call | llm call | tool call
  validation done | report validated | gate published | pr override
"""

from __future__ import annotations

import logging as _logging
import os
import threading
import time
from typing import Any

try:  # optional at import time so unit tests and tools still run without it
    from prometheus_client import Counter, Histogram, start_http_server

    _PROM = True
except ImportError:  # pragma: no cover
    _PROM = False

_lock = threading.Lock()
_server_started = False

DURATION_BUCKETS = (1, 2, 5, 10, 20, 30, 45, 60, 90, 120, 180, 300, 600)
FAST_BUCKETS = (0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 30, 60, 120)


class _Noop:
    def labels(self, *a, **k):
        return self

    def inc(self, *a, **k):
        pass

    def observe(self, *a, **k):
        pass


def _counter(name, doc, labels):
    return Counter(name, doc, labels) if _PROM else _Noop()


def _hist(name, doc, labels, buckets):
    return Histogram(name, doc, labels, buckets=buckets) if _PROM else _Noop()


SCANS = _counter("codeguardian_scans_total", "Scans finished", ["repo", "mode", "decision", "status"])
SCAN_DURATION = _hist("codeguardian_scan_duration_seconds", "End-to-end scan time", ["repo", "mode"], DURATION_BUCKETS)
NODE_DURATION = _hist("codeguardian_node_duration_seconds", "LangGraph node time", ["node"], FAST_BUCKETS)
NODE_FAILURES = _counter("codeguardian_node_failures_total", "LangGraph node failures", ["node"])
AGENT_CALLS = _counter("codeguardian_agent_calls_total", "A2A skill calls handled", ["agent", "skill", "outcome"])
AGENT_DURATION = _hist("codeguardian_agent_call_duration_seconds", "A2A skill time", ["agent", "skill"], FAST_BUCKETS)
LLM_CALLS = _counter("codeguardian_llm_calls_total", "LLM calls", ["agent", "model", "outcome"])
LLM_TOKENS = _counter("codeguardian_llm_tokens_total", "LLM tokens", ["agent", "model", "kind"])
LLM_DURATION = _hist("codeguardian_llm_call_duration_seconds", "LLM call latency", ["agent", "model"], FAST_BUCKETS)
TOOL_CALLS = _counter("codeguardian_tool_calls_total", "MCP tool calls", ["server", "tool", "outcome"])
TOOL_DURATION = _hist("codeguardian_tool_call_duration_seconds", "MCP tool time", ["server", "tool"], FAST_BUCKETS)
FINDINGS = _counter("codeguardian_findings_total", "Validated findings in finished scans", ["repo", "severity"])
VALIDATOR = _counter("codeguardian_validator_findings_total", "Validator input and outcomes", ["outcome"])
REPORT_VALIDATIONS = _counter("codeguardian_report_validations_total", "Report validator verdicts", ["status"])
GATE = _counter("codeguardian_pr_gate_decisions_total", "PR gate decisions", ["repo", "decision"])
OVERRIDES = _counter("codeguardian_pr_overrides_total", "Human overrides of blocked PRs", ["repo", "approved"])
HTTP_REQUESTS = _counter("codeguardian_http_requests_total", "HTTP requests", ["method", "route", "status"])
HTTP_DURATION = _hist("codeguardian_http_request_duration_seconds", "HTTP latency", ["method", "route"], FAST_BUCKETS)
LOG_ERRORS = _counter("codeguardian_log_records_total", "Warning and error log records", ["logger", "level"])

_log = _logging.getLogger("codeguardian.telemetry")


def service_name() -> str:
    return os.environ.get("OTEL_SERVICE_NAME", "codeguardian")


def start_metrics_server() -> None:
    """Serve /metrics on $METRICS_PORT once per process (set METRICS_PORT=0 or empty to disable)."""
    global _server_started
    port = os.environ.get("METRICS_PORT", "")
    if not _PROM or not port or port == "0":
        return
    with _lock:
        if _server_started:
            return
        try:
            start_http_server(int(port))
            _server_started = True
        except OSError as exc:  # port taken (e.g. two processes in one container): metrics off, app keeps running
            _log.warning("metrics server not started on %s: %s", port, exc)


class ErrorCountingHandler(_logging.Handler):
    """Counts WARNING+ records so Grafana can chart errors per service without a log backend."""

    def __init__(self):
        super().__init__(level=_logging.WARNING)

    def emit(self, record: _logging.LogRecord) -> None:
        try:
            LOG_ERRORS.labels(record.name, record.levelname).inc()
        except Exception:  # pragma: no cover
            pass


def _event(msg: str, **fields: Any) -> None:
    from common.logging import log_event  # local import: logging imports this module

    log_event(_log, msg, **fields)


def repo_label(repo_full_name: str | None, repo: str | None) -> str:
    name = repo_full_name or repo or "unknown"
    return name.rstrip("/").replace("\\", "/")[-120:]


# ------------------------------------------------------------------ record helpers
def record_scan(
    *,
    repo: str,
    mode: str,
    decision: str,
    status: str,
    seconds: float | None,
    pr_number: int | None = None,
    counts: dict | None = None,
    **extra: Any,
) -> None:
    SCANS.labels(repo, mode, decision or "none", status).inc()
    if seconds is not None:
        SCAN_DURATION.labels(repo, mode).observe(seconds)
    if mode == "pr":
        GATE.labels(repo, decision or "none").inc()
    for sev, n in (counts or {}).items():
        if n:
            FINDINGS.labels(repo, str(sev)).inc(n)
    msg = "scan completed" if status != "failed" else "scan failed (fail closed)"
    _event(
        msg,
        repo=repo,
        mode=mode,
        decision=decision,
        status=status,
        seconds=seconds,
        pr=pr_number,
        **{f"sev_{k}": v for k, v in (counts or {}).items()},
        **extra,
    )


def record_node(node: str, seconds: float, ok: bool) -> None:
    NODE_DURATION.labels(node).observe(seconds)
    if not ok:
        NODE_FAILURES.labels(node).inc()
    _event("node done", node=node, seconds=round(seconds, 3), ok=ok)


def record_agent_call(agent: str, skill: str, seconds: float, outcome: str) -> None:
    AGENT_CALLS.labels(agent, skill, outcome).inc()
    AGENT_DURATION.labels(agent, skill).observe(seconds)
    _event("agent call", agent=agent, skill=skill, seconds=round(seconds, 3), outcome=outcome)


def record_tool_call(server: str, tool: str, seconds: float, outcome: str) -> None:
    TOOL_CALLS.labels(server, tool, outcome).inc()
    TOOL_DURATION.labels(server, tool).observe(seconds)
    _event("tool call", server=server, tool=tool, seconds=round(seconds, 3), outcome=outcome)


def record_llm_call(model: str, prompt_tokens: int, completion_tokens: int, seconds: float, outcome: str) -> None:
    agent = service_name()
    LLM_CALLS.labels(agent, model, outcome).inc()
    LLM_DURATION.labels(agent, model).observe(seconds)
    if prompt_tokens:
        LLM_TOKENS.labels(agent, model, "prompt").inc(prompt_tokens)
    if completion_tokens:
        LLM_TOKENS.labels(agent, model, "completion").inc(completion_tokens)
    _event(
        "llm call",
        agent=agent,
        model=model,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=prompt_tokens + completion_tokens,
        seconds=round(seconds, 3),
        outcome=outcome,
    )


def record_validation(candidates: int, validated: int, rejected: int, suppressed: int, fixed: int) -> None:
    for outcome, n in (
        ("candidates", candidates),
        ("validated", validated),
        ("rejected", rejected),
        ("suppressed", suppressed),
        ("fixed", fixed),
    ):
        if n:
            VALIDATOR.labels(outcome).inc(n)


def record_report_validation(status: str) -> None:
    REPORT_VALIDATIONS.labels(status).inc()


def record_override(repo: str, approved: bool, pr_number: int | None, user: str | None) -> None:
    OVERRIDES.labels(repo, str(approved).lower()).inc()
    _event("pr override", repo=repo, approved=approved, pr=pr_number, user=user)


# ------------------------------------------------------------------ HTTP middleware
def instrument_app(app) -> None:
    """Request count + latency per route template for a FastAPI app (/metrics itself is not served here)."""

    @app.middleware("http")
    async def _metrics(request, call_next):
        t0 = time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            route = getattr(request.scope.get("route"), "path", None) or "unmatched"
            HTTP_REQUESTS.labels(request.method, route, str(status)).inc()
            HTTP_DURATION.labels(request.method, route).observe(time.perf_counter() - t0)


# ------------------------------------------------------------------ LLM token callback
def llm_callbacks(model: str) -> list:
    try:
        from langchain_core.callbacks import BaseCallbackHandler
    except ImportError:  # pragma: no cover
        return []

    class LLMUsageCallback(BaseCallbackHandler):
        """Records tokens, latency and outcome for every chat-model call (structured output included)."""

        def __init__(self):
            self._t0: dict = {}

        def on_chat_model_start(self, serialized, messages, *, run_id, **kw):
            self._t0[run_id] = time.perf_counter()

        def on_llm_start(self, serialized, prompts, *, run_id, **kw):
            self._t0[run_id] = time.perf_counter()

        def on_llm_end(self, response, *, run_id, **kw):
            secs = time.perf_counter() - self._t0.pop(run_id, time.perf_counter())
            p, c = usage_from_result(response)
            record_llm_call(model, p, c, secs, "ok")

        def on_llm_error(self, error, *, run_id, **kw):
            secs = time.perf_counter() - self._t0.pop(run_id, time.perf_counter())
            text = f"{type(error).__name__} {error}"
            outcome = "throttled" if ("429" in text or "RateLimit" in text) else "error"
            record_llm_call(model, 0, 0, secs, outcome)

    return [LLMUsageCallback()]


def usage_from_result(response) -> tuple[int, int]:
    """(prompt, completion) tokens from a LangChain LLMResult."""
    prompt = completion = 0
    for gens in getattr(response, "generations", None) or []:
        for g in gens:
            um = getattr(getattr(g, "message", None), "usage_metadata", None) or {}
            prompt += int(um.get("input_tokens") or 0)
            completion += int(um.get("output_tokens") or 0)
    if not (prompt or completion):
        tu = (getattr(response, "llm_output", None) or {}).get("token_usage") or {}
        prompt = int(tu.get("prompt_tokens") or 0)
        completion = int(tu.get("completion_tokens") or 0)
    return prompt, completion
