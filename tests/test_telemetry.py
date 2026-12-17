"""Dashboard telemetry: flat App Insights dimensions, Prometheus metrics, LLM token capture."""

from __future__ import annotations

import json
import logging

import pytest
from prometheus_client import REGISTRY

from common import telemetry
from common.logging import _JsonFormatter, correlation_id, log_event


def _value(name: str, **labels) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record):
        self.records.append(record)


@pytest.fixture
def captured():
    h = _Capture()
    lg = logging.getLogger("codeguardian.test-telemetry")
    lg.addHandler(h)
    lg.setLevel(logging.INFO)
    yield lg, h
    lg.removeHandler(h)


def test_log_event_fields_are_flat_otel_safe_attributes(captured):
    lg, h = captured
    correlation_id.set("scan-123")
    log_event(lg, "scan completed", decision="block", seconds=12.5, errors=["a", "b"], name="clash", pr=None)
    rec = h.records[-1]
    # every field is a top-level attribute with a primitive type (what OpenTelemetry keeps)
    assert rec.event == "scan completed" and rec.scan_id == "scan-123"
    assert rec.decision == "block" and rec.seconds == 12.5
    assert json.loads(rec.errors) == ["a", "b"]
    assert rec.cg_name == "clash"  # LogRecord's own attribute names are prefixed, not overwritten
    assert rec.pr == ""
    for k in rec.cg_keys:
        assert isinstance(getattr(rec, k), (str, bool, int, float))
    # stdout JSON still shows the original names
    out = json.loads(_JsonFormatter().format(rec))
    assert out["decision"] == "block" and out["name"] == "clash" and out["scan_id"] == "scan-123"


def test_otel_logging_handler_keeps_dimensions(captured):
    sdk_logs = pytest.importorskip("opentelemetry.sdk._logs")
    export = pytest.importorskip("opentelemetry.sdk._logs.export")
    try:
        from opentelemetry.sdk._logs.export import InMemoryLogRecordExporter as Mem
    except ImportError:  # older SDK name
        from opentelemetry.sdk._logs.export import InMemoryLogExporter as Mem
    exporter = Mem()
    provider = sdk_logs.LoggerProvider()
    provider.add_log_record_processor(export.SimpleLogRecordProcessor(exporter))
    lg, _ = captured
    otel = sdk_logs.LoggingHandler(logger_provider=provider)
    lg.addHandler(otel)
    try:
        log_event(lg, "llm call", agent="scanner-agent", total_tokens=321, errors=[1])
    finally:
        lg.removeHandler(otel)
    data = exporter.get_finished_logs()[-1]
    attrs = dict(getattr(data, "log_record", data).attributes)
    assert attrs["event"] == "llm call" and attrs["total_tokens"] == 321 and attrs["agent"] == "scanner-agent"
    assert attrs["errors"] == "[1]"


def test_record_scan_updates_prometheus_series():
    before = _value("codeguardian_scans_total", repo="o/r", mode="pr", decision="block", status="completed")
    gate_before = _value("codeguardian_pr_gate_decisions_total", repo="o/r", decision="block")
    telemetry.record_scan(
        repo="o/r", mode="pr", decision="block", status="completed", seconds=42, counts={"critical": 2, "minor": 0}
    )
    assert _value("codeguardian_scans_total", repo="o/r", mode="pr", decision="block", status="completed") == before + 1
    assert _value("codeguardian_pr_gate_decisions_total", repo="o/r", decision="block") == gate_before + 1
    assert _value("codeguardian_findings_total", repo="o/r", severity="critical") >= 2
    assert _value("codeguardian_scan_duration_seconds_count", repo="o/r", mode="pr") >= 1


def test_llm_callback_counts_tokens():
    from langchain_core.messages import AIMessage
    from langchain_core.outputs import ChatGeneration, LLMResult

    cb = telemetry.llm_callbacks("chat")[0]
    agent = telemetry.service_name()
    before = _value("codeguardian_llm_tokens_total", agent=agent, model="chat", kind="prompt")
    msg = AIMessage(content="x", usage_metadata={"input_tokens": 100, "output_tokens": 20, "total_tokens": 120})
    cb.on_chat_model_start({}, [[]], run_id="r1")
    cb.on_llm_end(LLMResult(generations=[[ChatGeneration(message=msg)]]), run_id="r1")
    assert _value("codeguardian_llm_tokens_total", agent=agent, model="chat", kind="prompt") == before + 100
    cb.on_llm_error(RuntimeError("Error code: 429 - RateLimitReached"), run_id="r2")
    assert _value("codeguardian_llm_calls_total", agent=agent, model="chat", outcome="throttled") >= 1


def test_usage_falls_back_to_llm_output():
    from langchain_core.outputs import LLMResult

    r = LLMResult(generations=[], llm_output={"token_usage": {"prompt_tokens": 7, "completion_tokens": 3}})
    assert telemetry.usage_from_result(r) == (7, 3)


def test_http_middleware_and_agent_metrics():
    from fastapi.testclient import TestClient

    from common.a2a import build_agent_app

    app = build_agent_app("metrics-test-agent", "t", {"echo": lambda p: p, "boom": lambda p: 1 / 0})
    c = TestClient(app)
    assert c.get("/health").status_code == 200
    assert _value("codeguardian_http_requests_total", method="GET", route="/health", status="200") >= 1
    for skill in ("echo", "boom"):
        body = {
            "jsonrpc": "2.0",
            "id": "1",
            "method": "message/send",
            "params": {"message": {"contextId": "s1", "parts": [{"kind": "data", "data": {"skill": skill}}]}},
        }
        c.post("/", json=body)
    assert _value("codeguardian_agent_calls_total", agent="metrics-test-agent", skill="echo", outcome="ok") == 1
    assert _value("codeguardian_agent_calls_total", agent="metrics-test-agent", skill="boom", outcome="error") == 1
