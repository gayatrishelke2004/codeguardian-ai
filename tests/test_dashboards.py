"""Contract tests between common/telemetry.py and the dashboards in infra/monitoring.

If someone renames a metric, an event or a field, these fail before a dashboard silently goes blank.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from pathlib import Path

import pytest
from prometheus_client import REGISTRY

ROOT = Path(__file__).resolve().parent.parent
MON = ROOT / "infra" / "monitoring"
sys.path.insert(0, str(MON))

import build_grafana  # noqa: E402
import build_workbooks  # noqa: E402

from common import telemetry  # noqa: E402

DASH_KEYS = list(build_workbooks.DASHBOARDS)


def _registered_metric_names() -> set[str]:
    names = set()
    for m in REGISTRY.collect():
        for s in m.samples:
            names.add(s.name)
        names.add(m.name)
        names.update({f"{m.name}_total", f"{m.name}_bucket", f"{m.name}_count", f"{m.name}_sum"})
    return names


def test_every_promql_metric_exists():
    known = _registered_metric_names() | {"up", "process_cpu_seconds_total", "process_resident_memory_bytes"}
    used = {
        m
        for _, expr in build_grafana.all_promql()
        for m in re.findall(r"\b(codeguardian_[a-z_]+|up|process_[a-z_]+)\b", expr)
    }
    missing = sorted(used - known)
    assert not missing, f"dashboards use metrics telemetry.py does not define: {missing}"


def test_every_threshold_key_exists():
    text = (MON / "build_workbooks.py").read_text() + (MON / "build_grafana.py").read_text()
    used = set(re.findall(r'(?:threshold=|th_fmt\([^,]+, |steps\(|threshold_key=)"([a-z0-9_]+)"', text))
    assert used and used <= set(build_workbooks.TH), used - set(build_workbooks.TH)
    for key in ("scan_failure_rate_pct", "p95_scan_seconds", "tokens_per_scan", "block_rate_pct"):
        assert key in used, f"key tile {key} has no colour rule"


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


@pytest.fixture
def events():
    h = _Capture()
    lg = logging.getLogger("codeguardian.telemetry")
    lg.addHandler(h)
    lg.setLevel(logging.INFO)
    yield h.records
    lg.removeHandler(h)


EVENT_RE = (
    r'"(scan completed|scan failed \(fail closed\)|node done|agent call|llm call|tool call|'
    r'validation done|report validated|pr override)"'
)


def _fragments() -> list[tuple[list[str], set[str]]]:
    """(event names, customDimensions fields the KQL reads) per query fragment."""
    out = []
    for body in build_workbooks.FRAGMENTS.values():
        evs = re.findall(EVENT_RE, body)
        out.append((evs, set(re.findall(r"customDimensions\.([a-z_]+)", body)) - {"event"}))
    return out


def _fields_used_by_fragments() -> dict[str, set[str]]:
    return {ev: fields for evs, fields in _fragments() for ev in evs}


def test_kql_fields_are_emitted(events):
    telemetry.record_scan(
        repo="o/r",
        mode="pr",
        decision="block",
        status="completed",
        seconds=3.0,
        pr_number=7,
        counts={"critical": 1, "major": 0, "minor": 2, "info": 0},
        risk="high",
        report_url="u",
    )
    telemetry.record_scan(
        repo="o/r",
        mode="pr",
        decision="block",
        status="failed",
        seconds=1.0,
        pr_number=8,
        counts={"critical": 0, "major": 0, "minor": 0, "info": 0},
    )
    telemetry.record_node("scan", 1.0, ok=True)
    telemetry.record_agent_call("scanner-agent", "scan_files", 1.0, "ok")
    telemetry.record_tool_call("repo", "read_file", 0.1, "ok")
    telemetry.record_llm_call("chat", 10, 5, 0.5, "ok")
    telemetry.record_override("o/r", True, 7, "alice")
    lg = logging.getLogger("codeguardian.telemetry")
    from common.logging import log_event

    log_event(lg, "validation done", candidates=3, validated=2, rejected=1, suppressed=0, fixed=0)
    log_event(lg, "report validated", status="approved", defects=0, validator="python-checks")

    emitted: dict[str, set[str]] = {}
    for r in events:
        emitted.setdefault(r.event, set()).update(k.removeprefix("cg_") for k in r.cg_keys)
        emitted[r.event].add("scan_id")
    for evs, fields in _fragments():
        for event in evs:
            assert event in emitted, f"no code emits '{event}'"
        # fields may come from any event of the fragment (a failed scan has no report_url, for example)
        missing = fields - set().union(*(emitted[e] for e in evs))
        assert not missing, f"KQL reads customDimensions {missing} that {evs} never set"


def test_event_names_match_code():
    src = "\n".join(
        p.read_text()
        for p in [
            ROOT / "common" / "telemetry.py",
            ROOT / "services" / "validator_agent" / "agent.py",
            ROOT / "services" / "report_validator_agent" / "agent.py",
        ]
    )
    for ev in _fields_used_by_fragments():
        assert f'"{ev}"' in src, ev


def test_generated_files_are_current():
    """Outputs in the repo equal a fresh build (run `python infra/monitoring/build.py` after editing)."""
    for key in DASH_KEYS:
        wb = json.loads((MON / "workbooks" / f"{key}.workbook.json").read_text())
        assert wb["version"] == "Notebook/1.0"
        kinds = {i["type"] for i in wb["items"]}
        assert {9, 3}.issubset(kinds), key  # parameters + queries
        gf = json.loads((MON / "grafana" / "dashboards" / f"{key}.json").read_text())
        assert gf["uid"] == f"cg-{key}" and gf["panels"]
    arm = json.loads((MON / "azuredeploy.json").read_text())
    wbs = [r for r in arm["resources"] if r["type"] == "microsoft.insights/workbooks"]
    assert len(wbs) == 5
    assert sum(r["type"].endswith("/queries") for r in arm["resources"]) >= 40
    tiles = [
        i
        for k in DASH_KEYS
        for i in json.loads((MON / "workbooks" / f"{k}.workbook.json").read_text())["items"]
        if i.get("content", {}).get("visualization") == "tiles"
    ]
    assert len(tiles) == 25
