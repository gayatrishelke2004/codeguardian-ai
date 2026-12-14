"""Measure precision / recall / F1 against the seeded ground truth.

    python -m evaluation.evaluate                          # scan evaluation/seeded_repo now
    python -m evaluation.evaluate --report path/report.json --label prompt-v2-topk6
    python -m evaluation.evaluate --pr-tests               # PR decision accuracy on the 10-PR test set

A reported finding matches a seeded defect when the file is the same, the line is within
+/-2 and the category matches. Results are appended to evaluation/results.csv so prompt
versions and retrieval settings can be compared (section 8.3).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import time
import uuid
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).parent
os.environ.setdefault("GITHUB_DRY_RUN", "1")  # evaluation never posts to GitHub
TOLERANCE = 2


def load_truth(path: Path = HERE / "ground_truth.csv") -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return [{**r, "line": int(r["line"])} for r in csv.DictReader(fh)]


def match(findings: list[dict], truth: list[dict]) -> dict:
    used, tp, matched_truth = set(), [], set()
    for t in truth:
        best = None
        for i, f in enumerate(findings):
            if i in used or f["file_path"] != t["file"] or f["category"] != t["category"]:
                continue
            d = abs(f["start_line"] - t["line"])
            if d <= TOLERANCE and (best is None or d < best[1]):
                best = (i, d)
        if best:
            used.add(best[0])
            matched_truth.add(t["id"])
            tp.append((t, findings[best[0]]))
    fps = [f for i, f in enumerate(findings) if i not in used]
    fns = [t for t in truth if t["id"] not in matched_truth]
    p = len(tp) / len(findings) if findings else 0.0
    r = len(tp) / len(truth) if truth else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    by_cat = {}
    for cat in sorted({t["category"] for t in truth}):
        total = sum(1 for t in truth if t["category"] == cat)
        hit = sum(1 for t, _ in tp if t["category"] == cat)
        by_cat[cat] = round(hit / total, 3)
    sev_ok = sum(1 for t, f in tp if t["severity"] == f["severity"])
    return {
        "precision": round(p, 3),
        "recall": round(r, 3),
        "f1": round(f1, 3),
        "false_positive_rate": round(len(fps) / len(findings), 3) if findings else 0.0,
        "recall_by_category": by_cat,
        "severity_agreement": round(sev_ok / len(tp), 3) if tp else 0.0,
        "tp": len(tp),
        "fp": len(fps),
        "fn": len(fns),
        "reported": len(findings),
        "false_positives": [f"{f['file_path']}:{f['start_line']} {f['title']}" for f in fps],
        "missed": [f"{t['id']} {t['file']}:{t['line']} {t['description']}" for t in fns],
    }


def run_scan(repo: Path) -> tuple[dict, float]:
    from services.orchestrator.graph import build_graph

    scan_id = "eval-" + uuid.uuid4().hex[:10]
    t0 = time.time()
    final = build_graph().invoke(
        {"scan_id": scan_id, "repo": str(repo), "ref": "main", "mode": "full"}, {"configurable": {"thread_id": scan_id}}
    )
    if final.get("errors"):
        raise SystemExit(f"scan failed: {final['errors']}")
    report = json.loads(Path(final["report_links"]["report.json"]).read_text(encoding="utf-8"))
    return report, time.time() - t0


def report_validity(report: dict, repo: Path) -> float:
    """Share of findings whose file, lines and evidence really exist (target 100%)."""
    import re

    ok = 0
    for f in report["findings"]:
        p = repo / f["file_path"]
        if not p.is_file():
            continue
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        window = " ".join(lines[max(0, f["start_line"] - 3) : f["end_line"] + 2])
        norm = lambda s: re.sub(r"\s+", " ", s).strip()  # noqa: E731
        evidence = f["evidence"].splitlines()[0]
        if f.get("cwe") == "CWE-798":  # published secrets are masked: compare the part before the value
            evidence = re.split(r"""['"]""", evidence)[0]
        if 1 <= f["start_line"] <= len(lines) and norm(evidence) in norm(window):
            ok += 1
    return round(ok / len(report["findings"]), 3) if report["findings"] else 1.0


def pr_tests() -> dict:
    """10-PR decision test set: (changed files, expected decision), run in PR mode against the seeded repo."""
    from services.orchestrator.graph import build_graph

    cases = json.loads((HERE / "pr_test_cases.json").read_text(encoding="utf-8"))
    graph = build_graph()
    results = []
    for c in cases:
        scan_id = "prtest-" + uuid.uuid4().hex[:8]
        t0 = time.time()
        final = graph.invoke(
            {
                "scan_id": scan_id,
                "repo": str(HERE / c.get("repo", "seeded_repo")),
                "ref": "main",
                "mode": "pr",
                "pr_number": 1,
                "head_sha": "local",
                "repo_full_name": "local/eval",
                "requested_files": c["files"],
            },
            {"configurable": {"thread_id": scan_id}},
        )
        got = "block" if final.get("decision") == "block" else "approve"
        results.append(
            {
                "name": c["name"],
                "expected": c["expected"],
                "got": got,
                "ok": got == c["expected"],
                "seconds": round(time.time() - t0, 1),
            }
        )
    acc = sum(r["ok"] for r in results) / len(results)
    return {
        "pr_decision_accuracy": round(acc, 3),
        "cases": results,
        "max_latency_s": max(r["seconds"] for r in results),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", help="evaluate an existing report.json instead of scanning")
    ap.add_argument("--repo", default=str(HERE / "seeded_repo"))
    ap.add_argument("--label", default="baseline")
    ap.add_argument("--pr-tests", action="store_true")
    a = ap.parse_args()

    if a.pr_tests:
        print(json.dumps(pr_tests(), indent=2))
        return
    repo = Path(a.repo)
    if a.report:
        report, seconds = json.loads(Path(a.report).read_text(encoding="utf-8")), 0.0
    else:
        report, seconds = run_scan(repo)
    m = match(report["findings"], load_truth())
    vuln_recall = m["recall_by_category"].get("vulnerability", 0)
    m |= {
        "report_validity": report_validity(report, repo),
        "seconds": round(seconds, 1),
        "label": a.label,
        "model": report["executive_summary"]["model"],
    }
    print(json.dumps(m, indent=2))
    targets = {
        "recall >= 0.80": m["recall"] >= 0.8,
        "vulnerability recall >= 0.90": vuln_recall >= 0.9,
        "precision >= 0.80": m["precision"] >= 0.8,
        "false positives <= 20%": m["false_positive_rate"] <= 0.2,
        "report validity = 100%": m["report_validity"] == 1.0,
    }
    print("\nSuccess criteria:")
    for k, ok in targets.items():
        print(f"  [{'PASS' if ok else 'FAIL'}] {k}")
    out = HERE / "results.csv"
    new = not out.exists()
    with out.open("a", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(
                [
                    "timestamp",
                    "label",
                    "model",
                    "precision",
                    "recall",
                    "f1",
                    "fp_rate",
                    "vuln_recall",
                    "report_validity",
                    "seconds",
                ]
            )
        w.writerow(
            [
                datetime.now().isoformat(timespec="seconds"),
                a.label,
                m["model"],
                m["precision"],
                m["recall"],
                m["f1"],
                m["false_positive_rate"],
                vuln_recall,
                m["report_validity"],
                m["seconds"],
            ]
        )


if __name__ == "__main__":
    main()
