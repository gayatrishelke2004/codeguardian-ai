"""Regenerate every dashboard artifact from the two builders.

    python infra/monitoring/build.py

Writes workbooks/, queries/, azuredeploy.json and grafana/dashboards/, grafana/azure/.
Commit the outputs: the deploy scripts use them as they are, without Python.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_grafana  # noqa: E402
import build_workbooks  # noqa: E402

if __name__ == "__main__":
    for b in build_workbooks.build():
        print(f"workbook  {b.key:18} {len(b.items):3} items  {len(b.queries):3} saved queries")
    for d in build_grafana.build():
        print(f"grafana   {d.key:18} {len(d.panels):3} panels")
    print("grafana   agent-performance (Azure Monitor) -> grafana/azure/agent-performance.json")
