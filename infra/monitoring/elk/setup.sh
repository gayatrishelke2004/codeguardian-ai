#!/usr/bin/env bash
# One-shot ELK setup (run by the elk-setup compose service; safe to re-run).
#   1. Elasticsearch: ILM policy + index template for codeguardian-logs-*
#   2. Kibana: data view, saved searches and the "CodeGuardian - Logs (ELK)" dashboard
set -euo pipefail
ES="${ES_URL:-http://elasticsearch:9200}"
KB="${KIBANA_URL:-http://kibana:5601}"
DIR="$(cd "$(dirname "$0")" && pwd)"

wait_for() {  # wait_for <name> <command...>
  local name="$1"; shift
  for _ in $(seq 1 120); do
    if "$@" >/dev/null 2>&1; then echo "$name is up"; return 0; fi
    sleep 5
  done
  echo "timed out waiting for $name" >&2; return 1
}

wait_for Elasticsearch curl -fs "$ES/_cluster/health?wait_for_status=yellow&timeout=5s"
curl -fsS -X PUT "$ES/_ilm/policy/codeguardian-logs" -H 'content-type: application/json' \
  --data-binary @"$DIR/elasticsearch/ilm-policy.json"; echo
curl -fsS -X PUT "$ES/_index_template/codeguardian-logs" -H 'content-type: application/json' \
  --data-binary @"$DIR/elasticsearch/index-template.json"; echo

# Kibana is best-effort: Logstash waits for this script, so a Kibana problem must not stop log ingestion.
# /api/status answers 200 only when Kibana is available.
if wait_for Kibana curl -fs "$KB/api/status" \
   && curl -fsS -X POST "$KB/api/saved_objects/_import?overwrite=true" -H 'kbn-xsrf: true' \
        --form file=@"$DIR/kibana/saved-objects.ndjson"; then
  echo; echo "ELK ready: http://localhost:5601/app/dashboards#/view/codeguardian-logs-dashboard"
else
  echo "Kibana objects not imported; re-run: docker compose ... run --rm elk-setup" >&2
fi
