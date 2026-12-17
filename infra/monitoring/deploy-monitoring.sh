#!/usr/bin/env bash
# Deploy (or redeploy into a new environment) the CodeGuardian dashboards.
#
#   bash infra/monitoring/deploy-monitoring.sh                 # 5 Azure Workbooks + query pack (saved queries)
#   GRAFANA=1 bash infra/monitoring/deploy-monitoring.sh       # + Azure Managed Grafana with Agent Performance
#
# Needs: az login, the resources from infra/deploy.sh (App Insights + Log Analytics in $RG).
# Everything is idempotent: workbook names are guid(resourceGroup, key), so a re-run updates in place.
set -euo pipefail

RG=${RG:-rg-codeguardian-dev}
APPI=${APPI:-appi-codeguardian}
LAW=${LAW:-law-codeguardian}
SUFFIX=${SUFFIX:-$(echo -n "$(az account show --query id -o tsv)$RG" | sha1sum | cut -c1-6)}
AMG=${AMG:-amg-codeguard$SUFFIX}
HERE=$(cd "$(dirname "$0")" && pwd)

echo "==> Workbooks + saved queries -> $RG"
az deployment group create -g "$RG" -n codeguardian-monitoring --template-file "$HERE/azuredeploy.json" \
  --parameters appInsightsName="$APPI" workspaceName="$LAW" \
  --query "properties.outputs" -o json | python3 -c '
import json, sys
for k, v in json.load(sys.stdin).items():
    print(f"   {k:32} https://portal.azure.com/#@/resource{v[\"value\"]}/workbook")'

if [ "${GRAFANA:-0}" = "1" ]; then
  echo "==> Azure Managed Grafana $AMG (stretch goal)"
  az extension add --name amg --upgrade -y >/dev/null
  if ! az grafana show -g "$RG" -n "$AMG" -o none 2>/dev/null; then
    # creates a system-assigned identity and grants it Monitoring Reader on the subscription
    az grafana create -g "$RG" -n "$AMG" -l "$(az group show -n "$RG" --query location -o tsv)" -o none
  fi
  APPI_ID=$(az monitor app-insights component show -g "$RG" -a "$APPI" --query id -o tsv)
  # least privilege alternative to the subscription-wide grant: Monitoring Reader on this resource group only
  GID=$(az grafana show -g "$RG" -n "$AMG" --query identity.principalId -o tsv)
  az role assignment create --assignee-object-id "$GID" --assignee-principal-type ServicePrincipal \
    --role "Monitoring Reader" --scope "$(az group show -n "$RG" --query id -o tsv)" -o none 2>/dev/null || true
  # the signed-in user needs Grafana Admin to import
  ME=$(az ad signed-in-user show --query id -o tsv)
  az role assignment create --assignee "$ME" --role "Grafana Admin" \
    --scope "$(az grafana show -g "$RG" -n "$AMG" --query id -o tsv)" -o none 2>/dev/null || true
  TMP=$(mktemp)
  sed "s#__APPI_ID__#$APPI_ID#g" "$HERE/grafana/azure/agent-performance.json" > "$TMP"
  az grafana folder create -g "$RG" -n "$AMG" --title CodeGuardian -o none 2>/dev/null || true
  az grafana dashboard import -g "$RG" -n "$AMG" --folder CodeGuardian --overwrite true --definition "$TMP" -o none
  rm -f "$TMP"
  echo "   $(az grafana show -g "$RG" -n "$AMG" --query properties.endpoint -o tsv)/d/cg-agent-performance-azmon"
fi
