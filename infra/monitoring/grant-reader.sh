#!/usr/bin/env bash
# Give a reviewer read-only access to the dashboards (step 6).
#
#   bash infra/monitoring/grant-reader.sh reviewer@contoso.com
#
# Monitoring Reader on the resource group = open workbooks, run their queries, see metrics; no changes.
# If Azure Managed Grafana exists, also Grafana Viewer on it.
set -euo pipefail
REVIEWER=${1:?usage: grant-reader.sh <reviewer UPN, email or object id>}
RG=${RG:-rg-codeguardian-dev}
SUFFIX=${SUFFIX:-$(echo -n "$(az account show --query id -o tsv)$RG" | sha1sum | cut -c1-6)}
AMG=${AMG:-amg-codeguard$SUFFIX}

RG_ID=$(az group show -n "$RG" --query id -o tsv)
az role assignment create --assignee "$REVIEWER" --role "Monitoring Reader" --scope "$RG_ID" -o none
echo "Monitoring Reader on $RG -> $REVIEWER"
if az grafana show -g "$RG" -n "$AMG" -o none 2>/dev/null; then
  az role assignment create --assignee "$REVIEWER" --role "Grafana Viewer" \
    --scope "$(az grafana show -g "$RG" -n "$AMG" --query id -o tsv)" -o none
  echo "Grafana Viewer on $AMG -> $REVIEWER"
fi
az role assignment list --assignee "$REVIEWER" --all --query "[].{role:roleDefinitionName, scope:scope}" -o table
echo
echo "Now sign in as the reviewer (InPrivate window), open each workbook, and run verify-reader.sh as that user."
