#!/usr/bin/env bash
# Stop paying after the demo: either scale apps to zero or delete everything.
#   bash infra/teardown.sh stop     # min replicas 0 (keeps data)
#   bash infra/teardown.sh delete   # deletes the whole resource group
set -euo pipefail
RG=${RG:-rg-codeguardian-dev}
case "${1:-stop}" in
  stop)
    for app in $(az containerapp list -g "$RG" --query [].name -o tsv); do
      az containerapp update -g "$RG" -n "$app" --min-replicas 0 -o none && echo "scaled $app to zero"
    done ;;
  delete) az group delete -n "$RG" --yes --no-wait && echo "deleting $RG" ;;
esac
