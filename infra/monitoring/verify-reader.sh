#!/usr/bin/env bash
# Run while signed in AS THE REVIEWER (az login --tenant ... in a separate shell / Cloud Shell).
# Proves the dashboards load for a read-only user and that the user cannot change anything.
set -uo pipefail
RG=${RG:-rg-codeguardian-dev}
APPI=${APPI:-appi-codeguardian}
pass=0; fail=0
ok()  { echo "  PASS  $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }

echo "Signed in as: $(az account show --query user.name -o tsv)"
RG_ID=$(az group show -n "$RG" --query id -o tsv) || { echo "cannot read $RG"; exit 1; }

echo "1. Effective permissions on $RG (Microsoft.Authorization/permissions)"
PERMS=$(az rest --method get --url "https://management.azure.com$RG_ID/providers/Microsoft.Authorization/permissions?api-version=2022-04-01")
echo "$PERMS" | python3 -c '
import json, sys
p = json.load(sys.stdin)["value"]
acts = sorted({a for x in p for a in x["actions"]}); nots = sorted({a for x in p for a in x["notActions"]})
print("     actions:", acts); print("     notActions:", nots)
write = [a for a in acts if not a.endswith("/read") and "/read" not in a and a not in (
    "Microsoft.OperationalInsights/workspaces/search/action", "Microsoft.Support/*")]
sys.exit(1 if write else 0)' && ok "no write or delete actions" || bad "reviewer has more than read access"

echo "2. Workbooks are visible"
N=$(az resource list -g "$RG" --resource-type microsoft.insights/workbooks --query "length([?tags.app=='codeguardian'])" -o tsv)
[ "${N:-0}" -ge 5 ] && ok "$N CodeGuardian workbooks" || bad "expected 5 workbooks, saw ${N:-0}"

echo "3. Workbook queries run (App Insights query as the reviewer)"
APPID=$(az monitor app-insights component show -g "$RG" -a "$APPI" --query appId -o tsv)
ROWS=$(az monitor app-insights query --app "$APPID" --analytics-query \
  'traces | where tostring(customDimensions.event) == "scan completed" | count' --offset 7d \
  --query "tables[0].rows[0][0]" -o tsv 2>&1) && ok "scan completed events in last 7 days: $ROWS" || bad "query failed: $ROWS"

echo "4. A change is refused"
WB=$(az resource list -g "$RG" --resource-type microsoft.insights/workbooks --query "[0].id" -o tsv)
if OUT=$(az resource tag --ids "$WB" --tags reviewer-probe=1 -i 2>&1); then
  bad "tag write succeeded - remove extra roles from the reviewer"
else
  echo "$OUT" | grep -qi "AuthorizationFailed\|does not have authorization" && ok "write denied (AuthorizationFailed)" \
    || bad "unexpected error: $OUT"
fi
echo; echo "Result: $pass passed, $fail failed"; [ "$fail" -eq 0 ]
