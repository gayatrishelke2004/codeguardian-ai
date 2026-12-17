#!/usr/bin/env bash
# CodeGuardian AI - repeatable Azure deployment (Phase 1 + Phase 12).
#
# Run from the repository root in Azure Cloud Shell (bash), WSL or Git Bash, after `az login`:
#   export GITHUB_WEBHOOK_SECRET=...  GITHUB_APP_ID=...  GITHUB_INSTALLATION_ID=...
#   export GITHUB_PRIVATE_KEY_FILE=./codeguardian.private-key.pem
#   export CHAT_MODEL=<chat model name>  CHAT_MODEL_VERSION=<version>        # per your quota/region
#   export EMBED_MODEL=text-embedding-3-small  EMBED_MODEL_VERSION=1
#   bash infra/deploy.sh                 # re-run safely; SUFFIX keeps names stable
#
# Everything uses one user-assigned managed identity; secrets live in Key Vault and reach
# Container Apps as Key Vault references. Only the orchestrator has external ingress.
set -euo pipefail

RG=${RG:-rg-codeguardian-dev}
LOC=${LOC:-centralindia}
SUFFIX=${SUFFIX:-$(echo -n "$(az account show --query id -o tsv)$RG" | sha1sum | cut -c1-6)}
TAG=${TAG:-$(git rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M)}
ACR=acrcodeguard$SUFFIX
AOAI=aoai-codeguard$SUFFIX
SEARCH=srch-codeguard$SUFFIX
COSMOS=cosmos-codeguard$SUFFIX
STORAGE=stcodeguard$SUFFIX
KV=kv-codeguard$SUFFIX
ENVNAME=cae-codeguardian
LAW=law-codeguardian
APPI=appi-codeguardian
ID=id-codeguard
CHAT_MODEL=${CHAT_MODEL:?set CHAT_MODEL}; CHAT_MODEL_VERSION=${CHAT_MODEL_VERSION:?set CHAT_MODEL_VERSION}
EMBED_MODEL=${EMBED_MODEL:-text-embedding-3-small}; EMBED_MODEL_VERSION=${EMBED_MODEL_VERSION:-1}

step() { echo; echo "==> $*"; }
az extension add --name containerapp --upgrade -y >/dev/null
az provider register -n Microsoft.App --wait >/dev/null
az provider register -n Microsoft.OperationalInsights --wait >/dev/null

step "Resource group $RG ($LOC), suffix $SUFFIX, image tag $TAG"
az group create -n "$RG" -l "$LOC" -o none

step "Identity, registry, monitoring"
az identity create -g "$RG" -n "$ID" -o none
ID_RES=$(az identity show -g "$RG" -n "$ID" --query id -o tsv)
ID_PRINCIPAL=$(az identity show -g "$RG" -n "$ID" --query principalId -o tsv)
ID_CLIENT=$(az identity show -g "$RG" -n "$ID" --query clientId -o tsv)
az acr create -g "$RG" -n "$ACR" --sku Basic -o none
az monitor log-analytics workspace create -g "$RG" -n "$LAW" -o none
LAW_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query customerId -o tsv)
LAW_KEY=$(az monitor log-analytics workspace get-shared-keys -g "$RG" -n "$LAW" --query primarySharedKey -o tsv)
az monitor app-insights component create -g "$RG" -a "$APPI" -l "$LOC" --workspace "$LAW" -o none 2>/dev/null || true
APPI_CONN=$(az monitor app-insights component show -g "$RG" -a "$APPI" --query connectionString -o tsv)

step "Azure OpenAI + deployments"
az cognitiveservices account create -g "$RG" -n "$AOAI" --kind OpenAI --sku S0 -l "$LOC" \
  --custom-domain "$AOAI" --yes -o none
az cognitiveservices account deployment create -g "$RG" -n "$AOAI" --deployment-name chat \
  --model-name "$CHAT_MODEL" --model-version "$CHAT_MODEL_VERSION" --model-format OpenAI \
  --sku-name Standard --sku-capacity 30 -o none || echo "   (chat deployment exists or quota issue - check portal)"
az cognitiveservices account deployment create -g "$RG" -n "$AOAI" --deployment-name embed \
  --model-name "$EMBED_MODEL" --model-version "$EMBED_MODEL_VERSION" --model-format OpenAI \
  --sku-name Standard --sku-capacity 30 -o none || echo "   (embed deployment exists or quota issue - check portal)"
AOAI_ENDPOINT=$(az cognitiveservices account show -g "$RG" -n "$AOAI" --query properties.endpoint -o tsv)

step "AI Search (Entra auth enabled), Cosmos DB (serverless), Storage"
az search service create -g "$RG" -n "$SEARCH" --sku basic -l "$LOC" -o none
az search service update -g "$RG" -n "$SEARCH" --auth-options aadOrApiKey \
  --aad-auth-failure-mode http401WithBearerChallenge -o none
az cosmosdb create -g "$RG" -n "$COSMOS" --capabilities EnableServerless -o none
az cosmosdb sql database create -g "$RG" -a "$COSMOS" -n codeguardian -o none
for c in findings:/repo feedback:/repo runs:/id; do
  az cosmosdb sql container create -g "$RG" -a "$COSMOS" -d codeguardian -n "${c%%:*}" -p "${c##*:}" -o none
done
az storage account create -g "$RG" -n "$STORAGE" --sku Standard_LRS --min-tls-version TLS1_2 \
  --allow-blob-public-access false -o none
STORAGE_KEY=$(az storage account keys list -g "$RG" -n "$STORAGE" --query [0].value -o tsv)
az storage container create --account-name "$STORAGE" --account-key "$STORAGE_KEY" -n reports -o none
az storage share-rm create -g "$RG" --storage-account "$STORAGE" -n work --quota 50 -o none
az storage share-rm create -g "$RG" --storage-account "$STORAGE" -n state --quota 5 -o none

step "Key Vault (RBAC) + secrets"
az keyvault create -g "$RG" -n "$KV" --enable-rbac-authorization true -o none
KV_ID=$(az keyvault show -n "$KV" --query id -o tsv)
ME=$(az ad signed-in-user show --query id -o tsv 2>/dev/null || true)
[ -n "$ME" ] && az role assignment create --assignee "$ME" --role "Key Vault Secrets Officer" --scope "$KV_ID" -o none || true
sleep 20  # RBAC propagation
INTERNAL_TOKEN=${INTERNAL_TOKEN:-$(openssl rand -hex 24)}
REVIEWER_TOKEN=${REVIEWER_TOKEN:-$(openssl rand -hex 24)}
az keyvault secret set --vault-name "$KV" -n internal-token --value "$INTERNAL_TOKEN" -o none
az keyvault secret set --vault-name "$KV" -n reviewer-token --value "$REVIEWER_TOKEN" -o none
az keyvault secret set --vault-name "$KV" -n webhook-secret --value "${GITHUB_WEBHOOK_SECRET:-$(openssl rand -hex 24)}" -o none
if [ -n "${GITHUB_PRIVATE_KEY_FILE:-}" ]; then
  az keyvault secret set --vault-name "$KV" -n github-private-key --file "$GITHUB_PRIVATE_KEY_FILE" -o none
else
  az keyvault secret set --vault-name "$KV" -n github-private-key --value "not-configured" -o none
fi
KVURI="https://$KV.vault.azure.net/secrets"

step "Role assignments for the managed identity (least privilege)"
sub() { az "$@" --query id -o tsv; }
assign() { az role assignment create --assignee-object-id "$ID_PRINCIPAL" --assignee-principal-type ServicePrincipal \
  --role "$1" --scope "$2" -o none || true; }
assign "AcrPull" "$(sub acr show -n "$ACR")"
assign "Cognitive Services OpenAI User" "$(sub cognitiveservices account show -g "$RG" -n "$AOAI")"
assign "Search Index Data Contributor" "$(sub search service show -g "$RG" -n "$SEARCH")"
assign "Search Service Contributor" "$(sub search service show -g "$RG" -n "$SEARCH")"
assign "Storage Blob Data Contributor" "$(sub storage account show -g "$RG" -n "$STORAGE")"
assign "Key Vault Secrets User" "$KV_ID"
az cosmosdb sql role assignment create -g "$RG" -a "$COSMOS" --scope "/" --principal-id "$ID_PRINCIPAL" \
  --role-definition-id 00000000-0000-0000-0000-000000000002 -o none || true   # Cosmos DB Built-in Data Contributor

step "Container Apps environment + shared Azure Files volumes"
az containerapp env create -g "$RG" -n "$ENVNAME" -l "$LOC" \
  --logs-workspace-id "$LAW_ID" --logs-workspace-key "$LAW_KEY" -o none
for share in work state; do
  az containerapp env storage set -g "$RG" -n "$ENVNAME" --storage-name "$share" --azure-file-account-name "$STORAGE" \
    --azure-file-account-key "$STORAGE_KEY" --azure-file-share-name "$share" --access-mode ReadWrite -o none
done
DOMAIN=$(az containerapp env show -g "$RG" -n "$ENVNAME" --query properties.defaultDomain -o tsv)
internal() { echo "https://$1.internal.$DOMAIN"; }

step "Build images in ACR (tag $TAG)"
declare -A DOCKERFILE=(
  [orchestrator]=services/orchestrator/Dockerfile [scanner-agent]=services/scanner_agent/Dockerfile
  [validator-agent]=services/validator_agent/Dockerfile [report-agent]=services/report_agent/Dockerfile
  [report-validator-agent]=services/report_validator_agent/Dockerfile [pr-gate-agent]=services/pr_gate_agent/Dockerfile
  [repo-mcp]=mcp_servers/repo_mcp/Dockerfile [analysis-mcp]=mcp_servers/analysis_mcp/Dockerfile
  [github-mcp]=mcp_servers/github_mcp/Dockerfile)
for app in "${!DOCKERFILE[@]}"; do
  az acr build -r "$ACR" -t "$app:$TAG" -f "${DOCKERFILE[$app]}" . -o none --no-logs
done

COMMON_ENV=(
  AZURE_CLIENT_ID="$ID_CLIENT" AOAI_ENDPOINT="$AOAI_ENDPOINT" CHAT_DEPLOYMENT=chat EMBED_DEPLOYMENT=embed
  SEARCH_ENDPOINT="https://$SEARCH.search.windows.net" SEARCH_INDEX=codeguardian-knowledge
  COSMOS_ENDPOINT="https://$COSMOS.documents.azure.com:443/" COSMOS_DB=codeguardian
  BLOB_ACCOUNT_URL="https://$STORAGE.blob.core.windows.net" REPORT_CONTAINER=reports
  TOOL_TRANSPORT=mcp AGENT_TRANSPORT=a2a
  REPO_MCP_URL="$(internal repo-mcp)/mcp" ANALYSIS_MCP_URL="$(internal analysis-mcp)/mcp" GITHUB_MCP_URL="$(internal github-mcp)/mcp"
  SCANNER_A2A_URL="$(internal scanner-agent)" VALIDATOR_A2A_URL="$(internal validator-agent)"
  REPORT_A2A_URL="$(internal report-agent)" REPORT_VALIDATOR_A2A_URL="$(internal report-validator-agent)"
  PRGATE_A2A_URL="$(internal pr-gate-agent)"
  APPLICATIONINSIGHTS_CONNECTION_STRING="$APPI_CONN" METRICS_PORT=9464
  GITHUB_APP_ID="${GITHUB_APP_ID:-}" GITHUB_INSTALLATION_ID="${GITHUB_INSTALLATION_ID:-}"
  GITHUB_DRY_RUN="${GITHUB_DRY_RUN:-auto}" MAX_FILES=200 MAX_LLM_FILES=8 SCAN_TIMEOUT_SECONDS=600
  INTERNAL_TOKEN=secretref:internal-token CHECKPOINT_DB=/data/state/checkpoints.sqlite
)
SECRETS=(
  "internal-token=keyvaultref:$KVURI/internal-token,identityref:$ID_RES"
  "reviewer-token=keyvaultref:$KVURI/reviewer-token,identityref:$ID_RES"
  "webhook-secret=keyvaultref:$KVURI/webhook-secret,identityref:$ID_RES"
  "github-private-key=keyvaultref:$KVURI/github-private-key,identityref:$ID_RES"
)

deploy_app() {  # name ingress min max [extra env...]
  local name=$1 ingress=$2 min=$3 max=$4; shift 4
  local image="$ACR.azurecr.io/$name:$TAG"
  if az containerapp show -g "$RG" -n "$name" -o none 2>/dev/null; then
    az containerapp update -g "$RG" -n "$name" --image "$image" --set-env-vars "${COMMON_ENV[@]}" OTEL_SERVICE_NAME="$name" "$@" -o none
  else
    az containerapp create -g "$RG" -n "$name" --environment "$ENVNAME" --image "$image" \
      --registry-server "$ACR.azurecr.io" --registry-identity "$ID_RES" --user-assigned "$ID_RES" \
      --target-port 8000 --ingress "$ingress" --transport auto --min-replicas "$min" --max-replicas "$max" \
      --scale-rule-name http --scale-rule-type http --scale-rule-http-concurrency 20 \
      --cpu 0.5 --memory 1.0Gi --secrets "${SECRETS[@]}" --env-vars "${COMMON_ENV[@]}" OTEL_SERVICE_NAME="$name" "$@" -o none
  fi
}

mount_volume() {  # name volume mountPath  (Container Apps needs YAML for volume mounts)
  az containerapp show -g "$RG" -n "$1" -o yaml > /tmp/$1.yaml
  python3 - "$1" "$2" "$3" <<'PY'
import sys, yaml
name, vol, path = sys.argv[1:]
f = f"/tmp/{name}.yaml"
d = yaml.safe_load(open(f))
t = d["properties"]["template"]
vols = t.get("volumes") or []
if not any(v["name"] == vol for v in vols):
    vols.append({"name": vol, "storageType": "AzureFile", "storageName": vol})
t["volumes"] = vols
for c in t["containers"]:
    m = c.get("volumeMounts") or []
    if not any(x["volumeName"] == vol for x in m):
        m.append({"volumeName": vol, "mountPath": path})
    c["volumeMounts"] = m
for k in ("id", "systemData", "type"): d.pop(k, None)
yaml.safe_dump(d, open(f, "w"))
PY
  az containerapp update -g "$RG" -n "$1" --yaml /tmp/$1.yaml -o none
}

step "Deploy MCP servers and agents (internal ingress only)"
deploy_app repo-mcp internal 1 3   # private repos: add a github-read-token secret and GITHUB_READ_TOKEN=secretref:github-read-token
deploy_app analysis-mcp internal 1 3
deploy_app github-mcp internal 1 2 GITHUB_PRIVATE_KEY=secretref:github-private-key
mount_volume repo-mcp work /work
mount_volume analysis-mcp work /work
for a in scanner-agent validator-agent report-agent report-validator-agent pr-gate-agent; do
  deploy_app "$a" internal 1 5 FOUNDRY_PROJECT_ENDPOINT="${FOUNDRY_PROJECT_ENDPOINT:-}" FOUNDRY_AGENT_ID="${FOUNDRY_AGENT_ID:-}"
done

step "Deploy orchestrator (external ingress: API + GitHub webhook)"
deploy_app orchestrator external 1 5 WEBHOOK_SECRET=secretref:webhook-secret REVIEWER_TOKEN=secretref:reviewer-token
mount_volume orchestrator state /data/state
FQDN=$(az containerapp show -g "$RG" -n orchestrator --query properties.configuration.ingress.fqdn -o tsv)
az containerapp update -g "$RG" -n orchestrator --set-env-vars PUBLIC_BASE_URL="https://$FQDN" -o none

step "Dashboards: 5 Azure Workbooks + saved queries (infra/monitoring/azuredeploy.json)"
az deployment group create -g "$RG" -n codeguardian-monitoring --template-file infra/monitoring/azuredeploy.json \
  --parameters appInsightsName="$APPI" workspaceName="$LAW" -o none

step "Cost guard: monthly budget alert on the resource group"
az consumption budget create --budget-name codeguardian-budget --amount "${BUDGET:-50}" --category cost \
  --time-grain monthly --start-date "$(date +%Y-%m-01)" --end-date "$(date -d '+1 year' +%Y-%m-01)" \
  --resource-group "$RG" -o none 2>/dev/null || echo "   (create the budget alert in the portal if this CLI version lacks it)"

cat <<EOF

Deployment complete.
  Orchestrator:   https://$FQDN   (health: /health)
  GitHub webhook: https://$FQDN/webhooks/github   (content type application/json, secret = Key Vault 'webhook-secret')
  Reviewer token: Key Vault secret 'reviewer-token' (header X-Reviewer-Token for /scans/{id}/override)
  Next: python -m rag.ingest with SEARCH_ENDPOINT=https://$SEARCH.search.windows.net and AOAI_ENDPOINT=$AOAI_ENDPOINT
EOF
