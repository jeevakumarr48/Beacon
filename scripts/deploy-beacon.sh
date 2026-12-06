#!/usr/bin/env bash
# Build Beacon, load it into the kind cluster and run it in-cluster next to Argo CD.
# Usage: GITHUB_TOKEN=<token> [BEACON_GITHUB_BASE=main] [BEACON_PR_OUTBOX=true] ./scripts/deploy-beacon.sh
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=beacon-prod-sim
IMAGE=${IMAGE:-beacon:dev}
REPO_URL=${REPO_URL:-$(git remote get-url origin)}
REPO_URL=${REPO_URL%.git}
REPO_SLUG=${REPO_URL#https://github.com/}
BASE=${BEACON_GITHUB_BASE:-main}
: "${GITHUB_TOKEN:?set GITHUB_TOKEN (repo read for git-sync; PR write unless BEACON_PR_OUTBOX=true)}"

echo ">> building $IMAGE"
docker build -q -t "$IMAGE" .
kind load docker-image "$IMAGE" --name "$CLUSTER"

echo ">> Argo CD API token for Beacon"
PASS=$(kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d)
kubectl -n argocd port-forward svc/argocd-server 18443:443 >/dev/null 2>&1 &
PF=$!; trap 'kill $PF 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do curl -sk https://localhost:18443/healthz >/dev/null && break; sleep 1; done
ARGO_TOKEN=$(curl -sk https://localhost:18443/api/v1/session -H 'Content-Type: application/json' \
  --data "{\"username\":\"admin\",\"password\":\"$PASS\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

kubectl apply -f - <<YAML
apiVersion: v1
kind: Namespace
metadata: {name: beacon}
YAML
kubectl -n beacon create secret generic beacon-secrets --dry-run=client -o yaml \
  --from-literal=BEACON_DRY_RUN="${BEACON_DRY_RUN:-false}" \
  --from-literal=BEACON_PR_OUTBOX="${BEACON_PR_OUTBOX:-false}" \
  --from-literal=BEACON_CLUSTER=prod-sim \
  --from-literal=BEACON_GITHUB_TOKEN="$GITHUB_TOKEN" \
  --from-literal=BEACON_GITHUB_REPO="$REPO_SLUG" \
  --from-literal=BEACON_GITHUB_BASE="$BASE" \
  --from-literal=BEACON_PR_POLL_SECONDS="${BEACON_PR_POLL_SECONDS:-15}" \
  --from-literal=BEACON_ARGOCD_URL=https://argocd-server.argocd.svc \
  --from-literal=BEACON_ARGOCD_TOKEN="$ARGO_TOKEN" \
  --from-literal=BEACON_ARGOCD_APP=payment-api \
  --from-literal=BEACON_SLACK_WEBHOOK="${BEACON_SLACK_WEBHOOK:-}" \
  | kubectl apply -f -
kubectl -n beacon create secret generic beacon-git-sync --dry-run=client -o yaml \
  --from-literal=GITSYNC_REPO="$REPO_URL" \
  --from-literal=GITSYNC_REF="$BASE" \
  --from-literal=GITSYNC_USERNAME=x-access-token \
  --from-literal=GITSYNC_PASSWORD="$GITHUB_TOKEN" \
  | kubectl apply -f -

sed "s#image: ghcr.io/jeevakumarr48/beacon:latest#image: ${IMAGE}#" deploy/k8s/beacon.yaml | kubectl apply -f -
kubectl -n beacon rollout restart deploy/beacon >/dev/null
kubectl -n beacon rollout status deploy/beacon --timeout=240s
echo "Beacon is running. API/dashboard: kubectl -n beacon port-forward svc/beacon 8080:8080"
