#!/usr/bin/env bash
# Create a local kind cluster with Argo CD and deploy payment-api from this repo through GitOps.
# Usage: GITHUB_TOKEN=<read-only token for the repo> ./scripts/up.sh
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=beacon-prod-sim
ARGOCD_VERSION=${ARGOCD_VERSION:-stable}
REPO_URL=${REPO_URL:-$(git remote get-url origin 2>/dev/null || echo https://github.com/jeevakumarr48/beacon)}
REPO_URL=${REPO_URL%.git}

for bin in kind kubectl docker; do command -v "$bin" >/dev/null || { echo "missing: $bin"; exit 1; }; done

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind create cluster --config deploy/kind/prod-sim.yaml
fi
kubectl config use-context "kind-$CLUSTER"

echo ">> installing Argo CD ($ARGOCD_VERSION)"
kubectl create namespace argocd --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -n argocd --server-side --force-conflicts \
  -f "https://raw.githubusercontent.com/argoproj/argo-cd/${ARGOCD_VERSION}/manifests/install.yaml"
kubectl -n argocd rollout status deploy/argocd-server --timeout=300s
kubectl -n argocd rollout status deploy/argocd-repo-server --timeout=300s

if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  echo ">> registering private repo credentials with Argo CD"
  kubectl -n argocd apply -f - <<YAML
apiVersion: v1
kind: Secret
metadata:
  name: beacon-repo
  labels: {argocd.argoproj.io/secret-type: repository}
stringData:
  type: git
  url: ${REPO_URL}
  username: x-access-token
  password: ${GITHUB_TOKEN}
YAML
fi

echo ">> creating the payment-api Application"
sed -e "s#REPLACE_WITH_REPO_URL#${REPO_URL}#" -e "s#targetRevision: main#targetRevision: ${TARGET_REVISION:-main}#" \
  deploy/argocd/payment-api.yaml | kubectl apply -f -
sleep 5
kubectl -n argocd patch application payment-api --type merge \
  -p "{\"operation\":{\"initiatedBy\":{\"username\":\"beacon-setup\"},\"sync\":{\"revision\":\"${TARGET_REVISION:-main}\"}}}"
echo ">> waiting for payment-api"
for _ in $(seq 1 60); do
  kubectl -n payments get deploy payment-api >/dev/null 2>&1 && break; sleep 5
done
kubectl -n payments rollout status deploy/payment-api --timeout=180s

PASS=$(kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d)
cat <<MSG

Cluster ready.
  Argo CD UI:   kubectl -n argocd port-forward svc/argocd-server 8443:443   (admin / ${PASS})
  Run Beacon:   ./scripts/run-local.sh
MSG
