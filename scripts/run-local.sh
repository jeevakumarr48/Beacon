#!/usr/bin/env bash
# Run Beacon on your machine against the kind cluster (watch API via kubeconfig).
set -euo pipefail
cd "$(dirname "$0")/.."

export BEACON_CLUSTER=${BEACON_CLUSTER:-prod-sim}
export BEACON_NAMESPACES=${BEACON_NAMESPACES:-payments}
export BEACON_KUBE_CONTEXT=${BEACON_KUBE_CONTEXT:-kind-beacon-prod-sim}

# Argo CD API (optional): port-forward and fetch a session token.
if [[ "${BEACON_DRY_RUN:-true}" == "false" && -z "${BEACON_ARGOCD_TOKEN:-}" ]]; then
  kubectl -n argocd port-forward svc/argocd-server 8443:443 >/dev/null 2>&1 &
  sleep 3
  PASS=$(kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d)
  export BEACON_ARGOCD_URL=https://localhost:8443
  export BEACON_ARGOCD_TOKEN=$(curl -sk "$BEACON_ARGOCD_URL/api/v1/session" \
    -H 'Content-Type: application/json' --data "{\"username\":\"admin\",\"password\":\"$PASS\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
fi

[[ -d .venv ]] || { python3 -m venv .venv; .venv/bin/pip install -q -e '.[dev]'; }
exec .venv/bin/beacon serve --port "${PORT:-8080}"
