#!/usr/bin/env bash
# Spec scenario 2: someone deletes the default-deny NetworkPolicy.
set -euo pipefail
BEACON_URL=${BEACON_URL:-http://localhost:8080}
echo ">> kubectl delete networkpolicy payments-default-deny"
kubectl -n payments delete networkpolicy payments-default-deny
sleep 2
curl -s "$BEACON_URL/api/v1/drift-events?limit=1" | python3 -m json.tool | head -40
