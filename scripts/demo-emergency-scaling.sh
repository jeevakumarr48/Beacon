#!/usr/bin/env bash
# Spec scenario 1: latency alert fires, engineer scales payment-api by hand.
set -euo pipefail
BEACON_URL=${BEACON_URL:-http://localhost:8080}
echo ">> Alertmanager: payment-api p95 latency > 800ms"
curl -s -X POST "$BEACON_URL/api/v1/webhooks/alertmanager" -H 'Content-Type: application/json' --data @- <<'JSON'
{"version":"4","status":"firing","alerts":[{"status":"firing","fingerprint":"demo-latency",
 "labels":{"alertname":"PaymentApiLatencyHigh","service":"payment-api","namespace":"payments","severity":"high"},
 "annotations":{"summary":"payment-api p95 latency > 800ms"},"startsAt":"$(date -u +%FT%TZ)"}]}
JSON
echo
sleep 2
echo ">> kubectl scale deployment payment-api --replicas=12"
kubectl -n payments scale deployment payment-api --replicas=12
sleep 2
curl -s "$BEACON_URL/api/v1/drift-events?limit=1" | python3 -m json.tool | head -40
