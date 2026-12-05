#!/usr/bin/env bash
set -euo pipefail
BEACON_URL=${BEACON_URL:-http://localhost:8080}
curl -s -X POST "$BEACON_URL/api/v1/webhooks/alertmanager" -H 'Content-Type: application/json' --data \
'{"version":"4","status":"resolved","alerts":[{"status":"resolved","fingerprint":"demo-latency","labels":{"alertname":"PaymentApiLatencyHigh","service":"payment-api","namespace":"payments"}}]}'
echo
