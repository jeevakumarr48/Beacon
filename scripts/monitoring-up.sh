#!/usr/bin/env bash
# Prometheus + Alertmanager + latency simulator; alerts are routed to Beacon in-cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
kubectl apply -f deploy/monitoring/stack.yaml
for d in latency-sim prometheus alertmanager; do kubectl -n monitoring rollout status deploy/$d --timeout=180s; done
