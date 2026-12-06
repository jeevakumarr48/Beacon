#!/usr/bin/env bash
# Set payment-api's simulated p95 latency in seconds: ./scripts/latency.sh 1.2  (alert fires above 0.8)
set -euo pipefail
kubectl -n monitoring exec deploy/latency-sim -- python -c \
  "import urllib.request as u; print(u.urlopen('http://localhost:8000/set?p95=${1:?seconds}').read().decode().strip())"
