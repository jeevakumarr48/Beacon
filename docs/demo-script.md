# Demo script (about 4 minutes)

## Option A: no cluster (best for a quick screen recording)

```bash
pip install -e . && beacon serve --demo
```

Open http://localhost:8080. The scenarios replay over ~10 seconds:

1. **Overview.** Point at the tiles: active drift, critical security drift,
   pending approvals, detection latency.
2. **Emergency scaling.** Open the `replica change` row. Show: `spec.replicas 3 → 12`,
   source `kubectl-scale`, linked incident `PaymentApiLatencyHigh`, classification
   *emergency change*, severity *medium*, and the codify PR that already exists.
   "Beacon didn't block the on-call engineer. It allowed the change and wrote the PR for them."
3. **NetworkPolicy deletion.** Open the critical row. Show the risk breakdown
   (security 40, service 25, environment 20, reversibility −10), the policy
   violation, the `[URGENT]` restore PR, and that it needs two approvers.
   Approve as `alice` (service-owner), then as `bob` (security). Click
   *Mark PR merged*.
4. **Unapproved image.** Show `docker.io/...:latest` flagged by two policies and blocked.
5. **Simulate.** Paste a manifest with `:latest` and show the merge gate says *block*.
6. **Audit log.** Show the hash chain status and the full trail for one event.

## Option B: real cluster

```bash
GITHUB_TOKEN=<read token> ./scripts/up.sh       # kind + Argo CD + payment-api
BEACON_DRY_RUN=false BEACON_PR_OUTBOX=true ./scripts/run-local.sh
./scripts/demo-emergency-scaling.sh
./scripts/demo-networkpolicy-deletion.sh
beacon drift list
beacon approve <event-id> --as alice --role service-owner
beacon approve <event-id> --as bob --role security
beacon merged <event-id>       # or merge the real PR with BEACON_PR_OUTBOX unset
kubectl -n payments get networkpolicy   # restored by Argo CD
beacon drift show <event-id>            # status: verified
```

The same flow runs in CI on every push (`.github/workflows/e2e.yaml`).

## Talking points

* "Most tools detect drift or blindly revert it. Beacon decides."
* "It knows the difference between an on-call engineer scaling during an incident
  and someone deleting a security policy on a quiet afternoon."
* "It never touches production directly. Every fix is a PR, synced by Argo CD, then verified."
