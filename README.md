# Beacon

**A real-time safety and decision layer for Kubernetes changes.**

Beacon watches live Kubernetes objects, compares them with the desired state in Git,
ignores controller noise, classifies what actually changed by security, reliability,
cost and compliance risk, links the change to any active incident, decides what should
happen next, and remediates only through Git and Argo CD after a human approves.
Every step lands in a tamper-evident audit log.

> What changed, why does it matter, who is affected, and what is the safe next action?

```text
kubectl scale / edit / delete
        │  (Kubernetes watch API)
        ▼
 Watcher ──► Desired state (Git, kustomize) ──► Meaningful diff (field ownership)
        ──► Risk engine ──► Incident correlation (Alertmanager) ──► Decision engine
        ──► Approval ──► GitHub PR ──► Argo CD sync ──► Verification ──► Audit log
```

## What works today (MVP slice 1)

| Area | Status |
|---|---|
| Watcher: list + watch from `resourceVersion`, bookmarks, relist on 410 Gone, backoff | ✅ |
| Desired state: kustomize render (binary or built-in subset), Git commit tracking | ✅ |
| Meaningful diff: ignores status, defaults, metadata noise, HPA-owned replicas; matches containers by name; compares quantities by value; flags sensitive live-only fields (privileged, hostPath, new containers) | ✅ |
| Resources: Deployment, Service, NetworkPolicy, Ingress, ConfigMap, Role, RoleBinding | ✅ |
| Risk engine: score breakdown, severity floors, baseline policy checks, plain-English explanation | ✅ |
| Incident correlation: Alertmanager webhook, same-service vs dependency, timeline | ✅ |
| Decision engine: the spec's matrix (block + PR, approval, emergency follow-up, notify, auto-fix outside prod) | ✅ |
| Approvals: roles, two-person rule for critical, expiry, reject | ✅ |
| GitOps remediation: revert or codify PRs on GitHub (or a local outbox in dry-run) | ✅ |
| Argo CD sync after merge, verification checks | ✅ |
| Audit trail: append-only SQLite (triggers block UPDATE/DELETE), SHA-256 hash chain, secret redaction | ✅ |
| REST API, CLI, Prometheus metrics, Slack notifications | ✅ |
| Simulation: assess a proposed manifest without touching the cluster | ✅ |
| Web dashboard: overview, live drift feed, drift detail with approve/reject, incidents + timeline, approvals, remediations, simulation, audit log | ✅ |
| Demo mode: `beacon serve --demo` replays the scenarios with no cluster | ✅ |
| End-to-end test on a real kind cluster with Argo CD in CI, including real GitHub PRs opened, merged and verified (manual + weekly run) | ✅ |
| PR merge detection by polling, so no inbound webhook is needed | ✅ |
| Runs in-cluster (git-sync sidecar, read-only RBAC owned in Git, hardened pod) and is tested that way in CI | ✅ |
| Real Prometheus + Alertmanager in the test cluster: a latency SLO alert fires, Beacon correlates the change, the alert resolves | ✅ |
| Demo recording (`docs/demo.gif`) | ✅ |

## Try it in 30 seconds (no cluster)

```bash
pip install -e . && beacon serve --demo     # open http://localhost:8080
```

![Demo](docs/demo.gif)

![Overview](docs/dashboard-overview.png)
![Drift detail](docs/dashboard-drift-detail.png)

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest -q                       # 31 unit tests; tests/e2e runs on a kind cluster in CI

# Against a local cluster (needs docker, kind, kubectl)
GITHUB_TOKEN=<read token for this repo> ./scripts/up.sh   # kind + Argo CD + payment-api
./scripts/monitoring-up.sh                                 # Prometheus + Alertmanager + latency simulator
GITHUB_TOKEN=<token> ./scripts/deploy-beacon.sh            # Beacon in-cluster (or ./scripts/run-local.sh)
kubectl -n beacon port-forward svc/beacon 8080:8080
./scripts/latency.sh 1.2                                   # make the real latency alert fire

./scripts/demo-emergency-scaling.sh       # scenario 1
./scripts/demo-networkpolicy-deletion.sh  # scenario 2
beacon drift list
beacon approve <event-id> --as alice --role service-owner
```

Dry-run (`BEACON_DRY_RUN=true`, the default) writes remediation PRs to `.beacon-outbox/`
instead of GitHub and never calls Argo CD. To go live set:

| Variable | Purpose |
|---|---|
| `BEACON_DRY_RUN=false` | enable GitHub and Argo CD calls |
| `BEACON_GITHUB_TOKEN`, `BEACON_GITHUB_REPO` (`owner/name`) | open remediation PRs |
| `BEACON_ARGOCD_URL`, `BEACON_ARGOCD_TOKEN`, `BEACON_ARGOCD_APP` | sync after merge |
| `BEACON_GIT_SYNC=true` | fetch the base branch after a merge (when Beacon runs from a checkout) |
| `BEACON_PR_POLL_SECONDS` | how often to check remediation PRs for merges (default 15) |
| `BEACON_SLACK_WEBHOOK` | Slack notifications |
| `BEACON_API_TOKEN` | bearer token for write endpoints, and GitHub webhook secret |
| `BEACON_NAMESPACES`, `BEACON_CLUSTER`, `BEACON_GITOPS_PATH` | scope |

## The two demo scenarios

**Emergency scaling.** Alertmanager reports `PaymentApiLatencyHigh`; an engineer runs
`kubectl scale deployment payment-api --replicas=12`. Beacon sees the change through the
watch, reads `managedFields` to attribute it to `kubectl-scale`, correlates it with the
active incident on the same service, classifies it as an *emergency reliability change*
(medium), allows it, and immediately opens a PR that codifies 12 replicas. The on-call
approves "codify" or "revert"; the merge triggers an Argo CD sync and Beacon verifies.

**NetworkPolicy deletion.** `kubectl delete networkpolicy payments-default-deny` is
critical security drift. Beacon blocks auto-reconciliation, opens an `[URGENT]` restore PR,
and requires two different approvers (service owner and security). After merge Argo CD
restores the policy, the watcher sees it return, and verification passes.

Both run end-to-end in `tests/test_scenarios.py`.

## How "meaningful" drift works

`config/ownership.yaml` says who owns each field:

```yaml
Deployment:
  managed_by_git: [spec.replicas, spec.template.spec.containers[*].image, ...]
  managed_by_hpa: [spec.replicas]        # ignored when an HPA targets the Deployment
  sensitive_live_only: [...privileged, spec.template.spec.volumes, spec.template.spec.containers]
  ignored: [spec.strategy, ...imagePullPolicy, ...]
```

Fields declared in Git are compared. Fields that exist only in the cluster are API-server
defaults or controller state and are ignored, unless they are listed as sensitive.

## Risk score

```
score = change impact + security + reliability + cost + compliance
      + service criticality + environment criticality + incident context − reversibility
```

Each rule also sets a severity floor (a deleted NetworkPolicy is always critical), and
every event stores the full breakdown so the number is explainable. Rules live in
`beacon/risk.py`; service criticality and ownership in `config/services.yaml`;
approved registries and RBAC limits in `config/policy.yaml`.

## API

`GET /api/v1/health · clusters · services · drift-events[/{id}] · incidents[/{id}] · policies · approvals · remediations · audit-events · overview · metrics`
`POST /api/v1/approvals/{id}/approve|reject · remediations · remediations/{event}/merged · drift-events/{id}/verify · simulate · desired-state/reload · webhooks/alertmanager · webhooks/github`

OpenAPI docs at `/docs` when running.

## Docs

* [Architecture](docs/architecture.md)
* [Demo script](docs/demo-script.md)
* [Threat model](docs/threat-model.md)

## Layout

```
beacon/         watcher, desired_state, ownership, diff, detector, risk, incidents,
                decision, engine, gitops, argocd, store, notify, metrics, api, cli
config/         ownership.yaml, services.yaml, policy.yaml
gitops/         payment-api manifests (base + prod-sim overlay), what Argo CD deploys
deploy/         kind config, Argo CD Application, Beacon in-cluster manifests, monitoring
scripts/        up / run-local / demo scenarios / down
tests/          pytest suite
```

## Safety principles

* Beacon never mutates the cluster directly; remediation is always a Git change.
* Security-critical drift is never auto-reconciled and needs two approvers.
* Only cosmetic or label drift outside production is fixed automatically.
* In-cluster RBAC is read-only (`get/list/watch`) on the guarded namespaces.
* Secret values are never read; secret-looking keys are redacted from the audit log.
