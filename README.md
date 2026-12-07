# Beacon

**A real-time safety and decision layer for Kubernetes changes.**

[![ci](https://github.com/jeevakumarr48/Beacon/actions/workflows/ci.yaml/badge.svg)](https://github.com/jeevakumarr48/Beacon/actions/workflows/ci.yaml)
[![e2e](https://github.com/jeevakumarr48/Beacon/actions/workflows/e2e.yaml/badge.svg)](https://github.com/jeevakumarr48/Beacon/actions/workflows/e2e.yaml)
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/jeevakumarr48/Beacon)

Teams declare infrastructure in Git, then change production by hand during incidents.
Most tools either ignore that drift or blindly revert it. Beacon answers the question
on-call actually has:

> **What changed, why does it matter, who is affected, and what is the safe next action?**

It watches the cluster in real time, compares every change with Git, scores the risk,
links it to live alerts, decides what should happen, fixes things **only through a
reviewed pull request and Argo CD**, then verifies the result. Every step is written to a
tamper-evident audit log.

![Beacon demo, recorded on a real cluster](docs/demo.gif)

<sub>Recorded automatically on a real kind cluster with Argo CD, Prometheus, Alertmanager,
Beacon in-cluster and a real GitHub PR (`.github/workflows/demo.yaml`).
[MP4 version](docs/demo.mp4).</sub>

## The story in five steps

This exact flow runs on a real cluster (kind + Argo CD + Prometheus + Alertmanager,
Beacon in-cluster, real GitHub PRs) in CI. See [the demo script](docs/demo-script.md).

| # | What happens | How Beacon does it |
|---|---|---|
| 1 | Prometheus fires `PaymentApiLatencyHigh`; an engineer runs `kubectl scale deployment payment-api --replicas=12` | Alertmanager posts the alert to Beacon, which opens an incident |
| 2 | **Beacon detects the change in ~0.1 s** | Kubernetes watch API (resume from `resourceVersion`, bookmarks, relist on 410). Compares only the fields Git owns, so controller noise never shows up. Attributes the change to `kubectl` from `managedFields` field ownership |
| 3 | **Risk and incident context**: emergency reliability change, medium risk, allowed | Scored risk with a full breakdown, severity floors, baseline policy checks, and correlation with the active incident on the same service |
| 4 | **A real GitHub PR** ("Codify emergency replica change") and **a human approval** | PR opened at detection time with the diff, risk, incident and rollback plan. Approval in the dashboard, CLI or API; critical changes need two different people |
| 5 | **Argo CD reconciles, Beacon verifies** | Beacon spots the merge by polling the PR, waits for the commit to reach its Git checkout, triggers the Argo CD sync, then checks: resource matches Git, rollout healthy, Argo CD synced, no critical alerts |

<details><summary>Frames from the recording</summary>

| | |
|---|---|
| ![Manual change](docs/demo-frames/03-step-1--manual-change.png) | ![Detection](docs/demo-frames/04-step-2--detection.png) |
| ![Risk and incident](docs/demo-frames/07-drift-detail.png) | ![GitHub PR](docs/demo-frames/09-step-4--gitops-remediation.png) |
| ![Approval](docs/demo-frames/10-approval-form.png) | ![Argo CD and verification](docs/demo-frames/13-step-5--reconcile-and-verify.png) |

</details>

A deleted `NetworkPolicy` takes the other path: critical security drift, auto-reconcile
blocked, `[URGENT]` restore PR, two approvers, Argo CD restores it, verified.

## What makes it different

* **Meaningful drift, not every diff.** Field-ownership rules (`config/ownership.yaml`) say
  which fields Git, the HPA or controllers own. Live-only fields are ignored unless they are
  dangerous (privileged, hostPath, an extra container).
* **Risk-aware, not binary.** `score = impact + security + reliability + cost + compliance +
  service + environment + incident context − reversibility`, with severity floors so a
  deleted NetworkPolicy is never "medium".
* **Incident-aware.** The same `kubectl scale` is an *emergency change* during a latency alert
  and an *unauthorized change* on a quiet afternoon.
* **Human-controlled and GitOps-native.** Beacon's RBAC is read-only. It never writes to the
  cluster; every fix is a PR that Argo CD applies.
* **Auditable.** Append-only SQLite table (triggers reject UPDATE/DELETE) with a SHA-256 hash
  chain; `/api/v1/health` reports whether the chain is intact.

## Proven on a real cluster

Every push runs the scenarios on kind with Argo CD, Prometheus and Alertmanager, with Beacon
deployed in-cluster. A manual and weekly run also opens and merges real GitHub PRs.

| Check | Result |
|---|---|
| Healthy cluster, real API-server defaults and status | 0 false-positive drift events |
| `kubectl scale` detected | ~0.1 s after the command returns |
| Real Prometheus alert → Beacon incident → resolves | ✅ |
| NetworkPolicy deleted → 2 approvals → PR merged → Argo CD restores → verified | ✅ |
| Codify PR merged → Git says 12 → cluster verified at 12 | ✅ |
| Beacon's service account cannot delete, patch, create pods or read secrets | ✅ |
| Audit hash chain intact after the run | ✅ |

### Bugs only a real cluster found

These were invisible in unit tests and are now covered by regression tests:

1. **`kubectl scale` was blamed on Argo CD.** Scale writes through the `/scale` subresource,
   and its `managedFields` entry has no timestamp. Beacon now attributes changes by *which
   manager owns the changed field*, not by the latest timestamp.
2. **A controller's status write had the same timestamp as the human change.** Status
   subresource entries are now ignored for attribution.
3. **Beacon started before git-sync's first clone** and saw every live object as unmanaged. It
   now waits for the checkout, reports not-ready without desired state, and follows new commits.
4. **Beacon flagged its own RBAC as drift**, correctly, because it wasn't in Git. The
   read-only Role now lives in the namespace's GitOps folder, owned and reviewed by that team.

## Run it

**30 seconds, no cluster:**

```bash
pip install -e . && beacon serve --demo        # http://localhost:8080
```

**Public demo link (free):** click *Deploy to Render* above. It builds `Dockerfile.demo`
(`render.yaml`) and runs the same in-memory demo, so visitors can open drift events,
approve them and watch the remediation flow. Free instances sleep when idle, so the first
visit takes about 30 seconds.

**Real cluster** (needs docker, kind, kubectl):

```bash
GITHUB_TOKEN=<token> ./scripts/up.sh           # kind + Argo CD + payment-api from this repo
./scripts/monitoring-up.sh                     # Prometheus + Alertmanager + latency simulator
GITHUB_TOKEN=<token> ./scripts/deploy-beacon.sh
kubectl -n beacon port-forward svc/beacon 8080:8080

./scripts/latency.sh 1.2                       # the latency alert fires
kubectl -n payments scale deployment payment-api --replicas=12
beacon drift list
beacon approve <event-id> --as sre-oncall --resolution codify
```

**Tests:** `pytest -q` (unit, ~1 s). `tests/e2e` runs against the cluster in CI.

## Configuration

| Variable | Purpose |
|---|---|
| `BEACON_DRY_RUN` | default `true`: PRs go to a local outbox, no Argo CD calls |
| `BEACON_GITHUB_TOKEN`, `BEACON_GITHUB_REPO`, `BEACON_GITHUB_BASE` | open remediation PRs |
| `BEACON_ARGOCD_URL`, `BEACON_ARGOCD_TOKEN`, `BEACON_ARGOCD_APP` | sync after merge |
| `BEACON_SLACK_WEBHOOK` | Slack Block Kit notifications (`beacon notify-test` checks it) |
| `BEACON_API_TOKEN` | bearer token for write endpoints and the GitHub webhook signature |
| `BEACON_NAMESPACES`, `BEACON_CLUSTER`, `BEACON_GITOPS_PATH` | scope |
| `BEACON_PR_POLL_SECONDS`, `BEACON_WAIT_FOR_MERGE`, `BEACON_GIT_SYNC` | merge detection and Git refresh |

Rules live in YAML: field ownership (`config/ownership.yaml`), services, owners, criticality
and dependencies (`config/services.yaml`), registries and RBAC limits (`config/policy.yaml`).

## Interfaces

* **Dashboard:** overview, live drift feed, drift detail with risk breakdown and
  approve/reject, incidents with timeline, approvals, remediations, simulation, audit log.
* **API:** `/api/v1/drift-events`, `incidents`, `approvals/{id}/approve`, `remediations`,
  `simulate`, `audit-events`, `webhooks/alertmanager`, `webhooks/github`, … (OpenAPI at `/docs`).
* **CLI:** `beacon drift list|show`, `approve`, `reject`, `remediate`, `simulate --file`, `audit verify`.
* **Metrics:** `beacon_drift_detected_total`, `beacon_detection_latency_seconds`,
  `beacon_watcher_reconnects_total`, `beacon_remediation_success_total`, …

## Docs

[Architecture](docs/architecture.md) · [Demo script](docs/demo-script.md) · [Threat model](docs/threat-model.md)

## Layout

```
beacon/    watcher · desired_state · ownership · diff · detector · risk · incidents
           decision · engine · gitops · argocd · store · notify · metrics · api · cli
config/    ownership, services, policy rules
gitops/    payment-api manifests that Argo CD deploys (and Beacon guards)
deploy/    kind, Argo CD Application, Beacon in-cluster, Prometheus/Alertmanager
scripts/   up · monitoring-up · deploy-beacon · latency · demo_story · down
tests/     unit tests + e2e against a real cluster
```

## Roadmap

Kyverno as the policy source, dev/staging/prod-sim multi-cluster, OIDC login, more resource
types (StatefulSet, HPA, Secret metadata), and more notification channels.
