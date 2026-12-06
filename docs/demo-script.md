# Demo script (about 4 minutes)

Record this on the real cluster. Keep two windows side by side: a terminal and the
Beacon dashboard (`kubectl -n beacon port-forward svc/beacon 8080:8080`).

## Setup (before recording)

```bash
GITHUB_TOKEN=<token> ./scripts/up.sh
./scripts/monitoring-up.sh
GITHUB_TOKEN=<token> ./scripts/deploy-beacon.sh
kubectl -n beacon port-forward svc/beacon 8080:8080
```

Open the dashboard Overview: no drift, Git commit shown top right.

## 0. Context (20 s)

> "payment-api is deployed by Argo CD from Git: 3 replicas, a default-deny NetworkPolicy.
> Beacon runs in the cluster with read-only access."

```bash
./scripts/latency.sh 1.2
```

> "Latency just breached the SLO. Prometheus fires, Alertmanager tells Beacon." Show **Incidents**.

## 1. Manual change (20 s)

```bash
kubectl -n payments scale deployment payment-api --replicas=12
```

> "On-call scales by hand. No PR, Git still says 3."

## 2. Detection (30 s)

Switch to **Live drift**: the row is already there.

> "Beacon got this from the Kubernetes watch API in about a tenth of a second. It only compares
> the fields Git owns, so defaults and status never show up as noise. It knows it was kubectl,
> from the field ownership the API server records."

## 3. Risk and incident correlation (45 s)

Open the row.

> "Risk 65 out of 100, reliability and cost. Because it happened during an incident on the same
> service, Beacon classifies it as an emergency change: allowed, not blocked. The same command on
> a quiet afternoon would be an unauthorized change needing approval."

Point at the risk breakdown and the incident link. Open the incident timeline.

## 4. GitHub PR and human approval (60 s)

Click the PR link.

> "Beacon already opened this PR: the change, the risk, the incident, a rollback plan, and a
> choice: keep the capacity or revert."

Back in Beacon, approve as `sre-oncall`, role service-owner, resolution **codify**, comment
"keep 12 while we investigate". Merge the PR on GitHub.

## 5. Argo CD and verification (45 s)

> "Beacon notices the merge, waits for the commit, triggers Argo CD, and verifies."

Refresh the drift: status **verified**, checks all green. Show Argo CD `Synced`.

```bash
./scripts/latency.sh 0.1
```

Open **Audit log**: "Every step, hash-chained."

## Bonus: the dangerous path (30 s)

```bash
kubectl -n payments delete networkpolicy payments-default-deny
```

> "Critical security drift: blocked, urgent restore PR, two different approvers required."

## Close

> "Beacon doesn't just detect drift. It decides what's safe, fixes it through Git, and proves it worked."

