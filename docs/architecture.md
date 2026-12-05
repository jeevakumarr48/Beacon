# Architecture

Beacon is a single Python service (FastAPI + the official Kubernetes client) with
one job: turn a live Kubernetes change into a safe, auditable decision.

## Components

```mermaid
flowchart TD
    K8s[(Kubernetes API<br/>prod-sim)] -- "list + watch<br/>(resourceVersion, bookmarks)" --> W[Watcher<br/>beacon/watcher.py]
    Git[(GitOps repo)] -- "kustomize render" --> DS[Desired state<br/>beacon/desired_state.py]
    W --> D[Detector + meaningful diff<br/>diff.py · ownership.py · detector.py]
    DS --> D
    D --> R[Risk engine<br/>risk.py]
    AM[Alertmanager webhook] --> IC[Incident correlator<br/>incidents.py]
    R --> IC
    IC --> DE[Decision engine<br/>decision.py]
    DE -->|approval needed| AP[Approvals<br/>engine.py]
    DE -->|block / emergency| PR[GitOps remediation<br/>gitops.py]
    AP --> PR
    PR -->|pull request| GH[(GitHub)]
    GH -->|merged webhook| SY[Argo CD sync<br/>argocd.py]
    SY --> K8s
    W -->|resource back in line| V[Verification<br/>engine.verify]
    V --> AU[(Audit log<br/>store.py, hash chain)]
    DE --> AU
    AP --> AU
    PR --> AU
    DE --> N[Slack · metrics · dashboard]
```

## Data flow for one change

```mermaid
sequenceDiagram
    participant Eng as Engineer
    participant K as Kubernetes API
    participant B as Beacon
    participant GH as GitHub
    participant A as Argo CD
    Eng->>K: kubectl delete networkpolicy payments-default-deny
    K-->>B: watch event DELETED
    B->>B: desired state says it should exist → networkpolicy_deleted
    B->>B: risk 85/100 critical · decision block_and_pr
    B->>GH: open [URGENT] restore PR (labels: beacon, security, critical)
    B->>B: approval requested (2 approvers: service-owner, security)
    Note over B: Slack + dashboard + audit log
    Eng->>B: approve (alice), approve (bob)
    GH-->>B: PR merged (webhook)
    B->>A: sync payment-api
    A->>K: apply Git state
    K-->>B: watch event ADDED payments-default-deny
    B->>B: verify: exists, matches Git, Argo CD Synced → verified
```

## Key design decisions

| Decision | Why |
|---|---|
| Watch API, not polling | Detection in about a second, and the stream carries `managedFields` so Beacon can tell a `kubectl` edit from an Argo CD sync. |
| Compare only fields Git declares, plus a short sensitive list | This is how Argo CD avoids false positives from defaulting and controllers. The sensitive list catches the dangerous live-only additions (privileged, hostPath, extra containers). |
| Field ownership in YAML | Teams can say "replicas belong to the HPA" without code changes. |
| Severity floors on top of the score | The score ranks events; the floor guarantees a deleted NetworkPolicy is never "medium" because the service is low criticality. |
| Remediation only through Git | Beacon's in-cluster RBAC is read-only. Every fix is reviewable, revertable and visible in Git history. |
| PR opened at detection for emergency and blocked drift | On-call gets a ready-made PR during the incident; the approval gates the sync, not the paperwork. |
| SQLite with a hash-chained, append-only audit table | Zero-ops for the MVP. Triggers reject UPDATE/DELETE and the chain makes any out-of-band edit detectable. Swappable for Postgres. |
| Dry-run by default | Safe to point at any cluster: nothing is written anywhere until you opt in. |

## Scaling path

* One watcher thread per (kind, namespace) today. For many namespaces, switch to
  cluster-scoped watches with label selectors, or shared informers.
* Multi-cluster: run one watcher per kubeconfig context and add `cluster` to the
  resource key (already present on every event).
* The engine is synchronous behind a lock; at higher volume put a queue between
  the watcher and the engine.
