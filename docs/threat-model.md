# Threat model (MVP)

| Asset | Threat | Mitigation |
|---|---|---|
| Cluster | Beacon is compromised and used to change workloads | In-cluster RBAC is `get/list/watch` only, per namespace. Beacon has no write verbs. |
| Secrets | Secret values leak through Beacon | Secrets are not watched in the MVP. Secret-looking keys are redacted before the audit log. |
| Git repo | Beacon pushes a malicious change | Remediation is always a PR; branch protection and review decide what merges. Token scope: contents + pull requests on one repo. |
| Approvals | One person approves their own critical change | Two distinct approvers for critical drift; the same name cannot approve twice. |
| API | Unauthenticated approvals | `BEACON_API_TOKEN` guards every write endpoint (constant-time compare). OIDC is on the roadmap. |
| Webhooks | Forged GitHub "merged" events | HMAC-SHA256 signature check with the shared secret. |
| Audit log | Someone edits history to hide an approval | Append-only triggers, SHA-256 hash chain, `/api/v1/health` reports chain validity. |
| Alert ingestion | Fake alerts make an unauthorized change look like an emergency | Emergency classification only *relaxes* reliability changes; security drift is blocked regardless of incident context. Put the Alertmanager webhook behind the cluster network. |
| Supply chain | Unapproved or mutable images | Registry allowlist and `:latest` detection in the risk engine and simulation. |

Known gaps (roadmap): OIDC/SSO, Kyverno policies as the source of truth,
signed images (cosign) for Beacon itself, Postgres with row-level security for
multi-tenant use.
