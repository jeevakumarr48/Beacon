"""Turn a live object (or its absence) into classified drift events."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from .desired_state import DesiredSnapshot, ResourceKey
from .diff import diff_objects
from .models import ChangeType, DriftEvent, FieldChange
from .ownership import OwnershipModel, to_pattern

# Managers recorded by the API server in metadata.managedFields.
_MANAGER_SOURCES = [
    ("argocd", "gitops_sync"),
    ("kubectl", "manual_kubectl"),
    ("kube-controller-manager", "controller"),
    ("horizontal-pod-autoscaler", "controller"),
    ("helm", "cicd_outside_gitops"),
    ("terraform", "cicd_outside_gitops"),
    ("github-actions", "cicd_outside_gitops"),
    ("mozilla", "console"),
    ("lens", "console"),
    ("k9s", "manual_cli"),
]


def detect_source(live: dict[str, Any] | None) -> tuple[str, str | None, datetime | None]:
    """Guess who made the latest change from managedFields: (source, manager, time)."""
    if not live:
        return "unknown", None, None
    entries = live.get("metadata", {}).get("managedFields") or []
    latest, latest_t = None, None
    for e in entries:
        # Status writes (the deployment controller updating availableReplicas) are not changes to desired state.
        if e.get("subresource") == "status":
            continue
        t = e.get("time")
        if isinstance(t, str):
            try:
                t = datetime.fromisoformat(t.replace("Z", "+00:00"))
            except ValueError:
                t = None
        # Ties are common (one-second resolution): a person or CI beats a controller.
        is_controller = any(c in (e.get("manager") or "").lower() for c in ("controller-manager", "autoscaler"))
        if t and (latest_t is None or t > latest_t or (t == latest_t and not is_controller)):
            latest, latest_t = e, t
    if not latest:
        return "unknown", None, None
    manager = (latest.get("manager") or "").lower()
    for needle, source in _MANAGER_SOURCES:
        if needle in manager:
            return source, latest.get("manager"), latest_t
    return "out_of_band", latest.get("manager"), latest_t


# -- classification ----------------------------------------------------------------------

def _rbac_rules_dangerous(rules: list[dict[str, Any]] | None, policy: dict[str, Any]) -> bool:
    verbs = set(policy.get("rbac_dangerous_verbs", ["*"]))
    resources = set(policy.get("rbac_dangerous_resources", ["*", "secrets"]))
    for r in rules or []:
        if verbs & set(r.get("verbs", [])) or resources & set(r.get("resources", [])):
            return True
    return False


def _classify_deployment_change(c: FieldChange) -> str:
    p = to_pattern(c.path)
    if p == "spec.replicas":
        return "replica_change"
    if p.endswith("containers[*].image"):
        return "image_change"
    if ".resources" in p:
        return "resource_limit_change"
    if any(s in p for s in ("privileged", "allowPrivilegeEscalation", "hostNetwork", "hostPID", "volumes", "runAsNonRoot", "runAsUser")):
        return "privileged_container"
    if p.endswith("containers[*]") and c.old_value is None:
        return "container_added"
    if "secretRef" in p or "secretKeyRef" in p or "secretName" in p:
        return "secret_reference_change"
    if p.startswith("metadata.labels"):
        return "missing_owner_label" if p.endswith(".owner") and c.new_value is None else "label_change"
    if "envFrom" in p or ".env" in p:
        return "config_reference_change"
    if "serviceAccountName" in p:
        return "service_account_change"
    return "spec_change"


def classify(kind: str, change_type: ChangeType, changes: list[FieldChange],
             desired: dict | None, live: dict | None, policy: dict[str, Any]) -> dict[str, list[FieldChange]]:
    """Map changes to drift types. Returns {drift_type: [changes]}."""
    groups: dict[str, list[FieldChange]] = {}

    def add(t: str, c: FieldChange | None = None) -> None:
        groups.setdefault(t, [])
        if c:
            groups[t].append(c)

    if change_type == ChangeType.DELETED:
        add({"NetworkPolicy": "networkpolicy_deleted", "Role": "rbac_deleted", "RoleBinding": "rbac_deleted"}
            .get(kind, "resource_deleted"), FieldChange(path="(resource)", old_value="present", new_value="deleted"))
        return groups

    if change_type == ChangeType.ADDED:
        marker = FieldChange(path="(resource)", old_value="absent", new_value="created")
        spec = (live or {}).get("spec", {})
        if kind == "Ingress":
            add("public_ingress_created", marker)
        elif kind == "Service" and spec.get("type") in ("LoadBalancer", "NodePort"):
            add("public_exposure", marker)
        elif kind == "Role" and _rbac_rules_dangerous((live or {}).get("rules"), policy) or kind == "RoleBinding":
            add("rbac_escalation", marker)
        else:
            add("unmanaged_resource", marker)
        return groups

    for c in changes:
        p = to_pattern(c.path)
        if kind == "Deployment":
            add(_classify_deployment_change(c), c)
        elif kind == "Service":
            if p == "spec.type" and c.new_value in ("LoadBalancer", "NodePort") or p.startswith("spec.externalIPs") or p.startswith("spec.loadBalancerSourceRanges"):
                add("public_exposure", c)
            else:
                add("service_change", c)
        elif kind == "NetworkPolicy":
            add("networkpolicy_modified", c)
        elif kind == "Ingress":
            add("ingress_modified", c)
        elif kind == "ConfigMap":
            add("configmap_change", c)
        elif kind == "Role":
            dangerous = _rbac_rules_dangerous((live or {}).get("rules"), policy) and not _rbac_rules_dangerous(
                (desired or {}).get("rules"), policy)
            add("rbac_escalation" if dangerous else "rbac_change", c)
        elif kind == "RoleBinding":
            add("rbac_escalation" if p.startswith("roleRef") or c.new_value else "rbac_change", c)
        else:
            add("spec_change", c)
    return groups


def fingerprint(key: ResourceKey, drift_type: str, changes: list[FieldChange]) -> str:
    payload = json.dumps([list(key), drift_type, [c.model_dump() for c in changes]], sort_keys=True, default=str)
    return hashlib.sha256(payload.encode()).hexdigest()[:16]


class DriftDetector:
    def __init__(self, ownership: OwnershipModel, policy: dict[str, Any], cluster: str):
        self.own = ownership
        self.policy = policy
        self.cluster = cluster

    def compare(self, key: ResourceKey, desired: dict | None, live: dict | None,
                snapshot: DesiredSnapshot | None = None) -> list[DriftEvent]:
        kind, ns, name = key
        if desired is None and live is None:
            return []
        if desired is None:
            if self.own.ignore_extra(kind, name) or (live or {}).get("metadata", {}).get("ownerReferences"):
                return []
            change_type, changes = ChangeType.ADDED, []
        elif live is None:
            change_type, changes = ChangeType.DELETED, []
        else:
            hpa = bool(snapshot and (ns, name) in snapshot.hpa_targets())
            changes = diff_objects(self.own, kind, desired, live, hpa_managed=hpa)
            if not changes:
                return []
            change_type = ChangeType.MODIFIED

        source, manager, changed_at = detect_source(live)
        events = []
        for drift_type, group in classify(kind, change_type, changes, desired, live, self.policy).items():
            first = group[0] if group else None
            events.append(DriftEvent(
                cluster=self.cluster, namespace=ns, resource_type=kind, resource_name=name,
                change_type=change_type, drift_type=drift_type, changes=group,
                field=first.path if first else None,
                old_value=first.old_value if first else None,
                new_value=first.new_value if first else None,
                source=source, actor=manager,
                git_commit=snapshot.git.commit[:7] if snapshot and snapshot.git.commit else None,
                fingerprint=fingerprint(key, drift_type, group),
                detection_latency_seconds=None,
            ))
            if changed_at is not None:
                events[-1].detection_latency_seconds = max(0.0, (events[-1].timestamp - changed_at).total_seconds())
        return events
