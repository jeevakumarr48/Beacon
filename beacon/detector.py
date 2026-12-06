"""Turn a live object (or its absence) into classified drift events."""

from __future__ import annotations

import hashlib
import json
import re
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


_SEG = re.compile(r"([^.\[\]]+)(?:\[([^\]]+)\])?")


def _fields_path(path: str) -> list[str]:
    """``spec.template.spec.containers[api].image`` -> fieldsV1 keys ``f:spec ... k:{"name":"api"} f:image``."""
    out: list[str] = []
    for m in _SEG.finditer(path):
        out.append(f"f:{m.group(1)}")
        if m.group(2) is not None:
            out.append("k:" + json.dumps({"name": m.group(2)}, separators=(",", ":")))
    return out


def _owned_depth(fields: dict[str, Any], keys: list[str]) -> int:
    depth, cur = 0, fields
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            break
        cur, depth = cur[k], depth + 1
    return depth


def _manager_source(manager: str) -> str:
    low = manager.lower()
    for needle, source in _MANAGER_SOURCES:
        if needle in low:
            return source
    return "out_of_band"


def _parse_t(t: Any) -> datetime | None:
    if isinstance(t, str):
        try:
            return datetime.fromisoformat(t.replace("Z", "+00:00"))
        except ValueError:
            return None
    return t if isinstance(t, datetime) else None


def detect_source(live: dict[str, Any] | None, changes: list[FieldChange] | None = None
                  ) -> tuple[str, str | None, datetime | None]:
    """Who made the change: (source, manager, time).

    First choice: the managedFields entry that owns the changed field. With Update
    operations the API server moves field ownership to the last writer, so this is
    exact, and it works for subresource writes such as ``kubectl scale`` whose
    entries carry no timestamp. Fallback: the most recent non-status entry.
    """
    if not live:
        return "unknown", None, None
    entries = [e for e in live.get("metadata", {}).get("managedFields") or [] if e.get("subresource") != "status"]
    for c in changes or []:
        if c.path.startswith("("):
            continue
        keys = _fields_path(c.path)
        best, best_depth = None, 0
        for e in entries:
            d = _owned_depth(e.get("fieldsV1") or {}, keys)
            if d > best_depth:
                best, best_depth = e, d
        if best is not None and best_depth == len(keys):
            return _manager_source(best.get("manager") or ""), best.get("manager"), _parse_t(best.get("time"))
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

_READ = {"get", "list", "watch"}
_RBAC_RESOURCES = {"roles", "rolebindings", "clusterroles", "clusterrolebindings"}
_POWERFUL_ROLES = {"cluster-admin", "admin", "edit"}


def _rbac_rules_dangerous(rules: list[dict[str, Any]] | None, policy: dict[str, Any]) -> bool:
    """Escalation = wildcard or escalate/bind/impersonate verbs, any access to secrets,
    or write access to RBAC objects. Read-only access to RBAC objects is not escalation."""
    verbs_bad = set(policy.get("rbac_dangerous_verbs", ["*", "escalate", "bind", "impersonate"]))
    for r in rules or []:
        verbs, resources = set(r.get("verbs", [])), set(r.get("resources", []))
        if verbs & verbs_bad or "*" in resources or "secrets" in resources:
            return True
        if resources & _RBAC_RESOURCES and not verbs <= _READ:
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
        elif (kind == "Role" and _rbac_rules_dangerous((live or {}).get("rules"), policy)) or (
                kind == "RoleBinding" and (live or {}).get("roleRef", {}).get("name") in _POWERFUL_ROLES):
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

        events = []
        for drift_type, group in classify(kind, change_type, changes, desired, live, self.policy).items():
            source, manager, changed_at = detect_source(live, group)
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
