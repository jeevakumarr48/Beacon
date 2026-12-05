"""Risk intelligence: turn a drift event into category, score, severity and explanation.

Score = change impact + security + reliability + cost + compliance
      + service criticality + environment criticality + incident context - reversibility
(clamped to 0..100). Each rule also has a severity floor, so a deleted
NetworkPolicy is always critical whatever the arithmetic says.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import DriftEvent, RiskBreakdown, RiskType, Severity
from .ownership import to_pattern


@dataclass(frozen=True)
class RiskRule:
    risk_types: tuple[RiskType, ...]
    floor: Severity
    change_impact: int = 0
    security: int = 0
    reliability: int = 0
    cost: int = 0
    compliance: int = 0
    reversibility: int = 10
    public_exposure: bool = False
    title: str = ""


S, R, C, P, L = RiskType.SECURITY, RiskType.RELIABILITY, RiskType.COST, RiskType.COMPLIANCE, RiskType.LOW_IMPACT

RULES: dict[str, RiskRule] = {
    "networkpolicy_deleted": RiskRule((S,), Severity.CRITICAL, 10, 40, 0, 0, 5, 10, True, "NetworkPolicy deleted"),
    "networkpolicy_modified": RiskRule((S,), Severity.HIGH, 10, 30, 0, 0, 5, 10, False, "NetworkPolicy modified"),
    "public_ingress_created": RiskRule((S,), Severity.CRITICAL, 10, 40, 0, 0, 5, 10, True, "Public ingress created"),
    "public_exposure": RiskRule((S,), Severity.CRITICAL, 10, 40, 0, 5, 5, 10, True, "Service exposed outside the cluster"),
    "ingress_modified": RiskRule((S, R), Severity.HIGH, 10, 25, 10, 0, 0, 10, True, "Ingress modified"),
    "privileged_container": RiskRule((S,), Severity.CRITICAL, 10, 40, 0, 0, 10, 10, False, "Privileged container settings"),
    "container_added": RiskRule((S, R), Severity.HIGH, 10, 30, 10, 5, 5, 10, False, "Container added outside Git"),
    "rbac_escalation": RiskRule((S,), Severity.CRITICAL, 10, 45, 0, 0, 10, 10, False, "RBAC privilege escalation"),
    "rbac_change": RiskRule((S, P), Severity.MEDIUM, 10, 20, 0, 0, 10, 10, False, "RBAC changed"),
    "rbac_deleted": RiskRule((R,), Severity.MEDIUM, 10, 5, 20, 0, 5, 10, False, "RBAC object deleted"),
    "image_change": RiskRule((S, R), Severity.HIGH, 10, 15, 15, 0, 0, 10, False, "Image changed outside Git"),
    "secret_reference_change": RiskRule((S,), Severity.HIGH, 10, 30, 10, 0, 0, 10, False, "Secret reference changed"),
    "service_account_change": RiskRule((S,), Severity.HIGH, 10, 30, 0, 0, 5, 10, False, "Service account changed"),
    "replica_change": RiskRule((R, C), Severity.MEDIUM, 10, 0, 10, 10, 0, 10, False, "Replica count changed"),
    "resource_limit_change": RiskRule((C, R), Severity.MEDIUM, 10, 0, 10, 10, 0, 10, False, "Resource limits changed"),
    "configmap_change": RiskRule((R,), Severity.MEDIUM, 10, 0, 20, 0, 0, 10, False, "Application configuration changed"),
    "config_reference_change": RiskRule((R,), Severity.MEDIUM, 10, 5, 15, 0, 0, 10, False, "Config reference changed"),
    "service_change": RiskRule((R,), Severity.MEDIUM, 10, 5, 15, 0, 0, 10, False, "Service changed"),
    "resource_deleted": RiskRule((R,), Severity.HIGH, 15, 0, 30, 0, 0, 10, False, "Resource deleted"),
    "missing_owner_label": RiskRule((P,), Severity.LOW, 0, 0, 0, 5, 15, 10, False, "Owner label removed"),
    "label_change": RiskRule((L,), Severity.INFO, 0, 0, 0, 0, 5, 10, False, "Label changed"),
    "unmanaged_resource": RiskRule((P,), Severity.LOW, 5, 5, 0, 0, 10, 5, False, "Resource not managed by Git"),
    "spec_change": RiskRule((R,), Severity.LOW, 10, 0, 10, 0, 0, 10, False, "Spec changed"),
}
DEFAULT_RULE = RiskRule((L,), Severity.INFO, 5, 0, 0, 0, 0, 10, False, "Change")

SERVICE_CRITICALITY = {"critical": 25, "high": 15, "medium": 8, "low": 0}


def severity_from_score(score: int) -> Severity:
    if score >= 90:
        return Severity.CRITICAL
    if score >= 65:
        return Severity.HIGH
    if score >= 40:
        return Severity.MEDIUM
    if score >= 15:
        return Severity.LOW
    return Severity.INFO


def _registry(image: str) -> str:
    name = image.split("@")[0]
    parts = name.split("/")
    if len(parts) == 1 or ("." not in parts[0] and ":" not in parts[0] and parts[0] != "localhost"):
        return "docker.io/" + "/".join(parts[:-1] or ["library"])
    return "/".join(parts[:-1])


def _tag(image: str) -> str | None:
    if "@" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    return last.split(":", 1)[1] if ":" in last else "latest"


def policy_violations(event: DriftEvent, live: dict[str, Any] | None, policy: dict[str, Any]) -> list[str]:
    """Baseline policy checks relevant to this event (live state, not the diff)."""
    out: list[str] = []
    approved = policy.get("approved_registries", [])
    for c in event.changes:
        if to_pattern(c.path).endswith("containers[*].image") and isinstance(c.new_value, str):
            reg = _registry(c.new_value)
            if approved and not any(reg == a or reg.startswith(a.rstrip("/") + "/") for a in approved):
                out.append(f"restrict-image-registries: {c.new_value} is not from an approved registry")
            tag = _tag(c.new_value)
            if tag in policy.get("deny_mutable_tags", ["latest"]):
                out.append(f"require-image-digest: {c.new_value} uses mutable tag '{tag}'")
        if "privileged" in c.path and c.new_value is True:
            out.append("deny-privileged-containers: privileged: true")
        if "allowPrivilegeEscalation" in c.path and c.new_value is True:
            out.append("deny-privilege-escalation: allowPrivilegeEscalation: true")
        if "volumes" in c.path and isinstance(c.new_value, dict) and "hostPath" in c.new_value:
            out.append("restrict-hostpath: hostPath volume mounted")
        if c.path.endswith(".resources.limits") and c.new_value is None:
            out.append("require-resource-limits: limits removed")
    if event.drift_type == "networkpolicy_deleted" and event.resource_name.endswith("default-deny"):
        out.append("require-default-deny-networkpolicy: default-deny policy missing")
    if event.drift_type in ("public_ingress_created", "public_exposure"):
        out.append("deny-public-ingress: resource exposes a service outside the cluster")
    if event.drift_type == "rbac_escalation":
        out.append("restrict-privileged-service-accounts: RBAC grants broad or escalating permissions")
    if live is not None and event.change_type.value == "added":
        out.extend(scan_object(live, policy))
    if live is not None:
        labels = live.get("metadata", {}).get("labels") or {}
        for req in policy.get("require_labels", []):
            if req not in labels and event.resource_type in ("Deployment",):
                out.append(f"require-{req}-label: label '{req}' missing")
    return sorted(set(out))


def scan_object(obj: dict[str, Any], policy: dict[str, Any]) -> list[str]:
    """Whole-object baseline checks, used for new resources and simulation."""
    out: list[str] = []
    pod = obj.get("spec", {}).get("template", {}).get("spec") if obj.get("kind") in ("Deployment", "StatefulSet", "DaemonSet") else None
    if not pod:
        return out
    approved = policy.get("approved_registries", [])
    for c in pod.get("containers", []) + pod.get("initContainers", []):
        image = c.get("image", "")
        reg = _registry(image)
        if approved and not any(reg == a or reg.startswith(a.rstrip("/") + "/") for a in approved):
            out.append(f"restrict-image-registries: {image} is not from an approved registry")
        if _tag(image) in policy.get("deny_mutable_tags", ["latest"]):
            out.append(f"require-image-digest: {image} uses a mutable tag")
        sc = c.get("securityContext") or {}
        if sc.get("privileged"):
            out.append(f"deny-privileged-containers: {c.get('name')} is privileged")
        if not (c.get("resources") or {}).get("limits"):
            out.append(f"require-resource-limits: {c.get('name')} has no limits")
        if not (c.get("resources") or {}).get("requests"):
            out.append(f"require-resource-requests: {c.get('name')} has no requests")
    if not (pod.get("securityContext") or {}).get("runAsNonRoot"):
        out.append("require-non-root: pod does not set runAsNonRoot")
    for v in pod.get("volumes", []) or []:
        if "hostPath" in v:
            out.append(f"restrict-hostpath: volume {v.get('name')} uses hostPath")
    if pod.get("hostNetwork"):
        out.append("restrict-host-network: hostNetwork enabled")
    return out


@dataclass
class RiskContext:
    service: str | None = None
    owner: str | None = None
    service_criticality: str = "medium"
    environment: str = "production"
    environment_criticality: int = 20
    emergency: bool = False           # correlated with an active incident on the same service
    possible_emergency: bool = False  # correlated with a dependency's incident
    extra: dict[str, Any] = field(default_factory=dict)


def _cost_factor(event: DriftEvent) -> int:
    if event.drift_type != "replica_change":
        return 0
    try:
        old, new = int(event.old_value), int(event.new_value)
    except (TypeError, ValueError):
        return 0
    if old <= 0 or new <= old:
        return 0
    ratio = new / old
    return 10 if ratio >= 3 else 5 if ratio >= 1.5 else 0


def assess(event: DriftEvent, ctx: RiskContext, live: dict[str, Any] | None, policy: dict[str, Any]) -> DriftEvent:
    rule = RULES.get(event.drift_type, DEFAULT_RULE)
    violations = policy_violations(event, live, policy)
    b = RiskBreakdown(
        change_impact=rule.change_impact,
        security_exposure=rule.security + (10 if any("registr" in v or "digest" in v for v in violations) else 0),
        reliability_impact=rule.reliability,
        cost_impact=rule.cost + _cost_factor(event),
        compliance_impact=rule.compliance + (5 * min(len(violations), 2)),
        service_criticality=SERVICE_CRITICALITY.get(ctx.service_criticality, 8),
        environment_criticality=ctx.environment_criticality,
        reversibility=rule.reversibility,
    )
    # Incident context: a correlated emergency change is explained, an unexplained one is not.
    if ctx.emergency and S not in rule.risk_types:
        b.incident_context = -10
    elif not ctx.emergency and not ctx.possible_emergency and ctx.environment == "production":
        b.incident_context = 5
    score = b.total()
    sev = severity_from_score(score)
    if rule.floor.rank > sev.rank:
        sev = rule.floor
    if ctx.emergency and S not in rule.risk_types and sev.rank > Severity.MEDIUM.rank and rule.floor.rank <= Severity.MEDIUM.rank:
        sev = Severity.MEDIUM  # emergency reliability change: allowed, but tracked
    if any(v.startswith(("restrict-image-registries", "deny-privileged")) for v in violations) and sev.rank < Severity.HIGH.rank:
        sev = Severity.HIGH

    event.risk_types = list(rule.risk_types)
    if violations and S not in event.risk_types and any("registr" in v or "privileged" in v for v in violations):
        event.risk_types.insert(0, S)
    event.risk_type = event.risk_types[0]
    event.risk_breakdown = b
    event.risk_score = score
    event.severity = sev
    event.policy_violations = violations
    event.affected_service = ctx.service
    event.owner = ctx.owner
    event.explanation = explain(event, rule, ctx)
    return event


def _fmt(v: Any) -> str:
    if isinstance(v, (dict, list)):
        s = str(v)
        return s if len(s) < 60 else s[:57] + "..."
    return "unset" if v is None else str(v)


def explain(event: DriftEvent, rule: RiskRule, ctx: RiskContext) -> str:
    where = f"{event.resource_type}/{event.resource_name} in {event.namespace} ({event.cluster})"
    if event.change_type.value == "deleted":
        what = f"{where} was deleted but Git says it should exist."
    elif event.change_type.value == "added":
        what = f"{where} exists in the cluster but is not declared in Git."
    else:
        what = f"{where}: {event.field} changed from {_fmt(event.old_value)} to {_fmt(event.new_value)}"
        if len(event.changes) > 1:
            what += f" (+{len(event.changes) - 1} more field{'s' if len(event.changes) > 2 else ''})"
        what += "."
    src = {"manual_kubectl": " The change was made by hand with kubectl.",
           "console": " The change came from a UI or console.",
           "cicd_outside_gitops": " The change came from CI/CD outside GitOps.",
           "out_of_band": f" The change came from an unknown client ({event.actor}).",
           }.get(event.source, "")
    why = f" {rule.title}: {', '.join(t.value for t in rule.risk_types)} risk"
    if rule.public_exposure:
        why += ", and it may expose the service to traffic it should not receive"
    why += "."
    if event.policy_violations:
        why += f" Violates {len(event.policy_violations)} polic{'y' if len(event.policy_violations) == 1 else 'ies'}."
    if ctx.emergency:
        why += " It happened during an active incident on the same service, so it looks like an emergency change."
    elif ctx.possible_emergency:
        why += " It happened during an incident on a related service; it may be an emergency change."
    return what + src + why
