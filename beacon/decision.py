"""Decision engine: what happens after drift is detected.

Implements the decision matrix from the spec. Beacon never applies a high-risk
production change by itself: the only automatic actions are for low-risk drift
outside production, and everything else goes through approval and Git.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .models import Decision, DriftEvent, Severity

ALWAYS_BLOCK = {
    "networkpolicy_deleted", "public_ingress_created", "public_exposure", "rbac_escalation",
    "privileged_container", "container_added",
}
APPROVAL_TYPES = {
    "replica_change", "image_change", "resource_limit_change", "configmap_change", "config_reference_change",
    "networkpolicy_modified", "ingress_modified", "rbac_change", "rbac_deleted", "service_change",
    "secret_reference_change", "service_account_change", "resource_deleted", "spec_change",
}
COSMETIC = {"label_change"}
LABEL_FIX = {"missing_owner_label"}


@dataclass
class DecisionResult:
    decision: Decision
    reason: str
    recommended_action: str
    required_approvals: int = 0
    required_roles: tuple[str, ...] = ()


def in_freeze(now: datetime, policy: dict[str, Any]) -> bool:
    for w in policy.get("change_freeze") or []:
        try:
            start = datetime.fromisoformat(str(w["start"]).replace("Z", "+00:00"))
            end = datetime.fromisoformat(str(w["end"]).replace("Z", "+00:00"))
        except (KeyError, ValueError):
            continue
        if start <= now <= end:
            return True
    return False


def decide(event: DriftEvent, environment: str, policy: dict[str, Any]) -> DecisionResult:
    prod = environment == "production"
    t = event.drift_type
    emergency = event.classification == "emergency_change"
    critical = event.severity == Severity.CRITICAL

    if event.classification == "expected_gitops":
        return DecisionResult(Decision.LOG, "Change was applied by the GitOps controller.", "No action; Git and cluster agree after sync.")

    blocking_policy = any(v.startswith(("restrict-image-registries", "deny-privileged", "restrict-hostpath"))
                          for v in event.policy_violations)
    if t in ALWAYS_BLOCK or blocking_policy or (critical and "security" in [r.value for r in event.risk_types]):
        return DecisionResult(
            Decision.BLOCK_AND_PR,
            "Security-critical drift is never auto-reconciled or accepted silently.",
            "Block auto-reconciliation. Open an urgent PR to restore the Git state; needs service-owner and security approval.",
            required_approvals=2 if critical else 1,
            required_roles=("service-owner", "security"),
        )
    if t in COSMETIC:
        if prod:
            return DecisionResult(Decision.NOTIFY, "Cosmetic change in production.", "Notify the owner; no remediation needed.")
        return DecisionResult(Decision.AUTO_RECONCILE, "Cosmetic change outside production.", "Re-sync from Git automatically.")
    if t in LABEL_FIX:
        if prod:
            return DecisionResult(Decision.NOTIFY, "Ownership label missing in production.", "Notify the owner to restore the label in Git.")
        return DecisionResult(Decision.AUTO_FIX, "Ownership label missing outside production.", "Restore the label from Git automatically.")
    if t in APPROVAL_TYPES:
        if emergency:
            return DecisionResult(
                Decision.EMERGENCY_FOLLOWUP,
                "Change made during an active incident on the same service.",
                "Allow the change for now and open a follow-up PR: either codify it in Git or revert it after the incident.",
                required_approvals=1, required_roles=("service-owner",),
            )
        roles = ("service-owner",) if not critical else ("service-owner", "sre")
        return DecisionResult(
            Decision.REQUIRE_APPROVAL,
            "Out-of-band change to a Git-managed field." + (" A change freeze is active." if in_freeze(event.timestamp, policy) else ""),
            "Review the change; approve to codify it in Git or reject to revert it through GitOps.",
            required_approvals=2 if critical else 1, required_roles=roles,
        )
    if t == "unmanaged_resource":
        return DecisionResult(Decision.NOTIFY, "Resource exists in the cluster but not in Git.", "Ask the owner to add it to Git or delete it.")
    if event.severity.rank <= Severity.LOW.rank:
        return DecisionResult(Decision.LOG, "Low-impact change.", "Logged for audit.")
    return DecisionResult(Decision.REQUIRE_APPROVAL, "Unclassified drift.", "Review the change.", 1, ("service-owner",))
