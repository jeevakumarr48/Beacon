"""Core data model. Mirrors the JSON shapes in the product spec."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(4)}"


class ChangeType(str, Enum):
    ADDED = "added"          # resource exists live but not in Git
    MODIFIED = "modified"
    DELETED = "deleted"      # resource in Git but missing live


class Severity(str, Enum):
    INFO = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class RiskType(str, Enum):
    SECURITY = "security"
    RELIABILITY = "reliability"
    COST = "cost"
    COMPLIANCE = "compliance"
    LOW_IMPACT = "low_impact"


class Decision(str, Enum):
    IGNORE = "ignore"
    LOG = "log"
    NOTIFY = "notify"
    AUTO_RECONCILE = "auto_reconcile"
    AUTO_FIX = "auto_fix"
    REQUIRE_APPROVAL = "require_approval"
    EMERGENCY_FOLLOWUP = "emergency_change_allowed"
    BLOCK_AND_PR = "block_and_pr"


class DriftStatus(str, Enum):
    OPEN = "open"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    REMEDIATION_CREATED = "remediation_created"
    SYNCING = "syncing"
    VERIFIED = "verified"
    VERIFICATION_FAILED = "verification_failed"
    RESOLVED = "resolved"     # live returned to Git state on its own
    IGNORED = "ignored"


class FieldChange(BaseModel):
    path: str
    old_value: Any = None     # value in Git (desired)
    new_value: Any = None     # value live


class RiskBreakdown(BaseModel):
    change_impact: int = 0
    security_exposure: int = 0
    reliability_impact: int = 0
    cost_impact: int = 0
    compliance_impact: int = 0
    service_criticality: int = 0
    environment_criticality: int = 0
    incident_context: int = 0
    reversibility: int = 0

    def total(self) -> int:
        raw = (
            self.change_impact + self.security_exposure + self.reliability_impact + self.cost_impact
            + self.compliance_impact + self.service_criticality + self.environment_criticality
            + self.incident_context - self.reversibility
        )
        return max(0, min(100, raw))


class DriftEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: new_id("drv"))
    timestamp: datetime = Field(default_factory=utcnow)
    cluster: str
    namespace: str
    resource_type: str
    resource_name: str
    change_type: ChangeType
    drift_type: str
    changes: list[FieldChange] = Field(default_factory=list)
    field: str | None = None
    old_value: Any = None
    new_value: Any = None
    source: str = "unknown"
    actor: str | None = None
    git_commit: str | None = None
    risk_type: RiskType = RiskType.LOW_IMPACT
    risk_types: list[RiskType] = Field(default_factory=list)
    risk_score: int = 0
    risk_breakdown: RiskBreakdown = Field(default_factory=RiskBreakdown)
    severity: Severity = Severity.INFO
    policy_violations: list[str] = Field(default_factory=list)
    affected_service: str | None = None
    owner: str | None = None
    related_alert: str | None = None
    incident_id: str | None = None
    classification: str | None = None
    decision: Decision = Decision.LOG
    explanation: str = ""
    recommended_action: str = ""
    status: DriftStatus = DriftStatus.OPEN
    remediation_status: str | None = None
    remediation_pr: str | None = None
    fingerprint: str = ""
    detection_latency_seconds: float | None = None


class Alert(BaseModel):
    alertname: str
    status: str = "firing"
    service: str | None = None
    namespace: str | None = None
    severity: str = "warning"
    summary: str = ""
    starts_at: datetime = Field(default_factory=utcnow)
    ends_at: datetime | None = None
    fingerprint: str = ""
    labels: dict[str, str] = Field(default_factory=dict)


class TimelineEntry(BaseModel):
    at: datetime = Field(default_factory=utcnow)
    text: str
    ref: str | None = None


class Incident(BaseModel):
    incident_id: str = Field(default_factory=lambda: new_id("inc"))
    alert: str
    service: str | None = None
    namespace: str | None = None
    started_at: datetime = Field(default_factory=utcnow)
    resolved_at: datetime | None = None
    status: str = "active"
    severity: str = "high"
    related_drift_events: list[str] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)


class Approval(BaseModel):
    approval_id: str = Field(default_factory=lambda: new_id("apr"))
    drift_event_id: str
    requested_by: str = "beacon"
    requested_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime | None = None
    required_approvals: int = 1
    required_roles: list[str] = Field(default_factory=list)
    approvers: list[dict[str, Any]] = Field(default_factory=list)
    status: str = "pending"   # pending | approved | rejected | expired
    resolution: str | None = None  # codify | revert
    approved_at: datetime | None = None
    comment: str | None = None


class Remediation(BaseModel):
    remediation_id: str = Field(default_factory=lambda: new_id("rem"))
    drift_event_id: str
    mode: str                 # revert | codify
    created_at: datetime = Field(default_factory=utcnow)
    branch: str | None = None
    pr_url: str | None = None
    pr_number: int | None = None
    pr_body: str = ""
    file_changes: dict[str, str] = Field(default_factory=dict)
    status: str = "created"   # created | merged | synced | verified | failed
    verification: dict[str, Any] | None = None


class AuditEvent(BaseModel):
    seq: int | None = None
    at: datetime = Field(default_factory=utcnow)
    actor: str
    action: str
    subject: str
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = ""
    hash: str = ""
