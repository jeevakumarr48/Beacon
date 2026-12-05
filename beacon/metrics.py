"""Prometheus metrics."""

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

REGISTRY = CollectorRegistry()

WATCH_EVENTS = Counter("beacon_watch_events_total", "Kubernetes watch events received", ["kind", "type"], registry=REGISTRY)
DRIFT_DETECTED = Counter("beacon_drift_detected_total", "Drift events detected", ["kind", "drift_type"], registry=REGISTRY)
DRIFT_BY_RISK = Counter("beacon_drift_by_risk_total", "Drift by risk category and severity", ["risk_type", "severity"], registry=REGISTRY)
DETECTION_LATENCY = Histogram("beacon_detection_latency_seconds", "Time from live change to detection",
                              buckets=(0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60), registry=REGISTRY)
INCIDENT_CORRELATION = Counter("beacon_incident_correlation_total", "Drift correlated with incidents", ["classification"], registry=REGISTRY)
REMEDIATION_PR = Counter("beacon_remediation_pr_total", "Remediation PRs created", ["mode"], registry=REGISTRY)
APPROVAL_LATENCY = Histogram("beacon_approval_latency_seconds", "Time from approval request to decision",
                             buckets=(30, 60, 300, 900, 1800, 3600, 14400), registry=REGISTRY)
REMEDIATION_SUCCESS = Counter("beacon_remediation_success_total", "Verified remediations", registry=REGISTRY)
VERIFICATION_FAILURES = Counter("beacon_verification_failures_total", "Failed verifications", registry=REGISTRY)
POLICY_VIOLATIONS = Counter("beacon_policy_violations_total", "Policy violations seen in drift", ["policy"], registry=REGISTRY)
WATCHER_RECONNECTS = Counter("beacon_watcher_reconnects_total", "Watch reconnects", ["kind", "reason"], registry=REGISTRY)
OPEN_DRIFT = Gauge("beacon_open_drift", "Open drift events", ["severity"], registry=REGISTRY)
