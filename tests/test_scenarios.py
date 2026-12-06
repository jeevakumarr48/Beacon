"""End-to-end drift scenarios from the spec, run through the full engine."""

import copy

from beacon.incidents import parse_alertmanager
from beacon.models import Decision, DriftStatus, Severity

from .conftest import FIRING, as_live, touched


def live_of(beacon, kind, name):
    return copy.deepcopy(beacon.live[(kind, "payments", name)])


def test_manual_scale_without_incident_requires_approval(beacon, key):
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]), "kubectl-scale")
    obj["spec"]["replicas"] = 12
    [ev] = beacon.handle_live(k, obj)
    assert ev.drift_type == "replica_change"
    assert ev.source == "manual_kubectl"
    assert ev.classification == "unauthorized_change"
    assert ev.decision == Decision.REQUIRE_APPROVAL
    assert ev.status == DriftStatus.PENDING_APPROVAL
    assert ev.owner == "payments-team" and ev.affected_service == "payment-api"
    assert ev.severity in (Severity.HIGH, Severity.MEDIUM)
    assert ev.detection_latency_seconds is not None and ev.detection_latency_seconds < 5


def test_scenario_1_emergency_scaling(beacon, key):
    beacon.ingest_alerts(parse_alertmanager(FIRING))
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]), "kubectl-scale")
    obj["spec"]["replicas"] = 12
    [ev] = beacon.handle_live(k, obj)

    assert ev.classification == "emergency_change"
    assert ev.decision == Decision.EMERGENCY_FOLLOWUP
    assert ev.severity == Severity.MEDIUM
    assert ev.related_alert == "PaymentApiLatencyHigh"
    # Follow-up PR is opened right away and codifies 12 replicas.
    rem = beacon.store.remediation_for(ev.event_id)
    assert rem.mode == "codify"
    [content] = rem.file_changes.values()
    assert "replicas: 12" in content
    assert "Codify emergency" in open(rem.pr_url.removeprefix("file://")).read()
    # Incident timeline links the drift.
    inc = beacon.store.get_incident(ev.incident_id)
    assert ev.event_id in inc.related_drift_events
    assert any("emergency_change" in t.text for t in inc.timeline)

    # Same drift again (another MODIFIED with identical values) is not duplicated.
    assert beacon.handle_live(k, obj) == []
    # Engineer bumps to 15: the open event is updated, not duplicated.
    obj2 = copy.deepcopy(obj)
    obj2["spec"]["replicas"] = 15
    assert beacon.handle_live(k, obj2) == []
    assert beacon.store.get_drift(ev.event_id).new_value == 15


def test_scenario_2_networkpolicy_deletion_full_loop(beacon, key):
    k = key("NetworkPolicy", "payments-default-deny")
    [ev] = beacon.handle_live(k, None, "DELETED")
    assert ev.drift_type == "networkpolicy_deleted"
    assert ev.severity == Severity.CRITICAL
    assert ev.decision == Decision.BLOCK_AND_PR
    assert "security" in [r.value for r in ev.risk_types]
    assert any("default-deny" in v for v in ev.policy_violations)
    assert ev.risk_breakdown.security_exposure == 40

    rem = beacon.store.remediation_for(ev.event_id)
    assert rem.mode == "revert" and "[URGENT]" in open(rem.pr_url.removeprefix("file://")).read()

    apr = beacon.store.approval_for(ev.event_id)
    assert apr.required_approvals == 2
    beacon.approve(apr.approval_id, "alice", "service-owner")
    try:
        beacon.approve(apr.approval_id, "alice", "security")
        raise AssertionError("same person approved twice")
    except ValueError:
        pass
    apr = beacon.approve(apr.approval_id, "bob", "security", "restore it")
    assert apr.status == "approved" and apr.resolution == "revert"

    beacon.on_pr_merged(ev.event_id, "deadbeef")
    assert beacon.store.get_drift(ev.event_id).status == DriftStatus.SYNCING
    # Argo CD restores the policy; the watcher sees it come back and Beacon verifies.
    beacon.handle_live(k, as_live(beacon.snapshot.get(k)), "ADDED")
    final = beacon.store.get_drift(ev.event_id)
    assert final.status == DriftStatus.VERIFIED
    assert beacon.store.remediation_for(ev.event_id).verification["ok"] is True
    actions = [a.action for a in beacon.store.audit_events(limit=1000)]
    for a in ("drift.detected", "risk.assessed", "decision.made", "approval.requested", "approval.approved",
              "remediation.pr_created", "remediation.merged", "argocd.sync_triggered", "verification.passed"):
        assert a in actions, a


def test_public_ingress_created(beacon, key):
    ing = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
           "metadata": {"name": "payment-api-public", "namespace": "payments",
                        "managedFields": [{"manager": "kubectl-create", "time": "2026-12-05T18:00:00Z"}]},
           "spec": {"rules": [{"host": "pay.example.com", "http": {"paths": [{"path": "/", "pathType": "Prefix",
                    "backend": {"service": {"name": "payment-api", "port": {"number": 80}}}}]}}]}}
    [ev] = beacon.handle_live(key("Ingress", "payment-api-public"), ing, "ADDED")
    assert ev.drift_type == "public_ingress_created"
    assert ev.severity == Severity.CRITICAL and ev.decision == Decision.BLOCK_AND_PR


def test_image_from_unapproved_registry_with_latest(beacon, key):
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]), "kubectl-set")
    obj["spec"]["template"]["spec"]["containers"][0]["image"] = "docker.io/randomuser/api:latest"
    [ev] = beacon.handle_live(k, obj)
    assert ev.drift_type == "image_change"
    assert ev.severity.rank >= Severity.HIGH.rank
    assert any(v.startswith("restrict-image-registries") for v in ev.policy_violations)
    assert any(v.startswith("require-image-digest") for v in ev.policy_violations)
    assert ev.decision == Decision.BLOCK_AND_PR  # spec: unapproved registry -> block and create PR


def test_image_tag_bump_in_approved_registry_requires_approval(beacon, key):
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]), "kubectl-set")
    obj["spec"]["template"]["spec"]["containers"][0]["image"] = "ghcr.io/nginxinc/nginx-unprivileged:1.27.3-alpine"
    [ev] = beacon.handle_live(k, obj)
    assert ev.drift_type == "image_change" and ev.policy_violations == []
    assert ev.severity == Severity.HIGH and ev.decision == Decision.REQUIRE_APPROVAL


def test_privileged_container(beacon, key):
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]))
    obj["spec"]["template"]["spec"]["containers"][0]["securityContext"]["privileged"] = True
    [ev] = beacon.handle_live(k, obj)
    assert ev.drift_type == "privileged_container"
    assert ev.severity == Severity.CRITICAL and ev.decision == Decision.BLOCK_AND_PR


def test_rbac_escalation(beacon, key):
    k = key("Role", "payment-api-reader")
    obj = touched(live_of(beacon, *k[::2]))
    obj["rules"] = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
    [ev] = beacon.handle_live(k, obj)
    assert ev.drift_type == "rbac_escalation"
    assert ev.severity == Severity.CRITICAL and ev.decision == Decision.BLOCK_AND_PR


def test_configmap_change(beacon, key):
    k = key("ConfigMap", "payment-api-config")
    obj = touched(live_of(beacon, *k[::2]))
    obj["data"]["FRAUD_CHECK_ENABLED"] = "false"
    [ev] = beacon.handle_live(k, obj)
    assert ev.drift_type == "configmap_change"
    assert ev.field == "data.FRAUD_CHECK_ENABLED"
    assert ev.decision == Decision.REQUIRE_APPROVAL


def test_drift_that_goes_away_is_resolved(beacon, key):
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]))
    obj["spec"]["replicas"] = 5
    [ev] = beacon.handle_live(k, obj)
    beacon.handle_live(k, as_live(beacon.snapshot.get(k)))
    assert beacon.store.get_drift(ev.event_id).status == DriftStatus.RESOLVED
    assert beacon.store.approval_for(ev.event_id).status == "expired"


def test_approve_require_approval_codifies(beacon, key):
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]))
    obj["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"] = "512Mi"
    [ev] = beacon.handle_live(k, obj)
    assert ev.drift_type == "resource_limit_change"
    apr = beacon.store.approval_for(ev.event_id)
    beacon.approve(apr.approval_id, "carol", "service-owner", resolution="codify")
    rem = beacon.store.remediation_for(ev.event_id)
    assert rem.mode == "codify" and "memory: 512Mi" in next(iter(rem.file_changes.values()))
    assert beacon.store.get_drift(ev.event_id).status == DriftStatus.REMEDIATION_CREATED


def test_reject(beacon, key):
    k = key("ConfigMap", "payment-api-config")
    obj = touched(live_of(beacon, *k[::2]))
    obj["data"]["LOG_LEVEL"] = "debug"
    [ev] = beacon.handle_live(k, obj)
    beacon.reject(beacon.store.approval_for(ev.event_id).approval_id, "dave", "not now")
    assert beacon.store.get_drift(ev.event_id).status == DriftStatus.REJECTED


def test_gitops_sync_changes_are_expected(beacon, key):
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]), "argocd-controller")
    obj["spec"]["replicas"] = 4  # Argo applied a newer commit than Beacon has loaded
    [ev] = beacon.handle_live(k, obj)
    assert ev.classification == "expected_gitops" and ev.decision == Decision.LOG


def test_dependency_incident_is_possible_emergency(beacon, key):
    payload = {"alerts": [{"status": "firing", "labels": {"alertname": "CheckoutErrors", "service": "checkout-web",
                                                           "namespace": "storefront"}, "fingerprint": "co-1"}]}
    beacon.ingest_alerts(parse_alertmanager(payload))
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]))
    obj["spec"]["replicas"] = 6
    [ev] = beacon.handle_live(k, obj)
    assert ev.classification == "possible_emergency"
    assert ev.decision == Decision.REQUIRE_APPROVAL


def test_resolved_alert_closes_incident(beacon):
    [inc_id] = beacon.ingest_alerts(parse_alertmanager(FIRING))
    resolved = copy.deepcopy(FIRING)
    resolved["alerts"][0]["status"] = "resolved"
    resolved["alerts"][0]["endsAt"] = "2026-12-05T18:37:00Z"
    beacon.ingest_alerts(parse_alertmanager(resolved))
    assert beacon.store.get_incident(inc_id).status == "resolved"


def test_missing_resource_on_startup(beacon, key):
    k = key("Service", "payment-api")
    [ev] = beacon.handle_live(k, None, "SYNC")
    assert ev.change_type.value == "deleted" and ev.drift_type == "resource_deleted"


def test_pr_failure_is_recorded(beacon, key):
    class Broken:
        def open_pr(self, *a, **kw):
            raise RuntimeError("GitHub is down")
    beacon.pr = Broken()
    [ev] = beacon.handle_live(key("NetworkPolicy", "payments-default-deny"), None, "DELETED")
    assert ev.remediation_status == "pr_failed"
    assert "remediation.pr_failed" in [a.action for a in beacon.store.audit_events()]
    assert any("could not open" in m["text"] for m in beacon.notifier.sent)


def test_source_ignores_controller_status_writes(beacon, key):
    """Regression from the kind e2e run: the controller's status update has the same timestamp as kubectl scale."""
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]), "kubectl-scale")
    t = obj["metadata"]["managedFields"][-1]["time"]
    obj["metadata"]["managedFields"].append({"manager": "kube-controller-manager", "operation": "Update",
                                             "subresource": "status", "time": t})
    obj["metadata"]["managedFields"].append({"manager": "kube-controller-manager", "operation": "Update", "time": t})
    obj["spec"]["replicas"] = 12
    [ev] = beacon.handle_live(k, obj)
    assert ev.source == "manual_kubectl" and ev.actor == "kubectl-scale"


def test_source_from_field_ownership_for_scale_subresource(beacon, key):
    """Exact shape seen on a real cluster: kubectl scale writes via /scale with no timestamp."""
    k = key("Deployment", "payment-api")
    obj = live_of(beacon, *k[::2])
    obj["metadata"]["managedFields"] = [
        {"manager": "kubectl", "operation": "Update", "subresource": "scale",
         "fieldsV1": {"f:spec": {"f:replicas": {}}}},
        {"manager": "argocd-controller", "operation": "Update", "time": "2026-12-05T16:58:48Z",
         "fieldsV1": {"f:spec": {"f:template": {"f:spec": {"f:containers": {'k:{"name":"api"}': {"f:image": {}}}}}}}},
        {"manager": "kube-controller-manager", "operation": "Update", "subresource": "status",
         "time": "2026-12-05T16:59:26Z", "fieldsV1": {"f:status": {"f:replicas": {}}}},
    ]
    obj["spec"]["replicas"] = 12
    [ev] = beacon.handle_live(k, obj)
    assert ev.source == "manual_kubectl" and ev.actor == "kubectl"


def test_read_only_role_is_not_escalation(beacon, key):
    role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
            "metadata": {"name": "auditor", "namespace": "payments"},
            "rules": [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"], "verbs": ["get", "list"]}]}
    [ev] = beacon.handle_live(key("Role", "auditor"), role, "ADDED")
    assert ev.drift_type == "unmanaged_resource"
    secrets = {**role, "metadata": {"name": "peek", "namespace": "payments"},
               "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]}
    [ev] = beacon.handle_live(key("Role", "peek"), secrets, "ADDED")
    assert ev.drift_type == "rbac_escalation"
    admin = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
             "metadata": {"name": "oops", "namespace": "payments"},
             "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": [{"kind": "User", "name": "bob"}]}
    [ev] = beacon.handle_live(key("RoleBinding", "oops"), admin, "ADDED")
    assert ev.drift_type == "rbac_escalation" and ev.decision.value == "block_and_pr"


def test_codify_pr_rollback_plan_points_back_to_git_value(beacon, key):
    k = key("Deployment", "payment-api")
    obj = touched(live_of(beacon, *k[::2]), "kubectl-scale")
    obj["spec"]["replicas"] = 12
    beacon.ingest_alerts(parse_alertmanager(FIRING))
    [ev] = beacon.handle_live(k, obj)
    body = beacon.store.remediation_for(ev.event_id).pr_body
    assert "restores `spec.replicas` to `3`" in body
