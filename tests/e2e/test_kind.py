"""End-to-end test against a real kind cluster with Argo CD (run by the e2e CI job).

Needs: a cluster from scripts/up.sh, Beacon running (scripts/run-local.sh) with
BEACON_DRY_RUN=false and BEACON_PR_OUTBOX=true, and BEACON_E2E=1.
"""

from __future__ import annotations

import os
import subprocess
import time
from typing import Any

import httpx
import pytest

pytestmark = pytest.mark.skipif(os.getenv("BEACON_E2E") != "1", reason="needs a kind cluster (BEACON_E2E=1)")

URL = os.getenv("BEACON_URL", "http://localhost:8080")
NS = "payments"


def api(method: str, path: str, **kw) -> Any:
    r = httpx.request(method, URL + path, timeout=30, **kw)
    r.raise_for_status()
    return r.json()


def kubectl(*args: str) -> str:
    return subprocess.run(["kubectl", "-n", NS, *args], check=True, capture_output=True, text=True).stdout


def wait_for(fn, timeout: float = 60, every: float = 1, what: str = "condition"):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(every)
    raise AssertionError(f"timed out waiting for {what}; last={last!r}")


def find(drift_type: str, **match) -> dict | None:
    for e in api("GET", "/api/v1/drift-events"):
        if e["drift_type"] == drift_type and all(e.get(k) == v for k, v in match.items()):
            return e
    return None


@pytest.fixture(scope="module", autouse=True)
def ready():
    wait_for(lambda: httpx.get(URL + "/readyz", timeout=5).status_code == 200, 120, 2, "beacon ready")


def test_01_no_false_positives_on_a_healthy_cluster():
    """A real API server adds defaults, status and managedFields: none of it may be reported as drift."""
    time.sleep(5)
    open_ = [e for e in api("GET", "/api/v1/drift-events") if e["status"] not in ("resolved", "verified")]
    assert open_ == [], [(e["drift_type"], e["changes"]) for e in open_]


def test_02_emergency_scaling():
    api("POST", "/api/v1/webhooks/alertmanager", json={"version": "4", "status": "firing", "alerts": [{
        "status": "firing", "fingerprint": "e2e-latency",
        "labels": {"alertname": "PaymentApiLatencyHigh", "service": "payment-api", "namespace": NS, "severity": "high"},
        "annotations": {"summary": "payment-api p95 latency > 800ms"}}]})
    t0 = time.time()
    kubectl("scale", "deployment/payment-api", "--replicas=12")
    ev = wait_for(lambda: find("replica_change"), 30, 0.5, "replica drift")
    elapsed = time.time() - t0
    print(f"detected in {elapsed:.2f}s")
    assert elapsed < 15
    mf = kubectl("get", "deploy/payment-api", "--show-managed-fields", "-o", "jsonpath={.metadata.managedFields}")
    assert ev["source"] == "manual_kubectl", (ev["actor"], mf)
    assert ev["classification"] == "emergency_change"
    assert ev["decision"] == "emergency_change_allowed"
    assert ev["new_value"] == 12 and ev["old_value"] == 3
    detail = api("GET", f"/api/v1/drift-events/{ev['event_id']}")
    assert detail["remediation"]["mode"] == "codify"
    assert "replicas: 12" in next(iter(detail["remediation"]["file_changes"].values()))
    api("POST", "/api/v1/webhooks/alertmanager", json={"alerts": [{
        "status": "resolved", "fingerprint": "e2e-latency",
        "labels": {"alertname": "PaymentApiLatencyHigh", "service": "payment-api", "namespace": NS}}]})


def test_03_networkpolicy_deletion_restored_through_argocd_and_verified():
    kubectl("delete", "networkpolicy", "payments-default-deny")
    ev = wait_for(lambda: find("networkpolicy_deleted"), 30, 0.5, "networkpolicy drift")
    assert ev["severity"] == "critical" and ev["decision"] == "block_and_pr"
    apr = api("GET", f"/api/v1/drift-events/{ev['event_id']}")["approval"]
    assert apr["required_approvals"] == 2
    api("POST", f"/api/v1/approvals/{apr['approval_id']}/approve", json={"approver": "alice", "role": "service-owner"})
    r = api("POST", f"/api/v1/approvals/{apr['approval_id']}/approve", json={"approver": "bob", "role": "security"})
    assert r["status"] == "approved"

    # In CI the PR goes to a local outbox; tell Beacon it was merged so it triggers the Argo CD sync.
    api("POST", f"/api/v1/remediations/{ev['event_id']}/merged")
    wait_for(lambda: kubectl("get", "networkpolicy", "-o", "name").count("payments-default-deny"), 120, 2, "policy restored")
    final = wait_for(lambda: (e := api("GET", f"/api/v1/drift-events/{ev['event_id']}"))["status"] in
                     ("verified", "verification_failed") and e, 120, 2, "verification")
    assert final["status"] == "verified", final["remediation"]["verification"]
    assert final["remediation"]["verification"]["checks"]["argocd_synced"] is True


def test_04_audit_chain_is_intact():
    data = api("GET", "/api/v1/audit-events")
    assert data["chain_valid"] is True
    actions = {a["action"] for a in data["events"]}
    assert {"drift.detected", "approval.approved", "argocd.sync_triggered", "verification.passed"} <= actions


def test_05_metrics_exposed():
    text = httpx.get(URL + "/metrics", timeout=10).text
    assert "beacon_watch_events_total" in text
    assert "beacon_detection_latency_seconds_bucket" in text
