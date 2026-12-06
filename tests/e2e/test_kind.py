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
# With BEACON_E2E_GITHUB=1 Beacon opens real PRs on GITHUB_REPOSITORY (into a throwaway base
# branch) and the test merges them through the GitHub API, like a reviewer would.
REAL_GITHUB = os.getenv("BEACON_E2E_GITHUB") == "1"
REPO = os.getenv("GITHUB_REPOSITORY", "")
# With BEACON_E2E_REAL_ALERTS=1 the latency alert comes from Prometheus + Alertmanager in the
# cluster (deploy/monitoring/stack.yaml) instead of being posted to Beacon by the test.
REAL_ALERTS = os.getenv("BEACON_E2E_REAL_ALERTS") == "1"


def set_latency(p95: float) -> None:
    subprocess.run(["kubectl", "-n", "monitoring", "exec", "deploy/latency-sim", "--", "python", "-c",
                    f"import urllib.request as u; u.urlopen('http://localhost:8000/set?p95={p95}')"],
                   check=True, capture_output=True)


def active_incident(alert: str) -> dict | None:
    return next((i for i in api("GET", "/api/v1/incidents") if i["alert"] == alert and i["status"] == "active"), None)


def gh_merge(pr_url: str) -> None:
    number = pr_url.rstrip("/").rsplit("/", 1)[1]
    r = httpx.put(f"https://api.github.com/repos/{REPO}/pulls/{number}/merge", timeout=30,
                  headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
                           "Accept": "application/vnd.github+json"},
                  json={"merge_method": "squash"})
    assert r.status_code == 200, r.text


def merge(event_id: str) -> None:
    """Merge the event's remediation PR: really on GitHub, or by telling Beacon in outbox mode."""
    if REAL_GITHUB:
        pr = api("GET", f"/api/v1/drift-events/{event_id}")["remediation"]["pr_url"]
        gh_merge(pr)  # Beacon notices through its PR poller
    else:
        api("POST", f"/api/v1/remediations/{event_id}/merged")


def wait_verified(event_id: str, timeout: float = 180) -> dict:
    final = wait_for(lambda: (e := api("GET", f"/api/v1/drift-events/{event_id}"))["status"] in
                     ("verified", "verification_failed") and e, timeout, 2, "verification")
    assert final["status"] == "verified", final["remediation"]
    return final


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
    if REAL_ALERTS:
        # p95 goes to 1.2s; Prometheus fires PaymentApiLatencyHigh after 10s; Alertmanager tells Beacon.
        set_latency(1.2)
        inc = wait_for(lambda: active_incident("PaymentApiLatencyHigh"), 120, 2, "real latency alert in Beacon")
        assert inc["service"] == "payment-api" and inc["namespace"] == NS
    else:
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
    # The event is stored first; the PR is opened right after (a real GitHub round trip).
    detail = wait_for(lambda: (d := api("GET", f"/api/v1/drift-events/{ev['event_id']}"))["remediation"]
                      and d["remediation"].get("pr_url") and d, 30, 0.5, "remediation PR")
    assert detail["remediation"]["mode"] == "codify"
    assert "replicas: 12" in next(iter(detail["remediation"]["file_changes"].values()))
    if REAL_GITHUB:
        assert detail["remediation"]["pr_url"].startswith(f"https://github.com/{REPO}/pull/")
        # Keep the emergency capacity: approve "codify" and merge. Git now says 12; Argo CD syncs; verified.
        api("POST", f"/api/v1/approvals/{detail['approval']['approval_id']}/approve",
            json={"approver": "sre-oncall", "role": "service-owner", "resolution": "codify"})
        merge(ev["event_id"])
        final = wait_verified(ev["event_id"])
        assert final["remediation"]["verification"]["checks"]["argocd_synced"] is True
        assert kubectl("get", "deploy/payment-api", "-o", "jsonpath={.spec.replicas}") == "12"
    if REAL_ALERTS:
        # Latency back within SLO: Prometheus resolves the alert and Alertmanager sends the resolution.
        set_latency(0.1)
        wait_for(lambda: not active_incident("PaymentApiLatencyHigh"), 180, 3, "real alert to resolve")
        inc = next(i for i in api("GET", "/api/v1/incidents") if i["alert"] == "PaymentApiLatencyHigh")
        assert ev["event_id"] in inc["related_drift_events"]
        assert any("resolved" in t["text"].lower() for t in inc["timeline"])
    else:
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

    merge(ev["event_id"])
    wait_for(lambda: kubectl("get", "networkpolicy", "-o", "name").count("payments-default-deny"), 180, 2, "policy restored")
    final = wait_verified(ev["event_id"])
    assert final["remediation"]["verification"]["checks"]["argocd_synced"] is True
    if REAL_GITHUB:
        assert final["remediation"]["pr_url"].startswith("https://github.com/")


def test_04_audit_chain_is_intact():
    data = api("GET", "/api/v1/audit-events")
    assert data["chain_valid"] is True
    actions = {a["action"] for a in data["events"]}
    assert {"drift.detected", "approval.approved", "argocd.sync_triggered", "verification.passed"} <= actions


def test_05_metrics_exposed():
    text = httpx.get(URL + "/metrics", timeout=10).text
    assert "beacon_watch_events_total" in text
    assert "beacon_detection_latency_seconds_bucket" in text


IN_CLUSTER = os.getenv("BEACON_E2E_IN_CLUSTER") == "1"


@pytest.mark.skipif(not IN_CLUSTER, reason="Beacon runs outside the cluster")
def test_06_beacon_runs_with_least_privilege():
    sa = "system:serviceaccount:beacon:beacon"

    def can(verb: str, res: str) -> bool:
        out = subprocess.run(["kubectl", "auth", "can-i", verb, res, "-n", NS, f"--as={sa}"], capture_output=True, text=True)
        return out.stdout.strip() == "yes"

    assert can("watch", "deployments") and can("list", "networkpolicies")
    for verb, res in [("delete", "networkpolicies"), ("patch", "deployments"), ("create", "pods"), ("get", "secrets")]:
        assert not can(verb, res), f"beacon can {verb} {res}"
    health = api("GET", "/api/v1/health")
    assert health["watcher_ready"] is True and health["desired_state"]["commit"]


@pytest.mark.skipif(not (IN_CLUSTER and REAL_ALERTS), reason="needs in-cluster Prometheus")
def test_07_prometheus_scrapes_beacon_metrics():
    q = subprocess.run(["kubectl", "-n", "monitoring", "exec", "deploy/prometheus", "--", "wget", "-qO-",
                        "http://localhost:9090/api/v1/query?query=beacon_drift_detected_total"],
                       capture_output=True, text=True, check=True).stdout
    assert '"result":[{' in q, q
