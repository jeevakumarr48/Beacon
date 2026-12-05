import copy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from beacon.config import RuleSet, Settings
from beacon.engine import Beacon
from beacon.gitops import OutboxPRClient
from beacon.store import Store

ROOT = Path(__file__).resolve().parent.parent


def ts(seconds_ago: float = 0.5) -> str:
    return (datetime.now(UTC) - timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def as_live(desired: dict, manager: str = "argocd-controller", seconds_ago: float = 600) -> dict:
    """Simulate what the API server returns for an object Argo CD applied: defaults, status, metadata noise."""
    o = copy.deepcopy(desired)
    md = o.setdefault("metadata", {})
    md.update({"uid": "abc", "resourceVersion": "1234", "generation": 3, "creationTimestamp": ts(3600)})
    md.setdefault("annotations", {})["kubectl.kubernetes.io/last-applied-configuration"] = "{...}"
    md["annotations"]["argocd.argoproj.io/tracking-id"] = "payment-api:apps/Deployment:payments/x"
    md["managedFields"] = [{"manager": manager, "operation": "Apply", "time": ts(seconds_ago)}]
    if o["kind"] == "Deployment":
        spec = o["spec"]
        spec.update({"progressDeadlineSeconds": 600, "revisionHistoryLimit": 10,
                     "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": "25%", "maxUnavailable": "25%"}}})
        md["annotations"]["deployment.kubernetes.io/revision"] = "4"
        pod = spec["template"]["spec"]
        pod.update({"dnsPolicy": "ClusterFirst", "restartPolicy": "Always", "schedulerName": "default-scheduler",
                    "terminationGracePeriodSeconds": 30})
        for c in pod["containers"]:
            c.update({"imagePullPolicy": "IfNotPresent", "terminationMessagePath": "/dev/termination-log",
                      "terminationMessagePolicy": "File"})
            for p in c.get("ports", []):
                p["protocol"] = "TCP"
            if "readinessProbe" in c:
                c["readinessProbe"].update({"periodSeconds": 10, "timeoutSeconds": 1, "successThreshold": 1, "failureThreshold": 3})
                c["readinessProbe"]["httpGet"]["scheme"] = "HTTP"
        o["status"] = {"replicas": spec["replicas"], "availableReplicas": spec["replicas"], "readyReplicas": spec["replicas"]}
    if o["kind"] == "Service":
        o["spec"].update({"clusterIP": "10.96.0.12", "clusterIPs": ["10.96.0.12"], "ipFamilies": ["IPv4"],
                          "ipFamilyPolicy": "SingleStack", "sessionAffinity": "None", "internalTrafficPolicy": "Cluster"})
        for p in o["spec"]["ports"]:
            p["protocol"] = "TCP"
    return o


def touched(obj: dict, manager: str = "kubectl-edit") -> dict:
    obj["metadata"]["managedFields"].append({"manager": manager, "operation": "Update", "time": ts(0.4)})
    return obj


@pytest.fixture
def settings(tmp_path):
    s = Settings()
    s.cluster = "prod-sim"
    s.namespaces = ["payments"]
    s.gitops_path = ROOT / "gitops/apps/payment-api/overlays/prod-sim"
    s.git_repo_root = ROOT
    s.config_dir = ROOT / "config"
    s.db_path = ":memory:"
    s.dry_run = True
    s.slack_webhook = None
    s.api_token = None
    return s


@pytest.fixture
def beacon(settings, tmp_path):
    b = Beacon(settings, RuleSet.load(settings.config_dir), Store(":memory:"), pr_client=OutboxPRClient(tmp_path / "outbox"))
    # Initial sync: everything in Git is live and healthy.
    for key, obj in list(b.snapshot.objects.items()):
        b.handle_live(key, as_live(obj), "SYNC")
    return b


@pytest.fixture
def key():
    return lambda kind, name: (kind, "payments", name)


FIRING = {
    "version": "4", "status": "firing",
    "alerts": [{
        "status": "firing",
        "labels": {"alertname": "PaymentApiLatencyHigh", "service": "payment-api", "namespace": "payments", "severity": "high"},
        "annotations": {"summary": "payment-api p95 latency > 800ms"},
        "startsAt": "2026-12-05T18:30:00Z", "fingerprint": "lat-1",
    }],
}
