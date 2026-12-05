"""Demo mode: play the spec's scenarios against an in-memory cluster, no Kubernetes needed.

``beacon serve --demo`` starts the API and dashboard and replays:
  1. latency alert + manual scale to 12 replicas (emergency change)
  2. NetworkPolicy deletion (critical security drift)
  3. image switched to an unapproved registry with :latest
"""

from __future__ import annotations

import copy
import logging
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from .incidents import parse_alertmanager

log = logging.getLogger(__name__)


def _ts(seconds_ago: float) -> str:
    return (datetime.now(UTC) - timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def as_live(desired: dict[str, Any], manager: str = "argocd-controller", seconds_ago: float = 600) -> dict[str, Any]:
    """What the API server would return for an object Argo CD applied: defaults, status and metadata."""
    o = copy.deepcopy(desired)
    md = o.setdefault("metadata", {})
    md.update({"uid": "demo", "resourceVersion": "1", "generation": 1, "creationTimestamp": _ts(3600)})
    md.setdefault("annotations", {})["kubectl.kubernetes.io/last-applied-configuration"] = "{...}"
    md["annotations"]["argocd.argoproj.io/tracking-id"] = f"payment-api:{o.get('kind')}:{md.get('name')}"
    md["managedFields"] = [{"manager": manager, "operation": "Apply", "time": _ts(seconds_ago)}]
    if o.get("kind") == "Deployment":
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
                c["readinessProbe"].get("httpGet", {})["scheme"] = "HTTP"
        n = spec.get("replicas", 1)
        o["status"] = {"replicas": n, "availableReplicas": n, "readyReplicas": n}
    if o.get("kind") == "Service":
        o["spec"].update({"clusterIP": "10.96.0.12", "clusterIPs": ["10.96.0.12"], "ipFamilies": ["IPv4"],
                          "ipFamilyPolicy": "SingleStack", "sessionAffinity": "None", "internalTrafficPolicy": "Cluster"})
        for p in o["spec"].get("ports", []):
            p["protocol"] = "TCP"
    return o


def touched(obj: dict[str, Any], manager: str = "kubectl-edit", seconds_ago: float = 0.4) -> dict[str, Any]:
    obj["metadata"].setdefault("managedFields", []).append({"manager": manager, "operation": "Update", "time": _ts(seconds_ago)})
    return obj


def sync_all(beacon) -> None:
    for key, obj in list(beacon.snapshot.objects.items()):
        beacon.handle_live(key, as_live(obj), "SYNC")


def run_scenarios(beacon, pause: float | None = None) -> None:
    import os

    pause = float(os.getenv("BEACON_DEMO_PAUSE", "1.5")) if pause is None else pause
    sync_all(beacon)
    dep = ("Deployment", "payments", "payment-api")

    log.info("demo: latency alert fires")
    beacon.ingest_alerts(parse_alertmanager({"alerts": [{
        "status": "firing", "fingerprint": "demo-latency",
        "labels": {"alertname": "PaymentApiLatencyHigh", "service": "payment-api", "namespace": "payments", "severity": "high"},
        "annotations": {"summary": "payment-api p95 latency > 800ms"}}]}))
    time.sleep(pause)
    log.info("demo: kubectl scale deployment payment-api --replicas=12")
    obj = touched(copy.deepcopy(beacon.live[dep]), "kubectl-scale")
    obj["spec"]["replicas"] = 12
    beacon.handle_live(dep, obj)
    time.sleep(pause)

    log.info("demo: latency back within SLO, alert resolves")
    beacon.ingest_alerts(parse_alertmanager({"alerts": [{
        "status": "resolved", "fingerprint": "demo-latency",
        "labels": {"alertname": "PaymentApiLatencyHigh", "service": "payment-api", "namespace": "payments"}}]}))
    time.sleep(pause)

    log.info("demo: kubectl delete networkpolicy payments-default-deny")
    beacon.handle_live(("NetworkPolicy", "payments", "payments-default-deny"), None, "DELETED")
    time.sleep(pause)

    log.info("demo: kubectl set image to docker.io/.../payment-api:latest")
    obj = touched(copy.deepcopy(beacon.live[dep]), "kubectl-set")
    obj["spec"]["template"]["spec"]["containers"][0]["image"] = "docker.io/someone/payment-api:latest"
    beacon.handle_live(dep, obj)
    time.sleep(pause)

    log.info("demo: ConfigMap edited by hand")
    cm = ("ConfigMap", "payments", "payment-api-config")
    obj = touched(copy.deepcopy(beacon.live[cm]))
    obj["data"]["FRAUD_CHECK_ENABLED"] = "false"
    beacon.handle_live(cm, obj)


class DemoArgoCD:
    """Stands in for Argo CD in demo mode: a sync re-applies the Git state to the in-memory cluster."""

    def __init__(self, delay: float = 1.5):
        self.beacon = None
        self.delay = delay

    def sync(self, app: str, revision: str | None = None) -> dict[str, Any]:
        import threading

        def apply() -> None:
            for key, obj in list(self.beacon.snapshot.objects.items()):
                self.beacon.handle_live(key, as_live(obj, seconds_ago=0.2), "MODIFIED")

        threading.Timer(self.delay, apply).start()
        return {"demo": True, "app": app}

    def status(self, app: str) -> dict[str, Any]:
        return {"sync": "Synced", "health": "Healthy", "operation": "Succeeded"}
