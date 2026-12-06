"""REST API (FastAPI)."""

from __future__ import annotations

import hmac
from pathlib import Path
from typing import Any

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from prometheus_client import generate_latest
from pydantic import BaseModel

from . import __version__
from .engine import Beacon
from .incidents import parse_alertmanager
from .metrics import REGISTRY

STATIC = Path(__file__).parent / "static"


class ApproveBody(BaseModel):
    approver: str
    role: str | None = None
    comment: str | None = None
    resolution: str | None = None  # codify | revert


class RejectBody(BaseModel):
    approver: str
    comment: str | None = None


class RemediateBody(BaseModel):
    drift_event_id: str
    mode: str = "revert"


class SimulateBody(BaseModel):
    manifest: str


def create_app(beacon: Beacon, watcher: Any = None) -> FastAPI:
    app = FastAPI(title="Beacon", version=__version__,
                  description="Real-time safety and decision layer for Kubernetes changes.")
    token = beacon.settings.api_token

    def auth(authorization: str | None = Header(default=None)) -> None:
        if not token:
            return
        supplied = (authorization or "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(supplied, token):
            raise HTTPException(401, "invalid or missing API token")

    def _404(obj: Any, what: str) -> Any:
        if obj is None:
            raise HTTPException(404, f"{what} not found")
        return obj

    @app.get("/api/v1/health")
    def health() -> dict[str, Any]:
        ok, bad = beacon.store.verify_audit_chain()
        return {
            "status": "ok", "version": __version__, "cluster": beacon.settings.cluster,
            "dry_run": beacon.settings.dry_run,
            "watcher_ready": bool(watcher and watcher.ready.is_set()) if watcher else None,
            "desired_state": {"objects": len(beacon.snapshot.objects), "commit": beacon.snapshot.git.commit},
            "audit_chain_valid": ok,
        }

    @app.get("/healthz")
    def liveness() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readiness() -> dict[str, str]:
        if watcher and not watcher.ready.is_set():
            raise HTTPException(503, "watcher not synced")
        if not beacon.snapshot.objects:
            raise HTTPException(503, "no desired state loaded from Git")
        return {"status": "ready"}

    @app.get("/api/v1/clusters")
    def clusters() -> list[dict[str, Any]]:
        env, crit = beacon.environment
        return [{"name": beacon.settings.cluster, "environment": env, "criticality": crit,
                 "namespaces": beacon.settings.namespaces, "live_objects": len(beacon.live)}]

    @app.get("/api/v1/services")
    def services() -> list[dict[str, Any]]:
        open_ = [e for e in beacon.store.list_drift(limit=1000) if e.status.value not in ("verified", "resolved", "ignored")]
        return [{"name": n, **meta, "open_drift": sum(1 for e in open_ if e.affected_service == n)}
                for n, meta in beacon.catalog.services.items()]

    @app.get("/api/v1/drift-events")
    def drift_events(status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        return [e.model_dump(mode="json") for e in beacon.store.list_drift(status, limit)]

    @app.get("/api/v1/drift-events/{event_id}")
    def drift_event(event_id: str) -> dict[str, Any]:
        e = _404(beacon.store.get_drift(event_id), "drift event")
        apr = beacon.store.approval_for(event_id)
        rem = beacon.store.remediation_for(event_id)
        return {**e.model_dump(mode="json"),
                "approval": apr.model_dump(mode="json") if apr else None,
                "remediation": rem.model_dump(mode="json") if rem else None,
                "audit": [a.model_dump(mode="json") for a in beacon.store.audit_events(subject=event_id)]}

    @app.get("/api/v1/incidents")
    def incidents() -> list[dict[str, Any]]:
        return [i.model_dump(mode="json") for i in beacon.store.list_incidents()]

    @app.get("/api/v1/incidents/{incident_id}")
    def incident(incident_id: str) -> dict[str, Any]:
        inc = _404(beacon.store.get_incident(incident_id), "incident")
        drift = [beacon.store.get_drift(d) for d in inc.related_drift_events]
        return {**inc.model_dump(mode="json"), "drift": [d.model_dump(mode="json") for d in drift if d]}

    @app.get("/api/v1/policies")
    def policies() -> dict[str, Any]:
        from .risk import RULES
        return {"baseline": beacon.rules.policy,
                "risk_rules": {k: {"risk_types": [t.value for t in r.risk_types], "severity_floor": r.floor.value,
                                   "title": r.title} for k, r in RULES.items()},
                "ownership": beacon.rules.ownership}

    @app.get("/api/v1/approvals")
    def approvals(status: str | None = None) -> list[dict[str, Any]]:
        beacon.expire_approvals()
        return [a.model_dump(mode="json") for a in beacon.store.list_approvals(status)]

    @app.post("/api/v1/approvals/{approval_id}/approve", dependencies=[Depends(auth)])
    def approve(approval_id: str, body: ApproveBody) -> dict[str, Any]:
        try:
            return beacon.approve(approval_id, body.approver, body.role, body.comment, body.resolution).model_dump(mode="json")
        except KeyError:
            raise HTTPException(404, "approval not found") from None
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/api/v1/approvals/{approval_id}/reject", dependencies=[Depends(auth)])
    def reject(approval_id: str, body: RejectBody) -> dict[str, Any]:
        try:
            return beacon.reject(approval_id, body.approver, body.comment).model_dump(mode="json")
        except KeyError:
            raise HTTPException(404, "approval not found") from None
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/api/v1/remediations")
    def remediations() -> list[dict[str, Any]]:
        return [r.model_dump(mode="json") for r in beacon.store.list_remediations()]

    @app.post("/api/v1/remediations", dependencies=[Depends(auth)])
    def remediate(body: RemediateBody) -> dict[str, Any]:
        e = _404(beacon.store.get_drift(body.drift_event_id), "drift event")
        apr = beacon.store.approval_for(e.event_id)
        if apr and apr.status != "approved":
            raise HTTPException(409, f"remediation needs an approved approval (status: {apr.status})")
        return beacon._execute(e, body.mode).model_dump(mode="json")

    @app.post("/api/v1/remediations/{event_id}/merged", dependencies=[Depends(auth)])
    def merged(event_id: str, sha: str | None = None) -> dict[str, Any]:
        try:
            return beacon.on_pr_merged(event_id, sha).model_dump(mode="json")
        except KeyError:
            raise HTTPException(404, "drift event not found") from None

    @app.post("/api/v1/drift-events/{event_id}/verify", dependencies=[Depends(auth)])
    def verify(event_id: str) -> dict[str, Any]:
        try:
            return beacon.verify(event_id)
        except KeyError:
            raise HTTPException(404, "drift event not found") from None

    @app.post("/api/v1/notifications/test", dependencies=[Depends(auth)])
    def notify_test() -> dict[str, Any]:
        ok = beacon.notifier.send({"text": ":wave: Beacon test notification: Slack is connected."})
        if not beacon.settings.slack_webhook:
            raise HTTPException(400, "BEACON_SLACK_WEBHOOK is not set")
        return {"sent": ok}

    @app.post("/api/v1/simulate")
    def simulate(body: SimulateBody) -> list[dict[str, Any]]:
        try:
            return beacon.simulate(body.manifest)
        except Exception as exc:
            raise HTTPException(400, f"could not simulate: {exc}") from exc

    @app.post("/api/v1/desired-state/reload", dependencies=[Depends(auth)])
    def reload(pull: bool = True) -> dict[str, Any]:
        snap = beacon.reload_desired(pull=pull)
        return {"objects": len(snap.objects), "commit": snap.git.commit}

    @app.get("/api/v1/audit-events")
    def audit_events(subject: str | None = None, limit: int = 500) -> dict[str, Any]:
        ok, bad = beacon.store.verify_audit_chain()
        return {"chain_valid": ok, "first_invalid_seq": bad,
                "events": [a.model_dump(mode="json") for a in beacon.store.audit_events(subject, limit)]}

    @app.get("/api/v1/metrics", response_class=PlainTextResponse)
    @app.get("/metrics", response_class=PlainTextResponse, include_in_schema=False)
    def metrics() -> str:
        return generate_latest(REGISTRY).decode()

    @app.get("/api/v1/overview")
    def overview() -> dict[str, Any]:
        events = beacon.store.list_drift(limit=1000)
        open_ = [e for e in events if e.status.value not in ("verified", "resolved", "ignored", "rejected")]
        rems = beacon.store.list_remediations()
        done = [r for r in rems if r.status in ("verified", "failed")]
        lat = [e.detection_latency_seconds for e in events if e.detection_latency_seconds is not None]
        violations = {v.split(":")[0] for e in open_ for v in e.policy_violations}
        return {
            "clusters": 1, "services": len(beacon.catalog.services), "active_drift": len(open_),
            "critical_security_drift": sum(1 for e in open_ if e.severity.value == "critical" and "security" in [r.value for r in e.risk_types]),
            "active_incidents": sum(1 for i in beacon.store.list_incidents() if i.status == "active"),
            "pending_approvals": len(beacon.store.list_approvals("pending")),
            "policy_compliance_score": max(0, 100 - 10 * len(violations)),
            "recent_remediations": len(rems),
            "detection_latency_p50_seconds": sorted(lat)[len(lat) // 2] if lat else None,
            "remediation_success_rate": (sum(1 for r in done if r.status == "verified") / len(done)) if done else None,
            "dry_run": beacon.settings.dry_run,
        }

    # -- webhooks ----------------------------------------------------------------------
    @app.post("/api/v1/webhooks/alertmanager")
    def alertmanager(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        return {"incidents": beacon.ingest_alerts(parse_alertmanager(payload))}

    @app.post("/api/v1/webhooks/github")
    async def github(request: Request, x_github_event: str | None = Header(default=None)) -> dict[str, Any]:
        secret = beacon.settings.api_token
        raw = await request.body()
        if secret:
            import hashlib
            sig = request.headers.get("x-hub-signature-256", "")
            want = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, want):
                raise HTTPException(401, "bad signature")
        payload = await request.json()
        if x_github_event != "pull_request" or payload.get("action") != "closed" or not payload["pull_request"].get("merged"):
            return {"ignored": True}
        branch = payload["pull_request"]["head"]["ref"]
        if not branch.startswith("beacon/"):
            return {"ignored": True}
        event_id = branch.split("/", 1)[1].rsplit("-", 1)[0]
        beacon.on_pr_merged(event_id, payload["pull_request"].get("merge_commit_sha"))
        return {"event_id": event_id, "status": "syncing"}

    # -- dashboard ---------------------------------------------------------------------
    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    return app
