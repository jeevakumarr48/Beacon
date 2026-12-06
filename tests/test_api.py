from fastapi.testclient import TestClient

from beacon.api import create_app

from .conftest import FIRING, touched


def test_api_flow(beacon):
    c = TestClient(create_app(beacon))
    assert c.get("/api/v1/health").json()["audit_chain_valid"] is True
    assert c.post("/api/v1/webhooks/alertmanager", json=FIRING).json()["incidents"]

    k = ("Deployment", "payments", "payment-api")
    obj = touched(dict(beacon.live[k]), "kubectl-scale")
    obj = {**obj, "spec": {**obj["spec"], "replicas": 12}}
    [ev] = beacon.handle_live(k, obj)

    events = c.get("/api/v1/drift-events").json()
    assert events[0]["event_id"] == ev.event_id
    detail = c.get(f"/api/v1/drift-events/{ev.event_id}").json()
    assert detail["remediation"]["mode"] == "codify"
    apr = detail["approval"]["approval_id"]
    r = c.post(f"/api/v1/approvals/{apr}/approve", json={"approver": "sre-oncall", "comment": "keep capacity"})
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert c.post(f"/api/v1/approvals/{apr}/approve", json={"approver": "x"}).status_code == 409

    inc = c.get("/api/v1/incidents").json()[0]
    assert ev.event_id in c.get(f"/api/v1/incidents/{inc['incident_id']}").json()["related_drift_events"]
    ov = c.get("/api/v1/overview").json()
    assert ov["active_incidents"] == 1
    assert "beacon_drift_detected_total" in c.get("/metrics").text
    assert c.get("/api/v1/audit-events").json()["chain_valid"] is True


def test_api_token_required_for_writes(beacon):
    beacon.settings.api_token = "s3cret"
    c = TestClient(create_app(beacon))
    assert c.post("/api/v1/approvals/apr_x/approve", json={"approver": "a"}).status_code == 401
    assert c.post("/api/v1/approvals/apr_x/approve", json={"approver": "a"},
                  headers={"Authorization": "Bearer s3cret"}).status_code == 404


def test_simulate(beacon):
    c = TestClient(create_app(beacon))
    manifest = open("gitops/apps/payment-api/base/deployment.yaml").read().replace(
        "ghcr.io/nginxinc/nginx-unprivileged:1.27-alpine", "docker.io/someone/api:latest")
    [res] = c.post("/api/v1/simulate", json={"manifest": manifest}).json()
    [f] = res["findings"]
    assert f["drift_type"] == "image_change"
    assert f["merge_gate"] == "block"
    assert any("restrict-image-registries" in v for v in f["policy_violations"])
    assert beacon.store.list_drift() == []  # simulation never stores anything


def test_slack_blocks_and_test_endpoint(beacon, monkeypatch):
    from beacon.notify import drift_message
    k = ("NetworkPolicy", "payments", "payments-default-deny")
    [ev] = beacon.handle_live(k, None, "DELETED")
    msg = drift_message(ev, "http://beacon")
    assert msg["blocks"][0]["type"] == "header" and "CRITICAL" in msg["blocks"][0]["text"]["text"]
    assert any(b["type"] == "actions" for b in msg["blocks"])
    assert beacon.notifier.sent, "critical drift should notify"

    sent = []
    monkeypatch.setattr("beacon.notify.httpx.post", lambda url, json, timeout: sent.append((url, json)) or type("R", (), {"status_code": 200})())
    beacon.notifier.webhook = beacon.settings.slack_webhook = "https://hooks.slack.com/services/T/B/X"
    c = TestClient(create_app(beacon))
    assert c.post("/api/v1/notifications/test").json() == {"sent": True}
    assert sent[-1][0].startswith("https://hooks.slack.com/")
